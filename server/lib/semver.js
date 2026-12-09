// Small version helpers: enough semver and PEP 440 to compare the versions a
// dependency declares against the ranges an advisory lists.

function parseVersion(input) {
  const text = String(input || '').trim().replace(/^v/i, '');
  const match = text.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-.]?((?:a|b|rc|alpha|beta|post|dev)[0-9.]*))?(?:\+.*)?$/i);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2] || 0),
    patch: Number(match[3] || 0),
    pre: (match[4] || '').toLowerCase()
  };
}

function compareVersions(a, b) {
  const left = parseVersion(a);
  const right = parseVersion(b);
  if (!left || !right) return String(a).localeCompare(String(b));

  for (const key of ['major', 'minor', 'patch']) {
    if (left[key] !== right[key]) return left[key] < right[key] ? -1 : 1;
  }

  if (left.pre === right.pre) return 0;
  if (!left.pre) return 1;   // 1.0.0 > 1.0.0-rc1
  if (!right.pre) return -1;
  return left.pre < right.pre ? -1 : 1;
}

// npm range -> [min, max) interval. Returns null when the range cannot be read
// (git urls, file:, workspace:, tags), so the caller can report it as unchecked.
function npmRangeInterval(spec) {
  const raw = String(spec || '').trim();
  if (!raw) return { min: '0.0.0', max: null, kind: 'any' };
  if (/^(git|file|link|workspace|npm|https?):/i.test(raw)) return null;
  if (raw === '*' || raw.toLowerCase() === 'latest' || raw === 'x') return { min: '0.0.0', max: null, kind: 'any' };

  // ">=1.2.3 <2.0.0" style
  if (/[<>]/.test(raw)) {
    let min = null;
    let max = null;
    for (const part of raw.split(/\s+/)) {
      const match = part.match(/^(>=|>|<=|<)\s*(.+)$/);
      if (!match) continue;
      const operator = match[1];
      const version = match[2].trim();
      if (operator === '>=' || operator === '>') min = version;
      if (operator === '<' || operator === '<=') max = version;
    }
    return { min: min || '0.0.0', max, kind: 'range' };
  }

  const caret = raw.match(/^\^(.*)$/);
  if (caret) {
    const base = parseVersion(caret[1]);
    if (!base) return null;
    let max;
    if (base.major > 0) max = (base.major + 1) + '.0.0';
    else if (base.minor > 0) max = '0.' + (base.minor + 1) + '.0';
    else max = '0.0.' + (base.patch + 1);
    return { min: caret[1], max, kind: 'caret' };
  }

  const tilde = raw.match(/^~(.*)$/);
  if (tilde) {
    const base = parseVersion(tilde[1]);
    if (!base) return null;
    return { min: tilde[1], max: base.major + '.' + (base.minor + 1) + '.0', kind: 'tilde' };
  }

  const wildcard = raw.match(/^(\d+)(?:\.(\d+))?\.(x|\*)$/i);
  if (wildcard) {
    const major = Number(wildcard[1]);
    if (wildcard[2] === undefined) return { min: major + '.0.0', max: (major + 1) + '.0.0', kind: 'wildcard' };
    return { min: major + '.' + wildcard[2] + '.0', max: major + '.' + (Number(wildcard[2]) + 1) + '.0', kind: 'wildcard' };
  }

  const exact = raw.match(/^=?\s*v?(\d+(?:\.\d+){0,2})$/);
  if (exact) return { min: exact[1], max: exact[1], kind: 'exact', exact: true };

  return null;
}

// "==1.2.3", ">=1.2,<2", "~=1.4.2", "1.2.3"
function pythonRangeInterval(spec) {
  const raw = String(spec || '').trim();
  if (!raw) return { min: '0', max: null, kind: 'any' };
  const exact = raw.match(/^==\s*([0-9][^\s,;]*)/);
  if (exact) return { min: exact[1], max: exact[1], kind: 'exact', exact: true };

  const compatible = raw.match(/^~=\s*([0-9][^\s,;]*)/);
  if (compatible) {
    const base = parseVersion(compatible[1]);
    if (!base) return null;
    return { min: compatible[1], max: base.major + '.' + (base.minor + 1) + '.0', kind: 'compatible' };
  }

  if (/[<>]=?/.test(raw)) {
    let min = null;
    let max = null;
    for (const part of raw.split(',')) {
      const match = part.trim().match(/^(>=|>|<=|<)\s*([0-9][^\s;]*)/);
      if (!match) continue;
      if (match[1].startsWith('>')) min = match[2];
      else max = match[2];
    }
    return { min: min || '0', max, kind: 'range' };
  }

  return null;
}

// Does a version fall inside an OSV affected entry (ranges + explicit versions)?
function versionAffected(version, affected) {
  const versions = affected.versions || [];
  if (versions.length > 0 && versions.some((v) => compareVersions(v, version) === 0)) return true;

  for (const range of affected.ranges || []) {
    let introduced = null;
    for (const event of range.events || []) {
      if (event.introduced !== undefined) introduced = event.introduced;
      if (event.fixed !== undefined && introduced !== null) {
        const atOrAfter = introduced === '0' || compareVersions(version, introduced) >= 0;
        const beforeFix = compareVersions(version, event.fixed) < 0;
        if (atOrAfter && beforeFix) return true;
        introduced = null;
      }
      if (event.last_affected !== undefined && introduced !== null) {
        const atOrAfter = introduced === '0' || compareVersions(version, introduced) >= 0;
        if (atOrAfter && compareVersions(version, event.last_affected) <= 0) return true;
        introduced = null;
      }
    }
    if (introduced !== null && introduced !== '0' && compareVersions(version, introduced) >= 0) return true;
    if (introduced === '0') return true;
  }
  return false;
}

// Does a declared range [min, max) overlap anything an advisory lists as affected?
function intervalOverlaps(interval, affected) {
  if (!interval) return false;
  if (interval.exact) return versionAffected(interval.min, affected);

  const min = interval.min || '0.0.0';
  const max = interval.max || null;

  for (const range of affected.ranges || []) {
    let introduced = null;
    for (const event of range.events || []) {
      if (event.introduced !== undefined) introduced = event.introduced;
      if ((event.fixed !== undefined || event.last_affected !== undefined) && introduced !== null) {
        const affectedStart = introduced;
        const affectedEnd = event.fixed !== undefined ? event.fixed : event.last_affected;
        const startsBeforeOurEnd = !max || compareVersions(affectedStart, max) < 0;
        const endsAfterOurStart = introduced === '0' || compareVersions(affectedEnd, min) > 0;
        if (startsBeforeOurEnd && endsAfterOurStart) return true;
        introduced = null;
      }
    }
    if (introduced !== null && (!max || compareVersions(introduced, max) < 0)) return true;
  }

  const versions = affected.versions || [];
  return versions.some((v) => {
    if (compareVersions(v, min) < 0) return false;
    return !max || compareVersions(v, max) < 0;
  });
}

function fixedVersionFor(version, affected) {
  const candidates = [];
  for (const range of affected.ranges || []) {
    for (const event of range.events || []) {
      if (event.fixed) candidates.push(event.fixed);
    }
  }
  if (candidates.length === 0) return null;

  const sorted = candidates.sort(compareVersions);
  const above = sorted.find((v) => compareVersions(v, version) > 0);
  return above || sorted[sorted.length - 1];
}

function describeRange(affected) {
  const parts = [];
  for (const range of affected.ranges || []) {
    let introduced = null;
    for (const event of range.events || []) {
      if (event.introduced !== undefined) introduced = event.introduced;
      if (event.fixed !== undefined && introduced !== null) {
        parts.push((introduced === '0' ? '< ' : '>= ' + introduced + ', ') + '< ' + event.fixed);
        introduced = null;
      }
      if (event.last_affected !== undefined && introduced !== null) {
        parts.push((introduced === '0' ? '<= ' : '>= ' + introduced + ', <= ') + event.last_affected);
        introduced = null;
      }
    }
    if (introduced !== null) parts.push('>= ' + introduced);
  }
  if (parts.length === 0 && affected.versions && affected.versions.length > 0) {
    return affected.versions.slice(0, 4).join(', ') + (affected.versions.length > 4 ? '…' : '');
  }
  return parts.join(' | ') || 'see advisory';
}

module.exports = {
  parseVersion,
  compareVersions,
  npmRangeInterval,
  pythonRangeInterval,
  versionAffected,
  intervalOverlaps,
  fixedVersionFor,
  describeRange
};
