// Known-vulnerability matching for declared dependencies, via OSV.
//
// Accuracy rules:
// - When a lockfile gives the resolved version, that exact version is checked.
// - When only a manifest range is known, the range is intersected with the
//   affected ranges an advisory lists.
// - Anything that cannot be checked is reported as unchecked, with the reason.

const osv = require('./osv');
const semver = require('./semver');
const { mapLimit } = require('./util');

const MAX_DEPENDENCIES = 150;
const BATCH_SIZE = 100;
const registryCache = new Map();

function addRecord(list, record) {
  const key = record.ecosystem + ':' + record.name.toLowerCase();
  const existing = list.get(key);
  if (!existing) {
    list.set(key, record);
    return;
  }
  // Prefer a record with a resolved version from a lockfile.
  if (!existing.resolved && record.resolved) list.set(key, { ...existing, ...record });
}

function parsePackageLock(text) {
  const json = JSON.parse(text);
  const versions = new Map();

  if (json.packages) {
    for (const [key, value] of Object.entries(json.packages)) {
      if (!key.startsWith('node_modules/') || !value.version) continue;
      const name = key.split('node_modules/').pop();
      if (!versions.has(name)) versions.set(name, { version: value.version, dev: Boolean(value.dev) });
    }
  }

  if (json.dependencies && !json.packages) {
    const walk = (deps) => {
      for (const [name, value] of Object.entries(deps || {})) {
        if (value.version && !versions.has(name)) versions.set(name, { version: value.version, dev: Boolean(value.dev) });
        if (value.dependencies) walk(value.dependencies);
      }
    };
    walk(json.dependencies);
  }

  return versions;
}

function parseYarnLock(text) {
  const versions = new Map();
  const blocks = text.split(/\n(?=\S)/);
  for (const block of blocks) {
    const header = block.split('\n')[0];
    const versionMatch = block.match(/\n\s+version:?\s+"?([^"\n]+)"?/);
    if (!versionMatch) continue;
    const names = header.replace(/:\s*$/, '').split(',').map((entry) => entry.trim());
    for (const entry of names) {
      const cleaned = entry.replace(/^"|"$/g, '');
      const name = cleaned.includes('@') ? cleaned.slice(0, cleaned.lastIndexOf('@')) : cleaned;
      if (name && !versions.has(name)) versions.set(name, { version: versionMatch[1].trim(), dev: false });
    }
  }
  return versions;
}

function parsePoetryLock(text) {
  const versions = new Map();
  const blocks = text.split('[[package]]').slice(1);
  for (const block of blocks) {
    const name = (block.match(/name\s*=\s*"([^"]+)"/) || [])[1];
    const version = (block.match(/version\s*=\s*"([^"]+)"/) || [])[1];
    if (name && version) versions.set(name.toLowerCase(), { version, dev: false });
  }
  return versions;
}

function parsePipfileLock(text) {
  const json = JSON.parse(text);
  const versions = new Map();
  for (const section of ['default', 'develop']) {
    for (const [name, value] of Object.entries(json[section] || {})) {
      const version = String(value.version || '').replace(/^==/, '');
      if (version) versions.set(name.toLowerCase(), { version, dev: section === 'develop' });
    }
  }
  return versions;
}

function buildDependencies(files) {
  const records = new Map();
  const lockfiles = { npm: new Map(), pypi: new Map() };
  const lockPaths = [];

  for (const file of files) {
    const name = file.path.split('/').pop();
    try {
      if (name === 'package-lock.json' || name === 'npm-shrinkwrap.json') {
        const parsed = parsePackageLock(file.text);
        for (const [key, value] of parsed) if (!lockfiles.npm.has(key)) lockfiles.npm.set(key, value);
        lockPaths.push(file.path);
      } else if (name === 'yarn.lock') {
        const parsed = parseYarnLock(file.text);
        for (const [key, value] of parsed) if (!lockfiles.npm.has(key)) lockfiles.npm.set(key, value);
        lockPaths.push(file.path);
      } else if (name === 'poetry.lock') {
        const parsed = parsePoetryLock(file.text);
        for (const [key, value] of parsed) if (!lockfiles.pypi.has(key)) lockfiles.pypi.set(key, value);
        lockPaths.push(file.path);
      } else if (name === 'Pipfile.lock') {
        const parsed = parsePipfileLock(file.text);
        for (const [key, value] of parsed) if (!lockfiles.pypi.has(key)) lockfiles.pypi.set(key, value);
        lockPaths.push(file.path);
      }
    } catch (err) {
      // A malformed lockfile is not fatal: fall back to the manifest.
    }
  }

  for (const file of files) {
    const name = file.path.split('/').pop();

    if (name === 'package.json') {
      let json;
      try {
        json = JSON.parse(file.text);
      } catch (err) {
        continue;
      }
      for (const [depName, declared] of Object.entries(json.dependencies || {})) {
        const locked = lockfiles.npm.get(depName);
        addRecord(records, {
          name: depName,
          ecosystem: 'npm',
          declared: String(declared),
          resolved: locked ? locked.version : null,
          dev: false,
          manifest: file.path
        });
      }
      for (const [depName, declared] of Object.entries(json.devDependencies || {})) {
        const locked = lockfiles.npm.get(depName);
        addRecord(records, {
          name: depName,
          ecosystem: 'npm',
          declared: String(declared),
          resolved: locked ? locked.version : null,
          dev: true,
          manifest: file.path
        });
      }
    }

    if (/^requirements[^/]*\.txt$/.test(name)) {
      for (const line of file.text.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const match = trimmed.match(/^([A-Za-z0-9_.\-\[\]]+)\s*([=<>!~].*)?$/);
        if (!match) continue;
        const depName = match[1].replace(/\[.*\]$/, '');
        const declared = (match[2] || '').split(';')[0].trim();
        const locked = lockfiles.pypi.get(depName.toLowerCase());
        addRecord(records, {
          name: depName,
          ecosystem: 'PyPI',
          declared,
          resolved: locked ? locked.version : null,
          dev: false,
          manifest: file.path
        });
      }
    }
  }

  return { dependencies: Array.from(records.values()), lockfiles: Array.from(new Set(lockPaths)) };
}

// A declared range such as ^6.2.1 says little on its own: what gets installed is
// the newest published version inside that range. Ask the registry for it, so the
// advisory match is made against a real version instead of a whole interval.
function pickLatestInRange(versions, interval) {
  let best = null;
  for (const version of versions) {
    if (!/^\d/.test(version) || version.includes('-')) continue;
    if (semver.compareVersions(version, interval.min || '0') < 0) continue;
    if (interval.max && semver.compareVersions(version, interval.max) >= 0) continue;
    if (!best || semver.compareVersions(version, best) > 0) best = version;
  }
  return best;
}

async function latestPublished(dep, interval) {
  const key = dep.ecosystem + ':' + dep.name.toLowerCase();
  if (registryCache.has(key)) {
    const versions = registryCache.get(key);
    return versions ? pickLatestInRange(versions, interval) : null;
  }

  try {
    let versions = null;
    if (dep.ecosystem === 'npm') {
      const res = await fetch('https://registry.npmjs.org/' + dep.name.replace('/', '%2F'), {
        headers: { Accept: 'application/vnd.npm.install-v1+json', 'User-Agent': 'RepoLens' }
      });
      if (!res.ok) throw new Error('npm registry returned ' + res.status);
      const json = await res.json();
      versions = Object.keys(json.versions || {});
    } else if (dep.ecosystem === 'PyPI') {
      const res = await fetch('https://pypi.org/pypi/' + dep.name + '/json', {
        headers: { 'User-Agent': 'RepoLens' }
      });
      if (!res.ok) throw new Error('PyPI returned ' + res.status);
      const json = await res.json();
      versions = Object.keys(json.releases || {});
    }

    registryCache.set(key, versions);
    return versions ? pickLatestInRange(versions, interval) : null;
  } catch (err) {
    registryCache.set(key, null);
    return null;
  }
}

function affectedFor(vuln, packageName, ecosystem) {
  return (vuln.affected || []).filter((entry) => {
    const name = entry.package && entry.package.name;
    const eco = entry.package && entry.package.ecosystem;
    if (!name) return true;
    return name.toLowerCase() === packageName.toLowerCase() && (!eco || eco === ecosystem);
  });
}

function versionToCheck(dep) {
  if (dep.resolved) return { version: dep.resolved, exact: true, source: 'lockfile' };
  const interval = dep.ecosystem === 'PyPI'
    ? semver.pythonRangeInterval(dep.declared)
    : semver.npmRangeInterval(dep.declared);
  if (interval && interval.exact) return { version: interval.min, exact: true, source: 'manifest' };
  return { interval, exact: false, source: 'range' };
}

async function checkDependencies(dependencies) {
  const findings = [];
  const unchecked = [];
  const checked = [];
  const seen = new Set();

  const limited = dependencies.slice(0, MAX_DEPENDENCIES);
  if (dependencies.length > MAX_DEPENDENCIES) {
    unchecked.push({
      name: dependencies.length - MAX_DEPENDENCIES + ' more dependencies',
      ecosystem: '-',
      reason: 'only the first ' + MAX_DEPENDENCIES + ' dependencies are checked per run'
    });
  }

  const exactQueries = [];
  const rangeDeps = [];

  // Work out which version to check for each dependency. Registry lookups run
  // with a small concurrency limit so a big manifest does not take minutes.
  await mapLimit(limited, 6, async (dep) => {
    const target = versionToCheck(dep);
    dep.target = target;
    if (!target.exact && target.interval) {
      const published = await latestPublished(dep, target.interval);
      if (published) {
        dep.target = { version: published, exact: true, source: 'registry (newest matching the declared range)' };
      }
    }
  });

  for (const dep of limited) {
    if (dep.target.exact) {
      exactQueries.push({ dep, query: { package: { name: dep.name, ecosystem: dep.ecosystem }, version: dep.target.version } });
    } else if (dep.target.interval) {
      rangeDeps.push(dep);
    } else {
      unchecked.push({ name: dep.name, ecosystem: dep.ecosystem, reason: 'version range could not be read (' + (dep.declared || 'no version') + ')' });
    }
  }

  // Exact versions: one batched query, then advisory details.
  const batchResults = [];
  for (let i = 0; i < exactQueries.length; i += BATCH_SIZE) {
    const slice = exactQueries.slice(i, i + BATCH_SIZE);
    try {
      const ids = await osv.queryBatch(slice.map((item) => item.query));
      ids.forEach((vulnIds, index) => batchResults.push({ dep: slice[index].dep, ids: vulnIds }));
    } catch (err) {
      for (const item of slice) {
        unchecked.push({ name: item.dep.name, ecosystem: item.dep.ecosystem, reason: 'OSV query failed: ' + err.message });
      }
    }
  }

  const detailIds = Array.from(new Set(batchResults.flatMap((item) => item.ids)));
  const details = new Map();
  await mapLimit(detailIds, 6, async (id) => {
    try {
      details.set(id, await osv.getVuln(id));
    } catch (err) {
      // reported below as unchecked per package
    }
  });

  for (const item of batchResults) {
    const { dep } = item;
    checked.push({ name: dep.name, ecosystem: dep.ecosystem, version: dep.target.version, source: dep.target.source });
    for (const id of item.ids) {
      const vuln = details.get(id);
      if (!vuln) {
        unchecked.push({ name: dep.name, ecosystem: dep.ecosystem, reason: 'advisory ' + id + ' could not be loaded' });
        continue;
      }
      const affectedEntries = affectedFor(vuln, dep.name, dep.ecosystem);
      if (affectedEntries.length === 0) continue;

      const match = affectedEntries.find((entry) => semver.versionAffected(dep.target.version, entry));
      if (!match) continue;

      const key = dep.ecosystem + ':' + dep.name.toLowerCase() + ':' + id;
      if (seen.has(key)) continue;
      seen.add(key);

      const severity = osv.severityOf(vuln);
      findings.push({
        id: vuln.id,
        cves: osv.cveIds(vuln),
        summary: vuln.summary || (vuln.details || '').slice(0, 160),
        package: dep.name,
        ecosystem: dep.ecosystem,
        version: dep.target.version,
        versionSource: dep.target.source,
        confidence: dep.target.source === 'registry (newest matching the declared range)' ? 'resolved from registry' : 'exact',
        declared: dep.declared,
        dev: dep.dev,
        severity: severity.severity,
        cvss: severity.cvssScore,
        affectedRange: semver.describeRange(match),
        fixedVersion: semver.fixedVersionFor(dep.target.version, match),
        advisoryUrl: osv.advisoryUrl(vuln),
        manifest: dep.manifest
      });
    }
  }

  // Ranges without a lockfile: ask for the package's advisories, then intersect.
  await mapLimit(rangeDeps, 4, async (dep) => {
    checked.push({ name: dep.name, ecosystem: dep.ecosystem, version: dep.declared, source: 'range' });
    try {
      const vulns = await osv.queryPackage({ package: { name: dep.name, ecosystem: dep.ecosystem } });
      for (const vuln of vulns) {
        const affectedEntries = affectedFor(vuln, dep.name, dep.ecosystem);
        const match = affectedEntries.find((entry) => semver.intervalOverlaps(dep.target.interval, entry));
        if (!match) continue;

        const key = dep.ecosystem + ':' + dep.name.toLowerCase() + ':' + vuln.id;
        if (seen.has(key)) continue;
        seen.add(key);

        const severity = osv.severityOf(vuln);
        findings.push({
          id: vuln.id,
          cves: osv.cveIds(vuln),
          summary: vuln.summary || (vuln.details || '').slice(0, 160),
          package: dep.name,
          ecosystem: dep.ecosystem,
          version: dep.declared,
          versionSource: 'declared range (unresolved)',
          confidence: 'range only: the registry did not answer, so any version in the declared range may be affected',
          declared: dep.declared,
          dev: dep.dev,
          severity: severity.severity,
          cvss: severity.cvssScore,
          affectedRange: semver.describeRange(match),
          fixedVersion: semver.fixedVersionFor(dep.target.interval.min, match),
          advisoryUrl: osv.advisoryUrl(vuln),
          manifest: dep.manifest
        });
      }
    } catch (err) {
      unchecked.push({ name: dep.name, ecosystem: dep.ecosystem, reason: 'OSV query failed: ' + err.message });
    }
  });

  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => {
    const bySeverity = order[a.severity] - order[b.severity];
    if (bySeverity !== 0) return bySeverity;
    return (b.cvss || 0) - (a.cvss || 0);
  });

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) bySeverity[finding.severity] += 1;

  return {
    findings,
    checked: checked.length,
    checkedPackages: checked.slice(0, 300),
    unchecked,
    bySeverity,
    total: findings.length,
    affectedPackages: new Set(findings.map((f) => f.ecosystem + ':' + f.package)).size
  };
}

module.exports = { buildDependencies, checkDependencies };
