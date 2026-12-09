// Risk aggregation: severity buckets, a weighted risk score, and the
// remediation plan ordered by real impact.

const WEIGHTS = { critical: 12, high: 6, medium: 2.5, low: 1 };
const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const TEST_PATH = /(^|\/)(tests?|__tests__|spec|examples?|samples?|fixtures?|docs?)\//i;

function emptyBuckets() {
  return { critical: 0, high: 0, medium: 0, low: 0 };
}

function addBuckets(target, source) {
  for (const key of Object.keys(target)) target[key] += source[key] || 0;
  return target;
}

function pointsFor(buckets) {
  return Object.entries(WEIGHTS).reduce((total, [severity, weight]) => total + (buckets[severity] || 0) * weight, 0);
}

// A curve that stays readable: 35 weighted points is already a 50/100 risk.
function scoreFromPoints(points) {
  return Math.round((100 * points) / (points + 35));
}

function levelFor(score) {
  if (score >= 75) return 'Critical';
  if (score >= 55) return 'High';
  if (score >= 35) return 'Elevated';
  if (score >= 15) return 'Moderate';
  return 'Low';
}

function computeRisk({ vulnerabilities, secrets, patterns }) {
  const buckets = emptyBuckets();
  addBuckets(buckets, vulnerabilities.bySeverity);
  addBuckets(buckets, secrets.code.bySeverity);
  addBuckets(buckets, secrets.history.bySeverity);
  addBuckets(buckets, patterns.bySeverity);

  const categories = {
    vulnerabilities: {
      findings: vulnerabilities.total,
      points: pointsFor(vulnerabilities.bySeverity)
    },
    secrets: {
      findings: secrets.code.total + secrets.history.total,
      points: pointsFor(secrets.code.bySeverity) + pointsFor(secrets.history.bySeverity)
    },
    patterns: {
      findings: patterns.total,
      points: pointsFor(patterns.bySeverity)
    }
  };

  const points = categories.vulnerabilities.points + categories.secrets.points + categories.patterns.points;
  const score = scoreFromPoints(points);

  return {
    score,
    level: levelFor(score),
    points: Math.round(points * 10) / 10,
    buckets,
    categories
  };
}

function severityPoints(severity) {
  return { critical: 100, high: 70, medium: 40, low: 15 }[severity] || 20;
}

function groupBy(items, keyFn) {
  const map = new Map();
  for (const item of items) {
    const key = keyFn(item);
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(item);
  }
  return map;
}

function buildRemediation({ vulnerabilities, secrets, patterns }) {
  const items = [];

  // 1. Secrets are first: a leaked credential is live until it is rotated.
  // Grouped per file and commit, so one item covers every value in that blob.
  const secretGroups = new Map();
  for (const finding of secrets.history.findings) {
    const key = finding.path + '@' + finding.commit;
    if (!secretGroups.has(key)) {
      secretGroups.set(key, { path: finding.path, commit: finding.commit, findings: [] });
    }
    secretGroups.get(key).findings.push(finding);
  }
  for (const group of [...secretGroups.values()].slice(0, 4)) {
    const count = group.findings.length;
    const worst = group.findings.reduce(
      (acc, item) => (RANK[item.severity] < RANK[acc.severity] ? item : acc),
      group.findings[0]
    );
    items.push({
      kind: 'secret-history',
      severity: worst.severity,
      impact: 100 + (worst.severity === 'critical' ? 10 : 0),
      title: count === 1
        ? 'Rotate the ' + worst.label.toLowerCase() + ' committed in ' + group.path
        : 'Rotate ' + count + ' credentials committed in ' + group.path,
      why: 'Commit ' + group.commit + ' added ' + (count === 1 ? 'this value' : 'these values') +
        ' and ' + (count === 1 ? 'it is' : 'they are') +
        ' still readable in the repository history, even if a later commit deleted the line.',
      action: 'Revoke and reissue the credential' + (count === 1 ? '' : 's') + ', move ' +
        (count === 1 ? 'it' : 'them') +
        ' to environment variables, then purge the blob from history (git filter-repo or BFG) and force-push.',
      refs: group.findings.map((item) => group.path + (item.line ? ':' + item.line : '') + ' @ ' + group.commit)
    });
  }

  for (const finding of secrets.code.findings.slice(0, 4)) {
    items.push({
      kind: 'secret-code',
      severity: finding.severity,
      impact: 95 + (finding.severity === 'critical' ? 10 : 0),
      title: 'Remove the hard-coded ' + finding.label.toLowerCase() + ' in ' + finding.path,
      why: 'The value is in the working tree at line ' + finding.line + '. Anyone with read access to the code has it.',
      action: 'Rotate the credential, read it from an environment variable or a secret manager, and keep the file out of version control.',
      refs: [finding.path + ':' + finding.line]
    });
  }

  // 2. Vulnerable packages, grouped so one upgrade covers several advisories.
  const byPackage = groupBy(vulnerabilities.findings, (f) => f.ecosystem + ':' + f.package);
  for (const [, group] of byPackage) {
    const first = group[0];
    const worst = group.reduce((acc, item) => (RANK[item.severity] < RANK[acc.severity] ? item : acc), first);
    const maxCvss = Math.max(...group.map((item) => item.cvss || 0));
    const fix = group.find((item) => item.fixedVersion);

    items.push({
      kind: 'vulnerability',
      severity: worst.severity,
      impact: severityPoints(worst.severity) + maxCvss * 2 + (fix ? 8 : 0) + (first.dev ? -12 : 0),
      title: fix
        ? 'Upgrade ' + first.package + ' ' + first.version + ' to ' + fix.fixedVersion
        : 'Replace or mitigate ' + first.package + ' ' + first.version,
      why: group.length + ' advisor' + (group.length === 1 ? 'y affects' : 'ies affect') + ' this version' +
        (maxCvss ? ' (highest CVSS ' + maxCvss.toFixed(1) + ')' : '') + ': ' +
        group.slice(0, 2).map((item) => item.summary).join('; ') + (group.length > 2 ? '…' : ''),
      action: fix
        ? 'Bump the version in ' + first.manifest + ', reinstall, and run the tests. ' + group.length + ' advisor' + (group.length === 1 ? '' : 'ies') + ' close with this one change.'
        : 'No fixed version is published. Isolate the package, disable the vulnerable feature, or replace it.',
      refs: group.slice(0, 3).map((item) => item.id + ' (' + item.package + ' ' + item.version + ')')
    });
  }

  // 3. Risky code patterns, grouped by rule.
  const byRule = groupBy(patterns.findings, (f) => f.rule);
  for (const [rule, group] of byRule) {
    const first = group[0];
    const production = group.filter((item) => !TEST_PATH.test(item.path));
    const severity = group.reduce((acc, item) => (RANK[item.severity] < RANK[acc] ? item.severity : acc), first.severity);

    items.push({
      kind: 'pattern',
      severity,
      impact: severityPoints(severity) + (production.length > 0 ? 6 : -10),
      title: first.title + (group.length > 1 ? ' (' + group.length + ' places)' : ''),
      why: first.explanation,
      action: 'Start with ' + (production[0] || first).path + ':' + (production[0] || first).line + ' and fix the same shape everywhere it appears.',
      refs: group.slice(0, 4).map((item) => item.path + ':' + item.line)
    });
  }

  items.sort((a, b) => b.impact - a.impact);
  return items.slice(0, 10).map((item, index) => ({ ...item, rank: index + 1, impact: Math.round(item.impact) }));
}

module.exports = { computeRisk, buildRemediation, WEIGHTS };
