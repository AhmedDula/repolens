// OSV.dev client: the public vulnerability database behind GitHub advisories,
// PyPA advisories and the NVD mirrors. No API key needed.

const { fetchWithTimeout } = require('./util');

const OSV_API = 'https://api.osv.dev/v1';
const OSV_TIMEOUT_MS = 30000;
const CACHE_MAX = 500;
const cache = new Map();

const WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: {
    U: { N: 0.85, L: 0.62, H: 0.27 },
    C: { N: 0.85, L: 0.68, H: 0.5 }
  },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 }
};

function roundUp(value) {
  const scaled = Math.round(value * 100000);
  if (scaled % 10000 === 0) return scaled / 100000;
  return (Math.floor(scaled / 10000) + 1) / 10;
}

// CVSS v3.x base score from a vector string.
function cvssBaseScore(vector) {
  const parts = String(vector || '').split('/');
  const metrics = {};
  for (const part of parts) {
    const [key, value] = part.split(':');
    if (key && value) metrics[key] = value;
  }
  if (!metrics.AV || !metrics.AC || !metrics.PR || !metrics.UI || !metrics.C || !metrics.I || !metrics.A) {
    return null;
  }

  const scopeChanged = metrics.S === 'C';
  const iss = 1 - (1 - WEIGHTS.CIA[metrics.C]) * (1 - WEIGHTS.CIA[metrics.I]) * (1 - WEIGHTS.CIA[metrics.A]);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const exploitability =
    8.22 * WEIGHTS.AV[metrics.AV] * WEIGHTS.AC[metrics.AC] *
    WEIGHTS.PR[scopeChanged ? 'C' : 'U'][metrics.PR] * WEIGHTS.UI[metrics.UI];

  if (impact <= 0) return 0;
  const base = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  return roundUp(base);
}

function severityFromCvss(score) {
  if (score === null || score === undefined) return null;
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'low';
}

function normalizeSeverity(value) {
  const text = String(value || '').toLowerCase();
  if (text === 'critical') return 'critical';
  if (text === 'high') return 'high';
  if (text === 'moderate' || text === 'medium') return 'medium';
  if (text === 'low') return 'low';
  return null;
}

function severityOf(vuln) {
  const ghsa = normalizeSeverity(vuln.database_specific && vuln.database_specific.severity);
  let cvss = null;
  for (const entry of vuln.severity || []) {
    if (entry.type && entry.type.startsWith('CVSS_V3') && entry.score) {
      const score = cvssBaseScore(entry.score);
      if (score !== null) {
        cvss = { score, vector: entry.score };
        break;
      }
    }
  }

  // Prefer the computed CVSS when present, then the advisory's own label.
  const fromCvss = cvss ? severityFromCvss(cvss.score) : null;
  const severity = fromCvss || ghsa || 'medium';

  return {
    severity,
    cvssScore: cvss ? cvss.score : null,
    cvssVector: cvss ? cvss.vector : null,
    ghsaSeverity: ghsa
  };
}

async function postJson(path, body, attempt = 0) {
  const res = await fetchWithTimeout(OSV_API + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'RepoLens' },
    body: JSON.stringify(body)
  }, OSV_TIMEOUT_MS);

  if (res.status === 429 && attempt < 2) {
    await new Promise((resolve) => setTimeout(resolve, 1500 * (attempt + 1)));
    return postJson(path, body, attempt + 1);
  }
  if (!res.ok) throw new Error('OSV API returned ' + res.status);
  return res.json();
}

async function queryBatch(queries) {
  if (queries.length === 0) return [];
  const data = await postJson('/querybatch', { queries });
  return (data.results || []).map((result) => (result.vulns || []).map((v) => v.id));
}

async function queryPackage(query) {
  const data = await postJson('/query', query);
  return data.vulns || [];
}

async function getVuln(id) {
  if (cache.has(id)) return cache.get(id);
  const res = await fetchWithTimeout(OSV_API + '/vulns/' + encodeURIComponent(id), {
    headers: { 'User-Agent': 'RepoLens' }
  }, OSV_TIMEOUT_MS);
  if (!res.ok) throw new Error('OSV advisory fetch failed for ' + id + ': ' + res.status);
  const data = await res.json();
  // Bounded cache: advisories are small, but a long-running server should
  // not accumulate them forever.
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
  cache.set(id, data);
  return data;
}

function advisoryUrl(vuln) {
  const refs = vuln.references || [];
  const advisory = refs.find((ref) => ref.type === 'ADVISORY' || ref.type === 'WEB');
  return advisory ? advisory.url : 'https://osv.dev/vulnerability/' + vuln.id;
}

function cveIds(vuln) {
  return (vuln.aliases || []).filter((alias) => /^CVE-/.test(alias));
}

module.exports = {
  queryBatch,
  queryPackage,
  getVuln,
  severityOf,
  cvssBaseScore,
  severityFromCvss,
  advisoryUrl,
  cveIds
};
