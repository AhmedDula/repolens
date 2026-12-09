// Secrets in git history.
//
// A secret removed in a later commit is still in the objects, and anyone who
// clones the repository gets it. This clones the public repository and scans the
// added lines of every commit, plus the file paths, then reports the commit.

const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { RULES, looksLikePlaceholder, mask, LOCKFILES } = require('./analyzers/secrets');

const MAX_COMMITS = 800;
const MAX_BUFFER = 80 * 1024 * 1024;
const CLONE_TIMEOUT_MS = 180000;
const LOG_TIMEOUT_MS = 120000;

const SUSPICIOUS_PATHS = [
  { pattern: /(^|\/)\.env(\.[\w-]+)?$/, label: 'environment file' },
  { pattern: /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/, label: 'SSH private key' },
  { pattern: /\.(pem|p12|pfx|keystore|jks)$/i, label: 'key or certificate store' },
  { pattern: /(^|\/)\.npmrc$/, label: 'npm token file' },
  { pattern: /(^|\/)\.aws\/credentials$/, label: 'AWS credentials file' },
  { pattern: /(^|\/)(secrets?|credentials?)\.(json|ya?ml|ini|env)$/i, label: 'secrets file' },
  { pattern: /(^|\/)\.netrc$/, label: 'netrc credentials' },
  { pattern: /(^|\/)service[-_]?account.*\.json$/i, label: 'service account key' }
];

function exec(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    execFile(
      command,
      args,
      {
        maxBuffer: options.maxBuffer || MAX_BUFFER,
        timeout: options.timeout || CLONE_TIMEOUT_MS,
        env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: 'echo' }
      },
      (error, stdout, stderr) => {
        if (error) {
          const message = (stderr || error.message || '').toString().trim();
          reject(new Error(message.split('\n')[0] || 'git failed'));
          return;
        }
        resolve(stdout.toString());
      }
    );
  });
}

function scanLine(line, file) {
  const hits = [];
  if (!line || line.length > 400) return hits;
  const isLockfile = file ? LOCKFILES.test(file) : false;

  for (const rule of RULES) {
    if (isLockfile && rule.id === 'generic-secret') continue;
    rule.pattern.lastIndex = 0;
    const match = rule.pattern.exec(line);
    if (!match) continue;
    const raw = match[0];
    const sep = raw.search(/[:=]/);
    const tail = sep >= 0 ? raw.slice(sep + 1) : raw;
    const quoted = tail.match(/['"][^'"]*['"]/g);
    const value = quoted && quoted.length
      ? quoted[0].replace(/^['"]|['"]$/g, '')
      : tail.trim();
    if (looksLikePlaceholder(raw) || looksLikePlaceholder(value)) continue;
    hits.push({ rule: rule.id, label: rule.label, severity: rule.severity, preview: mask(value) });
  }
  return hits;
}

async function scanHistory(repoFullName, options = {}) {
  const url = options.cloneUrl || 'https://github.com/' + repoFullName + '.git';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repolens-git-'));

  try {
    await exec('git', ['clone', '--bare', '--quiet', '--no-tags', url, dir], { timeout: CLONE_TIMEOUT_MS });

    const commitCount = Number(
      (await exec('git', ['-C', dir, 'rev-list', '--all', '--no-merges', '--count'])).trim()
    ) || 0;

    let log = '';
    let truncated = false;
    try {
      log = await exec('git', [
        '-C', dir, 'log', '--all', '-p', '--unified=0', '--no-color', '--no-merges',
        '--max-count=' + MAX_COMMITS,
        '--format=%x01%H%x02%an%x02%aI%x02%s'
      ], { timeout: LOG_TIMEOUT_MS });
    } catch (err) {
      truncated = true;
    }

    const findings = [];
    const pathFindings = [];
    const seen = new Set();
    const seenPaths = new Set();
    let commitsScanned = 0;
    let commit = null;
    let file = null;
    let lineNo = null;

    for (const line of log.split('\n')) {
      if (line.startsWith('\u0001')) {
        const parts = line.slice(1).split('\u0002');
        commit = { sha: parts[0] || '', author: parts[1] || '', date: parts[2] || '', subject: parts[3] || '' };
        commitsScanned += 1;
        file = null;
        continue;
      }

      if (line.startsWith('@@')) {
        // Hunk header: @@ -a,b +c,d @@ -> first line of the hunk in the new file.
        const hunk = line.match(/\+(\d+)/);
        lineNo = hunk ? Number(hunk[1]) : null;
        continue;
      }

      if (line.startsWith('+++ ')) {
        const rawPath = line.slice(4).trim();
        file = rawPath === '/dev/null' ? null : rawPath.replace(/^b\//, '');
        if (file && commit) {
          for (const entry of SUSPICIOUS_PATHS) {
            if (!entry.pattern.test(file)) continue;
            const key = file + ':' + entry.label;
            if (seenPaths.has(key)) continue;
            seenPaths.add(key);
            pathFindings.push({
              path: file,
              label: entry.label,
              commit: commit.sha.slice(0, 10),
              date: commit.date,
              author: commit.author
            });
          }
        }
        continue;
      }

      if (!line.startsWith('+') || line.startsWith('+++') || !commit || !file) continue;

      const added = line.slice(1);
      const atLine = lineNo;
      if (lineNo !== null) lineNo += 1;
      for (const hit of scanLine(added, file)) {
        const key = hit.rule + ':' + file + ':' + hit.preview;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          rule: hit.rule,
          label: hit.label,
          severity: hit.severity,
          path: file,
          line: atLine,
          preview: hit.preview,
          commit: commit.sha.slice(0, 10),
          date: commit.date,
          author: commit.author,
          subject: commit.subject
        });
      }
    }

    findings.sort((a, b) => {
      const order = { critical: 0, high: 1, medium: 2, low: 3 };
      return order[a.severity] - order[b.severity];
    });

    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const finding of findings) bySeverity[finding.severity] += 1;

    return {
      available: true,
      commitsTotal: commitCount,
      commitsScanned,
      truncated: truncated || commitCount > commitsScanned,
      findings: findings.slice(0, 50),
      total: findings.length,
      bySeverity,
      pathFindings: pathFindings.slice(0, 20),
      error: null
    };
  } catch (err) {
    const message = String(err.message || err);
    const friendly = /not found|ENOENT/i.test(message)
      ? 'git is not installed on this machine, so history could not be scanned'
      : message;
    return {
      available: false,
      commitsTotal: 0,
      commitsScanned: 0,
      truncated: false,
      findings: [],
      total: 0,
      bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
      pathFindings: [],
      error: friendly
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

module.exports = { scanHistory };
