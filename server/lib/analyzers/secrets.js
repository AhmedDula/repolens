// Secret scan: known credential shapes plus an entropy check on suspicious assignments.
// This is pattern matching, not a full secret scanner. False positives are possible.

const { extensionOf } = require('./languages');

const SKIP_EXT = new Set([
  '.md', '.txt', '.png', '.jpg', '.svg', '.lock', '.map', '.csv', '.html'
]);

// Lockfiles are full of long hashes and package names; the shape-based rules
// (AWS key, GitHub token, ...) still apply, but name-based heuristics do not.
const LOCKFILES = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Gemfile\.lock|composer\.lock|Cargo\.lock|go\.sum)$/;

const RULES = [
  {
    id: 'aws-access-key',
    label: 'AWS access key',
    severity: 'critical',
    pattern: /\bAKIA[0-9A-Z]{16}\b/g
  },
  {
    id: 'github-token',
    label: 'GitHub token',
    severity: 'critical',
    pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g
  },
  {
    id: 'private-key',
    label: 'Private key block',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g
  },
  {
    id: 'stripe-live-key',
    label: 'Stripe live key',
    severity: 'critical',
    pattern: /\bsk_live_[0-9a-zA-Z]{16,}\b/g
  },
  {
    id: 'google-api-key',
    label: 'Google API key',
    severity: 'high',
    pattern: /\bAIza[0-9A-Za-z\-_]{35}\b/g
  },
  {
    id: 'slack-token',
    label: 'Slack token',
    severity: 'high',
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g
  },
  {
    id: 'jwt',
    label: 'Hard-coded JWT',
    severity: 'medium',
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g
  },
  {
    id: 'generic-secret',
    label: 'Hard-coded credential assignment',
    severity: 'medium',
    // Any assignment whose name contains secret/token/password/key, so compound
    // names such as jwtSecret or dbPassword are covered too.
    pattern: /\b[\w-]*(?:secret|token|password|passwd|api[_-]?key|private[_-]?key)[\w-]*["']?\s*[:=]\s*['"][^'"]{8,}['"]/gi
  }
];

const PLACEHOLDERS = [
  'your_', 'your-', 'xxx', 'changeme', 'change_me', 'example', 'placeholder',
  'dummy', 'fake', 'test', 'sample', '<', '${', 'process.env', 'os.environ',
  'todo', 'insert', 'redacted', 'notreal', 'none', 'null', 'undefined',
  // Values published in framework documentation as demo strings, not credentials.
  'keyboard cat', 'keyboard-cat'
];

function looksLikePlaceholder(value) {
  const lower = String(value).toLowerCase();
  return PLACEHOLDERS.some((token) => lower.includes(token));
}

function shannonEntropy(text) {
  const counts = new Map();
  for (const char of text) counts.set(char, (counts.get(char) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// Reveal as little as possible: only the last two characters, enough for
// the owner to recognise which credential it is, not enough to help guess
// or correlate the rest.
function mask(value) {
  const text = String(value || '');
  if (text.length <= 8) return '*'.repeat(text.length);
  return '*'.repeat(Math.min(text.length - 2, 20)) + text.slice(-2);
}

function scanSecrets(files) {
  const findings = [];
  const seen = new Set();

  for (const file of files) {
    if (SKIP_EXT.has(extensionOf(file.path))) continue;
    const isLockfile = LOCKFILES.test(file.path);

    const lines = file.text.split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line.length > 400) continue;

      for (const rule of RULES) {
        if (isLockfile && rule.id === 'generic-secret') continue;
        rule.pattern.lastIndex = 0;
        let match;
        while ((match = rule.pattern.exec(line)) !== null) {
          const raw = match[0];
          // Read the value from after the separator: with a quoted key
          // ("jwtSecret": "x") the first quoted run in the match is the key.
          const sep = raw.search(/[:=]/);
          const tail = sep >= 0 ? raw.slice(sep + 1) : raw;
          const quoted = tail.match(/['"][^'"]*['"]/g);
          const value = quoted && quoted.length
            ? quoted[0].replace(/^['"]|['"]$/g, '')
            : tail.trim();

          if (looksLikePlaceholder(raw) || looksLikePlaceholder(value)) continue;
          if (rule.id === 'generic-secret' && value.length < 8) continue;

          const key = file.path + ':' + (i + 1) + ':' + rule.id;
          if (seen.has(key)) continue;
          seen.add(key);

          findings.push({
            rule: rule.id,
            label: rule.label,
            severity: rule.severity,
            path: file.path,
            line: i + 1,
            preview: mask(value)
          });
        }
      }

      // Entropy check for long quoted values assigned to a suspicious name.
      if (isLockfile) continue;
      const assignment = line.match(/(?:key|token|secret|password|pass)\w*\s*[:=]\s*['"]([A-Za-z0-9+/=_\-]{20,})['"]/i);
      if (assignment) {
        const value = assignment[1];
        if (!looksLikePlaceholder(value) && shannonEntropy(value) > 4.2) {
          const key = file.path + ':' + (i + 1) + ':high-entropy';
          if (!seen.has(key)) {
            seen.add(key);
            findings.push({
              rule: 'high-entropy-string',
              label: 'High-entropy string near a key/token name',
              severity: 'medium',
              path: file.path,
              line: i + 1,
              preview: mask(value)
            });
          }
        }
      }
    }
  }

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) bySeverity[finding.severity] += 1;

  findings.sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    return order[a.severity] - order[b.severity] || a.path.localeCompare(b.path);
  });

  return {
    total: findings.length,
    bySeverity,
    findings: findings.slice(0, 40)
  };
}

module.exports = { scanSecrets, shannonEntropy, RULES, looksLikePlaceholder, mask, LOCKFILES };
