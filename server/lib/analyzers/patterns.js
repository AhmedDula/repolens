// Risky code patterns: rules that flag the code shapes most often behind real
// incidents. Line based and deliberately conservative: each hit says why.

const { extensionOf } = require('./languages');

const CODE_EXT = new Set([
  '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.rb', '.php',
  '.go', '.java', '.kt', '.cs', '.c', '.h', '.cpp', '.hpp', '.swift', '.dart'
]);

const RULES = [
  {
    id: 'sql-injection',
    title: 'SQL built by string concatenation',
    severity: 'high',
    explanation: 'A query is assembled from strings or variables. Any value that reaches it can change the statement, which is how SQL injection works. Use a parameterised query instead.',
    patterns: [
      /(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WHERE)\b[^;\n]{0,140}(?:\+\s*[A-Za-z_$]|\$\{)/i,
      /\.(?:query|execute|executemany|raw)\s*\(\s*(?:[`'"][^`'"]*(?:SELECT|INSERT|UPDATE|DELETE)[^`'"]*[`'"]\s*\+|f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE))/i,
      /(?:execute|query)\s*\(\s*["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:%|\+|\.format\()/i
    ]
  },
  {
    id: 'dynamic-code-execution',
    title: 'Dynamic code execution',
    severity: 'high',
    explanation: 'eval, new Function or exec runs a string as code. If any part of that string can be influenced by a user, the application runs attacker code. Almost every use can be replaced with a lookup table or a parser.',
    patterns: [
      /\beval\s*\(/,
      /\bnew\s+Function\s*\(/,
      // exec with a complete string literal runs fixed code, so it is not
      // flagged; exec built from anything else is.
      /(?<![\w.$])(?:exec|execSync)\s*\(\s*(?!["'`][^"'`]*["'`]\s*[,)])/,
      /setTimeout\s*\(\s*["']/
    ]
  },
  {
    id: 'command-injection',
    title: 'Shell command built from a variable',
    severity: 'high',
    explanation: 'A shell is invoked with a string that includes a variable or user input. Shell metacharacters then become commands. Pass an argument array and avoid the shell.',
    patterns: [
      /child_process\.(?:exec|execSync)\s*\(\s*[^)]*(?:\+|`|\$\{)/,
      /subprocess\.(?:call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True/,
      /os\.system\s*\([^)]*(?:\+|%|\.format|f["'])/
    ]
  },
  {
    id: 'weak-hash',
    title: 'Weak hash function',
    severity: 'medium',
    explanation: 'MD5 and SHA-1 are broken for security use. They are fine for cache keys, never for passwords or signatures. Use bcrypt, scrypt or argon2 for passwords.',
    patterns: [
      /createHash\s*\(\s*["'](?:md5|sha1)["']/i,
      /hashlib\.(?:md5|sha1)\s*\(/i,
      /MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']/i,
      /(?:md5|sha1)\s*\(\s*(?:password|passwd|pwd)\b/i
    ]
  },
  {
    id: 'weak-cipher',
    title: 'Weak or misused cipher',
    severity: 'medium',
    explanation: 'DES, RC4 and ECB mode do not provide real confidentiality: ECB leaks structure and DES is brute-forceable. Use AES-256-GCM with a random nonce.',
    patterns: [
      /createCipheriv?\s*\(\s*["'](?:des|des-ede|des3|rc4|bf-|aes-\d+-ecb)/i,
      /Cipher\.getInstance\s*\(\s*["'](?:DES|RC4|AES\/ECB)/i,
      /\bMODE_ECB\b/,
      /Cipher\.getInstance\s*\(\s*["']AES["']\s*\)/
    ]
  },
  {
    id: 'unsafe-deserialization',
    title: 'Unsafe deserialization',
    severity: 'high',
    explanation: 'Loading pickles, YAML without a safe loader or language-native object streams can execute code while parsing. Use JSON or a safe loader (yaml.safe_load).',
    patterns: [
      /pickle\.loads?\s*\(/,
      /yaml\.load\s*\((?![^)]*(?:SafeLoader|safe_load|Loader\s*=\s*yaml\.SafeLoader))/,
      /\bMarshal\.load\b/,
      /unserialize\s*\(\s*(?!\$_(?:POST|GET|COOKIE)\s*\[?\s*['"]?(?:serialized|data))/,
      /node-serialize|require\(\s*["']serialize-javascript["']\s*\)\.unserialize/
    ]
  },
  {
    id: 'path-traversal',
    title: 'File path built from request input',
    severity: 'medium',
    explanation: 'A file path is taken from a request value. With ../ in the input the request can read files outside the intended directory. Resolve the path and check it stays inside the base directory.',
    patterns: [
      /(?:readFile|readFileSync|createReadStream|sendFile|writeFile|unlink)\s*\([^)]*(?:req\.(?:params|query|body)|request\.(?:args|form|values|GET|POST))/,
      /(?:open|Path)\s*\([^)]*(?:request\.(?:args|form|GET|POST)|req\.(?:params|query))/
    ]
  },
  {
    id: 'tls-verification-disabled',
    title: 'TLS certificate verification disabled',
    severity: 'high',
    explanation: 'Certificate checks are turned off, so any network attacker can impersonate the server. Fix the certificate chain instead of disabling verification.',
    patterns: [
      /rejectUnauthorized\s*:\s*false/,
      /NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*["']?0/,
      /\bverify\s*=\s*False\b/,
      /_create_unverified_context\s*\(/,
      /InsecureSkipVerify\s*:\s*true/,
      /curl\s+-k\b/
    ]
  },
  {
    id: 'weak-randomness',
    title: 'Math.random used for a token or secret',
    severity: 'medium',
    explanation: 'Math.random is predictable and must not generate tokens, passwords or ids that protect access. Use crypto.randomBytes or secrets.token_hex.',
    patterns: [
      /(?:token|secret|password|otp|nonce|salt)\w*\s*[=:]\s*[^;\n]*Math\.random\s*\(/i,
      /Math\.random\s*\(\s*\)[^;\n]*(?:token|secret|password)/i
    ]
  }
];

const TEST_PATH = /(^|\/)(tests?|__tests__|spec|examples?|samples?|fixtures?)\//i;

function isCommented(line, ext) {
  const trimmed = line.trim();
  if (trimmed.startsWith('//') || trimmed.startsWith('#')) return true;
  if (trimmed.startsWith('*') || trimmed.startsWith('/*')) return true;
  return false;
}

// Build scripts and tooling run on a developer machine, not in production, so
// their hits sort after the code that ships.
const BUILD_PATH = /(^|\/)(jakefile|gulpfile|gruntfile|makefile)[^/]*$|(^|\/)(scripts?|tools|build)\/|(^|\/)(webpack|rollup|vite|karma|jest|babel)\.conf(ig)?\.[cm]?[jt]s$/i;

function scanPatterns(files) {
  const findings = [];
  const seen = new Set();

  for (const file of files) {
    const ext = extensionOf(file.path);
    if (!CODE_EXT.has(ext)) continue;

    const lines = file.text.split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line.length > 500) continue;
      if (isCommented(line, ext)) continue;

      for (const rule of RULES) {
        if (!rule.patterns.some((pattern) => pattern.test(line))) continue;

        const key = rule.id + ':' + file.path + ':' + (i + 1);
        if (seen.has(key)) continue;
        seen.add(key);

        findings.push({
          rule: rule.id,
          title: rule.title,
          severity: rule.severity,
          path: file.path,
          line: i + 1,
          snippet: line.trim().slice(0, 160),
          explanation: rule.explanation,
          inTest: TEST_PATH.test(file.path),
          inBuild: BUILD_PATH.test(file.path)
        });
        break;
      }
    }
  }

  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  // Production code first, then tests and examples, then build tooling.
  const weight = (finding) => (finding.inTest ? 1 : 0) + (finding.inBuild ? 2 : 0);
  findings.sort(
    (a, b) => order[a.severity] - order[b.severity] || weight(a) - weight(b) || a.path.localeCompare(b.path)
  );

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) bySeverity[finding.severity] += 1;

  return {
    total: findings.length,
    bySeverity,
    findings: findings.slice(0, 60)
  };
}

module.exports = { scanPatterns, RULES };
