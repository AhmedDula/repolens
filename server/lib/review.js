// Written review: architecture summary, top problems, prioritized fixes.
//
// If OPENAI_API_KEY is set in the environment, an LLM writes the review from the
// metrics. Without a key, a deterministic heuristic produces it. The demo needs
// no key and no account.

const FRAMEWORKS = [
  { name: 'Express', match: (deps) => deps.includes('express') },
  { name: 'React', match: (deps) => deps.includes('react') },
  { name: 'Next.js', match: (deps) => deps.includes('next') },
  { name: 'Vue', match: (deps) => deps.includes('vue') },
  { name: 'Angular', match: (deps) => deps.includes('@angular/core') },
  { name: 'Svelte', match: (deps) => deps.includes('svelte') },
  { name: 'Mongoose', match: (deps) => deps.includes('mongoose') },
  { name: 'Prisma', match: (deps) => deps.includes('prisma') || deps.includes('@prisma/client') },
  { name: 'Sequelize', match: (deps) => deps.includes('sequelize') },
  { name: 'Jest', match: (deps) => deps.includes('jest') },
  { name: 'Mocha', match: (deps) => deps.includes('mocha') },
  { name: 'Vite', match: (deps) => deps.includes('vite') },
  { name: 'Webpack', match: (deps) => deps.includes('webpack') },
  { name: 'Django', match: (deps) => deps.includes('django') || deps.includes('Django') },
  { name: 'Flask', match: (deps) => deps.includes('flask') || deps.includes('Flask') },
  { name: 'FastAPI', match: (deps) => deps.includes('fastapi') },
  { name: 'SQLAlchemy', match: (deps) => deps.includes('sqlalchemy') || deps.includes('SQLAlchemy') }
];

const ENTRY_POINTS = [
  'index.js', 'server.js', 'app.js', 'main.js', 'src/index.js', 'src/server.js',
  'src/app.js', 'src/main.js', 'src/index.ts', 'src/main.tsx', 'src/App.jsx',
  'main.py', 'app.py', 'manage.py', 'server.py', 'main.go', 'src/main.rs'
];

function detectFrameworks(dependencies) {
  const names = new Set(dependencies.names);
  return FRAMEWORKS.filter((f) => f.match(Array.from(names))).map((f) => f.name);
}

function topLevelDirs(files) {
  const counts = new Map();
  for (const file of files) {
    const parts = file.path.split('/');
    const dir = parts.length > 1 ? parts[0] : '(root files)';
    counts.set(dir, (counts.get(dir) || 0) + 1);
  }
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([dir, count]) => ({ dir, count }));
}

function findEntryPoints(files) {
  const paths = files.map((f) => f.path);
  const found = ENTRY_POINTS.filter((entry) => paths.includes(entry));
  const pkg = files.find((f) => /(^|\/)package\.json$/.test(f.path));
  if (pkg) {
    try {
      const json = JSON.parse(pkg.text);
      if (json.main && paths.includes(json.main)) found.push(json.main);
    } catch (err) {
      // ignore malformed package.json
    }
  }
  return Array.from(new Set(found)).slice(0, 5);
}

const CODE_PATH_RE = /\.(js|jsx|mjs|cjs|ts|tsx|py|rb|php|go|rs|java|kt|cs|c|h|cpp|hpp|swift|dart)$/i;

function largestFiles(files, limit = 5) {
  return files
    .filter((file) => CODE_PATH_RE.test(file.path))
    .map((file) => ({ path: file.path, lines: file.text.split('\n').length }))
    .sort((a, b) => b.lines - a.lines)
    .slice(0, limit);
}

function hasTests(files) {
  return files.some((file) => {
    const path = file.path.toLowerCase();
    return /(^|\/)(tests?|__tests__|spec)\//.test(path) || /\.(test|spec)\.[a-z]+$/.test(path);
  });
}

function hasReadme(files) {
  return files.some((file) => /(^|\/)readme(\.md|\.txt|\.rst)?$/i.test(file.path));
}

function hasCi(files) {
  return files.some((file) => {
    const path = file.path.toLowerCase();
    return path.startsWith('.github/workflows/') || path === '.travis.yml' || path === '.gitlab-ci.yml';
  });
}

function securityProblems(input) {
  const { remediation } = input;
  return remediation.slice(0, 6).map((item) => ({
    severity: item.severity,
    title: item.title,
    detail: item.why
  }));
}

function securityFixes(input) {
  const { remediation } = input;
  return remediation.slice(0, 6).map((item) => ({
    title: item.title,
    detail: item.action,
    files: item.refs || []
  }));
}

function postureSummary(input) {
  const { risk, vulnerabilities, secrets, patterns } = input;
  const history = secrets.history;
  const parts = [];

  parts.push(
    'Weighted risk is ' + risk.score + '/100 (' + risk.level + ') from ' +
    (risk.buckets.critical + risk.buckets.high + risk.buckets.medium + risk.buckets.low) +
    ' findings: ' + risk.buckets.critical + ' critical, ' + risk.buckets.high + ' high, ' +
    risk.buckets.medium + ' medium and ' + risk.buckets.low + ' low'
  );

  parts.push(
    vulnerabilities.checked + (vulnerabilities.checked === 1 ? ' dependency was' : ' dependencies were') +
    ' checked against OSV and ' + vulnerabilities.total +
    ' advisor' + (vulnerabilities.total === 1 ? 'y' : 'ies') + ' matched' +
    (vulnerabilities.affectedPackages
      ? ' across ' + vulnerabilities.affectedPackages +
        (vulnerabilities.affectedPackages === 1 ? ' package' : ' packages')
      : '')
  );

  if (vulnerabilities.unchecked.length > 0) {
    const uncheckedCount = vulnerabilities.unchecked.length;
    parts.push(uncheckedCount + (uncheckedCount === 1 ? ' dependency could' : ' dependencies could') + ' not be checked and ' +
      (uncheckedCount === 1 ? 'is' : 'are') + ' listed separately');
  }

  const secretTotal = secrets.code.total + secrets.history.total;
  if (secretTotal === 0) {
    parts.push('No credential patterns were found in the working tree or in ' + history.commitsScanned + ' commits of history');
  } else {
    const tree = secrets.code.total;
    const hist = secrets.history.total;
    parts.push(
      tree + (tree === 1 ? ' credential pattern is' : ' credential patterns are') + ' in the working tree and ' +
      hist + ' in git history across ' + history.commitsScanned + ' commits'
    );
  }

  const flagged = patterns.total;
  parts.push(flagged + (flagged === 1 ? ' risky code pattern was' : ' risky code patterns were') + ' flagged, ' +
    (patterns.bySeverity.high + patterns.bySeverity.critical) + ' of them high or critical');

  const text = parts.join('. ');
  return text.endsWith('.') ? text : text + '.';
}

function architectureSummary(input) {
  const { repoInfo, languages, dependencies, files, complexity, duplication } = input;
  const frameworks = detectFrameworks(dependencies);
  const dirs = topLevelDirs(files);
  const entries = findEntryPoints(files);
  const tests = hasTests(files);

  const parts = [];
  parts.push(
    repoInfo.fullName + ' is a ' + languages.primary + ' codebase with ' + languages.totalFiles +
    ' analysed files and about ' + languages.totalLines.toLocaleString('en-US') + ' lines'
  );

  if (frameworks.length > 0) {
    parts.push('It is built on ' + frameworks.slice(0, 5).join(', '));
  } else if (dependencies.total > 0) {
    parts.push('It has ' + dependencies.total + ' declared dependencies but no framework was recognised from the manifest');
  } else {
    parts.push('No dependency manifest was found, so it looks like a self-contained or script-style project');
  }

  if (dirs.length > 0) {
    parts.push('The layout is organised around ' + dirs.map((d) => d.dir + ' (' + d.count + ' files)').join(', '));
  }

  if (entries.length > 0) {
    parts.push('Main entry points are ' + entries.join(', '));
  }

  parts.push(
    'Across ' + complexity.totalFunctions + ' functions the average complexity is ' + complexity.average +
    (duplication.percent > 0 ? ', and ' + duplication.percent + '% of code lines repeat another block' : '')
  );

  parts.push(tests ? 'Tests are present, so changes have some coverage.' : 'There are no test files, so behaviour is unverified.');

  const text = parts.join('. ');
  return text.endsWith('.') ? text : text + '.';
}

function heuristicReview(input) {
  return {
    source: 'heuristic',
    architecture: architectureSummary(input),
    posture: postureSummary(input),
    problems: securityProblems(input),
    fixes: securityFixes(input)
  };
}

function metricsForPrompt(input) {
  const { repoInfo, languages, dependencies, complexity, duplication, vulnerabilities, secrets, patterns, risk, remediation, files } = input;
  return {
    repo: repoInfo.fullName,
    description: repoInfo.description,
    primaryLanguage: languages.primary,
    filesAnalysed: languages.totalFiles,
    totalLines: languages.totalLines,
    dependencies: { total: dependencies.total, lockfiles: input.lockfiles || [] },
    risk: { score: risk.score, level: risk.level, buckets: risk.buckets },
    vulnerabilities: {
      checked: vulnerabilities.checked,
      total: vulnerabilities.total,
      unchecked: vulnerabilities.unchecked.slice(0, 8),
      findings: vulnerabilities.findings.slice(0, 12).map((f) => ({
        id: f.id, cves: f.cves, package: f.package, version: f.version,
        severity: f.severity, cvss: f.cvss, fixed: f.fixedVersion, summary: f.summary
      }))
    },
    secrets: {
      inCode: secrets.code.findings.slice(0, 8).map((f) => ({ rule: f.label, path: f.path, line: f.line })),
      inHistory: secrets.history.findings.slice(0, 8).map((f) => ({ rule: f.label, path: f.path, commit: f.commit })),
      commitsScanned: secrets.history.commitsScanned,
      pathFindings: secrets.history.pathFindings.slice(0, 6)
    },
    patterns: patterns.findings.slice(0, 10).map((f) => ({ rule: f.title, path: f.path, line: f.line, severity: f.severity })),
    complexity: { functions: complexity.totalFunctions, average: complexity.average, max: complexity.max },
    duplicationPercent: duplication.percent,
    remediationOrder: remediation.map((item) => item.title),
    largestFiles: largestFiles(files, 5)
  };
}

async function llmReview(input) {
  const apiKey = process.env.OPENAI_API_KEY;
  if (!apiKey) return null;

  const baseUrl = (process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1').replace(/\/$/, '');
  const model = process.env.OPENAI_MODEL || 'gpt-4o-mini';
  const metrics = metricsForPrompt(input);

  const system = [
    'You are a senior application security engineer writing a review of a GitHub repository from static scan results.',
    'Answer with JSON only, no markdown, in this shape:',
    '{"architecture": string, "posture": string, "problems": [{"severity": "critical|high|medium|low", "title": string, "detail": string}], "fixes": [{"title": string, "detail": string, "files": string[]}]}',
    'architecture: 3-5 sentences on what the codebase is and how it is built.',
    'posture: 3-4 sentences on the security posture, grounded in the counts you are given.',
    'problems: the 3-5 findings that matter most, ordered by real impact. Do not invent advisories or files.',
    'fixes: one concrete action per problem, in the same order.'
  ].join(' ');

  const res = await fetch(baseUrl + '/chat/completions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + apiKey },
    body: JSON.stringify({
      model,
      temperature: 0.2,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: system },
        { role: 'user', content: JSON.stringify(metrics) }
      ]
    })
  });

  if (!res.ok) throw new Error('LLM request failed: ' + res.status);
  const data = await res.json();
  const content = data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content;
  if (!content) throw new Error('LLM returned no content');

  const parsed = JSON.parse(content);
  if (!parsed.architecture || !parsed.posture || !Array.isArray(parsed.problems) || !Array.isArray(parsed.fixes)) {
    throw new Error('LLM returned an unexpected shape');
  }

  return {
    source: 'llm',
    model,
    architecture: String(parsed.architecture),
    posture: String(parsed.posture),
    problems: parsed.problems.slice(0, 6).map((p) => ({
      severity: ['critical', 'high', 'medium', 'low'].includes(p.severity) ? p.severity : 'medium',
      title: String(p.title || ''),
      detail: String(p.detail || '')
    })),
    fixes: parsed.fixes.slice(0, 6).map((f) => ({
      title: String(f.title || ''),
      detail: String(f.detail || ''),
      files: Array.isArray(f.files) ? f.files.map(String).slice(0, 4) : []
    }))
  };
}

async function buildReview(input) {
  if (process.env.OPENAI_API_KEY) {
    try {
      const review = await llmReview(input);
      if (review) return review;
    } catch (err) {
      const fallback = heuristicReview(input);
      fallback.note = 'LLM review failed (' + err.message + '), heuristic review used instead.';
      return fallback;
    }
  }
  return heuristicReview(input);
}

module.exports = { buildReview, heuristicReview, detectFrameworks };
