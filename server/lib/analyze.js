// Pipeline: import the repository, then run the security scans and score them.
//
//   GitHub import -> dependency inventory -> OSV advisory matching
//                 -> secrets in the working tree and in git history
//                 -> risky code patterns -> risk score -> review

const crypto = require('crypto');
const { parseRepoUrl, fetchRepo } = require('./github');
const { analyzeLanguages } = require('./analyzers/languages');
const { analyzeDependencies } = require('./analyzers/dependencies');
const { analyzeComplexity } = require('./analyzers/complexity');
const { analyzeDuplication } = require('./analyzers/duplication');
const { scanSecrets } = require('./analyzers/secrets');
const { scanPatterns } = require('./analyzers/patterns');
const { buildDependencies, checkDependencies } = require('./vulns');
const { scanHistory } = require('./gitHistory');
const { computeRisk, buildRemediation } = require('./risk');
const { buildReview } = require('./review');
const { userError } = require('./util');

async function analyzeRepo(repoUrl) {
  const parsed = parseRepoUrl(repoUrl);
  if (!parsed) {
    throw userError('That does not look like a GitHub repository URL. Use https://github.com/owner/repo.', 400);
  }

  const startedAt = Date.now();
  const { meta, files, skipped, truncated } = await fetchRepo(parsed.owner, parsed.repo);

  if (files.length === 0) {
    throw userError('No analysable source files were found in this repository.', 422);
  }

  const languages = analyzeLanguages(files);
  const dependencies = analyzeDependencies(files);
  const complexity = analyzeComplexity(files);
  const duplication = analyzeDuplication(files);

  const { dependencies: dependencyList, lockfiles } = buildDependencies(files);

  // Advisory lookups and the history clone are independent: run them together.
  const [vulnerabilities, history] = await Promise.all([
    checkDependencies(dependencyList),
    scanHistory(meta.fullName, { sizeKb: meta.sizeKb })
  ]);

  const secrets = {
    code: scanSecrets(files),
    history
  };

  const patterns = scanPatterns(files);
  const risk = computeRisk({ vulnerabilities, secrets, patterns });
  const remediation = buildRemediation({ vulnerabilities, secrets, patterns });

  const review = await buildReview({
    repoInfo: meta,
    languages,
    dependencies,
    lockfiles,
    complexity,
    duplication,
    vulnerabilities,
    secrets,
    patterns,
    risk,
    remediation,
    files
  });

  return {
    id: crypto.randomUUID(),
    createdAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    repo: meta,
    import: {
      filesAnalysed: files.length,
      filesSkipped: skipped,
      truncated,
      lockfiles,
      metadataAvailable: meta.metadataAvailable !== false
    },
    risk,
    vulnerabilities,
    secrets,
    patterns,
    remediation,
    dependencies,
    languages,
    complexity,
    duplication,
    review
  };
}

module.exports = { analyzeRepo };
