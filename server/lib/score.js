// Overall quality score, 0-100, from five weighted signals.

function clamp(value, min = 0, max = 100) {
  return Math.max(min, Math.min(max, value));
}

function securityScore(secrets) {
  const penalty =
    secrets.bySeverity.critical * 30 +
    secrets.bySeverity.high * 10 +
    secrets.bySeverity.medium * 4 +
    secrets.bySeverity.low * 2;
  return clamp(100 - penalty);
}

function maintainabilityScore(complexity) {
  if (!complexity.totalFunctions) return 70; // nothing to measure
  const avg = complexity.average;
  let score;
  if (avg <= 3) score = 100;
  else if (avg <= 5) score = 88;
  else if (avg <= 8) score = 72;
  else if (avg <= 12) score = 55;
  else score = 38;

  if (complexity.max >= 25) score -= 15;
  else if (complexity.max >= 15) score -= 8;

  const highRatio = complexity.highCount / complexity.totalFunctions;
  if (highRatio > 0.15) score -= 10;
  return clamp(score);
}

function duplicationScore(duplication) {
  return clamp(100 - duplication.percent * 3);
}

function dependencyScore(dependencies) {
  if (!dependencies.total) return 80;
  let score = 100;
  score -= Math.min(dependencies.loosePercent * 0.5, 30);
  if (dependencies.total > 80) score -= 15;
  else if (dependencies.total > 40) score -= 8;
  return clamp(score);
}

function documentationScore({ files, repoInfo }) {
  const paths = files.map((f) => f.path.toLowerCase());
  let score = 0;

  if (paths.some((p) => /^readme(\.md|\.txt)?$/.test(p) || /(^|\/)readme\.md$/.test(p))) score += 25;
  if (paths.some((p) => /(^|\/)(tests?|__tests__|spec)\//.test(p) || /\.(test|spec)\.\w+$/.test(p))) score += 30;
  if (repoInfo.license) score += 20;
  if (paths.some((p) => p.startsWith('.github/workflows/') || p === '.travis.yml' || p === '.gitlab-ci.yml')) score += 15;
  if (paths.some((p) => p === 'contributing.md' || p === 'docs/index.md' || p.startsWith('docs/'))) score += 10;

  return clamp(score);
}

function gradeFor(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

function computeScore(input) {
  const components = {
    security: securityScore(input.secrets),
    maintainability: maintainabilityScore(input.complexity),
    duplication: duplicationScore(input.duplication),
    dependencies: dependencyScore(input.dependencies),
    documentation: documentationScore(input)
  };

  const weights = {
    security: 0.3,
    maintainability: 0.2,
    duplication: 0.15,
    dependencies: 0.15,
    documentation: 0.2
  };

  let total = 0;
  const breakdown = [];
  for (const key of Object.keys(weights)) {
    total += components[key] * weights[key];
    breakdown.push({
      name: key,
      score: Math.round(components[key]),
      weight: weights[key]
    });
  }

  const score = Math.round(total);
  return {
    total: score,
    grade: gradeFor(score),
    breakdown
  };
}

module.exports = { computeScore, gradeFor };
