// Atomic JSON store, secret masking, and the weighted risk score.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createStore } = require('../server/lib/store');
const { mask } = require('../server/lib/analyzers/secrets');
const { computeRisk } = require('../server/lib/risk');

function sampleAnalysis(id) {
  return {
    id,
    createdAt: new Date().toISOString(),
    repo: { fullName: 'a/b', description: '', stars: 0, primaryLanguage: 'JavaScript' },
    risk: { score: 0, level: 'Low' },
    vulnerabilities: { total: 0 },
    secrets: { code: { total: 0 }, history: { total: 0 } },
    patterns: { total: 0 },
    import: { filesAnalysed: 1 }
  };
}

test('store saves, lists, gets, and caps at 50', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repolens-store-'));
  try {
    const store = createStore(dir);
    for (let i = 0; i < 55; i += 1) store.save(sampleAnalysis('id-' + i));
    assert.equal(store.list().length, 50);
    assert.equal(store.list()[0].id, 'id-54');
    assert.equal(store.get('id-54').repo.fullName, 'a/b');
    assert.equal(store.get('../../etc/passwd'), null);
    // No temp files left behind by the atomic write.
    assert.deepEqual(fs.readdirSync(dir), ['analyses.json']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('mask reveals only the last two characters', () => {
  assert.equal(mask('short'), '*****');
  const masked = mask('AKIAIOSFODNN7EXAMPLE');
  assert.ok(masked.endsWith('LE'));
  assert.ok(!masked.includes('AKIA'));
  assert.ok(!masked.includes('IOSFODNN'));
});

test('risk score weights severities and maps to levels', () => {
  const empty = { bySeverity: { critical: 0, high: 0, medium: 0, low: 0 }, total: 0 };
  const clean = computeRisk({
    vulnerabilities: empty,
    secrets: { code: empty, history: empty },
    patterns: empty
  });
  assert.equal(clean.score, 0);
  assert.equal(clean.level, 'Low');

  const bad = { bySeverity: { critical: 10, high: 0, medium: 0, low: 0 }, total: 10 };
  const risky = computeRisk({
    vulnerabilities: bad,
    secrets: { code: empty, history: empty },
    patterns: empty
  });
  assert.ok(risky.score >= 75);
  assert.equal(risky.level, 'Critical');
});
