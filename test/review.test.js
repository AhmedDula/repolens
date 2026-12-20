// Review layer: heuristic without a key, LLM with a mocked fetch, and
// honest fallback when the model call fails. No network is used.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildReview } = require('../server/lib/review');

function sampleInput() {
  return {
    repoInfo: { fullName: 'AhmedDula/repolens', description: 'Risk review' },
    languages: { primary: 'JavaScript', totalFiles: 20, totalLines: 3000 },
    dependencies: { total: 5, names: ['express', 'react'] },
    lockfiles: ['package-lock.json'],
    complexity: { totalFunctions: 40, average: 3.1, max: 12 },
    duplication: { percent: 0 },
    vulnerabilities: { checked: 5, total: 0, unchecked: [], findings: [] },
    secrets: {
      code: { total: 0, findings: [] },
      history: { total: 0, findings: [], commitsScanned: 3, pathFindings: [] }
    },
    patterns: { total: 0, findings: [], bySeverity: { critical: 0, high: 0, medium: 0, low: 0 } },
    risk: { score: 0, level: 'Low', buckets: { critical: 0, high: 0, medium: 0, low: 0 } },
    remediation: [],
    files: [{ path: 'server/index.js', text: 'const x = 1;\n' }]
  };
}

const fakeLlm = {
  provider: 'openrouter',
  apiKey: 'test-key-not-real',
  model: 'openrouter/free',
  baseUrl: 'https://openrouter.ai/api/v1'
};

test('without a key the heuristic review is used and labelled', async () => {
  const review = await buildReview(sampleInput(), { llm: null });
  assert.equal(review.source, 'heuristic');
  assert.match(review.architecture, /AhmedDula\/repolens/);
});

test('LLM review parses JSON and reports the model that answered', async () => {
  let seenUrl = '';
  let seenBody = null;
  const fetchImpl = async (url, options) => {
    seenUrl = url;
    seenBody = JSON.parse(options.body);
    assert.equal(options.headers.Authorization, 'Bearer test-key-not-real');
    return {
      ok: true,
      status: 200,
      json: async () => ({
        model: 'some/free-model:free',
        choices: [{
          message: {
            content: JSON.stringify({
              architecture: 'An Express API with a React dashboard.',
              posture: 'No findings in this sample.',
              problems: [{ severity: 'low', title: 'Nothing urgent', detail: 'Keep it that way.' }],
              fixes: [{ title: 'Add CI', detail: 'Run tests on push.', files: ['.github/workflows/ci.yml'] }]
            })
          }
        }]
      })
    };
  };

  const review = await buildReview(sampleInput(), { llm: fakeLlm, fetchImpl });
  assert.equal(seenUrl, 'https://openrouter.ai/api/v1/chat/completions');
  assert.equal(seenBody.model, 'openrouter/free');
  assert.equal(review.source, 'llm');
  assert.equal(review.provider, 'openrouter');
  assert.equal(review.model, 'some/free-model:free');
  assert.equal(review.problems[0].severity, 'low');
});

test('LLM failure falls back to the heuristic with an honest note', async () => {
  const fetchImpl = async () => ({ ok: false, status: 429, json: async () => ({}) });
  const review = await buildReview(sampleInput(), { llm: fakeLlm, fetchImpl });
  assert.equal(review.source, 'heuristic');
  assert.match(review.note, /deterministic heuristic/);
  assert.doesNotMatch(review.note, /test-key/);
});

test('malformed LLM output falls back instead of crashing', async () => {
  const fetchImpl = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ choices: [{ message: { content: 'not json at all' } }] })
  });
  const review = await buildReview(sampleInput(), { llm: fakeLlm, fetchImpl });
  assert.equal(review.source, 'heuristic');
});
