// Config: OpenRouter is the default free provider, OPENAI_* still works,
// and unsafe base URLs are rejected before the server starts.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { llmConfig, loadConfig, isPrivateHost } = require('../server/lib/config');

test('no key means no LLM (heuristic review)', () => {
  assert.equal(llmConfig({}), null);
  assert.equal(llmConfig({ OPENROUTER_API_KEY: '  ' }), null);
});

test('OpenRouter key defaults to the free router model', () => {
  const llm = llmConfig({ OPENROUTER_API_KEY: 'sk-or-test' });
  assert.equal(llm.provider, 'openrouter');
  assert.equal(llm.model, 'openrouter/free');
  assert.equal(llm.baseUrl, 'https://openrouter.ai/api/v1');
});

test('OpenRouter wins when both keys are set', () => {
  const llm = llmConfig({ OPENROUTER_API_KEY: 'a', OPENAI_API_KEY: 'b' });
  assert.equal(llm.provider, 'openrouter');
});

test('OPENAI_* still configures an OpenAI-compatible endpoint', () => {
  const llm = llmConfig({ OPENAI_API_KEY: 'k', OPENAI_MODEL: 'm', OPENAI_BASE_URL: 'https://example.com/v1/' });
  assert.equal(llm.provider, 'openai-compatible');
  assert.equal(llm.model, 'm');
  assert.equal(llm.baseUrl, 'https://example.com/v1');
});

test('unsafe base URLs are rejected', () => {
  assert.throws(() => llmConfig({ OPENAI_API_KEY: 'k', OPENAI_BASE_URL: 'http://api.openai.com/v1' }), /https/);
  assert.throws(() => llmConfig({ OPENAI_API_KEY: 'k', OPENAI_BASE_URL: 'https://169.254.169.254/latest' }), /private/);
  assert.throws(() => llmConfig({ OPENAI_API_KEY: 'k', OPENAI_BASE_URL: 'https://localhost:11434/v1' }), /private/);
  assert.throws(() => llmConfig({ OPENAI_API_KEY: 'k', OPENAI_BASE_URL: 'https://user:pass@example.com/v1' }), /credentials/);
  assert.throws(() => llmConfig({ OPENAI_API_KEY: 'k', OPENAI_BASE_URL: 'not a url' }), /valid URL/);
});

test('private host detection', () => {
  for (const host of ['10.0.0.5', '172.16.1.1', '192.168.1.1', '127.0.0.1', '::1', 'box.local']) {
    assert.equal(isPrivateHost(host), true, host);
  }
  for (const host of ['openrouter.ai', 'api.openai.com', '8.8.8.8', '172.32.0.1']) {
    assert.equal(isPrivateHost(host), false, host);
  }
});

test('invalid numeric env fails fast', () => {
  assert.throws(() => loadConfig({ PORT: 'abc' }), /PORT/);
  assert.throws(() => loadConfig({ RATE_LIMIT_MAX: '0' }), /RATE_LIMIT_MAX/);
  const cfg = loadConfig({ PORT: '8080', CORS_ORIGINS: 'https://a.example, https://b.example' });
  assert.equal(cfg.app.port, 8080);
  assert.deepEqual(cfg.cors.origins, ['https://a.example', 'https://b.example']);
});
