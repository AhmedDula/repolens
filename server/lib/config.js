// Grouped, validated environment config.
//
// Every process.env read for the server lives here, so the rest of the code
// imports one plain object instead of reaching into the environment. Invalid
// values fail fast at boot with a clear message instead of misbehaving later.
//
// The LLM review is optional. OPENROUTER_API_KEY is the preferred key (free
// models, model "openrouter/free"); the older OPENAI_* names still work for
// any OpenAI-compatible endpoint. No key at all is a supported setup: the
// deterministic heuristic review is used and labelled as such.

function intFrom(env, name, fallback, min, max) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(name + ' must be an integer between ' + min + ' and ' + max + ' (got "' + raw + '").');
  }
  return value;
}

function isPrivateHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (host === '::1' || host === '::' || host.startsWith('fe80:') || /^(fc|fd)[0-9a-f]{2}:/.test(host)) return true;

  const parts = host.split('.');
  if (parts.length === 4 && parts.every((part) => /^\d+$/.test(part))) {
    const a = Number(parts[0]);
    const b = Number(parts[1]);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

// The base URL comes from the operator, not from a request, but a copied
// .env should never be able to point the server at an internal address.
function validateBaseUrl(raw, name) {
  let url;
  try {
    url = new URL(raw);
  } catch (err) {
    throw new Error(name + ' is not a valid URL.');
  }
  if (url.protocol !== 'https:') {
    throw new Error(name + ' must use https:// (got ' + url.protocol + '//).');
  }
  if (url.username || url.password) {
    throw new Error(name + ' must not contain credentials; put the key in the API key variable.');
  }
  if (isPrivateHost(url.hostname)) {
    throw new Error(name + ' must not point at a private or internal host.');
  }
  return raw.replace(/\/+$/, '');
}

function llmConfig(env) {
  const openRouterKey = (env.OPENROUTER_API_KEY || '').trim();
  const openAiKey = (env.OPENAI_API_KEY || '').trim();

  if (openRouterKey) {
    return {
      provider: 'openrouter',
      apiKey: openRouterKey,
      model: (env.OPENROUTER_MODEL || env.OPENAI_MODEL || 'openrouter/free').trim(),
      baseUrl: validateBaseUrl(env.OPENROUTER_BASE_URL || 'https://openrouter.ai/api/v1', 'OPENROUTER_BASE_URL')
    };
  }
  if (openAiKey) {
    return {
      provider: 'openai-compatible',
      apiKey: openAiKey,
      model: (env.OPENAI_MODEL || 'gpt-4o-mini').trim(),
      baseUrl: validateBaseUrl(env.OPENAI_BASE_URL || 'https://api.openai.com/v1', 'OPENAI_BASE_URL')
    };
  }
  return null;
}

function loadConfig(env) {
  const source = env || process.env;
  const corsOrigins = String(source.CORS_ORIGINS || '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);

  return {
    app: {
      port: intFrom(source, 'PORT', 3000, 1, 65535),
      host: source.HOST || '0.0.0.0',
      nodeEnv: source.NODE_ENV || 'development',
      // Only enable behind a proxy you control; it decides which IP the
      // rate limiter sees. Accepts a hop count ("1") or "true"/"false".
      trustProxy: source.TRUST_PROXY === 'true'
        ? true
        : /^\d+$/.test(source.TRUST_PROXY || '')
          ? Number(source.TRUST_PROXY)
          : false,
      dataDir: source.DATA_DIR || null,
      appUrl: source.APP_URL || ''
    },
    limits: {
      analyzeMax: intFrom(source, 'RATE_LIMIT_MAX', 10, 1, 10000),
      analyzeWindowMs: intFrom(source, 'RATE_LIMIT_WINDOW_MS', 10 * 60 * 1000, 1000, 24 * 60 * 60 * 1000),
      maxConcurrentAnalyses: intFrom(source, 'MAX_CONCURRENT_ANALYSES', 2, 1, 32),
      historyMaxRepoMb: intFrom(source, 'HISTORY_MAX_REPO_MB', 256, 1, 4096)
    },
    cors: { origins: corsOrigins },
    llm: llmConfig(source),
    llmTimeoutMs: intFrom(source, 'LLM_TIMEOUT_MS', 30000, 1000, 120000)
  };
}

module.exports = { loadConfig, llmConfig, validateBaseUrl, isPrivateHost, config: loadConfig() };
