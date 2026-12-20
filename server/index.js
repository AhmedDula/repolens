// RepoLens server: API + static hosting of the built dashboard.
//
// Hardening notes: security headers on every response, CORS off unless an
// allowlist is configured (the dashboard is same-origin), a rate limit and
// a concurrency cap on the expensive POST /api/analyze, safe error messages
// (internals are logged, not returned), and graceful shutdown so deploys do
// not cut analyses off mid-flight.

const path = require('path');
const express = require('express');
const cors = require('cors');
const { config } = require('./lib/config');
const { securityHeaders, rateLimit, concurrencyLimit } = require('./lib/security');
const { parseRepoUrl } = require('./lib/github');
const { analyzeRepo } = require('./lib/analyze');
const store = require('./lib/store');

const app = express();
app.disable('x-powered-by');
if (config.app.trustProxy !== false) app.set('trust proxy', config.app.trustProxy);

app.use(securityHeaders);

// Same-origin by default. Set CORS_ORIGINS=https://example.com,... only if
// a separate frontend origin really needs to call this API.
if (config.cors.origins.length > 0) {
  app.use(cors({
    origin: (origin, callback) => {
      if (!origin || config.cors.origins.includes(origin)) return callback(null, true);
      return callback(new Error('Origin not allowed by CORS'));
    }
  }));
}

app.use(express.json({ limit: '64kb' }));

// Request log: method, path, status, duration. No query strings, no bodies,
// nothing that could contain a credential.
app.use((req, res, next) => {
  const startedAt = Date.now();
  res.on('finish', () => {
    console.log(req.method + ' ' + req.path + ' ' + res.statusCode + ' ' + (Date.now() - startedAt) + 'ms');
  });
  next();
});

// GET /api/health
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    llm: Boolean(config.llm),
    llmProvider: config.llm ? config.llm.provider : null,
    llmModel: config.llm ? config.llm.model : null
  });
});

const analyzeLimiter = rateLimit({
  max: config.limits.analyzeMax,
  windowMs: config.limits.analyzeWindowMs
});
const analyzeConcurrency = concurrencyLimit(config.limits.maxConcurrentAnalyses);

// Validate before taking a concurrency slot, so malformed requests cannot
// block real analyses.
function validateRepoUrl(req, res, next) {
  const repoUrl = req.body && req.body.repoUrl;
  if (typeof repoUrl !== 'string' || !repoUrl.trim()) {
    return res.status(400).json({ error: 'repoUrl is required' });
  }
  if (!parseRepoUrl(repoUrl)) {
    return res.status(400).json({
      error: 'That does not look like a GitHub repository URL. Use https://github.com/owner/repo.'
    });
  }
  return next();
}

// POST /api/analyze { repoUrl }
app.post('/api/analyze', analyzeLimiter, validateRepoUrl, analyzeConcurrency, async (req, res) => {
  const repoUrl = req.body.repoUrl;

  try {
    const analysis = await analyzeRepo(repoUrl);
    store.save(analysis);
    return res.json(analysis);
  } catch (err) {
    if (err.expose) return res.status(err.statusCode || 422).json({ error: err.message });
    console.error('Analysis failed: ' + (err.stack || err.message));
    return res.status(502).json({
      error: 'The analysis could not be completed. The repository or an upstream service may be unavailable; try again in a moment.'
    });
  }
});

// GET /api/analyses
app.get('/api/analyses', (req, res) => {
  res.json({ analyses: store.list() });
});

// GET /api/analyses/:id
app.get('/api/analyses/:id', (req, res) => {
  const analysis = store.get(req.params.id);
  if (!analysis) return res.status(404).json({ error: 'Analysis not found' });
  return res.json(analysis);
});

// Serve the built dashboard (npm run build puts it in dist/).
const distDir = path.join(__dirname, '..', 'dist');
app.use(express.static(distDir, {
  maxAge: config.app.nodeEnv === 'production' ? '1d' : 0,
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('index.html')) res.setHeader('Cache-Control', 'no-cache');
  }
}));

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Not found' });
  return res.sendFile(path.join(distDir, 'index.html'), (err) => {
    if (err) res.status(404).send('Dashboard not built yet. Run "npm run build" first.');
  });
});

// JSON body parse errors and anything unhandled: safe message, logged detail.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request body is too large.' });
  }
  if (err instanceof SyntaxError) {
    return res.status(400).json({ error: 'Request body must be valid JSON.' });
  }
  console.error('Unhandled error: ' + (err.stack || err.message));
  return res.status(500).json({ error: 'Something went wrong.' });
});

const server = app.listen(config.app.port, config.app.host, () => {
  console.log('RepoLens running on http://' + config.app.host + ':' + config.app.port);
  console.log('Written review: ' + (config.llm
    ? 'LLM via ' + config.llm.provider + ' (' + config.llm.model + ')'
    : 'built-in heuristic (no API key set)'));
});

function shutdown(signal) {
  console.log(signal + ' received, shutting down...');
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

module.exports = { app, server };
