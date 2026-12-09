// RepoLens server: API + static hosting of the built dashboard.

const path = require('path');
const express = require('express');
const cors = require('cors');
const { analyzeRepo } = require('./lib/analyze');
const store = require('./lib/store');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({ limit: '1mb' }));

app.get('/api/health', (req, res) => {
  res.json({ ok: true, llm: Boolean(process.env.OPENAI_API_KEY) });
});

app.post('/api/analyze', async (req, res) => {
  const repoUrl = req.body && req.body.repoUrl;
  if (!repoUrl) return res.status(400).json({ error: 'repoUrl is required' });

  try {
    const analysis = await analyzeRepo(repoUrl);
    store.save(analysis);
    res.json(analysis);
  } catch (err) {
    res.status(422).json({ error: err.message || 'Analysis failed' });
  }
});

app.get('/api/analyses', (req, res) => {
  res.json({ analyses: store.list() });
});

app.get('/api/analyses/:id', (req, res) => {
  const analysis = store.get(req.params.id);
  if (!analysis) return res.status(404).json({ error: 'Analysis not found' });
  res.json(analysis);
});

// Serve the built dashboard (npm run build puts it in dist/).
const distDir = path.join(__dirname, '..', 'dist');
app.use(express.static(distDir));

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Not found' });
  res.sendFile(path.join(distDir, 'index.html'), (err) => {
    if (err) res.status(404).send('Dashboard not built yet. Run "npm run build" first.');
  });
});

app.listen(PORT, () => {
  console.log('RepoLens running on http://localhost:' + PORT);
  console.log('Written review: ' + (process.env.OPENAI_API_KEY ? 'LLM (' + (process.env.OPENAI_MODEL || 'gpt-4o-mini') + ')' : 'built-in heuristic (no API key set)'));
});
