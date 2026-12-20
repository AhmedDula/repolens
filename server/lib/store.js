// Tiny JSON file store. No database needed: analyses are capped at the
// last 50 and the file is a cache of reports, not a source of truth.
//
// Writes are atomic (temp file + rename) so a crash mid-write cannot leave
// a corrupt analyses.json, and save() is synchronous, so concurrent
// requests in this process cannot interleave a read-modify-write. Set
// DATA_DIR to a mounted volume in production so reports survive restarts;
// without it they live in server/data/ and are lost on redeploy.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { config } = require('./config');

const MAX_ANALYSES = 50;

function createStore(dataDir) {
  const dir = dataDir || path.join(__dirname, '..', 'data');
  const file = path.join(dir, 'analyses.json');

  function ensureDir() {
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  }

  function readAll() {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      return Array.isArray(parsed) ? parsed : [];
    } catch (err) {
      return [];
    }
  }

  function writeAll(list) {
    ensureDir();
    const temp = path.join(dir, '.analyses-' + process.pid + '-' + crypto.randomBytes(4).toString('hex') + '.tmp');
    fs.writeFileSync(temp, JSON.stringify(list, null, 2), 'utf8');
    fs.renameSync(temp, file);
  }

  function save(analysis) {
    const list = readAll();
    list.unshift(analysis);
    writeAll(list.slice(0, MAX_ANALYSES));
    return analysis;
  }

  function get(id) {
    // Compared in memory, never used as a filesystem path.
    return readAll().find((item) => item.id === id) || null;
  }

  function list() {
    return readAll().map((item) => ({
      id: item.id,
      createdAt: item.createdAt,
      repo: {
        fullName: item.repo.fullName,
        description: item.repo.description,
        stars: item.repo.stars,
        primaryLanguage: item.repo.primaryLanguage
      },
      risk: item.risk,
      counts: {
        vulnerabilities: item.vulnerabilities.total,
        secrets: item.secrets.code.total + item.secrets.history.total,
        patterns: item.patterns.total
      },
      filesAnalysed: item.import.filesAnalysed
    }));
  }

  return { save, get, list };
}

const store = createStore(config.app.dataDir);

module.exports = { save: store.save, get: store.get, list: store.list, createStore };
