// Tiny JSON file store. No database needed for the prototype.

const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, '..', 'data');
const FILE = path.join(DATA_DIR, 'analyses.json');

function ensureFile() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(FILE)) fs.writeFileSync(FILE, '[]', 'utf8');
}

function readAll() {
  ensureFile();
  try {
    return JSON.parse(fs.readFileSync(FILE, 'utf8'));
  } catch (err) {
    return [];
  }
}

function writeAll(list) {
  ensureFile();
  fs.writeFileSync(FILE, JSON.stringify(list, null, 2), 'utf8');
}

function save(analysis) {
  const list = readAll();
  list.unshift(analysis);
  writeAll(list.slice(0, 50)); // keep the last 50 analyses
  return analysis;
}

function get(id) {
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

module.exports = { save, get, list };
