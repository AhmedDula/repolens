// Duplicate code detection over a token stream.
//
// Lines are too coarse for this: normalising them makes short boilerplate lines
// collide. Instead each file is tokenised, and a sliding window of tokens is
// hashed. A window that appears in two places is a duplicated block.

const { extensionOf } = require('./languages');
const { stripCode } = require('./complexity');

const WINDOW = 100;         // tokens per window (PMD CPD uses 100)
const MIN_DISTINCT = 20;    // windows with fewer distinct tokens are too generic to count
const MAX_TOKENS_PER_FILE = 60000;

const CODE_EXT = new Set([
  '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.rb', '.php',
  '.go', '.rs', '.java', '.kt', '.cs', '.c', '.h', '.cpp', '.hpp', '.swift', '.dart'
]);

const TOKEN_RE = /[A-Za-z_$][A-Za-z0-9_$]*|\d+(?:\.\d+)?|"[^"\n]*"|'[^'\n]*'|`[^`]*`|=>|===|!==|==|!=|<=|>=|&&|\|\||\?\?|[^\s]/g;

function tokenize(text) {
  const newlines = [];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') newlines.push(i);
  }

  const tokens = [];
  let cursor = 0;
  let line = 1;
  let match;

  TOKEN_RE.lastIndex = 0;
  while ((match = TOKEN_RE.exec(text)) !== null) {
    if (tokens.length >= MAX_TOKENS_PER_FILE) break;

    while (cursor < newlines.length && newlines[cursor] < match.index) {
      cursor += 1;
      line += 1;
    }

    let token = match[0];
    if (token[0] === '"' || token[0] === "'" || token[0] === '`') token = 'STR';
    else if (/^\d/.test(token)) token = 'NUM';

    tokens.push({ token, line });
  }

  return tokens;
}

function analyzeDuplication(files) {
  const index = new Map();          // window hash -> [{path, line, start}]
  const marked = new Map();         // path -> Set(token index)
  const tokensByPath = new Map();   // path -> token list
  let totalLines = 0;

  for (const file of files) {
    if (!CODE_EXT.has(extensionOf(file.path))) continue;

    // Comments and license headers are stripped first: every file starting with
    // the same license block is not duplicated code.
    const tokens = tokenize(stripCode(file.text));
    if (tokens.length < WINDOW) continue;

    totalLines += file.text.split('\n').length;
    tokensByPath.set(file.path, tokens);

    for (let i = 0; i + WINDOW <= tokens.length; i += 1) {
      const slice = tokens.slice(i, i + WINDOW);
      const distinct = new Set(slice.map((t) => t.token));
      if (distinct.size < MIN_DISTINCT) continue;

      const key = slice.map((t) => t.token).join(' ');
      if (!index.has(key)) index.set(key, []);
      index.get(key).push({ path: file.path, line: slice[0].line, start: i });
    }
  }

  // Mark every token that sits inside a window that appears in more than one place.
  for (const occurrences of index.values()) {
    if (occurrences.length < 2) continue;

    const kept = [];
    for (const occurrence of occurrences) {
      const clash = kept.some(
        (other) => other.path === occurrence.path && Math.abs(other.start - occurrence.start) < WINDOW
      );
      if (!clash) kept.push(occurrence);
    }
    if (kept.length < 2) continue;

    for (const occurrence of kept) {
      if (!marked.has(occurrence.path)) marked.set(occurrence.path, new Set());
      const set = marked.get(occurrence.path);
      for (let k = 0; k < WINDOW; k += 1) set.add(occurrence.start + k);
    }
  }

  // Merge adjacent matched tokens into regions, one list per file.
  const regionsByPath = new Map();
  for (const [path, indices] of marked.entries()) {
    const sorted = Array.from(indices).sort((a, b) => a - b);
    const regions = [];
    let start = sorted[0];
    let previous = sorted[0];

    for (let i = 1; i < sorted.length; i += 1) {
      if (sorted[i] - previous > 3) {
        regions.push([start, previous]);
        start = sorted[i];
      }
      previous = sorted[i];
    }
    regions.push([start, previous]);
    regionsByPath.set(path, regions);
  }

  // Two regions with the same token sequence are copies of the same block.
  const byContent = new Map();
  for (const [path, regions] of regionsByPath.entries()) {
    const tokens = tokensByPath.get(path);
    for (const [from, to] of regions) {
      const key = tokens.slice(from, to + 1).map((t) => t.token).join(' ');
      if (!byContent.has(key)) byContent.set(key, []);
      byContent.get(key).push({ path, line: tokens[from].line, tokens: to - from + 1 });
    }
  }

  const blocks = Array.from(byContent.values())
    .filter((group) => group.length >= 2)
    .sort((a, b) => b.length * b[0].tokens - a.length * a[0].tokens)
    .slice(0, 10)
    .map((group) => ({
      occurrences: group.map((item) => ({ path: item.path, line: item.line })),
      tokens: group[0].tokens
    }));

  let regions = 0;
  for (const list of regionsByPath.values()) regions += list.length;

  // Count the distinct source lines that sit inside a duplicated block.
  const duplicatedLineKeys = new Set();
  for (const [path, indices] of marked.entries()) {
    const tokens = tokensByPath.get(path);
    if (!tokens) continue;
    for (const tokenIndex of indices) {
      const token = tokens[tokenIndex];
      if (token) duplicatedLineKeys.add(path + ':' + token.line);
    }
  }

  const duplicatedLines = duplicatedLineKeys.size;
  const percent = totalLines ? Math.round((duplicatedLines / totalLines) * 1000) / 10 : 0;

  return {
    windowSize: WINDOW,
    duplicatedBlocks: regions,
    regions,
    duplicatedLines,
    totalLines,
    percent,
    blocks
  };
}

module.exports = { analyzeDuplication };
