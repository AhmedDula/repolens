// Cyclomatic complexity, approximated from the source text.
// Decision points (if / for / while / case / catch / && / || / ternary) inside a
// function body are counted; complexity = 1 + decisions.

const { extensionOf } = require('./languages');

const JS_EXT = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx']);

// Remove comments and string literals but keep newlines, so line numbers stay true.
function stripCode(code) {
  let out = '';
  let i = 0;
  const n = code.length;

  while (i < n) {
    const c = code[i];
    const d = code[i + 1];

    if (c === '/' && d === '/') {
      while (i < n && code[i] !== '\n') i += 1;
    } else if (c === '/' && d === '*') {
      i += 2;
      while (i < n && !(code[i] === '*' && code[i + 1] === '/')) {
        if (code[i] === '\n') out += '\n';
        i += 1;
      }
      i += 2;
    } else if (c === '"' || c === "'" || c === '`') {
      const quote = c;
      i += 1;
      while (i < n) {
        if (code[i] === '\\') { i += 2; continue; }
        if (code[i] === quote) { i += 1; break; }
        if (code[i] === '\n') out += '\n';
        i += 1;
      }
    } else {
      out += c;
      i += 1;
    }
  }
  return out;
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text[i] === '\n') line += 1;
  }
  return line;
}

function blockEnd(code, openIndex) {
  let depth = 0;
  for (let i = openIndex; i < code.length; i += 1) {
    if (code[i] === '{') depth += 1;
    else if (code[i] === '}') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return code.length - 1;
}

function countDecisions(body) {
  const keywords = body.match(/\b(if|for|while|case|catch)\b/g) || [];
  const logical = body.match(/&&|\|\|/g) || [];
  const ternary = body.match(/\?(?![.?])/g) || [];
  return keywords.length + logical.length + ternary.length;
}

function findJsFunctions(code) {
  const stripped = stripCode(code);
  const functions = [];
  const patterns = [
    /function\s*[\w$]*\s*\([^)]*\)\s*\{/g,
    /(?:const|let|var)\s+[\w$]+\s*=\s*(?:async\s*)?(?:function\s*[\w$]*\s*)?\([^)]*\)\s*=>\s*\{/g
  ];

  for (const pattern of patterns) {
    let match;
    while ((match = pattern.exec(stripped)) !== null) {
      const openIndex = stripped.indexOf('{', match.index);
      if (openIndex === -1) continue;
      const endIndex = blockEnd(stripped, openIndex);
      const body = stripped.slice(openIndex, endIndex + 1);
      const nameMatch = match[0].match(/function\s*([\w$]+)|(?:const|let|var)\s+([\w$]+)/);
      functions.push({
        name: (nameMatch && (nameMatch[1] || nameMatch[2])) || 'anonymous',
        line: lineOf(stripped, match.index),
        complexity: 1 + countDecisions(body)
      });
    }
  }
  return functions;
}

function findPythonFunctions(code) {
  const stripped = stripCode(code);
  const lines = stripped.split('\n');
  const functions = [];

  for (let i = 0; i < lines.length; i += 1) {
    const match = lines[i].match(/^(\s*)def\s+(\w+)\s*\(/);
    if (!match) continue;

    const baseIndent = match[1].length;
    let body = '';
    let j = i + 1;
    while (j < lines.length) {
      const line = lines[j];
      const indent = line.match(/^\s*/)[0].length;
      if (line.trim() !== '' && indent <= baseIndent) break;
      body += line + '\n';
      j += 1;
    }

    const decisions = (body.match(/\b(if|elif|for|while|except|and|or)\b/g) || []).length;
    functions.push({ name: match[2], line: i + 1, complexity: 1 + decisions });
    i = j - 1;
  }
  return functions;
}

function analyzeComplexity(files) {
  const hotspots = [];
  let totalFunctions = 0;
  let totalComplexity = 0;
  let filesAnalyzed = 0;

  for (const file of files) {
    const ext = extensionOf(file.path);
    let functions = [];
    if (JS_EXT.has(ext)) functions = findJsFunctions(file.text);
    else if (ext === '.py') functions = findPythonFunctions(file.text);
    else continue;

    filesAnalyzed += 1;
    totalFunctions += functions.length;

    for (const fn of functions) {
      totalComplexity += fn.complexity;
      hotspots.push({
        path: file.path,
        name: fn.name,
        line: fn.line,
        complexity: fn.complexity
      });
    }
  }

  hotspots.sort((a, b) => b.complexity - a.complexity);
  const average = totalFunctions ? totalComplexity / totalFunctions : 0;
  const highCount = hotspots.filter((h) => h.complexity >= 10).length;

  return {
    filesAnalyzed,
    totalFunctions,
    average: Math.round(average * 100) / 100,
    max: hotspots.length ? hotspots[0].complexity : 0,
    highCount,
    hotspots: hotspots.slice(0, 12)
  };
}

module.exports = { analyzeComplexity, stripCode, countDecisions };
