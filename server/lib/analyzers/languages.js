// Language breakdown by file count and lines of code.

const EXT_LANGUAGE = {
  '.js': 'JavaScript',
  '.jsx': 'JavaScript',
  '.mjs': 'JavaScript',
  '.cjs': 'JavaScript',
  '.ts': 'TypeScript',
  '.tsx': 'TypeScript',
  '.py': 'Python',
  '.rb': 'Ruby',
  '.php': 'PHP',
  '.go': 'Go',
  '.rs': 'Rust',
  '.java': 'Java',
  '.kt': 'Kotlin',
  '.cs': 'C#',
  '.c': 'C',
  '.h': 'C',
  '.cpp': 'C++',
  '.hpp': 'C++',
  '.swift': 'Swift',
  '.dart': 'Dart',
  '.sh': 'Shell',
  '.sql': 'SQL',
  '.html': 'HTML',
  '.css': 'CSS',
  '.scss': 'SCSS',
  '.vue': 'Vue',
  '.svelte': 'Svelte',
  '.md': 'Markdown',
  '.rst': 'reStructuredText',
  '.txt': 'Text',
  '.json': 'JSON',
  '.yml': 'YAML',
  '.yaml': 'YAML',
  '.toml': 'TOML',
  '.ini': 'INI',
  '.cfg': 'INI',
  '.xml': 'XML',
  '.pyi': 'Python',
  '.ipynb': 'Notebook',
  '.env': 'Env',
  '.in': 'Template'
};

function extensionOf(path) {
  const name = path.toLowerCase();
  const dot = name.lastIndexOf('.');
  if (dot === -1) return '';
  return name.slice(dot);
}

function countLines(text) {
  if (!text) return 0;
  return text.split('\n').length;
}

function analyzeLanguages(files) {
  const byLanguage = new Map();
  let totalLines = 0;
  let codeFiles = 0;

  for (const file of files) {
    const ext = extensionOf(file.path);
    const language = EXT_LANGUAGE[ext] || 'Other';
    const lines = countLines(file.text);
    totalLines += lines;

    if (!byLanguage.has(language)) {
      byLanguage.set(language, { language, files: 0, lines: 0, bytes: 0 });
    }
    const entry = byLanguage.get(language);
    entry.files += 1;
    entry.lines += lines;
    entry.bytes += file.size;

    if (language !== 'Markdown' && language !== 'JSON' && language !== 'YAML' && language !== 'TOML') {
      codeFiles += 1;
    }
  }

  const languages = Array.from(byLanguage.values())
    .sort((a, b) => b.lines - a.lines)
    .map((entry) => ({
      ...entry,
      percent: totalLines ? Math.round((entry.lines / totalLines) * 1000) / 10 : 0
    }));

  return {
    languages,
    totalLines,
    totalFiles: files.length,
    codeFiles,
    primary: languages.length ? languages[0].language : 'Unknown'
  };
}

module.exports = { analyzeLanguages, extensionOf, countLines };
