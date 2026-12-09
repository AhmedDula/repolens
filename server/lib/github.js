// Imports a public repository.
//
// Files come from the repository tarball (codeload.github.com), which needs no
// token and is not subject to the REST API rate limit. One API call is made for
// metadata (stars, description, license); if that call is rate limited the scan
// still runs and the metadata fields are left blank.

const fs = require('fs');
const os = require('os');
const path = require('path');
const tar = require('tar');

const API = 'https://api.github.com';
const CODELOAD = 'https://codeload.github.com';
const RAW = 'https://raw.githubusercontent.com';

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'vendor', 'coverage', '.next', 'out',
  'target', '__pycache__', '.venv', 'venv', '.cache', 'bower_components', '.idea', '.vscode'
]);

const SKIP_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.ico', '.webp', '.bmp', '.tiff', '.svg',
  '.pdf', '.zip', '.gz', '.tar', '.tgz', '.rar', '.7z', '.jar', '.war',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp4', '.mp3', '.wav', '.mov', '.avi', '.webm',
  '.so', '.dll', '.exe', '.bin', '.dylib', '.class', '.pyc', '.o', '.a',
  '.psd', '.ai', '.sketch', '.fig', '.xlsx', '.docx', '.pptx'
]);

const MAX_FILES = 700;
const MAX_FILE_BYTES = 200 * 1024;
const MAX_ARCHIVE_BYTES = 80 * 1024 * 1024;

function parseRepoUrl(input) {
  const text = String(input || '').trim();
  const match = text.match(
    /^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[\/#?].*)?$/i
  );
  if (!match) return null;
  return { owner: match[1], repo: match[2] };
}

function isSkippedPath(filePath) {
  const parts = filePath.split('/');
  for (const part of parts) {
    if (SKIP_DIRS.has(part)) return true;
  }
  const name = parts[parts.length - 1].toLowerCase();
  if (name.endsWith('.min.js') || name.endsWith('.min.css') || name.endsWith('.map')) return true;
  for (const ext of SKIP_EXT) {
    if (name.endsWith(ext)) return true;
  }
  return false;
}

async function fetchMetadata(owner, repo) {
  try {
    const res = await fetch(API + '/repos/' + owner + '/' + repo, {
      headers: { 'User-Agent': 'RepoLens', Accept: 'application/vnd.github+json' }
    });
    if (res.status === 404) throw new Error('Repository not found. Check the URL, or it may be private.');
    if (!res.ok) return null;
    const meta = await res.json();
    if (meta.private) throw new Error('Repository is private.');
    return meta;
  } catch (err) {
    if (String(err.message).startsWith('Repository')) throw err;
    return null;
  }
}

function metaFrom(owner, repo, meta) {
  if (!meta) {
    return {
      owner,
      repo,
      fullName: owner + '/' + repo,
      description: '',
      htmlUrl: 'https://github.com/' + owner + '/' + repo,
      stars: null,
      forks: null,
      openIssues: null,
      defaultBranch: null,
      primaryLanguage: '',
      license: null,
      topics: [],
      pushedAt: null,
      createdAt: null,
      sizeKb: null,
      metadataAvailable: false
    };
  }

  return {
    owner,
    repo,
    fullName: meta.full_name,
    description: meta.description || '',
    htmlUrl: meta.html_url,
    stars: meta.stargazers_count,
    forks: meta.forks_count,
    openIssues: meta.open_issues_count,
    defaultBranch: meta.default_branch,
    primaryLanguage: meta.language || '',
    license: meta.license ? meta.license.spdx_id : null,
    topics: meta.topics || [],
    pushedAt: meta.pushed_at,
    createdAt: meta.created_at,
    sizeKb: meta.size,
    metadataAvailable: true
  };
}

// Download the default-branch tarball and read the files out of it.
async function filesFromTarball(owner, repo) {
  const res = await fetch(CODELOAD + '/' + owner + '/' + repo + '/tar.gz/HEAD', {
    headers: { 'User-Agent': 'RepoLens' },
    redirect: 'follow'
  });

  if (res.status === 404) throw new Error('Repository not found. Check the URL, or it may be private.');
  if (!res.ok) throw new Error('Could not download the repository archive (' + res.status + ').');

  const length = Number(res.headers.get('content-length') || 0);
  if (length > MAX_ARCHIVE_BYTES) {
    throw new Error('Repository archive is too large for this prototype (' + Math.round(length / 1048576) + ' MB).');
  }

  const buffer = Buffer.from(await res.arrayBuffer());
  if (buffer.length > MAX_ARCHIVE_BYTES) {
    throw new Error('Repository archive is too large for this prototype.');
  }

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repolens-tar-'));
  const archive = path.join(dir, 'repo.tar.gz');
  const outDir = path.join(dir, 'src');

  try {
    fs.writeFileSync(archive, buffer);
    fs.mkdirSync(outDir, { recursive: true });
    await tar.x({ file: archive, cwd: outDir, strip: 1 });

    const files = [];
    const entries = fs.readdirSync(outDir, { recursive: true, withFileTypes: true });

    for (const entry of entries) {
      if (!entry.isFile()) continue;
      const full = path.join(entry.parentPath || entry.path, entry.name);
      const relative = path.relative(outDir, full).split(path.sep).join('/');
      if (isSkippedPath(relative)) continue;

      const stat = fs.statSync(full);
      if (stat.size === 0 || stat.size > MAX_FILE_BYTES) continue;

      const text = fs.readFileSync(full, 'utf8');
      if (text.indexOf('\u0000') !== -1) continue;

      files.push({ path: relative, size: stat.size, text });
      if (files.length >= MAX_FILES) break;
    }

    return files;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// Fallback when the archive cannot be used: walk the tree through the REST API.
async function filesFromTree(owner, repo, branch) {
  const { mapLimit } = require('./util');
  const treeRes = await fetch(
    API + '/repos/' + owner + '/' + repo + '/git/trees/' + (branch || 'HEAD') + '?recursive=1',
    { headers: { 'User-Agent': 'RepoLens', Accept: 'application/vnd.github+json' } }
  );
  if (!treeRes.ok) throw new Error('GitHub API returned ' + treeRes.status + '. Try again in a moment.');
  const tree = await treeRes.json();

  const candidates = (tree.tree || [])
    .filter((node) => node.type === 'blob' && !isSkippedPath(node.path) && node.size > 0 && node.size <= MAX_FILE_BYTES)
    .slice(0, MAX_FILES);

  const contents = await mapLimit(candidates, 8, async (node) => {
    const res = await fetch(
      RAW + '/' + owner + '/' + repo + '/' + (branch || 'HEAD') + '/' + node.path.split('/').map(encodeURIComponent).join('/'),
      { headers: { 'User-Agent': 'RepoLens' } }
    ).catch(() => null);
    if (!res || !res.ok) return null;
    const text = await res.text();
    if (text.indexOf('\u0000') !== -1) return null;
    return { path: node.path, size: node.size, text };
  });

  return { files: contents.filter(Boolean), truncated: Boolean(tree.truncated) };
}

async function fetchRepo(owner, repo) {
  const meta = await fetchMetadata(owner, repo);
  const repoMeta = metaFrom(owner, repo, meta);

  let files = [];
  let truncated = false;
  let source = 'archive';

  try {
    files = await filesFromTarball(owner, repo);
  } catch (err) {
    if (/not found|private/i.test(err.message)) throw err;
    source = 'api-tree';
    const result = await filesFromTree(owner, repo, repoMeta.defaultBranch);
    files = result.files;
    truncated = result.truncated;
  }

  return {
    meta: repoMeta,
    files,
    skipped: 0,
    truncated,
    source
  };
}

module.exports = { parseRepoUrl, fetchRepo };
