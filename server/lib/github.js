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
const { userError, fetchWithTimeout, readBufferWithLimit } = require('./util');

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
// Caps on the extracted tree, not just the compressed download: a small
// archive can expand into gigabytes (decompression bomb).
const MAX_EXTRACTED_BYTES = 250 * 1024 * 1024;
const MAX_ENTRIES = 20000;
const METADATA_TIMEOUT_MS = 10000;
const ARCHIVE_TIMEOUT_MS = 60000;
const TREE_TIMEOUT_MS = 15000;

// GitHub owner names: alphanumeric and single hyphens, no leading/trailing
// hyphen, max 39 chars. Repository names: alphanumeric plus . _ -, max 100
// chars, never "." or "..". Anything else is rejected before the values are
// concatenated into downstream URLs or a git clone argument.
const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/;
const REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;

function isValidOwner(owner) {
  return OWNER_RE.test(String(owner || ''));
}

function isValidRepo(repo) {
  const name = String(repo || '');
  return REPO_RE.test(name) && name !== '.' && name !== '..' && !name.endsWith('.git');
}

function parseRepoUrl(input) {
  const text = String(input || '').trim();
  if (!text || text.length > 300) return null;
  const match = text.match(
    /^(?:https:\/\/)?(?:www\.)?github\.com\/([^/\s?#]+)\/([^/\s?#]+?)(?:\.git)?(?:\/(?:tree|blob|commits?|releases?|issues|pulls?)(?:\/[^\s?#]*)?)?(?:[?#].*)?$/i
  );
  if (!match) return null;
  let owner;
  let repo;
  try {
    owner = decodeURIComponent(match[1]);
    repo = decodeURIComponent(match[2]);
  } catch (err) {
    return null;
  }
  if (!isValidOwner(owner) || !isValidRepo(repo)) return null;
  return { owner, repo };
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
    const res = await fetchWithTimeout(
      API + '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo),
      { headers: { 'User-Agent': 'RepoLens', Accept: 'application/vnd.github+json' } },
      METADATA_TIMEOUT_MS
    );
    if (res.status === 404) throw userError('Repository not found. Check the URL, or it may be private.', 404);
    if (!res.ok) return null;
    const meta = await res.json();
    if (meta.private) throw userError('Repository is private.', 404);
    return meta;
  } catch (err) {
    if (err.expose) throw err;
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
  const res = await fetchWithTimeout(
    CODELOAD + '/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/tar.gz/HEAD',
    { headers: { 'User-Agent': 'RepoLens' }, redirect: 'follow' },
    ARCHIVE_TIMEOUT_MS
  );

  if (res.status === 404) throw userError('Repository not found. Check the URL, or it may be private.', 404);
  if (!res.ok) throw new Error('Could not download the repository archive (' + res.status + ').');

  const length = Number(res.headers.get('content-length') || 0);
  if (length > MAX_ARCHIVE_BYTES) {
    throw userError('Repository archive is too large to analyse (' + Math.round(length / 1048576) + ' MB, limit 80 MB).', 413);
  }

  const buffer = await readBufferWithLimit(res, MAX_ARCHIVE_BYTES, 'Repository archive');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repolens-tar-'));
  const archive = path.join(dir, 'repo.tar.gz');
  const outDir = path.join(dir, 'src');

  try {
    fs.writeFileSync(archive, buffer);
    fs.mkdirSync(outDir, { recursive: true });

    // The archive is untrusted input. Only regular files and directories
    // inside the target tree are extracted: absolute paths, ".." segments,
    // symlinks and hardlinks are dropped, and the extracted size/entry
    // count are capped so a crafted archive cannot fill the disk.
    let entryCount = 0;
    let extractedBytes = 0;
    await tar.x({
      file: archive,
      cwd: outDir,
      strip: 1,
      preservePaths: false,
      filter: (entryPath, entry) => {
        entryCount += 1;
        if (entryCount > MAX_ENTRIES) return false;
        if (entry.type !== 'File' && entry.type !== 'Directory') return false;
        const normalized = String(entryPath).replace(/\\/g, '/');
        if (normalized.startsWith('/') || normalized.split('/').includes('..')) return false;
        extractedBytes += entry.size || 0;
        if (extractedBytes > MAX_EXTRACTED_BYTES) return false;
        return true;
      }
    });

    const files = [];
    const entries = fs.readdirSync(outDir, { recursive: true, withFileTypes: true });

    for (const entry of entries) {
      if (!entry.isFile() || entry.isSymbolicLink()) continue;
      const full = path.join(entry.parentPath || entry.path, entry.name);
      const relative = path.relative(outDir, full).split(path.sep).join('/');
      if (relative.startsWith('..') || path.isAbsolute(relative)) continue;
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
  const treeRes = await fetchWithTimeout(
    API + '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) +
      '/git/trees/' + String(branch || 'HEAD').split('/').map(encodeURIComponent).join('/') + '?recursive=1',
    { headers: { 'User-Agent': 'RepoLens', Accept: 'application/vnd.github+json' } },
    TREE_TIMEOUT_MS
  );
  if (!treeRes.ok) throw new Error('GitHub API returned ' + treeRes.status + '. Try again in a moment.');
  const tree = await treeRes.json();

  const candidates = (tree.tree || [])
    .filter((node) => node.type === 'blob' && !isSkippedPath(node.path) && node.size > 0 && node.size <= MAX_FILE_BYTES)
    .slice(0, MAX_FILES);

  const contents = await mapLimit(candidates, 8, async (node) => {
    const res = await fetchWithTimeout(
      RAW + '/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/' +
        String(branch || 'HEAD').split('/').map(encodeURIComponent).join('/') + '/' + node.path.split('/').map(encodeURIComponent).join('/'),
      { headers: { 'User-Agent': 'RepoLens' } },
      TREE_TIMEOUT_MS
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
    if (err.expose) throw err;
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

module.exports = { parseRepoUrl, fetchRepo, isValidOwner, isValidRepo };
