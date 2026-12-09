// Dependency inventory from manifest files.
// This is an inventory, not an advisory-database audit: the prototype does not
// query CVE feeds, so "unpinned" is the only risk signal reported here.

// exact = "4.18.2", ranged = "^4.18.2" or "~4.18.2", loose = "*", "latest", ">=1", empty
function versionKind(version) {
  const v = String(version || '').trim();
  if (!v) return 'loose';
  if (/^(\*|latest|x)$/i.test(v)) return 'loose';
  if (v.includes('>=') || v.includes('<=') || v.includes('||') || v.includes(' - ')) return 'loose';
  if (/^[~^]/.test(v)) return 'ranged';
  if (/^\d+\.\d+/.test(v)) return 'exact';
  return 'loose';
}

function isPinned(version) {
  return versionKind(version) === 'exact';
}

function readPackageJson(files) {
  const results = [];
  for (const file of files) {
    if (!/(^|\/)package\.json$/.test(file.path)) continue;
    let json;
    try {
      json = JSON.parse(file.text);
    } catch (err) {
      continue;
    }
    const deps = Object.entries(json.dependencies || {});
    const devDeps = Object.entries(json.devDependencies || {});
    results.push({
      path: file.path,
      kind: 'npm',
      name: json.name || file.path,
      dependencies: deps.map(([name, version]) => ({ name, version, pinned: isPinned(version), kind: versionKind(version), dev: false })),
      devDependencies: devDeps.map(([name, version]) => ({ name, version, pinned: isPinned(version), kind: versionKind(version), dev: true })),
      scripts: Object.keys(json.scripts || {})
    });
  }
  return results;
}

function readRequirements(files) {
  const results = [];
  for (const file of files) {
    if (!/(^|\/)requirements[^\/]*\.txt$/.test(file.path)) continue;
    const lines = file.text.split('\n')
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith('#'));
    const deps = lines.map((line) => {
      const match = line.match(/^([A-Za-z0-9_.\-\[\]]+)\s*(.*)$/);
      const name = match ? match[1] : line;
      const rest = match ? match[2] : '';
      return { name, version: rest || '', pinned: rest.includes('=='), kind: rest.includes('==') ? 'exact' : 'loose', dev: false };
    });
    results.push({ path: file.path, kind: 'pip', name: file.path, dependencies: deps, devDependencies: [], scripts: [] });
  }
  return results;
}

function readGoMod(files) {
  const results = [];
  for (const file of files) {
    if (!/(^|\/)go\.mod$/.test(file.path)) continue;
    const deps = [];
    const lines = file.text.split('\n');
    let inBlock = false;
    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed.startsWith('require (')) { inBlock = true; continue; }
      if (inBlock && trimmed === ')') { inBlock = false; continue; }
      if (inBlock || trimmed.startsWith('require ')) {
        const cleaned = trimmed.replace(/^require\s+/, '');
        const parts = cleaned.split(/\s+/);
        if (parts.length >= 2 && parts[0] !== '') {
          deps.push({ name: parts[0], version: parts[1], pinned: true, kind: 'exact', dev: false });
        }
      }
    }
    results.push({ path: file.path, kind: 'go', name: file.path, dependencies: deps, devDependencies: [], scripts: [] });
  }
  return results;
}

function analyzeDependencies(files) {
  const manifests = [...readPackageJson(files), ...readRequirements(files), ...readGoMod(files)];

  let direct = 0;
  let dev = 0;
  let unpinned = 0;
  let loose = 0;
  let ranged = 0;
  const names = new Set();

  for (const manifest of manifests) {
    for (const dep of manifest.dependencies) {
      direct += 1;
      names.add(dep.name);
      if (!dep.pinned) unpinned += 1;
      if (dep.kind === 'loose') loose += 1;
      if (dep.kind === 'ranged') ranged += 1;
    }
    for (const dep of manifest.devDependencies) {
      dev += 1;
      names.add(dep.name);
      if (!dep.pinned) unpinned += 1;
      if (dep.kind === 'loose') loose += 1;
      if (dep.kind === 'ranged') ranged += 1;
    }
  }

  const total = direct + dev;
  return {
    manifests: manifests.map((m) => ({
      path: m.path,
      kind: m.kind,
      name: m.name,
      direct: m.dependencies.length,
      dev: m.devDependencies.length,
      scripts: m.scripts,
      dependencies: m.dependencies.slice(0, 60),
      devDependencies: m.devDependencies.slice(0, 60)
    })),
    total,
    direct,
    dev,
    unique: names.size,
    unpinned,
    loose,
    ranged,
    unpinnedPercent: total ? Math.round((unpinned / total) * 1000) / 10 : 0,
    loosePercent: total ? Math.round((loose / total) * 1000) / 10 : 0,
    names: Array.from(names).sort().slice(0, 200)
  };
}

module.exports = { analyzeDependencies, isPinned, versionKind };
