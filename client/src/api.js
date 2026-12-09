const jsonHeaders = { 'Content-Type': 'application/json' };

export async function analyze(repoUrl) {
  const res = await fetch('/api/analyze', {
    method: 'POST',
    headers: jsonHeaders,
    body: JSON.stringify({ repoUrl })
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || 'Analysis failed');
  return data;
}

export async function getAnalysis(id) {
  const res = await fetch('/api/analyses/' + id);
  if (!res.ok) throw new Error('Analysis not found');
  return res.json();
}

export async function listAnalyses() {
  const res = await fetch('/api/analyses');
  if (!res.ok) return { analyses: [] };
  return res.json();
}
