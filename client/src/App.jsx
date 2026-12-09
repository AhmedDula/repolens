import { useEffect, useRef, useState } from 'react';
import { analyze, getAnalysis, listAnalyses } from './api.js';
import Report from './components/Report.jsx';

const EXAMPLES = [
  'https://github.com/bradtraversy/mern-tutorial',
  'https://github.com/expressjs/express',
  'https://github.com/pallets/flask'
];

const STEPS = [
  'Importing the repository',
  'Reading manifests and lockfiles',
  'Checking dependencies against OSV advisories',
  'Cloning history and scanning commits for secrets',
  'Scanning code for risky patterns',
  'Scoring risk and writing the review'
];

function riskClass(score) {
  if (score >= 75) return 'risk-critical';
  if (score >= 55) return 'risk-high';
  if (score >= 35) return 'risk-elevated';
  if (score >= 15) return 'risk-moderate';
  return 'risk-low';
}

export default function App() {
  const [analysis, setAnalysis] = useState(null);
  const [recent, setRecent] = useState([]);
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [step, setStep] = useState(0);
  const [error, setError] = useState('');
  const timer = useRef(null);

  useEffect(() => {
    refreshRecent();
    loadFromHash();
    window.addEventListener('hashchange', loadFromHash);
    return () => window.removeEventListener('hashchange', loadFromHash);
  }, []);

  async function refreshRecent() {
    try {
      const data = await listAnalyses();
      setRecent(data.analyses || []);
    } catch (err) {
      setRecent([]);
    }
  }

  async function loadFromHash() {
    const match = window.location.hash.match(/^#\/analysis\/(.+)$/);
    if (!match) {
      setAnalysis(null);
      return;
    }
    try {
      const data = await getAnalysis(match[1]);
      setAnalysis(data);
    } catch (err) {
      setError(err.message);
      setAnalysis(null);
    }
  }

  function startLoading() {
    setLoading(true);
    setError('');
    setStep(0);
    let current = 0;
    timer.current = setInterval(() => {
      current = Math.min(current + 1, STEPS.length - 1);
      setStep(current);
    }, 3000);
  }

  function stopLoading() {
    if (timer.current) clearInterval(timer.current);
    timer.current = null;
    setLoading(false);
  }

  async function handleAnalyze(event) {
    event.preventDefault();
    const target = url.trim();
    if (!target) return;

    startLoading();
    try {
      const data = await analyze(target);
      setAnalysis(data);
      window.location.hash = '#/analysis/' + data.id;
      refreshRecent();
    } catch (err) {
      setError(err.message);
    } finally {
      stopLoading();
    }
  }

  function goHome() {
    window.location.hash = '';
    setAnalysis(null);
    setError('');
  }

  if (analysis) {
    return <Report analysis={analysis} onHome={goHome} />;
  }

  return (
    <div className="page">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark">RL</span>
          <div>
            <div className="brand-name">RepoLens</div>
            <div className="brand-tag">Vulnerability and risk review for public GitHub repositories</div>
          </div>
        </div>
        <div className="topbar-note">Public repositories · no account needed</div>
      </header>

      <main>
        <section className="hero">
          <h1>Paste a repository. Get its risk, and what to fix first.</h1>
          <p className="hero-sub">
            RepoLens checks every declared dependency against the OSV advisory database, scans the code and
            the full git history for leaked credentials, and flags the code patterns behind real incidents:
            SQL concatenation, dynamic execution, weak crypto, unsafe deserialisation, disabled TLS checks.
            You get a weighted risk score and a remediation list ordered by impact.
          </p>

          <form className="analyze-form" onSubmit={handleAnalyze}>
            <input
              type="text"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              placeholder="https://github.com/owner/repository"
              aria-label="GitHub repository URL"
              spellCheck="false"
            />
            <button type="submit" disabled={loading || !url.trim()}>
              {loading ? 'Scanning...' : 'Scan'}
            </button>
          </form>

          <div className="examples">
            <span>Try:</span>
            {EXAMPLES.map((example) => (
              <button key={example} type="button" className="chip" onClick={() => setUrl(example)}>
                {example.replace('https://github.com/', '')}
              </button>
            ))}
          </div>

          {loading && (
            <div className="progress">
              <div className="spinner" />
              <div>
                <div className="progress-step">{STEPS[step]}</div>
                <div className="progress-hint">Cloning history and querying advisories takes a few seconds.</div>
              </div>
            </div>
          )}

          {error && <div className="error-box">{error}</div>}
        </section>

        {recent.length > 0 && (
          <section className="recent">
            <h2>Recent scans</h2>
            <div className="recent-grid">
              {recent.map((item) => (
                <a key={item.id} className="recent-card" href={'#/analysis/' + item.id}>
                  <div className="recent-name">{item.repo.fullName}</div>
                  <div className="recent-desc">{item.repo.description || 'No description'}</div>
                  <div className="recent-meta">
                    <span className={'risk-pill ' + riskClass(item.risk.score)}>{item.risk.score} risk</span>
                    <span>{item.counts.vulnerabilities} advisories</span>
                    <span>{item.counts.secrets} secrets</span>
                    <span>{item.counts.patterns} patterns</span>
                  </div>
                </a>
              ))}
            </div>
          </section>
        )}

        <section className="how">
          <h2>What it checks</h2>
          <div className="how-grid">
            <div className="how-card">
              <h3>Known vulnerabilities</h3>
              <p>Every declared npm and PyPI dependency against OSV, using the lockfile version when one is committed. Advisory id, CVSS, affected range and the fixed version.</p>
            </div>
            <div className="how-card">
              <h3>Secrets, including history</h3>
              <p>Key formats and hard-coded credentials in the working tree, and every added line of every commit, so a deleted key is still reported at the commit that leaked it.</p>
            </div>
            <div className="how-card">
              <h3>Risky code patterns</h3>
              <p>SQL built by concatenation, eval and dynamic execution, MD5/SHA-1, DES and ECB, pickle and yaml.load, path traversal, disabled certificate checks.</p>
            </div>
            <div className="how-card">
              <h3>Risk and remediation</h3>
              <p>Severity buckets and a weighted risk score, then a fix list ordered by impact: rotate the live secret first, then the upgrade that closes the most advisories.</p>
            </div>
          </div>
        </section>
      </main>

      <footer className="footer">
        RepoLens prototype · static analysis, no code executed · review by a deterministic heuristic,
        or by an LLM when an API key is configured
      </footer>
    </div>
  );
}
