import { useState } from 'react';

function number(value) {
  if (value === null || value === undefined) return '—';
  return new Intl.NumberFormat('en-US').format(value);
}

function severityPill(severity) {
  return <span className={'sev sev-' + severity}>{severity}</span>;
}

function riskColor(score) {
  if (score >= 75) return '#ff5c6c';
  if (score >= 55) return '#ff9a4d';
  if (score >= 35) return '#f2b545';
  if (score >= 15) return '#4f8cff';
  return '#2fd39b';
}

function RiskGauge({ score, level }) {
  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference;

  return (
    <div className="gauge">
      <svg width="170" height="170" viewBox="0 0 170 170">
        <circle cx="85" cy="85" r={radius} className="gauge-track" strokeWidth="13" fill="none" />
        <circle
          cx="85" cy="85" r={radius}
          stroke={riskColor(score)} strokeWidth="13" fill="none" strokeLinecap="round"
          strokeDasharray={circumference} strokeDashoffset={offset}
          transform="rotate(-90 85 85)"
        />
      </svg>
      <div className="gauge-label">
        <span className="gauge-score">{score}</span>
        <span className="gauge-grade">{level} risk</span>
      </div>
    </div>
  );
}

function Bucket({ severity, count, label }) {
  return (
    <div className={'bucket bucket-' + severity}>
      <div className="bucket-count">{number(count)}</div>
      <div className="bucket-label">{label}</div>
    </div>
  );
}

function Section({ title, badge, children, className }) {
  return (
    <section className={'card ' + (className || '')}>
      <div className="card-head">
        <h2>{title}</h2>
        {badge && <span className="badge">{badge}</span>}
      </div>
      {children}
    </section>
  );
}

export default function Report({ analysis, onHome }) {
  const {
    repo, import: importInfo, risk, vulnerabilities, secrets, patterns, remediation,
    dependencies, languages, complexity, duplication, review, createdAt, durationMs
  } = analysis;

  const [secretTab, setSecretTab] = useState('history');

  const analyzedAt = new Date(createdAt).toLocaleString('en-GB', {
    day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit'
  });

  const secretTotal = secrets.code.total + secrets.history.total;
  const maxPoints = Math.max(1, risk.categories.vulnerabilities.points, risk.categories.secrets.points, risk.categories.patterns.points);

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
        <button type="button" className="ghost-button" onClick={onHome}>New scan</button>
      </header>

      <main>
        <section className="repo-head">
          <div>
            <h1 className="repo-title">
              <a href={repo.htmlUrl} target="_blank" rel="noreferrer">{repo.fullName}</a>
            </h1>
            <p className="repo-desc">{repo.description || 'No repository description.'}</p>
            <div className="repo-meta">
              {repo.stars !== null && <span>★ {number(repo.stars)}</span>}
              {repo.forks !== null && <span>⑂ {number(repo.forks)}</span>}
              {repo.primaryLanguage && <span>{repo.primaryLanguage}</span>}
              {repo.defaultBranch && <span>branch {repo.defaultBranch}</span>}
              {repo.license && <span>{repo.license} license</span>}
              {importInfo.metadataAvailable === false && (
                <span className="muted">GitHub metadata unavailable (API rate limit); analysed from the repository archive</span>
              )}
            </div>
          </div>
          <div className="run-meta">
            <div>Scanned {analyzedAt}</div>
            <div>{number(importInfo.filesAnalysed)} files · {(durationMs / 1000).toFixed(1)}s</div>
          </div>
        </section>

        <section className="risk-panel">
          <RiskGauge score={risk.score} level={risk.level} />
          <div className="risk-buckets">
            <Bucket severity="critical" count={risk.buckets.critical} label="critical" />
            <Bucket severity="high" count={risk.buckets.high} label="high" />
            <Bucket severity="medium" count={risk.buckets.medium} label="medium" />
            <Bucket severity="low" count={risk.buckets.low} label="low" />
          </div>
          <div className="risk-detail">
            <h2>Weighted risk</h2>
            <p>
              {number(risk.points)} weighted points across {number(vulnerabilities.total)} advisories,{' '}
              {number(secretTotal)} secret findings and {number(patterns.total)} risky patterns.
            </p>
            <div className="coverage">
              <span>{number(vulnerabilities.checked)} dependencies checked</span>
              <span>{number(secrets.history.commitsScanned)} commits scanned</span>
              <span>{number(importInfo.filesAnalysed)} files analysed</span>
            </div>
            <div className="cat-bars">
              {[
                ['Vulnerabilities', risk.categories.vulnerabilities],
                ['Secrets', risk.categories.secrets],
                ['Risky patterns', risk.categories.patterns]
              ].map(([label, category]) => (
                <div className="cat-row" key={label}>
                  <span className="cat-name">{label}</span>
                  <div className="cat-bar">
                    <div className="cat-fill" style={{ width: Math.max(2, (category.points / maxPoints) * 100) + '%' }} />
                  </div>
                  <span className="cat-value">{number(category.findings)}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        <Section title="Written review" badge={review.source === 'llm' ? 'LLM: ' + review.model : 'deterministic heuristic'}>
          <p className="architecture">{review.posture}</p>
          <p className="architecture secondary-copy">{review.architecture}</p>
          {review.note && <p className="note">{review.note}</p>}
        </Section>

        <Section title="Remediation plan" badge="ordered by impact">
          <ol className="remediation">
            {remediation.map((item) => (
              <li key={item.rank} className="rem-item">
                <div className="rem-head">
                  <span className="rem-rank">{item.rank}</span>
                  {severityPill(item.severity)}
                  <span className="rem-title">{item.title}</span>
                </div>
                <p className="rem-why">{item.why}</p>
                <p className="rem-action"><strong>Do this:</strong> {item.action}</p>
                {item.refs && item.refs.length > 0 && (
                  <div className="fix-files">
                    {item.refs.map((ref) => <code key={ref}>{ref}</code>)}
                  </div>
                )}
              </li>
            ))}
          </ol>
        </Section>

        <Section
          title="Known vulnerabilities"
          badge={vulnerabilities.total + ' advisories · ' + vulnerabilities.affectedPackages + ' packages'}
        >
          {vulnerabilities.total === 0 ? (
            <p className="empty">
              No published advisory matched the {number(vulnerabilities.checked)} dependencies checked.
            </p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>Severity</th><th>Package</th><th>Version</th><th>Advisory</th>
                  <th className="num">CVSS</th><th>Affected</th><th>Fixed in</th>
                </tr>
              </thead>
              <tbody>
                {vulnerabilities.findings.map((finding) => (
                  <tr key={finding.id + finding.package}>
                    <td>{severityPill(finding.severity)}</td>
                    <td className="pkg">{finding.package}</td>
                    <td className="mono">{finding.version}</td>
                    <td>
                      <a href={finding.advisoryUrl} target="_blank" rel="noreferrer" className="advisory">
                        {finding.cves[0] || finding.id}
                      </a>
                      <div className="advisory-summary">{finding.summary}</div>
                    </td>
                    <td className="num">{finding.cvss !== null ? finding.cvss.toFixed(1) : '—'}</td>
                    <td className="mono small">{finding.affectedRange}</td>
                    <td className="mono">{finding.fixedVersion || 'none published'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {vulnerabilities.unchecked.length > 0 && (
            <div className="unchecked">
              <div className="unchecked-head">Not checked ({vulnerabilities.unchecked.length})</div>
              {vulnerabilities.unchecked.slice(0, 12).map((item, index) => (
                <div className="unchecked-row" key={index}>
                  <code>{item.name}</code>
                  <span>{item.reason}</span>
                </div>
              ))}
            </div>
          )}
          <p className="note">
            Matched against OSV (GitHub, PyPA and NVD advisories). Versions come from the lockfile when one is
            committed, otherwise from the newest published release inside the declared range.
          </p>
        </Section>

        <Section title="Secrets" badge={secretTotal + ' findings'}>
          <div className="tabs">
            <button
              type="button"
              className={'tab' + (secretTab === 'history' ? ' tab-active' : '')}
              onClick={() => setSecretTab('history')}
            >
              Git history ({secrets.history.total})
            </button>
            <button
              type="button"
              className={'tab' + (secretTab === 'code' ? ' tab-active' : '')}
              onClick={() => setSecretTab('code')}
            >
              Working tree ({secrets.code.total})
            </button>
          </div>

          {secretTab === 'history' && (
            <div>
              {!secrets.history.available && (
                <p className="empty">History could not be scanned: {secrets.history.error}</p>
              )}
              {secrets.history.available && secrets.history.total === 0 && (
                <p className="empty">
                  No credential pattern found in {number(secrets.history.commitsScanned)} commits.
                </p>
              )}
              {secrets.history.total > 0 && (
                <table className="table">
                  <thead>
                    <tr><th>Severity</th><th>Finding</th><th>File</th><th>Commit</th><th>Date</th><th>Preview</th></tr>
                  </thead>
                  <tbody>
                    {secrets.history.findings.map((finding, index) => (
                      <tr key={index}>
                        <td>{severityPill(finding.severity)}</td>
                        <td>{finding.label}</td>
                        <td className="mono">{finding.path}{finding.line ? ':' + finding.line : ''}</td>
                        <td className="mono">{finding.commit}</td>
                        <td className="mono small">{finding.date ? finding.date.slice(0, 10) : '—'}</td>
                        <td className="mono">{finding.preview}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}

              {secrets.history.pathFindings.length > 0 && (
                <div className="unchecked">
                  <div className="unchecked-head">Sensitive file paths in history</div>
                  {secrets.history.pathFindings.map((item, index) => (
                    <div className="unchecked-row" key={index}>
                      <code>{item.path}</code>
                      <span>{item.label} · commit {item.commit}</span>
                    </div>
                  ))}
                </div>
              )}
              <p className="note">
                Every added line of {number(secrets.history.commitsScanned)} commits is scanned, so a secret that
                was deleted later is still reported at the commit that introduced it.
                {secrets.history.truncated ? ' History was truncated for size; older commits were not scanned.' : ''}
              </p>
            </div>
          )}

          {secretTab === 'code' && (
            <div>
              {secrets.code.total === 0 ? (
                <p className="empty">No credential pattern in the working tree.</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr><th>Severity</th><th>Finding</th><th>File</th><th>Line</th><th>Preview</th></tr>
                  </thead>
                  <tbody>
                    {secrets.code.findings.map((finding) => (
                      <tr key={finding.path + finding.line + finding.rule}>
                        <td>{severityPill(finding.severity)}</td>
                        <td>{finding.label}</td>
                        <td className="mono">{finding.path}</td>
                        <td className="num">{finding.line}</td>
                        <td className="mono">{finding.preview}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              <p className="note">Values are masked. The scan is pattern and entropy matching, so a clean result is not proof.</p>
            </div>
          )}
        </Section>

        <Section title="Risky code patterns" badge={patterns.total + ' findings'}>
          {patterns.total === 0 ? (
            <p className="empty">None of the pattern rules matched the analysed source files.</p>
          ) : (
            <table className="table">
              <thead>
                <tr><th>Severity</th><th>Rule</th><th>Location</th><th>Code</th></tr>
              </thead>
              <tbody>
                {patterns.findings.slice(0, 12).map((finding) => (
                  <tr key={finding.rule + finding.path + finding.line}>
                    <td>{severityPill(finding.severity)}</td>
                    <td>
                      <div>{finding.title}</div>
                      <div className="advisory-summary">{finding.explanation}</div>
                    </td>
                    <td className="mono">
                      {finding.path}:{finding.line}
                      {finding.inBuild && <span className="tag-note">build script</span>}
                      {!finding.inBuild && finding.inTest && <span className="tag-note">test/example</span>}
                    </td>
                    <td className="mono snippet">{finding.snippet}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {patterns.total > 12 && (
            <p className="note">
              Showing the 12 highest-impact locations of {number(patterns.total)}. The rest are in the
              downloaded JSON report.
            </p>
          )}
        </Section>

        <div className="two-col">
          <Section title="Dependencies" badge={dependencies.total + ' declared'}>
            {dependencies.manifests.map((manifest) => (
              <div className="manifest" key={manifest.path}>
                <div className="manifest-head">
                  <code>{manifest.path}</code>
                  <span>{manifest.direct} direct · {manifest.dev} dev</span>
                </div>
                <div className="dep-chips">
                  {manifest.dependencies.slice(0, 10).map((dep) => (
                    <span className={'dep-chip' + (dep.kind === 'loose' ? ' dep-loose' : '')} key={dep.name}>
                      {dep.name} <em>{dep.version}</em>
                    </span>
                  ))}
                </div>
              </div>
            ))}
            <p className="note">
              Lockfiles: {importInfo.lockfiles && importInfo.lockfiles.length > 0 ? importInfo.lockfiles.join(', ') : 'none committed'}.
            </p>
          </Section>

          <Section title="Code shape" badge={languages.languages.length + ' languages'}>
            <div className="lang-list">
              {languages.languages.slice(0, 5).map((lang) => (
                <div className="lang-row" key={lang.language}>
                  <span className="lang-name">{lang.language}</span>
                  <div className="lang-bar">
                    <div className="lang-fill" style={{ width: Math.max(lang.percent, 2) + '%' }} />
                  </div>
                  <span className="lang-meta">{lang.files} files</span>
                  <span className="lang-percent">{lang.percent}%</span>
                </div>
              ))}
            </div>
            <div className="mini-stats">
              <div><strong>{number(languages.totalLines)}</strong> lines</div>
              <div><strong>{number(complexity.totalFunctions)}</strong> functions</div>
              <div><strong>{complexity.average}</strong> avg complexity</div>
              <div><strong>{duplication.percent}%</strong> duplicated</div>
            </div>
          </Section>
        </div>
      </main>

      <footer className="footer">
        RepoLens prototype · static analysis, no code executed ·{' '}
        {review.source === 'llm' ? 'review by ' + review.model : 'review by a deterministic heuristic'}
      </footer>
    </div>
  );
}
