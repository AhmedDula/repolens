# RepoLens

Vulnerability and risk review for public GitHub repositories. Paste a repository URL and get a
weighted risk score, the known vulnerabilities in its dependencies, secrets in the working tree and
in git history, risky code patterns, and a remediation plan ordered by impact.

Built as the prototype for the AI Caravan project registration, in the application area
**Vulnerability and risk management**.

## Requirements

- Node.js 18 or newer (tested on Node 22)
- `git` on the PATH (used to clone history for the secret scan)
- Internet access: the public GitHub API, codeload.github.com, the OSV advisory database and the
  npm/PyPI registries

No account, no GitHub token and no paid API key are needed.

## Run it

```bash
npm install
npm start
```

Then open http://localhost:3000. The built frontend ships in `dist/`, so `npm start` is enough;
`npm run build` is only needed after changing the client.

Development mode (Vite dev server with hot reload, API proxied to the Express server):

```bash
npm start          # terminal 1, API on :3000
npx vite           # terminal 2, dashboard on :5173
```

## Optional: LLM-written review

Set an OpenAI-compatible key and the narrative review is written by a model instead of the
heuristic:

```bash
cp .env.example .env      # fill OPENAI_API_KEY
export OPENAI_API_KEY=sk-...
npm start
```

`OPENAI_MODEL` and `OPENAI_BASE_URL` are also read from the environment, so any OpenAI-compatible
endpoint works. If the key is missing or the call fails, the report falls back to the heuristic and
labels the review **deterministic heuristic** instead of the model name. Everything else on the
report is deterministic either way: the same repository and the same advisory data produce the same
findings.

## What it does

1. `POST /api/analyze` with `{ "repoUrl": "https://github.com/owner/repo" }`.
2. The server downloads the repository tarball from `codeload.github.com` (falling back to the
   contents API), skipping binaries, `node_modules`, `dist`, `vendor` and similar folders, up to 700
   files at 200 KB each.
3. **Dependency vulnerabilities.** Manifest and lockfile parsing (`package.json`,
   `package-lock.json` v1/v2/v3, `yarn.lock`, `requirements*.txt`, `pyproject.toml`, `Pipfile`,
   `poetry.lock`, `Pipfile.lock`) gives a resolved version per package. Each package/version pair is
   queried against [OSV](https://osv.dev) (npm and PyPI ecosystems) and matched against the affected
   ranges. Each finding carries the advisory id, aliases (CVE, GHSA), CVSS v3 base score, severity,
   the fixed version and the advisory link. Packages that could not be resolved to a version are
   listed under **Not checked** with the reason, so the report never implies coverage it does not
   have.
4. **Secrets, including history.** Known key shapes (AWS, GitHub, Stripe, Google, Slack, private key
   blocks, JWTs) plus hard-coded credential assignments and an entropy check run over the working
   tree, and over every added line of up to 800 commits of a bare clone. A history finding reports
   the commit, author, date, file and line where the secret was introduced, which is where a secret
   that was deleted later still lives. All values are masked.
5. **Risky code patterns.** Rules for SQL string concatenation, `eval`/dynamic execution, weak
   crypto (MD5, SHA-1, DES, ECB mode), unsafe deserialization (`pickle`, `yaml.load`), path
   traversal from user input, and disabled TLS verification. Each hit gives file, line, severity and
   a one-line explanation.
6. **Weighted risk score.** Critical 12, high 6, medium 2.5, low 1 point per finding, mapped to
   0-100 with `100p / (p + 35)`, then Critical >= 75, High >= 55, Elevated >= 35, Moderate >= 15.
   The panel breaks the points down by category and severity.
7. **Remediation plan** ordered by real impact, not by count: secrets to rotate first (they are live
   until rotated), then a single upgrade per vulnerable package with the fixed version, then pattern
   groups by file. Findings in test and example paths are down-weighted.
8. The review layer writes the posture summary, the top problems and the first fixes, either from
   the deterministic heuristic or from the optional model.

## API

- `POST /api/analyze` `{ repoUrl }` - run an analysis, returns the full report.
- `GET /api/analyses` - recent analyses with risk score and finding counts.
- `GET /api/analyses/:id` - one stored report.

## Layout

```
server/
  index.js                 Express app, API routes, serves dist/
  lib/github.js            public repository import (no token)
  lib/analyze.js           pipeline: import -> scans -> risk -> review
  lib/semver.js            npm and PEP 440 range parsing, OSV range matching
  lib/osv.js               OSV queries, CVSS v3 base score, advisory links
  lib/vulns.js             manifest/lockfile parsing, version resolution, matching
  lib/gitHistory.js        bare clone, commit scanning, sensitive paths
  lib/risk.js              weighted score, severity buckets, remediation ranking
  lib/review.js            heuristic review, optional LLM review
  lib/store.js             JSON file store in server/data/
  lib/analyzers/           languages, dependencies, complexity, duplication,
                           secrets, patterns
client/
  src/App.jsx              scan form and recent scans
  src/components/Report.jsx  the security report page
```

## Known limits of this prototype

- Advisory matching covers npm and PyPI only. Other ecosystems are inventoried but not checked, and
  the report says so.
- A package is checked at the version resolved from a lockfile, or from the manifest when the
  version is exact. For a range with no lockfile the newest version inside the range is used and the
  finding is marked as inferred; the report says which packages those are.
- History scanning covers up to 800 commits of the default branch and its merged branches; older
  commits are reported as not scanned.
- The secret scan is pattern and entropy matching. A clean result does not prove there are no
  secrets, and previews are masked.
- Risky pattern rules are regex heuristics, so a hit needs a human read before it is called a bug.
- Only JavaScript, TypeScript and Python get function-level complexity and pattern rules.
- Anonymous GitHub API calls are rate limited per IP. Metadata such as stars can be blank when the
  limit is hit; the analysis still runs through the tarball import.
- Analyses are stored in a JSON file, capped at the last 50. That file is not committed.
