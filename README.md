<p align="center"><img src="public/shield.png" width="96" alt="NEXUS shield"></p>

# NEXUS CyberShield AI

**Discover. Protect. Secure.**

A local-first, read-only repository auditor. Phase 1 includes a React and TypeScript dashboard, Express API, SQLite audit history, a read-only GitHub App integration, and on-demand Ollama explanations. The dashboard starts empty. Use the bundled repository to create your first report.

## Run on Windows

1. Install Node.js 24 LTS or newer, clone this repository, and double-click **Start-CyberShield.bat**. It creates a local .env file on first launch, installs dependencies, builds the interface and starts the server.
2. Open **http://127.0.0.1:8792** and select **New audit → Start audit**. The bundled training commit contains two expected findings. Open a finding for evidence, remediation and an optional AI explanation.

The local server binds to 127.0.0.1. If you change the port, also update APP_ORIGIN. Use the exact origin shown in the console. Keep this port separate from other NEXUS apps.

Other platforms with Node 24+:

    npm ci
    cp .env.example .env
    npm run local

## Local AI

Start Ollama on this computer and run `ollama pull qwen3:8b` once if needed. If your Ollama service is stopped, run `ollama serve`. Use Settings → Refresh health to confirm the configured model tag is installed. Set OLLAMA_MODEL in .env to use a different installed model. Opening a completed report automatically requests a local Ollama summary, including for older audits and zero findings. The report shows file coverage, skipped files and per-check results even if inference is offline. Static scanning itself uses zero AI tokens. Explain finding requests additional detail on click. English, Brazilian Portuguese and Spanish are supported.

For NVIDIA later, set AI_PROVIDER=nvidia, NVIDIA_API_KEY, NVIDIA_BASE_URL=https://integrate.api.nvidia.com/v1 and NVIDIA_MODEL. Optionally set NVIDIA_FALLBACK_MODEL. Restart the server. Choose a model enabled on your NVIDIA account and confirm it in Settings. No NVIDIA credentials or model entitlement are bundled. Hosted explanations require opt-in. The provider receives aggregate counts and scanner-authored check descriptions for summaries, or predefined title, impact and remediation for a finding. No source, paths, repository names, user prompts or GitHub tokens are sent.

## Connect an authorized GitHub repository

Register a **GitHub App**. Set the homepage to the local origin, callback to **http://127.0.0.1:8792/api/callback**, disable webhooks, and grant **Contents: read** and the required **Metadata: read** only. Install the app on selected repositories. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in .env, restart, then choose Repositories → Connect GitHub. The user access token stays in server memory. Users sign in again after a restart or token expiry. Disconnect ends the local session. Revoke the installation or authorization in GitHub to revoke its grant.

The server checks the user's installation inventory, validates the selected SHA against the branch's latest 30 commits, then reads the commit, Git tree and individual blobs through GitHub's API. The branch picker supports the first 100 branches. Truncated trees are rejected. No clone, archive extraction, package install, repository script, hook or workflow is run. Only files with regular-file Git modes are analyzed.

## Coverage and interpretation

The built-in scanner checks explicit root users in Dockerfiles, disabled HttpOnly in JS/TS, private key headers and recognized GitHub, npm and Stripe token patterns. Evidence for token matches is redacted. Supported text now includes PowerShell, batch, shell, HTML, CSS, Markdown and .gitignore. Each new report lists skipped paths and reasons. Historical reports retain their original counts.

ESLint uses three built-in rules for JavaScript and JSX: duplicate object keys, duplicate switch cases and unreachable statements. CyberShield reads source as text, disables inline rule overrides and uses only its own configuration. Files ESLint cannot parse are listed separately.

Select **Check npm advisories with OSV** on New audit to send eligible package names and exact versions to api.osv.dev. This feature reads npm v2/v3 package-lock.json and npm-shrinkwrap.json, prioritizes these files when enabled, and checks up to 500 unique package versions. The report lists advisory IDs, affected lockfiles, checked counts and incomplete coverage. No package installation is performed. A match is evidence of a pattern, subject to manual review of actual runtime configuration. This release does not calculate a synthetic overall security score. A zero count means no matches within scope. It does not verify all OWASP controls.

Audits are bounded to 80 supported files, 64 KiB per file (512 KiB for npm lockfiles) and 1 MiB aggregate source. The report identifies inventoried, analyzed and skipped files, applicable controls, finding caps and the exact commit. Up to two audits run concurrently and one per owner. Each owner can retain 50 reports. Job state is saved as work progresses. Cancellation stops pending retrieval. Server restart marks unfinished jobs interrupted. Raw Git blobs stay in memory. SQLite retains normalized findings, canonical evidence, paths and commit identifiers; protect the data directory. Use Delete audit to remove a report.

GitHub audit history is keyed to the signed-in GitHub ID. Local training reports belong to a browser session. Session cookies are HTTP-only and expire after eight hours. A hashed training-session identifier in SQLite preserves training access across local server restarts until expiry. GitHub access tokens stay in memory. Export training reports before ending a session. SQLite is suitable for this local single-process release.

## Verification

    npm ci
    npm test
    npm run build
    npx playwright install chromium
    npm run e2e

If Chromium is already installed set CHROMIUM_PATH to its executable. Browser tests create a disposable SQLite database and force inference offline. Unit tests cover the provider contracts using test responses. Live GitHub App OAuth and live NVIDIA require operator credentials. The sample files are also distributed as a Git bundle with the commit recorded in fixtures/training.sha.

## Release scope

This is the local Phase 1 release. Additional scanner integrations, support for more package ecosystems, a broader ruleset, score methodology, compliance assessment, commit comparisons, PDF/CSV/SARIF, team management, production queueing and hosted deployments are pending. The application includes JSON export, fixture-based tests, browser-isolation checks and graceful handling of unavailable inference. Do not expose this local service as a public multi-tenant deployment. Production work includes a worker queue and isolation, durable authentication, quotas and retention policies, deployment-specific tests, and verified HTTPS routing.


### Local verification record

The production frontend build passed. Eleven unit tests and three Playwright tests passed on Linux, including a replay of GitHub sign-in, authorized retrieval, pinned commit validation and cancellation. A separate live CPU-only Ollama run with qwen3:0.6b produced a validated explanation through the running application. The configured default is qwen3:8b. Neither a Windows desktop nor account-backed GitHub or NVIDIA credentials were available for live verification.
