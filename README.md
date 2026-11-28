# ZeroLeak

A **localhost-only** Chrome extension (Manifest V3 + React + TypeScript) that helps front-end developers catch common form and client-side security weaknesses in their own local apps **before publishing**.

---

## How It Works

ZeroLeak runs directly inside Chrome alongside your local development server (`http://localhost`, `http://127.0.0.1`, or `http://[::1]`):

1. **Idle by default (Port Allowlist):** ZeroLeak never runs on public websites and has no ports enabled on first install. You explicitly add your local dev port (such as `3000`, `5173`, or `4180`) in **Settings**.
2. **Form Discovery:** Automatically detects standard `<form>` elements, forms inside open Shadow DOM roots, and implicit SPA modal forms (such as `<div>` dialogs with inputs and submit buttons). Password values are always redacted (`[REDACTED]`).
3. **Passive Security Scan (Safe & Read-Only):** Runs 12 checks across DOM attributes, inline script sinks, JS-readable cookies, and local response headers (`HEAD` request only) without submitting any forms, producing a `0–100` score and OWASP/CWE fix examples.
4. **Optional Active Canary Testing (OFF by Default):** If you opt in via **Settings** and confirm the warning prompt in the **Side Panel**, ZeroLeak dispatches non-destructive detection canaries (`<zl-xss data-zl="...">`, `{{7*7}}`, single quotes, CRLF/path probes) strictly to `localhost` targets to surface reflected/stored XSS, SQLi/NoSQLi error leaks, template evaluation, validation bypasses, and missing CSRF checks.
5. **Visual Highlighting & Export:** Click **Highlight on page** to scroll to and outline any affected form/input in the browser, or export the report as **JSON** (`zeroleak-report.json`) or **Markdown** (`zeroleak-report.md`).

---

## Quick Start: Install & Load `dist/` in Chrome

### Prerequisites

- Node.js >= 20
- Google Chrome

### 1. Build the extension

```bash
git clone https://github.com/ParsaAzarshin/ZeroLeak.git
cd ZeroLeak
npm install
npm run build
```

`npm run build` compiles TypeScript and bundles the Manifest V3 extension into the **`dist/`** folder at the root of the project.

### 2. Load the `dist/` folder into Chrome

1. Open Chrome and go to `chrome://extensions`.
2. Turn on **Developer mode** using the toggle in the top-right corner.
3. Click **Load unpacked** in the top-left toolbar.
4. Browse to your project directory and select the **`dist/`** folder (select `ZeroLeak/dist`, **not** the root `ZeroLeak` folder or `src/`).
5. Click the **Extensions** (puzzle piece) icon in Chrome's toolbar, pin **ZeroLeak**, then click **ZeroLeak** → **Settings** and add your local dev port (e.g., `5173`, `3000`, or `4180`).

> **Tip:** When developing the extension itself, run `npm run dev` to keep `dist/` updated automatically, then click the **Reload** icon on ZeroLeak's card in `chrome://extensions`. To create a Chrome Web Store archive from `dist/`, run `npm run package:zip` (outputs `zeroleak-extension.zip`).

---

## Why ZeroLeak?

Front-end developers often discover missing anti-CSRF tokens, insecure `form.action` targets, missing CSP/clickjacking headers, parameter-tampering hidden fields, or unescaped reflections only after staging or production security reviews. ZeroLeak brings fast passive checks and optional non-destructive canary checks directly into your browser while developing on `localhost`.

## Hard Safety Model (Localhost Only)

ZeroLeak is built so it **cannot** be used against public websites:

1. **Manifest boundary:** `host_permissions` and `content_scripts.matches` only permit `http://localhost/*`, `http://127.0.0.1/*`, and `http://[::1]/*` (never `<all_urls>`).
2. **Double runtime guard:** Both the extension UI/background context (`tabClient.ts`, `background/index.ts`) and `src/content/index.ts` parse the active URL and abort immediately if the hostname is not `localhost`, `127.0.0.1`, or `::1`.
3. **Port allowlist:** No ports are enabled by default. The extension stays idle until you add your dev port (e.g. `3000`, `5173`, `8080`) in Settings (`chrome.storage.sync`).
4. **External action blocking:** Resolved `form.action` URLs pointing to non-localhost hosts are flagged and blocked from active testing.
5. **Non-destructive active testing:** Active mode is OFF by default, requires explicit user confirmation before each scan, and uses inert detection-only canaries (`<zl-xss data-zl="...">`, `{{7*7}}`, etc.).
6. **Zero telemetry:** No analytics, no remote scripts, no external network calls.

---

## Usage

1. Open your local app (for example `http://localhost:5173`) or run the included intentionally vulnerable demo app:
   ```bash
   npm run demo:app
   # Runs strictly on http://127.0.0.1:4180
   ```
2. Click the **ZeroLeak** icon and open **Side Panel** (or click **Scan page** directly in the popup).
3. Run a **Passive Scan** (zero form submissions) or enable **Active canary testing** in Settings and click **Run active scan** after reviewing the confirmation warning.
4. Inspect findings grouped by severity, click **Highlight on page** to locate affected elements, review OWASP/CWE fix examples, and export reports as **JSON** or **Markdown**.

### Screenshots

- _Placeholder:_ `docs/images/sidepanel-report.png` — Side Panel severity groups, score, and code fix examples
- _Placeholder:_ `docs/images/options-onboarding.png` — Options page port allowlist and detector toggles

---

## Scripts

| Command                 | Purpose                                                      |
| :---------------------- | :----------------------------------------------------------- |
| `npm run dev`           | Start Vite + CRXJS dev build                                 |
| `npm run build`         | Typecheck and build production extension into `dist/`        |
| `npm run typecheck`     | Run strict TypeScript check (`tsc --noEmit`)                 |
| `npm run lint`          | Run ESLint                                                   |
| `npm run format:check`  | Check Prettier formatting                                    |
| `npm test`              | Run Vitest unit tests                                        |
| `npm run test:coverage` | Run Vitest with coverage thresholds                          |
| `npm run test:e2e`      | Run Playwright E2E tests against built `dist/`               |
| `npm run demo:app`      | Start the `127.0.0.1:4180` intentionally vulnerable demo app |
| `npm run package:zip`   | Package `dist/` into `zeroleak-extension.zip`                |

---

## Documentation

- [Architecture & Path Aliases](docs/architecture.md)
- [Detectors Reference (1–19)](docs/detectors.md)
- [Canary Payload Library](docs/payloads.md)
- [Limitations & Scope](docs/limitations.md)
- [Chrome Web Store Packaging Notes](docs/chrome-web-store.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
