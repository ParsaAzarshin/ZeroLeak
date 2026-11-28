# Changelog

All notable changes to **ZeroLeak** will be documented in this file.

## [0.1.0] - 2026-11-28

### Added

- Manifest V3 extension architecture (Vite, React, TypeScript, `@crxjs/vite-plugin`, `@` path aliases).
- Multi-layer `localhost`-only runtime guard (`localhost`, `127.0.0.1`, `[::1]`) and `1–65535` port allowlist in `chrome.storage.sync`.
- Options page with onboarding banner, port management, passive/active mode toggles, and per-detector toggles.
- Content script form discovery (native `<form>`, Shadow DOM forms, and implicit SPA modal forms) and on-page element highlighter.
- 12 passive security detectors (`csrf-passive`, `insecure-transport`, `sensitive-fields`, `client-validation`, `clickjacking`, `security-headers`, `dangerous-dom`, `sri-check`, `hidden-field-tampering`, `open-redirect-hints`, `cookie-flags`, `file-upload-hardening`).
- Persistent Chrome Side Panel with security score, severity grouping, form/severity filters, OWASP/CWE fix snippets, and JSON/Markdown export.
- Versioned canary payload library (`src/payloads/`, v1.0.0) and 7 non-destructive active detectors with explicit user confirmation.
- Intentionally vulnerable local demo server (`examples/vulnerable-app/server.mjs`, bound strictly to `127.0.0.1`).
- Vitest unit tests, Playwright E2E test suite, ESLint/Prettier config, GitHub Actions CI, and open-source documentation.
