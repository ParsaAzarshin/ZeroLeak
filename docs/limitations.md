# Limitations & Scope

ZeroLeak is a **development-time helper** designed to catch common client-side and form security weaknesses early. It is **not** a replacement for a full penetration test, static SAST scanner, server-side code review, or production DAST audit.

## Known Limitations

### 1. Local Dev Servers vs. Production Headers

Local servers such as `vite dev` or `python3 -m http.server` typically omit production security headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Strict-Transport-Security`). Expect header warnings locally unless your dev proxy or server sets them.

### 2. False Positives

- **CSRF tokens (`csrf-passive` / `csrf-active-replay`):** SPAs using `Authorization: Bearer` headers rather than cookies, or public unauthenticated forms (like search/newsletter signups), may trigger CSRF warnings even when cookies are not relied upon.
- **Hidden fields (`hidden-field-tampering`):** A hidden `price` or `role` input is flagged because clients can tamper with it, even if the server properly ignores or re-verifies it against the database.
- **DOM script sinks (`dangerous-dom`):** Inline `<script>` heuristics scan for `.innerHTML =`, `eval()`, etc., without full data-flow taint analysis; safe constant assignments inside inline scripts can trigger warnings.

### 3. False Negatives

- **Blind / time-based / second-order vulnerabilities:** Active detectors rely on observable response/DOM changes (`<zl-xss>`, `49`, database error strings, `500` status codes). Blind SQL injection or vulnerabilities in background workers will not be detected.
- **JavaScript-only SPA submissions:** Implicit SPA forms without a `<form action>` attribute and `<form method>` cannot be submitted automatically by the active HTTP replay probes because their `fetch()` target and JSON schema live inside React event handlers.
- **Authenticated multi-step flows:** Active probes submit each form individually and do not solve CAPTCHAs, MFA, or multi-page wizard state automatically.
- **Bundled external JS files:** Passive DOM sink checks inspect inline scripts and HTML attributes, not full AST parsing of compiled production JS bundles.
