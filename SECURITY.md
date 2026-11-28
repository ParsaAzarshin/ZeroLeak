# Security Policy

## Scope & Threat Model

ZeroLeak is a developer-facing local security assistant. To prevent misuse:

- **Hard localhost-only isolation:** Manifest patterns (`http://localhost/*`, `http://127.0.0.1/*`, `http://[::1]/*`), background/UI URL validation, content-script runtime checks, and `createGuardedLocalhostFetch` all enforce loopback-only execution.
- **Explicit port allowlist:** No ports are enabled by default.
- **Non-destructive active probes:** Active detectors use inert canary strings (`<zl-xss>`, `{{7*7}}`, single quotes) rather than functional exploit code or destructive queries, and refuse any form whose `action` resolves to a non-localhost host.
- **Password redaction:** Discovered `type="password"` field values are redacted (`[REDACTED]`) before crossing extension messaging boundaries.
- **Strict extension CSP:** `script-src 'self'; object-src 'self'`, zero `eval`, zero remote code.

## Reporting a Vulnerability

If you discover a security bypass (especially any way for the extension to execute or send requests to a non-localhost origin), **please do not open a public issue with exploit details**.

Instead, report it privately via GitHub Security Advisories (or contact the repository maintainers directly) with:

- Extension version
- Reproduction steps
- Affected file/component

We will acknowledge reports within 72 hours and coordinate a fix before public disclosure.
