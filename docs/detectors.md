# ZeroLeak Passive Detectors

Each detector implements the common interface:

```ts
interface Detector {
  id: string;
  name: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  mode: 'passive' | 'active';
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[];
}
```

Passive detectors analyze DOM metadata, page scripts/links, cookies readable via `document.cookie`, and response headers from a non-destructive `HEAD` check on the current `localhost` URL. They **never** submit forms or inject payloads.

---

## 1. `csrf-passive` — CSRF Protection Hints

- **Default Severity:** High (`CWE-352`, `OWASP A01:2021`)
- **What it detects:**
  - `POST`/`PUT`/`PATCH`/`DELETE` forms without a visible anti-CSRF hidden input (`csrf`, `_token`, `authenticity_token`, `__RequestVerificationToken`, etc.) or `<meta name="csrf-token">`.
  - `GET` forms whose action or field names look state-changing (`delete`, `create`, `update`, `transfer`, `password`, etc.).
  - Informational note on implicit SPA forms (`div` + `fetch`) to confirm `SameSite` or custom headers.
- **Limits & False Positives:** Apps using `Authorization: Bearer` headers instead of cookies or `SameSite=Strict` cookies without visible hidden tokens will still see a warning.
- **Fix:** Include a server-verified anti-CSRF token or custom header and enforce `SameSite=Lax`/`Strict` on session cookies.

## 2. `insecure-transport` — Insecure Transport & Mixed Content

- **Default Severity:** High / Critical (`CWE-319`, `OWASP A02:2021`)
- **What it detects:**
  - Form `action` pointing over HTTP (or HTTPS) to a non-localhost host.
  - Mixed content (`https://` page submitting to `http://` action).
  - Password fields on `http://localhost` (logged as `info` reminder to enforce HTTPS in production).
- **Limits & False Positives:** JS-driven `fetch()` destinations cannot always be inferred statically from `<form action>`.
- **Fix:** Use HTTPS everywhere in production with HSTS and relative or HTTPS form actions.

## 3. `sensitive-fields` — Password & Sensitive Field Hygiene

- **Default Severity:** Medium / High (`CWE-598`, `CWE-522`, `OWASP A02:2021`, `A07:2021`)
- **What it detects:**
  - Password fields inside `GET` forms.
  - Sensitive parameter names (`password`, `token`, `api_key`, `ssn`, `cvv`) in URL query strings.
  - `type="text"` on fields named `password`, `pin`, `cvv`, `ssn`, etc.
  - Missing `autocomplete` on password fields.
- **Limits & False Positives:** Heuristic relies on `name`/`id` strings.
- **Fix:** Submit sensitive data via `POST`, use `type="password"`, and add `autocomplete="current-password"` or `"new-password"`.

## 4. `client-validation` — Client-Side Validation Attributes

- **Default Severity:** Info (`CWE-20`, `OWASP A03:2021`)
- **What it detects:** Missing `maxlength`, `required`, or semantic `type="email"`/`type="url"` hints on textual inputs.
- **Limits & False Positives:** Validation handled solely in React state/Zod/Yup won't appear as HTML attributes. Client validation never replaces server-side validation.
- **Fix:** Add HTML constraints (`maxlength`, `required`, `pattern`) alongside strict server-side validation.

## 5. `clickjacking` — Clickjacking Protection

- **Default Severity:** Medium (`CWE-1021`, `OWASP A05:2021`)
- **What it detects:** Missing `X-Frame-Options` (`DENY`/`SAMEORIGIN`) and missing/wildcard CSP `frame-ancestors` in page response headers.
- **Limits & False Positives:** Dev servers (e.g. Vite) often omit security headers locally; verify production reverse-proxy/server headers.
- **Fix:** Set `Content-Security-Policy: frame-ancestors 'self'` (or `'none'`) and `X-Frame-Options: SAMEORIGIN`.

## 6. `security-headers` — CSP & Security Headers

- **Default Severity:** Medium / Low (`CWE-693`, `CWE-200`, `OWASP A05:2021`)
- **What it detects:** Missing or weak (`'unsafe-inline'`, `'unsafe-eval'`) `Content-Security-Policy`, missing `X-Content-Type-Options: nosniff`, and missing `Referrer-Policy`.
- **Limits & False Positives:** Local dev servers using Vite HMR often omit strict CSP until production build/proxy configuration.
- **Fix:** Configure strict CSP (nonces/hashes), `X-Content-Type-Options: nosniff`, and `Referrer-Policy: strict-origin-when-cross-origin`.

## 7. `dangerous-dom` — Dangerous DOM Patterns

- **Default Severity:** High / Medium / Low (`CWE-79`, `CWE-1022`, `OWASP A03:2021`)
- **What it detects:** `javascript:` URLs in `action`/`href`/`formaction`, inline `on*` event attributes, inline `<script>` sinks (`innerHTML`, `dangerouslySetInnerHTML`, `document.write`, `eval`), and `target="_blank"` links missing `rel="noopener"`/`noreferrer`.
- **Limits & False Positives:** Bundled external `.js` files are not downloaded/parsed statically; inline script sink checks are heuristic.
- **Fix:** Use `textContent`, bundled event listeners, DOMPurify when HTML sanitization is required, and `rel="noopener noreferrer"`.

## 8. `sri-check` — Subresource Integrity (SRI)

- **Default Severity:** Low (`CWE-353`, `OWASP A08:2021`)
- **What it detects:** Cross-origin `<script src>` and `<link rel="stylesheet" href>` elements missing an `integrity` attribute.
- **Limits & False Positives:** Dynamically updated third-party widgets (e.g., analytics) may intentionally omit SRI and should be isolated or self-hosted instead.
- **Fix:** Add `integrity="sha384-..."` and `crossorigin="anonymous"` or bundle dependencies locally.

## 9. `hidden-field-tampering` — Sensitive Hidden Fields

- **Default Severity:** Medium (`CWE-472`, `OWASP A04:2021`)
- **What it detects:** `<input type="hidden">` with trust-sensitive names (`price`, `amount`, `discount`, `role`, `isAdmin`, `userId`, `plan`, etc.).
- **Limits & False Positives:** Presence in HTML does not prove the server trusts it blindly, but signals a high-priority check.
- **Fix:** Derive prices, user IDs, and roles strictly on the server from authenticated session/database state.

## 10. `open-redirect-hints` — Open Redirect Parameter Hints

- **Default Severity:** Medium / High (`CWE-601`, `OWASP A01:2021`)
- **What it detects:** Form fields or URL query parameters named `redirect`, `next`, `returnUrl`, `url`, `goto`, `callback`, etc.
- **Limits & False Positives:** Server-side allowlist validation cannot be confirmed passively.
- **Fix:** Allow only relative paths starting with a single `/` (not `//`) or an explicit origin allowlist.

## 11. `cookie-flags` — JS-Readable Cookie Exposure

- **Default Severity:** High (auth cookies) / Info (`CWE-1004`, `OWASP A05:2021`)
- **What it detects:** Cookies visible in `document.cookie` (which therefore lack `HttpOnly`), flagging session/auth/token/JWT cookie names at High severity.
- **Limits & False Positives:** `document.cookie` hides `HttpOnly` cookies (good!) and does not expose `Secure`/`SameSite` flags directly.
- **Fix:** Set `HttpOnly; Secure; SameSite=Lax` (or `Strict`) on session and authentication cookies.

## 12. `file-upload-hardening` — File Upload Hardening

- **Default Severity:** Low (`CWE-434`, `OWASP A04:2021`)
- **What it detects:** `<input type="file">` missing `accept`, and standard `POST` forms with file inputs missing `enctype="multipart/form-data"`.
- **Limits & False Positives:** Client `accept` filters are UX hints only; real security requires server-side MIME/magic-byte verification, size limits, and safe storage.
- **Fix:** Add `accept`, check `file.size` before upload, and enforce strict file validation on the backend.

---

# Active Detectors (Localhost Allowlisted Ports Only)

Active detectors run **only** on user confirmation, on allowlisted `localhost` ports, and never submit to external hosts.

## 13. `xss-reflected-dom` — Reflected / DOM XSS Canaries

- **Default Severity:** Critical (`CWE-79`, `OWASP A03:2021`)
- **What it detects:** Unescaped HTML element (`<zl-xss>`) or attribute breakout reflection in form responses.
- **Limits & False Positives:** Client-only JS frameworks that render strictly after hydration without returning HTML from the endpoint require inspecting live DOM updates.
- **Fix:** Output-encode untrusted values in HTML/attributes and avoid raw HTML string interpolation.

## 14. `xss-stored-indicator` — Stored XSS Indicator

- **Default Severity:** Critical (`CWE-79`, `OWASP A03:2021`)
- **What it detects:** Inert HTML canaries submitted via `POST` that persist unescaped when re-fetching the page via `GET`.
- **Limits & False Positives:** Only detects persistence visible on the same page URL; records created in local DB may need manual cleanup.
- **Fix:** Escape or sanitize stored user content before rendering.

## 15. `sqli-nosqli-indicator` — SQL / NoSQL Injection Indicators

- **Default Severity:** Critical (`CWE-89`, `CWE-943`, `OWASP A03:2021`)
- **What it detects:** Database syntax/ODM error leaks triggered by benign `'` or `{"$ne":null}` probes.
- **Limits & False Positives:** Blind injections that suppress errors without response changes are not detected.
- **Fix:** Use parameterized SQL queries and strict schema validation for JSON inputs.

## 16. `template-injection` — HTML / Template Injection

- **Default Severity:** High (`CWE-1336`, `OWASP A03:2021`)
- **What it detects:** Evaluation of `{{7*7}}` or `${7*7}` into `49`.
- **Limits & False Positives:** Pages naturally containing `"49"` in baseline are skipped to avoid false positives.
- **Fix:** Pass user strings as template context data rather than compiling them as templates.

## 17. `header-path-probes` — CRLF & Path Traversal Probes

- **Default Severity:** High (`CWE-113`, `CWE-22`, `OWASP A01:2021`, `A03:2021`)
- **What it detects:** Echoed `X-ZL-CRLF` headers or leaked filesystem errors (`ENOENT`) from non-existent traversal paths.
- **Limits & False Positives:** Does not attempt to read real system files.
- **Fix:** Strip CR/LF characters before writing headers and constrain file lookups to an allowlist or safe `path.basename`.

## 18. `csrf-active-replay` — CSRF Active Replay Check

- **Default Severity:** High (`CWE-352`, `OWASP A01:2021`)
- **What it detects:** `POST` forms that still return `2xx` when replayed with hidden CSRF fields stripped.
- **Limits & False Positives:** Public unauthenticated `POST` endpoints (e.g., login or newsletter signup) may intentionally accept requests without a prior CSRF token.
- **Fix:** Verify anti-CSRF tokens and `Origin`/`Sec-Fetch-Site` on state-changing authenticated endpoints.

## 19. `validation-bypass` — Input Validation Bypass

- **Default Severity:** Medium / High (`CWE-20`, `OWASP A05:2021`)
- **What it detects:** HTTP `500` responses or leaked stack traces when submitting oversized strings, null bytes, or RTL unicode characters.
- **Limits & False Positives:** Does not test business-logic invariants.
- **Fix:** Enforce strict length/type/character validation (returning `400`) and disable stack traces in HTTP responses.
