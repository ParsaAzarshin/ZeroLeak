# ZeroLeak Canary Payload Library

- **Library Version:** `1.0.0` (`PAYLOAD_LIBRARY_VERSION`)
- **Location:** `src/payloads/`

All payloads in ZeroLeak are **non-destructive detection canaries**. They never execute malicious JavaScript, never exfiltrate data, and never issue destructive database commands.

## Categories & Contexts

| ID                                  | Category             | Context               | Template                                 | Expected Detection                                  |
| :---------------------------------- | :------------------- | :-------------------- | :--------------------------------------- | :-------------------------------------------------- |
| `xss-html-tag-canary`               | `xss`                | `html-body`           | `<zl-xss data-zl="{{CANARY}}"></zl-xss>` | Inert tag parsed unescaped by `DOMParser`           |
| `xss-attr-breakout-canary`          | `xss`                | `html-attribute`      | `" data-zl-attr="{{CANARY}}" x="`        | Element parsed with injected `data-zl-attr`         |
| `sqli-single-quote-probe`           | `sqli`               | `sql-string`          | `'`                                      | Database syntax error leak or HTTP 500              |
| `nosqli-ne-operator-probe`          | `nosqli`             | `json-body`           | `{"$ne":null}`                           | ODM/NoSQL query error leak                          |
| `ssti-curly-math-probe`             | `template-injection` | `template-expression` | `{{7*7}}`                                | `"49"` appears in output when absent in baseline    |
| `ssti-dollar-math-probe`            | `template-injection` | `template-expression` | `${7*7}`                                 | `"49"` appears in output when absent in baseline    |
| `crlf-header-probe`                 | `header-crlf`        | `http-header`         | `zl\r\nX-ZL-CRLF: 1`                     | `X-ZL-CRLF: 1` echoed in response headers           |
| `path-traversal-probe`              | `path-traversal`     | `filesystem-path`     | `../../../../nonexistent_zl_probe_file`  | Filesystem error (`ENOENT` / `no such file`) leaked |
| `validation-oversized-probe`        | `validation-bypass`  | `input-bounds`        | `'A'.repeat(4096)`                       | HTTP 500 or stack trace leaked                      |
| `validation-nullbyte-unicode-probe` | `validation-bypass`  | `input-bounds`        | `zl\u0000test\u202e`                     | HTTP 500 or stack trace leaked                      |

## Safety Constraints

- Payloads only run when **Active canary testing** is enabled in Settings, the current page port is in the user's allowlist, and the user explicitly clicks **Run active scan** and confirms the warning dialog.
- Every outgoing request passes through `createGuardedLocalhostFetch`, which aborts if the URL is not `localhost`, `127.0.0.1`, or `[::1]`.
