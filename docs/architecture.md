# ZeroLeak Architecture

## Overview

ZeroLeak is a Manifest V3 Chrome extension built with React, TypeScript, Vite, and `@crxjs/vite-plugin`.
It operates strictly on local loopback origins (`localhost`, `127.0.0.1`, `[::1]`) and never sends data to any remote server.

## Directory Structure

- `src/core/` — Core platform-agnostic logic:
  - `localhostGuard.ts`: Runtime hostname, protocol, port (`1-65535`), and `form.action` validation.
  - `settings.ts`: `chrome.storage.sync` persistence and port allowlist helpers.
  - `formDiscovery.ts`: DOM `<form>` and implicit SPA form discovery + CSS selector generation.
  - `scanner.ts`: Passive (and Phase 5 active) scan orchestration and scoring (`0-100`).
  - `reporting.ts` / `reportStore.ts`: Severity grouping, JSON/Markdown export, and `chrome.storage.local` report sync.
  - `tabClient.ts` / `messaging.ts`: Typed messaging between extension UI and content scripts with localhost checks.
- `src/detectors/` — Independent vulnerability detector modules implementing `{ id, name, severity, mode, run(form, ctx) }`.
- `src/payloads/` — Built-in, versioned canary payload library (Phase 5).
- `src/content/` — Content script injected only into `http://localhost/*`, `http://127.0.0.1/*`, `http://[::1]/*` plus element highlighter.
- `src/background/` — MV3 service worker (initializes default settings on install and handles status queries).
- `src/ui/` — React entry points for `popup`, `options`, and `sidepanel`.
- `tests/` — Vitest + Testing Library unit tests (and Playwright E2E tests in Phase 6).
- `docs/` — Architecture, detector, payload, and limitation documentation.

## Path Aliases & Import Conventions

Cross-directory relative imports (`../` and `../../`) are avoided throughout `src/` and `tests/` in favor of `@` path aliases:

| Alias           | Resolves to        | Typical usage                                                    |
| :-------------- | :----------------- | :--------------------------------------------------------------- |
| `@core/*`       | `src/core/*`       | `import { getSettings } from '@core/settings';`                  |
| `@detectors/*`  | `src/detectors/*`  | `import type { Finding } from '@detectors/types';`               |
| `@payloads/*`   | `src/payloads/*`   | `import { XSS_CANARIES } from '@payloads/xss';`                  |
| `@ui/*`         | `src/ui/*`         | `import { SidePanelApp } from '@ui/sidepanel/SidePanelApp';`     |
| `@content/*`    | `src/content/*`    | `import { highlightElementOnPage } from '@content/highlighter';` |
| `@background/*` | `src/background/*` | `import { handleBackgroundMessage } from '@background/index';`   |
| `@/*`           | `src/*`            | Fallback alias for any path under `src/`                         |

### Single Source of Truth for Aliases

When adding or changing an alias, keep these two places in sync:

1. [`aliases.ts`](../aliases.ts) — imported by both `vite.config.ts` (extension bundle + CRXJS) and `vitest.config.ts` (unit tests).
2. [`tsconfig.json`](../tsconfig.json) — `compilerOptions.paths` for TypeScript typechecking and IDE autocompletion.

Same-folder imports (for example `./App` inside `src/ui/popup/main.tsx`) should remain `./...`.

## Defense-in-Depth Localhost Safety Model

1. **Manifest restriction:** `host_permissions` and `content_scripts.matches` only allow `http://localhost/*`, `http://127.0.0.1/*`, and `http://[::1]/*`.
2. **UI / Tab client guard:** `tabClient.ts` validates the active tab URL and port allowlist (`chrome.storage.sync`) before sending messages or injecting scripts.
3. **Content script runtime guard:** `src/content/index.ts` verifies `window.location.href` on bootstrap and re-verifies both hostname and port allowlist on every message.
4. **Form action guard:** `validateFormActionUrl` blocks active submissions to any resolved non-localhost host.
