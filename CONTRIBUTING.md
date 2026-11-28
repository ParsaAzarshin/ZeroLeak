# Contributing to ZeroLeak

Thank you for contributing! Please keep these core engineering rules in mind:

1. **Localhost-only boundary:** Never broaden `manifest.json` `host_permissions` or `content_scripts.matches` beyond `localhost` / `127.0.0.1` / `[::1]`.
2. **Strong TypeScript:** Strict mode is enabled; `any` is forbidden by ESLint (`@typescript-eslint/no-explicit-any`).
3. **Path aliases:** Always use `@core/*`, `@detectors/*`, `@payloads/*`, `@ui/*`, `@content/*`, `@background/*`, or `@/*` instead of `../` parent imports. See [docs/architecture.md](docs/architecture.md).
4. **Tests & docs required:** Every new detector or payload must include unit tests (vulnerable fixture, safe fixture, edge cases), JSDoc/TSDoc on public exports, and documentation in `docs/detectors.md` or `docs/payloads.md`.

---

## How to Add a New Passive Detector

1. Add metadata to `DETECTOR_CATALOG` in `src/core/detectorCatalog.ts`.
2. Create `src/detectors/passive/<yourDetector>.ts` implementing `Detector`:

```ts
import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

export const myExampleDetector: Detector = {
  id: 'my-example',
  name: 'My Example Check',
  severity: 'medium',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    const findings: Finding[] = [];
    // Inspect form and ctx safely without mutating the DOM or submitting data
    return findings;
  },
};
```

3. Register it in `src/detectors/passive/index.ts`.
4. Add unit tests (vulnerable + safe + edge case) in `tests/passiveDetectors.test.ts`.
5. Document it in `docs/detectors.md`.

---

## How to Add a New Canary Payload

1. Add your non-destructive canary entry in `src/payloads/xss.ts` or `src/payloads/injection.ts`:

```ts
{
  id: 'category-short-name',
  version: '1.0.0',
  category: 'template-injection',
  context: 'template-expression',
  description: 'What this canary tests safely.',
  template: '{{7*7}}',
  expectedDetection: 'How the detector recognizes the signal without destructive behavior.',
}
```

2. Update `tests/payloads.test.ts` and `docs/payloads.md`.

---

## Local Verification Checklist

```bash
npm run lint
npm run format:check
npm run typecheck
npm run test:coverage
npm run build
npm run test:e2e
```
