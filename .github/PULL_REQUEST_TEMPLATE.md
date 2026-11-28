## Summary

Describe what changed and why.

## Checklist

- [ ] Path aliases (`@core/*`, `@detectors/*`, `@payloads/*`, `@ui/*`) used instead of `../` parent imports
- [ ] Hard localhost-only safety rules preserved (no `<all_urls>`, no external submission, no remote calls)
- [ ] Unit tests added/updated (vulnerable fixture, safe fixture, edge cases)
- [ ] `npm run lint && npm run typecheck && npm test && npm run build` pass locally
- [ ] Documentation updated (`docs/detectors.md`, `docs/payloads.md`, `CHANGELOG.md` if applicable)
