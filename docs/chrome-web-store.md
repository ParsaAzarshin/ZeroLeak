# Chrome Web Store Packaging & Submission Notes

## 1. Build & Package

```bash
npm run lint
npm run typecheck
npm run test:coverage
npm run build
npm run package:zip
```

This creates `zeroleak-extension.zip` directly from `dist/` (ready for upload in the Chrome Web Store Developer Dashboard).

## 2. Permission Justifications (Minimum Required)

| Permission                                             | Justification for Chrome Web Store Review                                                                                                                                   |
| :----------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `storage`                                              | Saves user-configured allowed localhost ports, scan mode flags, and detector toggles in `chrome.storage.sync`, plus the latest local scan report in `chrome.storage.local`. |
| `activeTab`                                            | Reads the active tab URL when the user clicks the extension so ZeroLeak can verify whether it is an allowlisted `localhost` page.                                           |
| `scripting`                                            | Injects the content script on demand into an already-open allowlisted `localhost` tab when the user initiates a scan.                                                       |
| `sidePanel`                                            | Displays scan findings, code fix examples, and JSON/Markdown export in Chrome's persistent Side Panel alongside the local app.                                              |
| `host_permissions` (`localhost`, `127.0.0.1`, `[::1]`) | Restricts extension operation strictly to local loopback development URLs. Never requests `<all_urls>`.                                                                     |

## 3. Privacy & CSP Compliance

- **Single Purpose:** Developer security analysis of web forms on local development servers (`localhost`).
- **Data Handling:** Zero user data leaves the device; no analytics, no remote endpoints, no external script loading.
- **Manifest V3 CSP:** `"extension_pages": "script-src 'self'; object-src 'self'"`.
