# Intentionally Vulnerable Demo App

> **WARNING:** This application is **intentionally insecure** for testing ZeroLeak's passive and active detectors. It binds strictly to `127.0.0.1` (`PORT=4180` by default) and keeps all data in memory. Never expose it to a public network.

## Start locally

```bash
npm run demo:app
```

Then open `http://127.0.0.1:4180` in Chrome, enable port `4180` and **Active canary testing** in ZeroLeak Settings, and run passive & active scans from the Side Panel.
