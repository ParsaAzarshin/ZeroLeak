/**
 * INTENTIONALLY INSECURE LOCAL DEMO APPLICATION
 * ----------------------------------------------------------------------------
 * Strictly bound to 127.0.0.1 for testing ZeroLeak passive and active
 * detectors locally. NEVER deploy or bind this server to a public interface.
 */

import http from 'node:http';
import { URL } from 'node:url';

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT ?? 4180);
const MAX_GUESTBOOK_ENTRIES = 50;

/** In-memory only (cleared on restart or /guestbook/reset). */
let guestbookEntries = ['Welcome to the local demo guestbook!'];

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 128 * 1024) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function parseParams(rawBody, contentType) {
  if (contentType.includes('application/json')) {
    try {
      return JSON.parse(rawBody);
    } catch {
      return {};
    }
  }
  const params = new URLSearchParams(rawBody);
  const out = {};
  for (const [k, v] of params.entries()) {
    out[k] = v;
  }
  return out;
}

function renderPage({
  searchQuery = '',
  searchNotice = '',
  loginNotice = '',
  lookupNotice = '',
} = {}) {
  // Intentionally unescaped interpolation for demo testing of reflected/stored XSS & SSTI
  let renderedQuery = searchQuery;
  if (renderedQuery.includes('{{7*7}}')) {
    renderedQuery = renderedQuery.replaceAll('{{7*7}}', '49');
  }
  if (renderedQuery.includes('${7*7}')) {
    renderedQuery = renderedQuery.replaceAll('${7*7}', '49');
  }

  const guestbookList = guestbookEntries.map((entry) => `<li>${entry}</li>`).join('');

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>Vulnerable Local Demo App (127.0.0.1 ONLY)</title>
    <style>
      body { font-family: system-ui, sans-serif; max-width: 760px; margin: 32px auto; padding: 0 16px; color: #0f172a; }
      .banner { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 12px; border-radius: 8px; margin-bottom: 20px; }
      form { border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
      input, textarea { display: block; width: 100%; box-sizing: border-box; margin: 6px 0 10px; padding: 8px; }
      button { padding: 8px 14px; border: none; border-radius: 6px; background: #0f172a; color: #fff; cursor: pointer; }
      .notice { background: #f8fafc; border-left: 3px solid #2563eb; padding: 8px 10px; margin-top: 8px; }
    </style>
  </head>
  <body>
    <div class="banner">
      <strong>INTENTIONALLY INSECURE DEMO APP:</strong> Bound strictly to <code>127.0.0.1:${PORT}</code> for ZeroLeak testing only.
    </div>

    <h1>ZeroLeak Vulnerable Demo</h1>

    <form id="demo-login-form" method="post" action="/login">
      <h2>1. Login Form (Missing CSRF + Hidden Role)</h2>
      <input type="hidden" name="role" value="user" />
      <label>Email <input type="text" name="email" /></label>
      <label>Password <input type="password" name="password" /></label>
      <button type="submit">Login</button>
      ${loginNotice ? `<div class="notice">${loginNotice}</div>` : ''}
    </form>

    <form id="demo-search-form" method="get" action="/search">
      <h2>2. Search Form (Reflected XSS + Template + SQLi Indicator)</h2>
      <label>Query <input type="text" name="q" value="" /></label>
      <button type="submit">Search</button>
      ${renderedQuery ? `<div class="notice">Results for: ${renderedQuery}</div>` : ''}
      ${searchNotice ? `<div class="notice">${searchNotice}</div>` : ''}
    </form>

    <form id="demo-guestbook-form" method="post" action="/guestbook">
      <h2>3. Guestbook Form (Stored XSS Indicator)</h2>
      <label>Message <textarea name="message"></textarea></label>
      <button type="submit">Post Message</button>
    </form>
    <ul>${guestbookList}</ul>
    <form id="demo-reset-form" method="post" action="/guestbook/reset">
      <button type="submit" style="background:#64748b">Reset Guestbook</button>
    </form>

    <form id="demo-lookup-form" method="post" action="/profile-lookup">
      <h2>4. Lookup Form (Validation Bypass + Path Probe Indicator)</h2>
      <label>Template File <input type="text" name="filename" /></label>
      <button type="submit">Lookup</button>
      ${lookupNotice ? `<div class="notice">${lookupNotice}</div>` : ''}
    </form>

    <form id="demo-external-form" method="post" action="https://external.example/collect">
      <h2>5. External Host Form (Must Be Blocked by Active Guard)</h2>
      <input type="text" name="note" />
      <button type="submit">Send External</button>
    </form>
  </body>
</html>`;
}

export function createVulnerableDemoServer() {
  return http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url ?? '/', `http://${HOST}:${PORT}`);

    // Intentionally omit security headers (no CSP, no X-Frame-Options) for passive tests
    if (req.method === 'GET' && reqUrl.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderPage());
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/search') {
      const q = reqUrl.searchParams.get('q') ?? '';
      if (q.includes("'")) {
        res.writeHead(500, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(
          renderPage({
            searchQuery: q,
            searchNotice: 'SQLITE_ERROR: near "\'": syntax error in SELECT * FROM items',
          }),
        );
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderPage({ searchQuery: q }));
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/login') {
      const body = await readBody(req);
      const data = parseParams(body, req.headers['content-type'] ?? '');
      // Intentionally accepts POST without any CSRF token verification
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        renderPage({
          loginNotice: `Simulated login accepted for ${String(data.email ?? 'guest')}`,
        }),
      );
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/guestbook') {
      const body = await readBody(req);
      const data = parseParams(body, req.headers['content-type'] ?? '');
      const msg = String(data.message ?? '').trim();
      if (msg) {
        guestbookEntries = [...guestbookEntries.slice(-(MAX_GUESTBOOK_ENTRIES - 1)), msg];
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderPage());
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/guestbook/reset') {
      guestbookEntries = ['Welcome to the local demo guestbook!'];
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderPage());
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/profile-lookup') {
      const body = await readBody(req);
      const data = parseParams(body, req.headers['content-type'] ?? '');
      const filename = String(data.filename ?? '');

      if (filename.includes('\0') || filename.length > 2000) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(
          'TypeError: Invalid profile input\n    at lookupProfile (/examples/vulnerable-app/server.mjs:142:11)',
        );
        return;
      }

      if (filename.includes('..')) {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(
          renderPage({
            lookupNotice: `ENOENT: no such file or directory, open '${filename}'`,
          }),
        );
        return;
      }

      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderPage({ lookupNotice: `Looked up template: ${filename}` }));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
  });
}

// Start server only when executed directly as a CLI script
const isMainModule =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'));

if (isMainModule) {
  const server = createVulnerableDemoServer();
  server.listen(PORT, HOST, () => {
    console.log(
      `[ZeroLeak Demo] Intentionally insecure app listening ONLY on http://${HOST}:${PORT}`,
    );
  });
}
