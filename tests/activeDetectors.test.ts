import { describe, expect, it, vi } from 'vitest';
import { discoverForms } from '@core/formDiscovery';
import {
  csrfActiveReplayDetector,
  headerPathProbesDetector,
  sqliNosqliIndicatorDetector,
  templateInjectionDetector,
  validationBypassDetector,
  xssReflectedDomDetector,
  xssStoredIndicatorDetector,
} from '@detectors/active';
import type { ActiveDetectorContext } from '@detectors/types';

function makeActiveFixture(
  html: string,
  fetchImpl: typeof fetch,
  pageUrl = 'http://127.0.0.1:4180/',
) {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const discovery = discoverForms(doc, pageUrl);
  const form = discovery.forms[0];
  const ctx: ActiveDetectorContext = {
    pageUrl,
    document: doc,
    headers: {},
    cookies: '',
    primaryFormId: form?.id ?? null,
    guardedFetch: fetchImpl,
    canaryPrefix: 'zltest',
  };
  return { form, ctx };
}

describe('Active Detectors (13-19)', () => {
  describe('13. xss-reflected-dom', () => {
    it('detects unescaped HTML canary reflection and ignores escaped output', async () => {
      const vulnFetch = vi.fn(async (input: RequestInfo | URL) => {
        const q = new URL(String(input)).searchParams.get('q') ?? '';
        return new Response(`<div>Results: ${q}</div>`, { status: 200 });
      });
      const vuln = makeActiveFixture(
        '<form method="get" action="/search"><input name="q" /></form>',
        vulnFetch as unknown as typeof fetch,
      );
      const findings = await xssReflectedDomDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(1);
      expect(findings[0].cweId).toBe('CWE-79');

      const safeFetch = vi.fn(async (input: RequestInfo | URL) => {
        const q = (new URL(String(input)).searchParams.get('q') ?? '')
          .replaceAll('<', '&lt;')
          .replaceAll('>', '&gt;')
          .replaceAll('"', '&quot;');
        return new Response(`<div>Results: ${q}</div>`, { status: 200 });
      });
      const safe = makeActiveFixture(
        '<form method="get" action="/search"><input name="q" /></form>',
        safeFetch as unknown as typeof fetch,
      );
      expect(await xssReflectedDomDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('14. xss-stored-indicator', () => {
    it('detects stored canary persisting unescaped after GET reload', async () => {
      let stored = '';
      const mockFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.method === 'POST') {
          stored = new URLSearchParams(String(init.body)).get('message') ?? '';
          return new Response('ok', { status: 200 });
        }
        return new Response(`<ul><li>${stored}</li></ul>`, { status: 200 });
      });

      const vuln = makeActiveFixture(
        '<form method="post" action="/guestbook"><textarea name="message"></textarea></form>',
        mockFetch as unknown as typeof fetch,
      );
      const findings = await xssStoredIndicatorDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(1);
      expect(findings[0].severity).toBe('critical');
    });

    it('passes when stored text is escaped on reload', async () => {
      const mockFetch = vi.fn(
        async () => new Response('<ul><li>&lt;zl-xss&gt;</li></ul>', { status: 200 }),
      );
      const safe = makeActiveFixture(
        '<form method="post" action="/guestbook"><textarea name="message"></textarea></form>',
        mockFetch as unknown as typeof fetch,
      );
      expect(await xssStoredIndicatorDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('15. sqli-nosqli-indicator', () => {
    it('flags SQLite and NoSQL error leaks while passing clean 200 responses', async () => {
      const vulnFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
        const body = String(init?.body ?? '');
        if (body.includes('%27') || body.includes("'")) {
          return new Response('SQLITE_ERROR: syntax error', { status: 500 });
        }
        if (body.includes('$ne')) {
          return new Response('CastError: Cast to string failed', { status: 400 });
        }
        return new Response('ok', { status: 200 });
      });
      const vuln = makeActiveFixture(
        '<form method="post" action="/login"><input name="email" /></form>',
        vulnFetch as unknown as typeof fetch,
      );
      const findings = await sqliNosqliIndicatorDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(2);

      const safeFetch = vi.fn(async () => new Response('Invalid credentials', { status: 401 }));
      const safe = makeActiveFixture(
        '<form method="post" action="/login"><input name="email" /></form>',
        safeFetch as unknown as typeof fetch,
      );
      expect(await sqliNosqliIndicatorDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('16. template-injection', () => {
    it('flags evaluated 49 output when baseline did not contain 49', async () => {
      const vulnFetch = vi.fn(async (input: RequestInfo | URL) => {
        const q = new URL(String(input)).searchParams.get('q') ?? '';
        const rendered = q.includes('{{7*7}}') ? '49' : q;
        return new Response(`Results: ${rendered}`, { status: 200 });
      });
      const vuln = makeActiveFixture(
        '<form method="get" action="/search"><input name="q" /></form>',
        vulnFetch as unknown as typeof fetch,
      );
      const findings = await templateInjectionDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(1);
      expect(findings[0].cweId).toBe('CWE-1336');

      const safeFetch = vi.fn(async (input: RequestInfo | URL) => {
        const q = new URL(String(input)).searchParams.get('q') ?? '';
        return new Response(`Results: ${q}`, { status: 200 });
      });
      const safe = makeActiveFixture(
        '<form method="get" action="/search"><input name="q" /></form>',
        safeFetch as unknown as typeof fetch,
      );
      expect(await templateInjectionDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('17. header-path-probes', () => {
    it('flags echoed CRLF header and leaked ENOENT filesystem error', async () => {
      const vulnFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
        const body = decodeURIComponent(String(init?.body ?? ''));
        if (body.includes('X-ZL-CRLF')) {
          return new Response('ok', { status: 200, headers: { 'X-ZL-CRLF': '1' } });
        }
        if (body.includes('..')) {
          return new Response("ENOENT: no such file or directory, open '../x'", { status: 404 });
        }
        return new Response('ok', { status: 200 });
      });
      const vuln = makeActiveFixture(
        '<form method="post" action="/lookup"><input name="filename" /></form>',
        vulnFetch as unknown as typeof fetch,
      );
      const findings = await headerPathProbesDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(2);
    });
  });

  describe('18. csrf-active-replay', () => {
    it('flags POST accepted without CSRF token and passes 403 rejection', async () => {
      const acceptFetch = vi.fn(async () => new Response('Updated', { status: 200 }));
      const vuln = makeActiveFixture(
        '<form method="post" action="/login"><input type="hidden" name="_csrf" value="t" /><input name="email" /></form>',
        acceptFetch as unknown as typeof fetch,
      );
      const findings = await csrfActiveReplayDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(1);

      const rejectFetch = vi.fn(async () => new Response('Forbidden', { status: 403 }));
      const safe = makeActiveFixture(
        '<form method="post" action="/login"><input type="hidden" name="_csrf" value="t" /></form>',
        rejectFetch as unknown as typeof fetch,
      );
      expect(await csrfActiveReplayDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('19. validation-bypass', () => {
    it('flags 500 stack trace leaks and passes clean 400 validation errors', async () => {
      const vulnFetch = vi.fn(
        async () => new Response('TypeError: bad\n    at lookup (/app.js:12:4)', { status: 500 }),
      );
      const vuln = makeActiveFixture(
        '<form method="post" action="/lookup"><input name="filename" /></form>',
        vulnFetch as unknown as typeof fetch,
      );
      const findings = await validationBypassDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(1);
      expect(findings[0].severity).toBe('high');

      const safeFetch = vi.fn(async () => new Response('Input too long', { status: 400 }));
      const safe = makeActiveFixture(
        '<form method="post" action="/lookup"><input name="filename" /></form>',
        safeFetch as unknown as typeof fetch,
      );
      expect(await validationBypassDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });
});
