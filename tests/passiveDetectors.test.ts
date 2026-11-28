import { describe, expect, it } from 'vitest';
import { discoverForms } from '@core/formDiscovery';
import {
  clickjackingDetector,
  clientValidationDetector,
  cookieFlagsDetector,
  csrfPassiveDetector,
  dangerousDomDetector,
  fileUploadHardeningDetector,
  hiddenFieldTamperingDetector,
  insecureTransportDetector,
  openRedirectHintsDetector,
  securityHeadersDetector,
  sensitiveFieldsDetector,
  sriCheckDetector,
} from '@detectors/passive';
import type { DetectorContext } from '@detectors/types';

function makeFixture(
  html: string,
  options: {
    pageUrl?: string;
    headers?: Record<string, string>;
    cookies?: string;
  } = {},
) {
  const pageUrl = options.pageUrl ?? 'http://localhost:3000/test';
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const discovery = discoverForms(doc, pageUrl);
  const form = discovery.forms[0];
  const ctx: DetectorContext = {
    pageUrl,
    document: doc,
    headers: options.headers ?? {},
    cookies: options.cookies ?? '',
    primaryFormId: form?.id ?? null,
  };
  return { form, ctx, discovery };
}

describe('Passive Detectors (1-12)', () => {
  describe('1. csrf-passive', () => {
    it('flags POST forms missing anti-CSRF token and state-changing GET forms', () => {
      const postFix = makeFixture(
        '<form method="post" action="/update"><input name="email" /></form>',
      );
      expect(
        csrfPassiveDetector.run(postFix.form, postFix.ctx).some((f) => f.cweId === 'CWE-352'),
      ).toBe(true);

      const getFix = makeFixture(
        '<form method="get" action="/account/delete"><input name="id" /></form>',
      );
      expect(csrfPassiveDetector.run(getFix.form, getFix.ctx).length).toBeGreaterThan(0);
    });

    it('passes POST form with hidden _csrf token or meta csrf-token', () => {
      const hiddenSafe = makeFixture(
        '<form method="post" action="/update"><input type="hidden" name="_csrf" value="tok" /></form>',
      );
      expect(csrfPassiveDetector.run(hiddenSafe.form, hiddenSafe.ctx)).toHaveLength(0);

      const metaSafe = makeFixture(
        '<head><meta name="csrf-token" content="tok123" /></head><body><form method="post" action="/update"></form></body>',
      );
      expect(csrfPassiveDetector.run(metaSafe.form, metaSafe.ctx)).toHaveLength(0);
    });
  });

  describe('2. insecure-transport', () => {
    it('flags external HTTP action, mixed content, and notes HTTP password on localhost', () => {
      const externalHttp = makeFixture(
        '<form method="post" action="http://evil.example/login"><input type="password" name="pw" /></form>',
      );
      const findings = insecureTransportDetector.run(externalHttp.form, externalHttp.ctx);
      expect(findings.some((f) => f.severity === 'critical')).toBe(true);
      expect(findings.some((f) => f.severity === 'info')).toBe(true);

      const mixed = makeFixture(
        '<form method="post" action="http://localhost:3000/api"><input name="x" /></form>',
        { pageUrl: 'https://localhost:3443/app' },
      );
      expect(
        insecureTransportDetector
          .run(mixed.form, mixed.ctx)
          .some((f) => f.id.includes('mixed-content')),
      ).toBe(true);
    });

    it('passes safe HTTPS form with relative action', () => {
      const safe = makeFixture(
        '<form method="post" action="/login"><input type="password" name="pw" /></form>',
        { pageUrl: 'https://localhost:3443/login' },
      );
      expect(insecureTransportDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('3. sensitive-fields', () => {
    it('flags GET password, sensitive query params, unmasked secret text input, and missing autocomplete', () => {
      const vuln = makeFixture(
        '<form method="get" action="/login"><input type="password" name="pw" /><input type="text" name="cvv" /></form>',
        { pageUrl: 'http://localhost:3000/login?api_key=12345' },
      );
      const findings = sensitiveFieldsDetector.run(vuln.form, vuln.ctx);
      expect(findings.length).toBeGreaterThanOrEqual(4);
    });

    it('passes POST password form with autocomplete and clean URL', () => {
      const safe = makeFixture(
        '<form method="post" action="/login"><input type="password" name="pw" autocomplete="current-password" /></form>',
      );
      expect(sensitiveFieldsDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('4. client-validation', () => {
    it('notes missing maxlength, required, and semantic email type', () => {
      const vuln = makeFixture('<form><input type="text" name="email" /></form>');
      const findings = clientValidationDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(1);
      expect(findings[0].severity).toBe('info');
      expect(findings[0].evidence).toContain('maxlength');
      expect(findings[0].evidence).toContain('required');
      expect(findings[0].evidence).toContain('type="email"');
    });

    it('passes fully constrained input and skips hidden fields', () => {
      const safe = makeFixture(
        '<form><input type="email" name="email" maxlength="254" required /><input type="hidden" name="id" /></form>',
      );
      expect(clientValidationDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('5. clickjacking', () => {
    it('flags missing X-Frame-Options and CSP frame-ancestors', () => {
      const vuln = makeFixture('<form><input name="a" /></form>');
      expect(clickjackingDetector.run(vuln.form, vuln.ctx)).toHaveLength(1);
    });

    it('passes when X-Frame-Options or CSP frame-ancestors is set', () => {
      const xfoSafe = makeFixture('<form><input name="a" /></form>', {
        headers: { 'x-frame-options': 'SAMEORIGIN' },
      });
      expect(clickjackingDetector.run(xfoSafe.form, xfoSafe.ctx)).toHaveLength(0);

      const cspSafe = makeFixture('<form><input name="a" /></form>', {
        headers: { 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" },
      });
      expect(clickjackingDetector.run(cspSafe.form, cspSafe.ctx)).toHaveLength(0);
    });
  });

  describe('6. security-headers', () => {
    it('flags missing CSP, nosniff, and Referrer-Policy, plus weak unsafe-inline CSP', () => {
      const missing = makeFixture('<form><input name="a" /></form>');
      expect(securityHeadersDetector.run(missing.form, missing.ctx)).toHaveLength(3);

      const weak = makeFixture('<form><input name="a" /></form>', {
        headers: {
          'content-security-policy': "default-src 'self' 'unsafe-inline'",
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'strict-origin-when-cross-origin',
        },
      });
      const weakFindings = securityHeadersDetector.run(weak.form, weak.ctx);
      expect(weakFindings).toHaveLength(1);
      expect(weakFindings[0].id).toContain('weak-csp');
    });

    it('passes when strong CSP, nosniff, and Referrer-Policy are present', () => {
      const safe = makeFixture('<form><input name="a" /></form>', {
        headers: {
          'content-security-policy': "default-src 'self'; script-src 'self'",
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
        },
      });
      expect(securityHeadersDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('7. dangerous-dom', () => {
    it('flags inline handlers, javascript: URLs, script sinks, and unsafe target=_blank', () => {
      const vuln = makeFixture(`
        <form action="javascript:submitForm()">
          <button type="button" onclick="go()">Go</button>
        </form>
        <a href="https://external.example" target="_blank">Link</a>
        <script>el.innerHTML = location.search;</script>
      `);
      const findings = dangerousDomDetector.run(vuln.form, vuln.ctx);
      expect(findings.length).toBeGreaterThanOrEqual(4);
    });

    it('passes clean DOM with rel=noopener noreferrer', () => {
      const safe = makeFixture(`
        <form method="post" action="/save"><button type="submit">Save</button></form>
        <a href="https://external.example" target="_blank" rel="noopener noreferrer">Safe</a>
        <script>el.textContent = "safe";</script>
      `);
      expect(dangerousDomDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('8. sri-check', () => {
    it('flags external scripts/stylesheets without integrity', () => {
      const vuln = makeFixture(`
        <head>
          <script src="https://cdn.example.com/lib.js"></script>
          <link rel="stylesheet" href="https://cdn.example.com/app.css" />
        </head>
        <body><form><input name="x" /></form></body>
      `);
      const findings = sriCheckDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(1);
      expect(findings[0].cweId).toBe('CWE-353');
    });

    it('passes same-origin assets and external assets with integrity', () => {
      const safe = makeFixture(`
        <head>
          <script src="/assets/app.js"></script>
          <script src="https://cdn.example.com/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>
        </head>
        <body><form><input name="x" /></form></body>
      `);
      expect(sriCheckDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('9. hidden-field-tampering', () => {
    it('flags trust-sensitive hidden fields like price, role, isAdmin, userId', () => {
      const vuln = makeFixture(`
        <form method="post">
          <input type="hidden" name="price" value="19.99" />
          <input type="hidden" name="isAdmin" value="false" />
        </form>
      `);
      expect(hiddenFieldTamperingDetector.run(vuln.form, vuln.ctx)).toHaveLength(2);
    });

    it('ignores CSRF hidden tokens and non-sensitive hidden fields', () => {
      const safe = makeFixture(`
        <form method="post">
          <input type="hidden" name="_csrf" value="abc" />
          <input type="hidden" name="step" value="2" />
        </form>
      `);
      expect(hiddenFieldTamperingDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('10. open-redirect-hints', () => {
    it('flags redirect/returnUrl fields and query parameters', () => {
      const vuln = makeFixture(
        '<form method="post"><input type="hidden" name="returnUrl" value="https://evil.example" /></form>',
        { pageUrl: 'http://localhost:3000/login?next=/dashboard' },
      );
      const findings = openRedirectHintsDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(2);
      expect(findings[0].severity).toBe('high');
      expect(findings[1].severity).toBe('medium');
    });

    it('passes forms without redirect parameters', () => {
      const safe = makeFixture('<form method="post"><input name="username" /></form>');
      expect(openRedirectHintsDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('11. cookie-flags', () => {
    it('flags auth/session cookies readable in document.cookie as high severity', () => {
      const vuln = makeFixture('<form><input name="a" /></form>', {
        cookies: 'session_id=abc123; theme=dark',
      });
      const findings = cookieFlagsDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(1);
      expect(findings[0].severity).toBe('high');
    });

    it('returns no findings when document.cookie is empty', () => {
      const safe = makeFixture('<form><input name="a" /></form>', { cookies: '' });
      expect(cookieFlagsDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });

  describe('12. file-upload-hardening', () => {
    it('flags file inputs missing accept and POST forms missing multipart/form-data', () => {
      const vuln = makeFixture('<form method="post"><input type="file" name="avatar" /></form>');
      const findings = fileUploadHardeningDetector.run(vuln.form, vuln.ctx);
      expect(findings).toHaveLength(2);
    });

    it('passes file form with accept and multipart/form-data', () => {
      const safe = makeFixture(
        '<form method="post" enctype="multipart/form-data"><input type="file" name="avatar" accept="image/png" /></form>',
      );
      expect(fileUploadHardeningDetector.run(safe.form, safe.ctx)).toHaveLength(0);
    });
  });
});
