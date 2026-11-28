import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

function getMetaCsp(doc: Document): string {
  return (
    doc.querySelector('meta[http-equiv="Content-Security-Policy" i]')?.getAttribute('content') ?? ''
  );
}

/**
 * Passive detector for missing or weak Content-Security-Policy, X-Content-Type-Options,
 * and Referrer-Policy headers.
 */
export const securityHeadersDetector: Detector = {
  id: 'security-headers',
  name: 'CSP & Security Headers',
  severity: 'medium',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    if (ctx.primaryFormId && form.id !== ctx.primaryFormId) {
      return [];
    }

    const findings: Finding[] = [];
    const csp =
      (ctx.headers['content-security-policy'] ?? '').trim() || getMetaCsp(ctx.document).trim();

    if (!csp) {
      findings.push({
        id: `${form.id}-missing-csp`,
        detectorId: 'security-headers',
        detectorName: 'CSP & Security Headers',
        mode: 'passive',
        severity: 'medium',
        title: 'Missing Content-Security-Policy (CSP)',
        explanation:
          'No Content-Security-Policy header or meta tag was detected. Without CSP, any XSS bug has unrestricted ability to load external scripts or exfiltrate form data.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          "Configure a strict CSP header on your server (e.g. default-src 'self'; object-src 'none'; base-uri 'self').",
        codeExample: `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'`,
        owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
        cweId: 'CWE-693',
      });
    } else {
      const lowerCsp = csp.toLowerCase();
      if (lowerCsp.includes("'unsafe-inline'") || lowerCsp.includes("'unsafe-eval'")) {
        findings.push({
          id: `${form.id}-weak-csp`,
          detectorId: 'security-headers',
          detectorName: 'CSP & Security Headers',
          mode: 'passive',
          severity: 'medium',
          title: "Weak Content-Security-Policy allows 'unsafe-inline' or 'unsafe-eval'",
          explanation:
            "Your CSP includes 'unsafe-inline' or 'unsafe-eval', which significantly weakens XSS mitigation by permitting inline scripts or dynamic code execution.",
          formId: form.id,
          elementSelector: form.selector,
          recommendation:
            "Remove 'unsafe-inline' and 'unsafe-eval' from script-src and use cryptographic nonces or hashes instead.",
          codeExample: `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{random}'`,
          owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
          cweId: 'CWE-693',
          evidence: csp,
        });
      }
    }

    const xContentType = (ctx.headers['x-content-type-options'] ?? '').trim().toLowerCase();
    if (xContentType !== 'nosniff') {
      findings.push({
        id: `${form.id}-missing-nosniff`,
        detectorId: 'security-headers',
        detectorName: 'CSP & Security Headers',
        mode: 'passive',
        severity: 'low',
        title: 'Missing X-Content-Type-Options: nosniff',
        explanation:
          'Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses into executable scripts or HTML.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation: 'Set X-Content-Type-Options: nosniff on all HTTP responses.',
        codeExample: `X-Content-Type-Options: nosniff`,
        owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
        cweId: 'CWE-693',
      });
    }

    const referrerPolicy = (ctx.headers['referrer-policy'] ?? '').trim();
    if (!referrerPolicy) {
      findings.push({
        id: `${form.id}-missing-referrer-policy`,
        detectorId: 'security-headers',
        detectorName: 'CSP & Security Headers',
        mode: 'passive',
        severity: 'info',
        title: 'Missing Referrer-Policy header',
        explanation:
          'Without an explicit Referrer-Policy, navigating away from your app can leak path or query parameters in the Referer header.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation: 'Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.',
        codeExample: `Referrer-Policy: strict-origin-when-cross-origin`,
        owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
        cweId: 'CWE-200',
      });
    }

    return findings;
  },
};
