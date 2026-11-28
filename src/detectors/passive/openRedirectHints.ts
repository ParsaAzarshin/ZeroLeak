import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

const REDIRECT_PARAM_NAMES = new Set([
  'redirect',
  'redirect_uri',
  'redirecturl',
  'redirect_url',
  'next',
  'returnurl',
  'return_url',
  'returnto',
  'return_to',
  'goto',
  'target',
  'url',
  'callback',
  'continue',
  'dest',
  'destination',
]);

function isRedirectParamName(name: string | null): boolean {
  if (!name) return false;
  return REDIRECT_PARAM_NAMES.has(name.trim().toLowerCase());
}

function looksExternalOrUnvalidatedTarget(value: string): boolean {
  const lower = value.trim().toLowerCase();
  return lower.startsWith('http://') || lower.startsWith('https://') || lower.startsWith('//');
}

/**
 * Passive detector for unvalidated open-redirect parameter hints in forms and URLs.
 */
export const openRedirectHintsDetector: Detector = {
  id: 'open-redirect-hints',
  name: 'Open Redirect Parameter Hints',
  severity: 'medium',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    const findings: Finding[] = [];

    for (const field of form.fields) {
      if (!isRedirectParamName(field.name) && !isRedirectParamName(field.id)) {
        continue;
      }

      const externalVal = looksExternalOrUnvalidatedTarget(field.valuePreview);
      findings.push({
        id: `${form.id}-${field.selector}-redirect-field`,
        detectorId: 'open-redirect-hints',
        detectorName: 'Open Redirect Parameter Hints',
        mode: 'passive',
        severity: externalVal ? 'high' : 'medium',
        title: `Potential open-redirect form field "${field.name ?? field.id}"`,
        explanation:
          'Redirect fields (such as next, redirect, returnUrl, or url) can allow attackers to send users to phishing domains if the server redirects to arbitrary URLs without an allowlist.',
        formId: form.id,
        elementSelector: field.selector,
        recommendation:
          'Validate redirect targets on the server against an allowlist of relative paths or trusted origins (and reject protocol-relative //evil.com URLs).',
        codeExample: `const isSafePath = nextUrl.startsWith('/') && !nextUrl.startsWith('//');\nres.redirect(isSafePath ? nextUrl : '/dashboard');`,
        owaspRef: 'OWASP A01:2021 - Broken Access Control',
        cweId: 'CWE-601',
        evidence: `field=${field.name ?? field.id}, value=${field.valuePreview || '(empty)'}`,
      });
    }

    if (!ctx.primaryFormId || form.id === ctx.primaryFormId) {
      try {
        const parsed = new URL(ctx.pageUrl);
        for (const [key, value] of parsed.searchParams.entries()) {
          if (isRedirectParamName(key)) {
            findings.push({
              id: `${form.id}-query-redirect-${key}`,
              detectorId: 'open-redirect-hints',
              detectorName: 'Open Redirect Parameter Hints',
              mode: 'passive',
              severity: looksExternalOrUnvalidatedTarget(value) ? 'high' : 'medium',
              title: `Potential open-redirect query parameter "${key}" in URL`,
              explanation:
                'URL query parameters controlling post-login or post-submit navigation must be strictly validated server-side and client-side.',
              formId: form.id,
              elementSelector: form.selector,
              recommendation:
                'Restrict redirect destinations to relative paths starting with a single "/" or an explicit host allowlist.',
              codeExample: `const allowedOrigins = new Set(['https://app.example.com']);`,
              owaspRef: 'OWASP A01:2021 - Broken Access Control',
              cweId: 'CWE-601',
              evidence: `${key}=${value}`,
            });
          }
        }
      } catch {
        // Ignore unparseable URL
      }
    }

    return findings;
  },
};
