import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

const CSRF_FIELD_PATTERNS = [
  'csrf',
  'xsrf',
  '_token',
  'authenticity_token',
  '__requestverificationtoken',
  'csrfmiddlewaretoken',
  'anti_csrf',
  'anticsrf',
];

const STATE_CHANGING_HINTS = [
  'delete',
  'remove',
  'create',
  'update',
  'edit',
  'save',
  'transfer',
  'pay',
  'checkout',
  'logout',
  'password',
  'admin',
  'role',
];

function hasMetaCsrfToken(doc: Document): boolean {
  return Boolean(
    doc
      .querySelector('meta[name="csrf-token"], meta[name="_csrf"], meta[name="xsrf-token"]')
      ?.getAttribute('content'),
  );
}

function hasHiddenCsrfInput(form: DiscoveredForm): boolean {
  return form.fields.some((field) => {
    if (field.type !== 'hidden') return false;
    const name = (field.name ?? '').toLowerCase();
    const id = (field.id ?? '').toLowerCase();
    return CSRF_FIELD_PATTERNS.some((pat) => name.includes(pat) || id.includes(pat));
  });
}

function looksStateChanging(form: DiscoveredForm): boolean {
  const haystack = [
    form.rawAction ?? '',
    form.domId ?? '',
    form.name ?? '',
    ...form.fields.map((f) => f.name ?? ''),
  ]
    .join(' ')
    .toLowerCase();

  return STATE_CHANGING_HINTS.some((hint) => haystack.includes(hint));
}

/**
 * Passive detector for Cross-Site Request Forgery (CSRF) weaknesses.
 */
export const csrfPassiveDetector: Detector = {
  id: 'csrf-passive',
  name: 'CSRF Protection Hints',
  severity: 'high',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    const findings: Finding[] = [];

    if (!form.isImplicitForm && form.method === 'GET' && looksStateChanging(form)) {
      findings.push({
        id: `${form.id}-csrf-get-state`,
        detectorId: 'csrf-passive',
        detectorName: 'CSRF Protection Hints',
        mode: 'passive',
        severity: 'high',
        title: 'State-changing form uses GET method',
        explanation:
          'This form uses GET while its action or field names suggest a state-changing operation. GET requests can be triggered trivially via <img> or link tags without user intent and leak parameters in URLs/logs.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          'Use POST (or fetch with POST/PUT/DELETE) for state-changing actions and include an anti-CSRF token.',
        codeExample: `<form method="POST" action="/api/account/update">\n  <input type="hidden" name="_csrf" value="{{csrfToken}}" />\n</form>`,
        owaspRef: 'OWASP A01:2021 - Broken Access Control',
        cweId: 'CWE-352',
        evidence: `method=${form.method}, action=${form.resolvedAction}`,
      });
    }

    const isMutatingMethod = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(form.method);
    if (isMutatingMethod && !hasHiddenCsrfInput(form) && !hasMetaCsrfToken(ctx.document)) {
      findings.push({
        id: `${form.id}-csrf-missing-token`,
        detectorId: 'csrf-passive',
        detectorName: 'CSRF Protection Hints',
        mode: 'passive',
        severity: 'high',
        title: `${form.method} form has no visible anti-CSRF token`,
        explanation:
          'No hidden anti-CSRF field (such as _csrf, authenticity_token, __RequestVerificationToken) or CSRF meta tag was found. If authentication relies on cookies without SameSite=Strict/Lax and server token validation, cross-site requests could succeed.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          'Include a server-generated unpredictable anti-CSRF token in a hidden field or custom request header (e.g. X-CSRF-Token) and set SameSite=Lax or Strict on session cookies.',
        codeExample: `<form method="POST" action="/api/login">\n  <input type="hidden" name="_csrf" value={csrfToken} />\n  ...\n</form>`,
        owaspRef: 'OWASP A01:2021 - Broken Access Control',
        cweId: 'CWE-352',
        evidence: `No CSRF hidden input or meta token detected on ${form.selector}`,
      });
    }

    if (form.isImplicitForm) {
      findings.push({
        id: `${form.id}-csrf-spa-note`,
        detectorId: 'csrf-passive',
        detectorName: 'CSRF Protection Hints',
        mode: 'passive',
        severity: 'info',
        title: 'SPA form submits via JavaScript — verify CSRF header/cookie policy',
        explanation:
          'This container has no native <form> element, so submissions likely use fetch/XHR. Ensure cookie-authenticated endpoints require a custom header (or CSRF token) and enforce SameSite=Lax/Strict.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          'Send a custom header or CSRF token with state-changing fetch requests, or use Authorization Bearer headers instead of ambient cookies.',
        codeExample: `fetch('/api/items', {\n  method: 'POST',\n  headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },\n  body: JSON.stringify(payload),\n});`,
        owaspRef: 'OWASP A01:2021 - Broken Access Control',
        cweId: 'CWE-352',
      });
    }

    return findings;
  },
};
