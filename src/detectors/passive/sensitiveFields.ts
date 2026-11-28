import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

const SENSITIVE_QUERY_KEYS = [
  'password',
  'passwd',
  'pwd',
  'secret',
  'token',
  'api_key',
  'apikey',
  'ssn',
  'cvv',
  'cvc',
  'card',
];

const MASKED_TEXT_HINTS = ['password', 'passwd', 'passcode', 'pin', 'cvv', 'cvc', 'ssn'];

function matchesAny(value: string | null, patterns: string[]): boolean {
  if (!value) return false;
  const lower = value.toLowerCase();
  return patterns.some((p) => lower.includes(p));
}

/**
 * Passive detector for password handling and sensitive input field hygiene.
 */
export const sensitiveFieldsDetector: Detector = {
  id: 'sensitive-fields',
  name: 'Password & Sensitive Field Hygiene',
  severity: 'medium',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    const findings: Finding[] = [];
    const passwordFields = form.fields.filter((f) => f.type === 'password');

    if (form.method === 'GET' && passwordFields.length > 0) {
      findings.push({
        id: `${form.id}-password-via-get`,
        detectorId: 'sensitive-fields',
        detectorName: 'Password & Sensitive Field Hygiene',
        mode: 'passive',
        severity: 'high',
        title: 'Password field inside a GET form',
        explanation:
          'GET forms append all field values to the URL query string, exposing passwords in browser history, Referer headers, and server access logs.',
        formId: form.id,
        elementSelector: passwordFields[0].selector,
        recommendation: 'Always use method="POST" (or fetch POST) for forms containing passwords.',
        codeExample: `<form method="POST" action="/api/login">\n  <input type="password" name="password" autocomplete="current-password" />\n</form>`,
        owaspRef: 'OWASP A02:2021 - Cryptographic Failures',
        cweId: 'CWE-598',
      });
    }

    // Check query parameters in page URL or resolved form action for sensitive names
    for (const urlCandidate of [ctx.pageUrl, form.resolvedAction]) {
      try {
        const parsed = new URL(urlCandidate);
        const leakedKeys = Array.from(parsed.searchParams.keys()).filter((key) =>
          matchesAny(key, SENSITIVE_QUERY_KEYS),
        );
        if (leakedKeys.length > 0 && form.id === (ctx.primaryFormId ?? form.id)) {
          findings.push({
            id: `${form.id}-sensitive-query-param`,
            detectorId: 'sensitive-fields',
            detectorName: 'Password & Sensitive Field Hygiene',
            mode: 'passive',
            severity: 'high',
            title: `Sensitive parameter name found in URL query string (${leakedKeys.join(', ')})`,
            explanation:
              'Passing secrets, tokens, or passwords in URL query parameters exposes them in browser history, proxy logs, and Referer headers.',
            formId: form.id,
            elementSelector: form.selector,
            recommendation:
              'Move sensitive values to POST request bodies or Authorization headers.',
            codeExample: `fetch('/api/auth', {\n  method: 'POST',\n  headers: { 'Content-Type': 'application/json' },\n  body: JSON.stringify({ token }),\n});`,
            owaspRef: 'OWASP A02:2021 - Cryptographic Failures',
            cweId: 'CWE-598',
            evidence: leakedKeys.join(', '),
          });
        }
      } catch {
        // Ignore unparseable URL strings
      }
    }

    for (const field of form.fields) {
      const nameOrId = `${field.name ?? ''} ${field.id ?? ''}`;

      if (field.type === 'text' && matchesAny(nameOrId, MASKED_TEXT_HINTS)) {
        findings.push({
          id: `${form.id}-${field.selector}-unmasked-secret`,
          detectorId: 'sensitive-fields',
          detectorName: 'Password & Sensitive Field Hygiene',
          mode: 'passive',
          severity: 'medium',
          title: `Sensitive field "${field.name ?? field.id ?? 'input'}" uses type="text"`,
          explanation:
            'Using type="text" for passwords, PINs, CVVs, or SSNs displays sensitive input on screen (shoulder-surfing risk) and prevents password-manager semantics.',
          formId: form.id,
          elementSelector: field.selector,
          recommendation: 'Use type="password" (or appropriate masking/autocomplete attributes).',
          codeExample: `<input type="password" name="password" autocomplete="current-password" />`,
          owaspRef: 'OWASP A07:2021 - Identification and Authentication Failures',
          cweId: 'CWE-522',
          evidence: `name=${field.name ?? 'none'}, type=${field.type}`,
        });
      }

      if (field.type === 'password' && !field.autocomplete) {
        findings.push({
          id: `${form.id}-${field.selector}-missing-autocomplete`,
          detectorId: 'sensitive-fields',
          detectorName: 'Password & Sensitive Field Hygiene',
          mode: 'passive',
          severity: 'low',
          title: 'Password field missing autocomplete hint',
          explanation:
            'Setting autocomplete="current-password" or "new-password" helps password managers fill strong unique passwords reliably and avoids unintended browser caching.',
          formId: form.id,
          elementSelector: field.selector,
          recommendation:
            'Add autocomplete="current-password" on login forms or autocomplete="new-password" on signup/reset forms.',
          codeExample: `<input type="password" name="password" autocomplete="current-password" required />`,
          owaspRef: 'OWASP A07:2021 - Identification and Authentication Failures',
          cweId: 'CWE-522',
        });
      }
    }

    return findings;
  },
};
