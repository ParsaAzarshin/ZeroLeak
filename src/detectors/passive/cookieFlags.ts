import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

const AUTH_COOKIE_KEYWORDS = ['session', 'sess', 'sid', 'token', 'auth', 'jwt', 'refresh'];

function parseCookieNames(cookieHeader: string): string[] {
  return cookieHeader
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const eqIndex = part.indexOf('=');
      return eqIndex === -1 ? part : part.slice(0, eqIndex).trim();
    })
    .filter(Boolean);
}

/**
 * Passive detector for cookies readable via document.cookie (missing HttpOnly)
 * and missing Secure flag verification reminders.
 */
export const cookieFlagsDetector: Detector = {
  id: 'cookie-flags',
  name: 'JS-Readable Cookie Exposure',
  severity: 'low',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    if (ctx.primaryFormId && form.id !== ctx.primaryFormId) {
      return [];
    }

    const cookieNames = parseCookieNames(ctx.cookies);
    if (cookieNames.length === 0) {
      return [];
    }

    const sensitiveExposed = cookieNames.filter((name) => {
      const lower = name.toLowerCase();
      return AUTH_COOKIE_KEYWORDS.some((kw) => lower.includes(kw));
    });

    if (sensitiveExposed.length > 0) {
      return [
        {
          id: `${form.id}-js-auth-cookies`,
          detectorId: 'cookie-flags',
          detectorName: 'JS-Readable Cookie Exposure',
          mode: 'passive',
          severity: 'high',
          title: `Auth/session cookie(s) readable via document.cookie (${sensitiveExposed.join(', ')})`,
          explanation:
            'Cookies visible in document.cookie are missing the HttpOnly flag. If any XSS flaw exists, scripts can steal these session/auth cookies directly.',
          formId: form.id,
          elementSelector: form.selector,
          recommendation:
            'Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all session/authentication cookies.',
          codeExample: `Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax; Path=/`,
          owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
          cweId: 'CWE-1004',
          evidence: sensitiveExposed.join(', '),
        },
      ];
    }

    return [
      {
        id: `${form.id}-js-cookies-info`,
        detectorId: 'cookie-flags',
        detectorName: 'JS-Readable Cookie Exposure',
        mode: 'passive',
        severity: 'info',
        title: `${cookieNames.length} cookie(s) readable from JavaScript`,
        explanation:
          'Non-HttpOnly cookies are accessible to client scripts. Verify that none hold sensitive tokens and that Secure/SameSite flags are set in production.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          'Mark sensitive cookies HttpOnly; Secure; SameSite=Lax and keep client-readable cookies minimal.',
        codeExample: `Set-Cookie: pref=dark; Secure; SameSite=Lax; Path=/`,
        owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
        cweId: 'CWE-1004',
        evidence: cookieNames.join(', '),
      },
    ];
  },
};
