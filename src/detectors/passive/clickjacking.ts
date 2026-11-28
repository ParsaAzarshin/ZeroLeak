import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

function extractCspFrameAncestors(cspValue: string): string | null {
  const directives = cspValue.split(';').map((part) => part.trim());
  for (const directive of directives) {
    if (directive.toLowerCase().startsWith('frame-ancestors')) {
      return directive;
    }
  }
  return null;
}

/**
 * Passive detector for missing Clickjacking defenses (X-Frame-Options / CSP frame-ancestors).
 */
export const clickjackingDetector: Detector = {
  id: 'clickjacking',
  name: 'Clickjacking Protection',
  severity: 'medium',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    if (ctx.primaryFormId && form.id !== ctx.primaryFormId) {
      return [];
    }

    const xfo = (ctx.headers['x-frame-options'] ?? '').trim().toUpperCase();
    const cspHeader = ctx.headers['content-security-policy'] ?? '';
    const frameAncestors = extractCspFrameAncestors(cspHeader);

    const hasValidXfo = xfo === 'DENY' || xfo === 'SAMEORIGIN';
    const hasValidFrameAncestors = frameAncestors !== null && !frameAncestors.includes('*');

    if (hasValidXfo || hasValidFrameAncestors) {
      return [];
    }

    return [
      {
        id: `${form.id}-missing-clickjacking`,
        detectorId: 'clickjacking',
        detectorName: 'Clickjacking Protection',
        mode: 'passive',
        severity: 'medium',
        title: 'Missing Clickjacking protection (X-Frame-Options / CSP frame-ancestors)',
        explanation:
          'Neither X-Frame-Options (DENY/SAMEORIGIN) nor a restrictive CSP frame-ancestors directive was detected in the page response headers. Attackers can embed sensitive forms in a hidden iframe to trick users into clicking buttons.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          "Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and X-Frame-Options: DENY on the server.",
        codeExample: `Content-Security-Policy: frame-ancestors 'self'\nX-Frame-Options: SAMEORIGIN`,
        owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
        cweId: 'CWE-1021',
        evidence: `X-Frame-Options=${xfo || 'missing'}, CSP frame-ancestors=${frameAncestors ?? 'missing'}`,
      },
    ];
  },
};
