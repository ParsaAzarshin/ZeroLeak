import type { DiscoveredForm } from '@core/formDiscovery';
import { parseLocalhostUrl } from '@core/localhostGuard';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

function tryParseUrl(rawUrl: string): URL | null {
  try {
    return new URL(rawUrl);
  } catch {
    return null;
  }
}

/**
 * Passive detector for insecure transport, mixed content, and HTTP password forms.
 */
export const insecureTransportDetector: Detector = {
  id: 'insecure-transport',
  name: 'Insecure Transport & Mixed Content',
  severity: 'high',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    const findings: Finding[] = [];
    const hasPasswordField = form.fields.some((f) => f.type === 'password');

    const pageUrlObj = tryParseUrl(ctx.pageUrl);
    const actionUrlObj = tryParseUrl(form.resolvedAction);

    if (!form.actionValidation.validLocalhost && form.actionValidation.reason === 'EXTERNAL_HOST') {
      const isHttpExternal = actionUrlObj?.protocol === 'http:';
      findings.push({
        id: `${form.id}-external-action`,
        detectorId: 'insecure-transport',
        detectorName: 'Insecure Transport & Mixed Content',
        mode: 'passive',
        severity: isHttpExternal ? 'critical' : 'high',
        title: isHttpExternal
          ? 'Form submits over unencrypted HTTP to an external host'
          : 'Form submits to an external non-localhost host',
        explanation:
          'The resolved form action points outside localhost. Submitting form inputs to an external HTTP endpoint exposes credentials/data in cleartext, and external actions are blocked from active testing.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          'Use a relative path or trusted HTTPS API origin, and verify third-party form targets before deployment.',
        codeExample: `<form method="POST" action="/api/submit">\n  ...\n</form>`,
        owaspRef: 'OWASP A02:2021 - Cryptographic Failures',
        cweId: 'CWE-319',
        evidence: form.resolvedAction,
      });
    }

    if (pageUrlObj?.protocol === 'https:' && actionUrlObj?.protocol === 'http:') {
      findings.push({
        id: `${form.id}-mixed-content`,
        detectorId: 'insecure-transport',
        detectorName: 'Insecure Transport & Mixed Content',
        mode: 'passive',
        severity: 'high',
        title: 'Mixed content: HTTPS page submits form over HTTP',
        explanation:
          'Submitting a form from an HTTPS page to an HTTP action leaks submitted data in plaintext and triggers browser mixed-content warnings.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation: 'Change the form action URL to HTTPS.',
        codeExample: `<form method="POST" action="https://api.example.com/submit">`,
        owaspRef: 'OWASP A02:2021 - Cryptographic Failures',
        cweId: 'CWE-319',
        evidence: form.resolvedAction,
      });
    }

    const isLocalhostPage = parseLocalhostUrl(ctx.pageUrl) !== null;
    if (hasPasswordField && pageUrlObj?.protocol === 'http:') {
      findings.push({
        id: `${form.id}-http-password`,
        detectorId: 'insecure-transport',
        detectorName: 'Insecure Transport & Mixed Content',
        mode: 'passive',
        severity: isLocalhostPage ? 'info' : 'high',
        title: isLocalhostPage
          ? 'Password form served over HTTP on localhost (must use HTTPS in production)'
          : 'Password form served over unencrypted HTTP',
        explanation: isLocalhostPage
          ? 'Localhost is exempt during development, but browsers mark HTTP password forms as "Not Secure" and credentials are sent unencrypted if deployed without TLS.'
          : 'Serving a password field over plain HTTP exposes user credentials to network interception.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          'Ensure production deployments enforce HTTPS with HSTS (Strict-Transport-Security) and redirect all HTTP traffic to HTTPS.',
        codeExample: `Strict-Transport-Security: max-age=31536000; includeSubDomains`,
        owaspRef: 'OWASP A02:2021 - Cryptographic Failures',
        cweId: 'CWE-319',
        evidence: ctx.pageUrl,
      });
    }

    return findings;
  },
};
