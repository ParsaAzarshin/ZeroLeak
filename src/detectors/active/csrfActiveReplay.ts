import type { DiscoveredForm } from '@core/formDiscovery';
import type { ActiveDetector, ActiveDetectorContext, Finding } from '@detectors/types';
import { submitFormProbe } from '@detectors/active/submissionHelper';

/**
 * Active detector (18): Replays POST form submission without anti-CSRF token
 * (and with a cross-origin indicator header) to check whether the server rejects it.
 */
export const csrfActiveReplayDetector: ActiveDetector = {
  id: 'csrf-active-replay',
  name: 'CSRF Active Replay Check',
  severity: 'high',
  mode: 'active',
  async run(form: DiscoveredForm, ctx: ActiveDetectorContext): Promise<Finding[]> {
    if (form.isImplicitForm || !form.actionValidation.validLocalhost || form.method !== 'POST') {
      return [];
    }

    const res = await submitFormProbe(form, ctx.guardedFetch, {
      omitHiddenCsrf: true,
      extraHeaders: {
        'X-ZL-CSRF-Replay': '1',
      },
    });

    if (!res) {
      return [];
    }

    if (res.status >= 200 && res.status < 300) {
      return [
        {
          id: `${form.id}-csrf-active-accepted`,
          detectorId: 'csrf-active-replay',
          detectorName: 'CSRF Active Replay Check',
          mode: 'active',
          severity: 'high',
          title: `POST form accepted replayed request without CSRF token (HTTP ${res.status})`,
          explanation:
            'Replaying this POST form with hidden CSRF fields stripped returned a 2xx success response instead of rejecting with 401/403.',
          formId: form.id,
          elementSelector: form.selector,
          recommendation:
            'Enforce server-side anti-CSRF token verification on every state-changing POST request and check Origin/Sec-Fetch-Site headers.',
          codeExample: `if (!verifyCsrfToken(req.body._csrf, req.session.csrfSecret)) {\n  return res.status(403).json({ error: 'Invalid CSRF token' });\n}`,
          owaspRef: 'OWASP A01:2021 - Broken Access Control',
          cweId: 'CWE-352',
          evidence: `POST ${form.resolvedAction} without CSRF token returned HTTP ${res.status}`,
        },
      ];
    }

    return [];
  },
};
