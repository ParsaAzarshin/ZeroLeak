import type { DiscoveredForm } from '@core/formDiscovery';
import { assertLocalhostRuntime } from '@core/localhostGuard';
import type { ActiveDetector, ActiveDetectorContext, Finding } from '@detectors/types';
import { getTestableFields, submitFormProbe } from '@detectors/active/submissionHelper';
import { hasUnescapedXssCanary } from '@detectors/active/xssReflectedDom';
import { XSS_PAYLOADS, materializePayload } from '@payloads/index';

/**
 * Active detector (14): Stored XSS indicator.
 * Submits a unique inert canary on POST forms, then re-fetches the page to see
 * whether the canary persists unescaped.
 */
export const xssStoredIndicatorDetector: ActiveDetector = {
  id: 'xss-stored-indicator',
  name: 'Stored XSS Indicator',
  severity: 'critical',
  mode: 'active',
  async run(form: DiscoveredForm, ctx: ActiveDetectorContext): Promise<Finding[]> {
    if (form.isImplicitForm || !form.actionValidation.validLocalhost || form.method === 'GET') {
      return [];
    }

    const fields = getTestableFields(form);
    const htmlPayload = XSS_PAYLOADS[0];
    if (fields.length === 0 || !htmlPayload) {
      return [];
    }

    const findings: Finding[] = [];
    const safePageUrl = assertLocalhostRuntime(ctx.pageUrl).url;

    for (const field of fields) {
      const token = `${ctx.canaryPrefix}-stored-${form.id}-${field.name}`;
      const canaryValue = materializePayload(htmlPayload, token);

      const postRes = await submitFormProbe(form, ctx.guardedFetch, {
        overrideFieldName: field.name!,
        overrideValue: canaryValue,
      });

      if (!postRes) continue;

      const reloadRes = await ctx.guardedFetch(safePageUrl, {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });
      const reloadHtml = await reloadRes.text();

      if (hasUnescapedXssCanary(reloadHtml, token)) {
        findings.push({
          id: `${form.id}-${field.name}-stored-xss`,
          detectorId: 'xss-stored-indicator',
          detectorName: 'Stored XSS Indicator',
          mode: 'active',
          severity: 'critical',
          title: `Potential Stored XSS: canary from "${field.name}" persisted unescaped`,
          explanation:
            'After submitting an inert HTML canary and reloading the page via GET, the canary tag rendered unescaped in the HTML response.',
          formId: form.id,
          elementSelector: field.selector,
          recommendation:
            'Sanitize or output-encode stored user content on render and avoid raw HTML template interpolation.',
          codeExample: `// Render user comments as escaped text, not raw HTML:\n<li>{escapeHtml(comment.text)}</li>`,
          owaspRef: 'OWASP A03:2021 - Injection',
          cweId: 'CWE-79',
          evidence: `Persisted canary token=${token} on GET ${safePageUrl}`,
        });
      }
    }

    return findings;
  },
};
