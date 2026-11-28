import type { DiscoveredForm } from '@core/formDiscovery';
import type { ActiveDetector, ActiveDetectorContext, Finding } from '@detectors/types';
import { getTestableFields, submitFormProbe } from '@detectors/active/submissionHelper';
import { XSS_PAYLOADS, materializePayload } from '@payloads/index';

/**
 * Checks if an inert XSS canary parsed as an unescaped HTML tag or attribute in the response.
 */
export function hasUnescapedXssCanary(html: string, canaryToken: string): boolean {
  if (!html.includes(canaryToken)) {
    return false;
  }

  const parsed = new DOMParser().parseFromString(html, 'text/html');
  return Boolean(
    parsed.querySelector(`zl-xss[data-zl="${canaryToken}"]`) ||
    parsed.querySelector(`[data-zl-attr="${canaryToken}"]`),
  );
}

/**
 * Active detector (13): Reflected / DOM XSS detection via harmless canary markers.
 */
export const xssReflectedDomDetector: ActiveDetector = {
  id: 'xss-reflected-dom',
  name: 'Reflected / DOM XSS Canaries',
  severity: 'critical',
  mode: 'active',
  async run(form: DiscoveredForm, ctx: ActiveDetectorContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const fields = getTestableFields(form);

    for (const field of fields) {
      for (const payload of XSS_PAYLOADS) {
        const token = `${ctx.canaryPrefix}-${form.id}-${field.name}-${payload.id}`;
        const canaryValue = materializePayload(payload, token);

        const res = await submitFormProbe(form, ctx.guardedFetch, {
          overrideFieldName: field.name!,
          overrideValue: canaryValue,
        });

        if (res && hasUnescapedXssCanary(res.bodyText, token)) {
          findings.push({
            id: `${form.id}-${field.name}-${payload.id}`,
            detectorId: 'xss-reflected-dom',
            detectorName: 'Reflected / DOM XSS Canaries',
            mode: 'active',
            severity: 'critical',
            title: `Unescaped XSS canary reflected via "${field.name}" (${payload.context})`,
            explanation:
              'A harmless HTML/attribute canary marker submitted to this field was returned unescaped and parsed into active DOM structure in the response.',
            formId: form.id,
            elementSelector: field.selector,
            recommendation:
              'Context-encode all untrusted output (React JSX text escaping, HTML entity encoding, and never inject raw user input into innerHTML or template literals).',
            codeExample: `// Safe in React JSX (auto-escaped):\n<p>Search results for: {query}</p>`,
            owaspRef: 'OWASP A03:2021 - Injection',
            cweId: 'CWE-79',
            evidence: `payloadId=${payload.id}, token=${token}`,
          });
          break;
        }
      }
    }

    return findings;
  },
};
