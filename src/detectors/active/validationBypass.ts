import type { DiscoveredForm } from '@core/formDiscovery';
import type { ActiveDetector, ActiveDetectorContext, Finding } from '@detectors/types';
import { getTestableFields, submitFormProbe } from '@detectors/active/submissionHelper';
import { getPayloadsByCategory } from '@payloads/index';

const STACK_TRACE_REGEX =
  /at\s+[\w.<>]+\s+\(.*:\d+:\d+\)|Traceback \(most recent call last\)|TypeError:|SyntaxError:|ReferenceError:/i;

/**
 * Active detector (19): Input validation bypass probes (oversized strings, null bytes, unicode).
 * Flags HTTP 500 responses or leaked stack traces.
 */
export const validationBypassDetector: ActiveDetector = {
  id: 'validation-bypass',
  name: 'Input Validation Bypass',
  severity: 'medium',
  mode: 'active',
  async run(form: DiscoveredForm, ctx: ActiveDetectorContext): Promise<Finding[]> {
    const fields = getTestableFields(form);
    if (fields.length === 0) return [];

    const probes = getPayloadsByCategory('validation-bypass');
    const findings: Finding[] = [];

    for (const field of fields) {
      for (const probe of probes) {
        const res = await submitFormProbe(form, ctx.guardedFetch, {
          overrideFieldName: field.name!,
          overrideValue: probe.template,
        });
        if (!res) continue;

        const leakedStack = STACK_TRACE_REGEX.test(res.bodyText);
        if (res.status >= 500 || leakedStack) {
          findings.push({
            id: `${form.id}-${field.name}-${probe.id}`,
            detectorId: 'validation-bypass',
            detectorName: 'Input Validation Bypass',
            mode: 'active',
            severity: leakedStack ? 'high' : 'medium',
            title: `Unhandled server error or stack trace via "${field.name}" (${probe.id})`,
            explanation:
              'Submitting an oversized or malformed probe caused HTTP 500 or exposed an internal stack trace, indicating missing server-side input validation and error handling.',
            formId: form.id,
            elementSelector: field.selector,
            recommendation:
              'Validate input length, character set, and types on the server (returning 400 Bad Request) and suppress stack traces in responses.',
            codeExample: `if (typeof input !== 'string' || input.length > 256 || input.includes('\\0')) {\n  return res.status(400).json({ error: 'Invalid input' });\n}`,
            owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
            cweId: 'CWE-20',
            evidence: `HTTP ${res.status}${leakedStack ? ' + stack trace leaked' : ''}`,
          });
          break;
        }
      }
    }

    return findings;
  },
};
