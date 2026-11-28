import type { DiscoveredForm } from '@core/formDiscovery';
import type { ActiveDetector, ActiveDetectorContext, Finding } from '@detectors/types';
import { getTestableFields, submitFormProbe } from '@detectors/active/submissionHelper';
import { getPayloadsByCategory } from '@payloads/index';

/**
 * Active detector (16): HTML / Server-Side Template Injection (SSTI) math probe ({{7*7}}, ${7*7}).
 */
export const templateInjectionDetector: ActiveDetector = {
  id: 'template-injection',
  name: 'HTML / Template Injection',
  severity: 'high',
  mode: 'active',
  async run(form: DiscoveredForm, ctx: ActiveDetectorContext): Promise<Finding[]> {
    const fields = getTestableFields(form);
    if (fields.length === 0) return [];

    const baselineRes = await submitFormProbe(form, ctx.guardedFetch);
    if (!baselineRes) return [];
    const baselineHas49 = baselineRes.bodyText.includes('49');

    const probes = getPayloadsByCategory('template-injection');
    const findings: Finding[] = [];

    for (const field of fields) {
      for (const probe of probes) {
        const res = await submitFormProbe(form, ctx.guardedFetch, {
          overrideFieldName: field.name!,
          overrideValue: probe.template,
        });

        if (
          res &&
          !baselineHas49 &&
          res.bodyText.includes('49') &&
          !res.bodyText.includes(probe.template)
        ) {
          findings.push({
            id: `${form.id}-${field.name}-${probe.id}`,
            detectorId: 'template-injection',
            detectorName: 'HTML / Template Injection',
            mode: 'active',
            severity: 'high',
            title: `Template expression evaluated on "${field.name}" (${probe.template} -> 49)`,
            explanation:
              'The server or client template engine evaluated a harmless arithmetic probe into "49", indicating user input is interpreted as template syntax.',
            formId: form.id,
            elementSelector: field.selector,
            recommendation:
              'Pass user input strictly as template data/context variables rather than compiling user strings as templates.',
            codeExample: `// Safe: pass as data variable, never template.compile(userInput)\nres.render('search', { query: req.query.q });`,
            owaspRef: 'OWASP A03:2021 - Injection',
            cweId: 'CWE-1336',
            evidence: `${probe.template} evaluated to 49`,
          });
          break;
        }
      }
    }

    return findings;
  },
};
