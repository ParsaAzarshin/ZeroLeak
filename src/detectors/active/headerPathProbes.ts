import type { DiscoveredForm } from '@core/formDiscovery';
import type { ActiveDetector, ActiveDetectorContext, Finding } from '@detectors/types';
import { getTestableFields, submitFormProbe } from '@detectors/active/submissionHelper';
import { getPayloadsByCategory } from '@payloads/index';

const PATH_ERROR_REGEX = /ENOENT|no such file or directory|cannot find the path|path traversal/i;

/**
 * Active detector (17): Header/CRLF and path-traversal indicators (detection only).
 */
export const headerPathProbesDetector: ActiveDetector = {
  id: 'header-path-probes',
  name: 'CRLF & Path Traversal Probes',
  severity: 'high',
  mode: 'active',
  async run(form: DiscoveredForm, ctx: ActiveDetectorContext): Promise<Finding[]> {
    const fields = getTestableFields(form);
    if (fields.length === 0) return [];

    const crlfProbes = getPayloadsByCategory('header-crlf');
    const pathProbes = getPayloadsByCategory('path-traversal');
    const findings: Finding[] = [];

    for (const field of fields) {
      for (const probe of crlfProbes) {
        const res = await submitFormProbe(form, ctx.guardedFetch, {
          overrideFieldName: field.name!,
          overrideValue: probe.template,
        });
        if (res && res.headers['x-zl-crlf'] === '1') {
          findings.push({
            id: `${form.id}-${field.name}-${probe.id}`,
            detectorId: 'header-path-probes',
            detectorName: 'CRLF & Path Traversal Probes',
            mode: 'active',
            severity: 'high',
            title: `CRLF / Header injection indicator via "${field.name}"`,
            explanation:
              'Injecting CR/LF characters caused the server to emit a custom X-ZL-CRLF response header.',
            formId: form.id,
            elementSelector: field.selector,
            recommendation:
              'Strip or reject CR/LF characters (\\r, \\n) before placing user input in any HTTP response header.',
            codeExample: `const safeVal = String(input).replace(/[\\r\\n]/g, '');`,
            owaspRef: 'OWASP A03:2021 - Injection',
            cweId: 'CWE-113',
            evidence: 'Response contained X-ZL-CRLF: 1',
          });
        }
      }

      for (const probe of pathProbes) {
        const res = await submitFormProbe(form, ctx.guardedFetch, {
          overrideFieldName: field.name!,
          overrideValue: probe.template,
        });
        if (res && PATH_ERROR_REGEX.test(res.bodyText)) {
          findings.push({
            id: `${form.id}-${field.name}-${probe.id}`,
            detectorId: 'header-path-probes',
            detectorName: 'CRLF & Path Traversal Probes',
            mode: 'active',
            severity: 'high',
            title: `Filesystem path error leak via "${field.name}"`,
            explanation:
              'Submitting a relative traversal probe triggered a filesystem path error (e.g. ENOENT), indicating user input reaches file-system path resolution.',
            formId: form.id,
            elementSelector: field.selector,
            recommendation:
              'Map allowed file keys via an allowlist or resolve paths with path.basename / strict base-directory prefix checks.',
            codeExample: `const safePath = path.resolve(BASE_DIR, path.basename(filename));`,
            owaspRef: 'OWASP A01:2021 - Broken Access Control',
            cweId: 'CWE-22',
            evidence: 'Filesystem error string matched in response body',
          });
        }
      }
    }

    return findings;
  },
};
