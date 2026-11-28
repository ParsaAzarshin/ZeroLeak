import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

const TEXTUAL_TYPES = new Set(['text', 'search', 'email', 'url', 'tel', 'textarea', 'password']);

/**
 * Passive detector for missing client-side HTML validation attributes (hardening note).
 */
export const clientValidationDetector: Detector = {
  id: 'client-validation',
  name: 'Client-Side Validation Attributes',
  severity: 'info',
  mode: 'passive',
  run(form: DiscoveredForm, _ctx: DetectorContext): Finding[] {
    const findings: Finding[] = [];

    for (const field of form.fields) {
      if (!TEXTUAL_TYPES.has(field.type)) {
        continue;
      }

      const missingAttrs: string[] = [];
      if (field.maxLength === null) {
        missingAttrs.push('maxlength');
      }
      if (!field.required) {
        missingAttrs.push('required');
      }

      const labelHint = `${field.name ?? ''} ${field.id ?? ''}`.toLowerCase();
      if (field.type === 'text' && (labelHint.includes('email') || labelHint.includes('mail'))) {
        missingAttrs.push('type="email"');
      } else if (field.type === 'text' && labelHint.includes('url')) {
        missingAttrs.push('type="url"');
      }

      if (missingAttrs.length > 0) {
        findings.push({
          id: `${form.id}-${field.selector}-validation`,
          detectorId: 'client-validation',
          detectorName: 'Client-Side Validation Attributes',
          mode: 'passive',
          severity: 'info',
          title: `Input missing client-side validation hints (${missingAttrs.join(', ')})`,
          explanation:
            'While client-side validation is never a security boundary on its own, attributes like maxlength, required, pattern, and semantic types improve UX and catch malformed inputs early.',
          formId: form.id,
          elementSelector: field.selector,
          recommendation:
            'Add sensible maxlength/required/pattern attributes on the client AND enforce strict schema validation on the server.',
          codeExample: `<input type="email" name="email" maxlength="254" required />`,
          owaspRef: 'OWASP A03:2021 - Injection',
          cweId: 'CWE-20',
          evidence: `Missing: ${missingAttrs.join(', ')}`,
        });
      }
    }

    return findings;
  },
};
