import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

const SENSITIVE_HIDDEN_PATTERNS = [
  'price',
  'amount',
  'total',
  'cost',
  'discount',
  'role',
  'isadmin',
  'is_admin',
  'admin',
  'userid',
  'user_id',
  'accountid',
  'account_id',
  'permission',
  'privilege',
  'plan',
  'tier',
  'balance',
  'credit',
];

function looksTrustSensitive(nameOrId: string): boolean {
  const lower = nameOrId.toLowerCase();
  return SENSITIVE_HIDDEN_PATTERNS.some((pattern) => lower.includes(pattern));
}

/**
 * Passive detector for hidden fields holding trust-sensitive values (parameter tampering risk).
 */
export const hiddenFieldTamperingDetector: Detector = {
  id: 'hidden-field-tampering',
  name: 'Sensitive Hidden Fields',
  severity: 'medium',
  mode: 'passive',
  run(form: DiscoveredForm, _ctx: DetectorContext): Finding[] {
    const findings: Finding[] = [];

    for (const field of form.fields) {
      if (field.type !== 'hidden') {
        continue;
      }

      const identifier = `${field.name ?? ''} ${field.id ?? ''}`.trim();
      if (!identifier || !looksTrustSensitive(identifier)) {
        continue;
      }

      findings.push({
        id: `${form.id}-${field.selector}-hidden-tampering`,
        detectorId: 'hidden-field-tampering',
        detectorName: 'Sensitive Hidden Fields',
        mode: 'passive',
        severity: 'medium',
        title: `Trust-sensitive hidden input "${field.name ?? field.id}" detected`,
        explanation:
          'Hidden form fields can be modified trivially in browser DevTools or an intercepting proxy. Relying on client-supplied prices, roles, or user IDs causes parameter tampering vulnerabilities.',
        formId: form.id,
        elementSelector: field.selector,
        recommendation:
          'Derive user identity, authorization roles, and authoritative prices/totals strictly on the server from session/database state.',
        codeExample: `// Server-side: look up price & userId from authenticated session/DB\nconst userId = req.session.userId;\nconst item = await db.products.findById(req.body.productId);`,
        owaspRef: 'OWASP A04:2021 - Insecure Design',
        cweId: 'CWE-472',
        evidence: `name=${field.name ?? 'none'}, value=${field.valuePreview}`,
      });
    }

    return findings;
  },
};
