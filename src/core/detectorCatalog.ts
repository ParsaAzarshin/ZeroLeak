import type { DetectorMetadata } from './types';

/**
 * Catalog of all ZeroLeak passive and active detectors.
 * Used by Settings/Options UI and matched by detector implementations in Phase 3 & 5.
 */
export const DETECTOR_CATALOG: readonly DetectorMetadata[] = [
  // Passive detectors (1-12)
  {
    id: 'csrf-passive',
    name: 'CSRF Protection Hints',
    mode: 'passive',
    defaultSeverity: 'high',
    description: 'Detects POST forms missing anti-CSRF tokens or state-changing GET forms.',
  },
  {
    id: 'insecure-transport',
    name: 'Insecure Transport & Mixed Content',
    mode: 'passive',
    defaultSeverity: 'high',
    description: 'Flags HTTP form actions to non-localhost hosts and password fields on HTTP.',
  },
  {
    id: 'sensitive-fields',
    name: 'Password & Sensitive Field Hygiene',
    mode: 'passive',
    defaultSeverity: 'medium',
    description:
      'Checks missing autocomplete hints, GET passwords, or plain text sensitive inputs.',
  },
  {
    id: 'client-validation',
    name: 'Client-Side Validation Attributes',
    mode: 'passive',
    defaultSeverity: 'info',
    description: 'Notes missing maxlength, pattern, required, or semantic input types.',
  },
  {
    id: 'clickjacking',
    name: 'Clickjacking Protection',
    mode: 'passive',
    defaultSeverity: 'medium',
    description: 'Checks for missing X-Frame-Options or CSP frame-ancestors headers.',
  },
  {
    id: 'security-headers',
    name: 'CSP & Security Headers',
    mode: 'passive',
    defaultSeverity: 'medium',
    description: 'Checks Content-Security-Policy, X-Content-Type-Options, and Referrer-Policy.',
  },
  {
    id: 'dangerous-dom',
    name: 'Dangerous DOM Patterns',
    mode: 'passive',
    defaultSeverity: 'high',
    description:
      'Flags inline event handlers, javascript: URLs, innerHTML heuristics, and unsafe target=_blank.',
  },
  {
    id: 'sri-check',
    name: 'Subresource Integrity (SRI)',
    mode: 'passive',
    defaultSeverity: 'low',
    description: 'Detects third-party scripts or stylesheets missing integrity attributes.',
  },
  {
    id: 'hidden-field-tampering',
    name: 'Sensitive Hidden Fields',
    mode: 'passive',
    defaultSeverity: 'medium',
    description: 'Flags hidden inputs holding trust-sensitive names like price, role, or isAdmin.',
  },
  {
    id: 'open-redirect-hints',
    name: 'Open Redirect Parameter Hints',
    mode: 'passive',
    defaultSeverity: 'medium',
    description: 'Flags unvalidated redirect/next/returnUrl hidden fields or query parameters.',
  },
  {
    id: 'cookie-flags',
    name: 'JS-Readable Cookie Exposure',
    mode: 'passive',
    defaultSeverity: 'low',
    description: 'Detects cookies readable via document.cookie that may lack HttpOnly/Secure.',
  },
  {
    id: 'file-upload-hardening',
    name: 'File Upload Hardening',
    mode: 'passive',
    defaultSeverity: 'low',
    description: 'Checks file inputs missing accept restrictions or client-side size validation.',
  },

  // Active detectors (13-19)
  {
    id: 'xss-reflected-dom',
    name: 'Reflected / DOM XSS Canaries',
    mode: 'active',
    defaultSeverity: 'critical',
    description: 'Submits harmless canary markers to detect unescaped reflection or execution.',
  },
  {
    id: 'xss-stored-indicator',
    name: 'Stored XSS Indicator',
    mode: 'active',
    defaultSeverity: 'critical',
    description: 'Checks whether submitted canary markers persist unescaped after reload.',
  },
  {
    id: 'sqli-nosqli-indicator',
    name: 'SQL / NoSQL Injection Indicators',
    mode: 'active',
    defaultSeverity: 'critical',
    description: 'Sends benign syntax probes and inspects responses for database error leaks.',
  },
  {
    id: 'template-injection',
    name: 'HTML / Template Injection',
    mode: 'active',
    defaultSeverity: 'high',
    description: 'Tests benign template expressions like {{7*7}} for server/client evaluation.',
  },
  {
    id: 'header-path-probes',
    name: 'CRLF & Path Traversal Probes',
    mode: 'active',
    defaultSeverity: 'high',
    description: 'Sends detection-only traversal/CRLF probes in reflected parameters.',
  },
  {
    id: 'csrf-active-replay',
    name: 'CSRF Active Replay Check',
    mode: 'active',
    defaultSeverity: 'high',
    description: 'Replays POST submission without anti-CSRF token to check server rejection.',
  },
  {
    id: 'validation-bypass',
    name: 'Input Validation Bypass',
    mode: 'active',
    defaultSeverity: 'medium',
    description: 'Tests oversized/unexpected inputs to detect 500 errors or stack trace leaks.',
  },
] as const;
