import type { CanaryPayload } from '@payloads/types';

export const XSS_CANARY_VERSION = '1.0.0';

/**
 * Non-destructive XSS detection canaries.
 * Uses inert custom tags and attributes instead of executable script payloads.
 */
export const XSS_PAYLOADS: readonly CanaryPayload[] = [
  {
    id: 'xss-html-tag-canary',
    version: XSS_CANARY_VERSION,
    category: 'xss',
    context: 'html-body',
    description: 'Inert custom HTML element canary to detect unescaped HTML reflection.',
    template: '<zl-xss data-zl="{{CANARY}}"></zl-xss>',
    expectedDetection:
      'Response HTML contains an unescaped <zl-xss data-zl="..."> element parsed by DOMParser.',
  },
  {
    id: 'xss-attr-breakout-canary',
    version: XSS_CANARY_VERSION,
    category: 'xss',
    context: 'html-attribute',
    description: 'Double-quote attribute breakout canary with an inert data attribute.',
    template: '" data-zl-attr="{{CANARY}}" x="',
    expectedDetection:
      'Response DOM contains an element carrying the injected data-zl-attr attribute.',
  },
];
