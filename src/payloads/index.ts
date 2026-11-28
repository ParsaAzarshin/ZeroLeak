import { INJECTION_PAYLOADS } from '@payloads/injection';
import type { CanaryPayload, PayloadCategory } from '@payloads/types';
import { XSS_PAYLOADS } from '@payloads/xss';

export const PAYLOAD_LIBRARY_VERSION = '1.0.0';

/**
 * All built-in detection-only canary payloads grouped across categories.
 */
export const ALL_PAYLOADS: readonly CanaryPayload[] = [...XSS_PAYLOADS, ...INJECTION_PAYLOADS];

/**
 * Returns canary payloads filtered by category.
 */
export function getPayloadsByCategory(category: PayloadCategory): readonly CanaryPayload[] {
  return ALL_PAYLOADS.filter((payload) => payload.category === category);
}

/**
 * Substitutes a unique canary token into a payload template.
 */
export function materializePayload(payload: CanaryPayload, canaryToken: string): string {
  return payload.template.replaceAll('{{CANARY}}', canaryToken);
}

export type { CanaryPayload, PayloadCategory, PayloadContext } from '@payloads/types';
export { INJECTION_PAYLOADS } from '@payloads/injection';
export { XSS_PAYLOADS } from '@payloads/xss';
