import { describe, expect, it } from 'vitest';
import {
  ALL_PAYLOADS,
  INJECTION_PAYLOADS,
  PAYLOAD_LIBRARY_VERSION,
  XSS_PAYLOADS,
  getPayloadsByCategory,
  materializePayload,
} from '@payloads/index';

describe('canary payload library', () => {
  it('exposes a versioned collection with unique ids and expected detection metadata', () => {
    expect(PAYLOAD_LIBRARY_VERSION).toBe('1.0.0');
    expect(ALL_PAYLOADS.length).toBe(XSS_PAYLOADS.length + INJECTION_PAYLOADS.length);

    const ids = new Set(ALL_PAYLOADS.map((p) => p.id));
    expect(ids.size).toBe(ALL_PAYLOADS.length);

    for (const payload of ALL_PAYLOADS) {
      expect(payload.expectedDetection.length).toBeGreaterThan(10);
      expect(payload.description.length).toBeGreaterThan(10);
      // Safety guarantee: no executable <script> tags or alert() calls in canaries
      expect(payload.template.toLowerCase()).not.toContain('<script');
      expect(payload.template.toLowerCase()).not.toContain('alert(');
    }
  });

  it('filters by category and materializes unique canary tokens', () => {
    const xss = getPayloadsByCategory('xss');
    expect(xss).toHaveLength(2);
    expect(materializePayload(xss[0], 'abc123')).toContain('data-zl="abc123"');
    expect(getPayloadsByCategory('template-injection')).toHaveLength(2);
  });
});
