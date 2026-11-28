import { beforeEach, describe, expect, it, vi } from 'vitest';
import { handleBackgroundMessage } from '@background/index';

function installChromeMocks(activeTabUrl: string, allowedPorts: number[]) {
  const sendMessage = vi.fn(async (_tabId: number, msg: { type: string }) => {
    if (msg.type === 'CONTENT_DISCOVER_FORMS') {
      return {
        ok: true,
        discovery: {
          pageUrl: activeTabUrl,
          scannedAt: '2026-01-01T00:00:00.000Z',
          forms: [],
          orphanSensitiveInputCount: 0,
        },
      };
    }
    return { ok: true, found: true };
  });

  globalThis.chrome = {
    tabs: {
      query: vi.fn(async () => [{ id: 42, url: activeTabUrl }]),
      sendMessage,
    },
    storage: {
      sync: {
        get: async (key: string) => ({
          [key]: {
            allowedPorts,
            passiveEnabled: true,
            activeEnabled: false,
            detectorToggles: {},
          },
        }),
        set: async () => undefined,
      },
    },
  } as unknown as typeof chrome;

  return { sendMessage };
}

describe('background message routing & guard', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('refuses DISCOVER_FORMS and HIGHLIGHT_ELEMENT on non-localhost tabs without messaging tab', async () => {
    const { sendMessage } = installChromeMocks('https://example.com:3000/login', [3000]);

    const discoveryRes = await handleBackgroundMessage({ type: 'DISCOVER_FORMS' });
    expect(discoveryRes.ok).toBe(false);

    const highlightRes = await handleBackgroundMessage({
      type: 'HIGHLIGHT_ELEMENT',
      selector: '#login',
    });
    expect(highlightRes.ok).toBe(false);
    expect(sendMessage).not.toHaveBeenCalled();
  });

  it('refuses DISCOVER_FORMS on localhost ports not in allowlist', async () => {
    const { sendMessage } = installChromeMocks('http://localhost:5173/', [3000]);

    const discoveryRes = await handleBackgroundMessage({ type: 'DISCOVER_FORMS' });
    expect(discoveryRes.ok).toBe(false);
    expect(sendMessage).not.toHaveBeenCalled();
  });

  it('forwards DISCOVER_FORMS and HIGHLIGHT_ELEMENT to allowlisted localhost tab', async () => {
    const { sendMessage } = installChromeMocks('http://localhost:3000/signup', [3000]);

    const discoveryRes = await handleBackgroundMessage({ type: 'DISCOVER_FORMS' });
    expect(discoveryRes.ok).toBe(true);
    expect(sendMessage).toHaveBeenCalledWith(42, { type: 'CONTENT_DISCOVER_FORMS' });

    const highlightRes = await handleBackgroundMessage({
      type: 'HIGHLIGHT_ELEMENT',
      selector: '#signup-form',
    });
    expect(highlightRes).toEqual({ ok: true, found: true });
    expect(sendMessage).toHaveBeenCalledWith(42, {
      type: 'CONTENT_HIGHLIGHT_ELEMENT',
      selector: '#signup-form',
    });
  });
});
