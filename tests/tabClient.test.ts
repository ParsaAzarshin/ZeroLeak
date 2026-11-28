import { beforeEach, describe, expect, it, vi } from 'vitest';
import { discoverFormsInActiveTab, highlightElementInActiveTab } from '@core/tabClient';

function mockChromeForTabClient(
  tabUrl: string,
  allowedPorts: number[],
  sendMessageImpl?: () => Promise<unknown>,
) {
  const sendMessage = vi.fn(
    sendMessageImpl ??
      (async () => ({
        ok: true,
        discovery: {
          pageUrl: tabUrl,
          scannedAt: '2026-01-01T00:00:00.000Z',
          forms: [],
          orphanSensitiveInputCount: 0,
        },
      })),
  );

  const executeScript = vi.fn(async () => []);

  globalThis.chrome = {
    runtime: {
      getManifest: () =>
        ({
          version: '0.1.0',
          content_scripts: [{ matches: ['http://localhost/*'], js: ['assets/loader.js'] }],
        }) as unknown as chrome.runtime.Manifest,
    },
    scripting: {
      executeScript,
    },
    tabs: {
      query: vi.fn(async () => [{ id: 7, url: tabUrl }]),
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
      },
    },
  } as unknown as typeof chrome;

  return { sendMessage, executeScript };
}

describe('tabClient direct guarded messaging', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('refuses discovery, highlight, and script injection on non-localhost or disabled ports', async () => {
    const { sendMessage, executeScript } = mockChromeForTabClient(
      'https://example.com:4173/',
      [4173],
    );

    const res1 = await discoverFormsInActiveTab();
    expect(res1.ok).toBe(false);

    const res2 = await highlightElementInActiveTab('#login');
    expect(res2.ok).toBe(false);
    expect(sendMessage).not.toHaveBeenCalled();
    expect(executeScript).not.toHaveBeenCalled();
  });

  it('injects content script on demand and retries when receiving end does not exist on localhost', async () => {
    let callCount = 0;
    const { sendMessage, executeScript } = mockChromeForTabClient(
      'http://localhost:4173/',
      [4173],
      async () => {
        callCount += 1;
        if (callCount === 1) {
          throw new Error('Could not establish connection. Receiving end does not exist.');
        }
        return {
          ok: true,
          discovery: {
            pageUrl: 'http://localhost:4173/',
            scannedAt: '2026-01-01T00:00:00.000Z',
            forms: [],
            orphanSensitiveInputCount: 0,
          },
        };
      },
    );

    const res = await discoverFormsInActiveTab();
    expect(res.ok).toBe(true);
    expect(executeScript).toHaveBeenCalledWith({
      target: { tabId: 7 },
      files: ['assets/loader.js'],
    });
    expect(sendMessage).toHaveBeenCalledTimes(2);
  });

  it('returns clear error if content script remains unreachable after injection attempt', async () => {
    mockChromeForTabClient('http://localhost:4173/', [4173], async () => {
      throw new Error('Could not establish connection. Receiving end does not exist.');
    });

    const res = await discoverFormsInActiveTab();
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error).toMatch(/Reload the localhost tab once/);
    }
  });

  it('discovers forms directly on an enabled localhost tab', async () => {
    const { sendMessage } = mockChromeForTabClient('http://localhost:4173/', [4173]);

    const res = await discoverFormsInActiveTab();
    expect(res.ok).toBe(true);
    expect(sendMessage).toHaveBeenCalledWith(7, { type: 'CONTENT_DISCOVER_FORMS' });
  });
});
