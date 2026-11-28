import { beforeEach, describe, expect, it, vi } from 'vitest';
import { bootstrapContentScript, handleContentMessage } from '@content/index';
import { clearHighlight, highlightElementOnPage } from '@content/highlighter';
import { SETTINGS_STORAGE_KEY } from '@core/settings';

function setupMockStorage(allowedPorts: number[]) {
  globalThis.chrome = {
    runtime: {
      onMessage: {
        addListener: vi.fn(),
      },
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
}

describe('content script runtime guard & highlighter', () => {
  beforeEach(() => {
    setupMockStorage([3000]);
  });

  it('refuses to bootstrap listener on non-localhost origins', () => {
    expect(bootstrapContentScript('https://example.com/login', document)).toBe(false);
    expect(bootstrapContentScript('http://localhost.evil.com:3000/', document)).toBe(false);
    expect(bootstrapContentScript('http://127.0.0.2:3000/', document)).toBe(false);
    expect(chrome.runtime.onMessage.addListener).not.toHaveBeenCalled();
  });

  it('bootstraps listener only on localhost origins', () => {
    expect(bootstrapContentScript('http://localhost:3000/', document)).toBe(true);
    expect(chrome.runtime.onMessage.addListener).toHaveBeenCalledTimes(1);
  });

  it('refuses message handling on non-localhost URLs and non-enabled ports', async () => {
    const doc = new DOMParser().parseFromString('<form id="f1"></form>', 'text/html');

    const nonLocal = await handleContentMessage(
      { type: 'CONTENT_DISCOVER_FORMS' },
      'https://example.com:3000/',
      doc,
    );
    expect(nonLocal).toMatchObject({ ok: false });

    const disabledPort = await handleContentMessage(
      { type: 'CONTENT_DISCOVER_FORMS' },
      'http://localhost:5173/',
      doc,
    );
    expect(disabledPort).toMatchObject({ ok: false });
  });

  it('discovers forms and highlights elements when localhost + port are enabled', async () => {
    const doc = new DOMParser().parseFromString(
      '<body><form id="f1"><input name="user" /></form></body>',
      'text/html',
    );

    const res = await handleContentMessage(
      { type: 'CONTENT_DISCOVER_FORMS' },
      `http://localhost:3000/${SETTINGS_STORAGE_KEY}`,
      doc,
    );
    expect(res.ok).toBe(true);
    if (res.ok && 'discovery' in res) {
      expect(res.discovery.forms).toHaveLength(1);
    }

    const highlighted = highlightElementOnPage(doc, '#f1', 5000);
    expect(highlighted).toBe(true);
    expect(doc.getElementById('f1')?.getAttribute('data-zl-highlighted')).toBe('true');
    expect(doc.getElementById('zl-highlight-badge')).toBeTruthy();

    clearHighlight(doc);
    expect(doc.getElementById('f1')?.getAttribute('data-zl-highlighted')).toBeNull();
    expect(doc.getElementById('zl-highlight-badge')).toBeNull();
  });
});
