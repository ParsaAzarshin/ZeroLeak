import { evaluatePageAccess } from '@core/localhostGuard';
import type {
  BackgroundRequest,
  BackgroundResponse,
  ContentDiscoveryResponse,
  ContentHighlightResponse,
} from '@core/messaging';
import { getSettings, initializeDefaultSettings } from '@core/settings';
import type { PageAccessStatus } from '@core/types';

/**
 * Resolves the active browser tab and evaluates localhost + port allowlist access.
 */
export async function getActiveTabContext(): Promise<{
  tabId: number | null;
  status: PageAccessStatus;
}> {
  const [settings, tabs] = await Promise.all([
    getSettings(),
    chrome.tabs.query({ active: true, currentWindow: true }),
  ]);
  const activeTab = tabs[0];
  const activeUrl = activeTab?.url ?? '';
  return {
    tabId: activeTab?.id ?? null,
    status: evaluatePageAccess(activeUrl, settings),
  };
}

/**
 * Handles requests from extension UI surfaces (Popup / Options / Side Panel).
 * Enforces the localhost and port allowlist guard before messaging any tab.
 */
export async function handleBackgroundMessage(
  message: BackgroundRequest,
): Promise<BackgroundResponse> {
  const { tabId, status } = await getActiveTabContext();

  if (message.type === 'GET_ACTIVE_TAB_STATUS') {
    return { ok: true, status };
  }

  if (!status.allowed || tabId === null) {
    return {
      ok: false,
      error: status.statusLabel,
    };
  }

  if (message.type === 'DISCOVER_FORMS') {
    try {
      const response = (await chrome.tabs.sendMessage(tabId, {
        type: 'CONTENT_DISCOVER_FORMS',
      })) as ContentDiscoveryResponse | undefined;

      if (!response?.ok) {
        return {
          ok: false,
          error: response?.error ?? 'No response from content script.',
        };
      }
      return { ok: true, status, discovery: response.discovery };
    } catch {
      return {
        ok: false,
        error:
          'Could not reach the page content script. Reload the localhost tab once and try again.',
      };
    }
  }

  if (message.type === 'HIGHLIGHT_ELEMENT') {
    try {
      const response = (await chrome.tabs.sendMessage(tabId, {
        type: 'CONTENT_HIGHLIGHT_ELEMENT',
        selector: message.selector,
      })) as ContentHighlightResponse | undefined;

      if (!response?.ok) {
        return {
          ok: false,
          error: response?.error ?? 'Failed to highlight element.',
        };
      }
      return { ok: true, found: response.found };
    } catch {
      return {
        ok: false,
        error:
          'Could not reach the page content script. Reload the localhost tab once and try again.',
      };
    }
  }

  return { ok: false, error: 'Unsupported background message.' };
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onInstalled) {
  chrome.runtime.onInstalled.addListener((details) => {
    void initializeDefaultSettings();
    console.log(
      `[ZeroLeak] Extension ${details.reason} (v${chrome.runtime.getManifest().version})`,
    );
  });
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener(
    (message: BackgroundRequest, _sender, sendResponse: (response: BackgroundResponse) => void) => {
      if (
        message?.type === 'GET_ACTIVE_TAB_STATUS' ||
        message?.type === 'DISCOVER_FORMS' ||
        message?.type === 'HIGHLIGHT_ELEMENT'
      ) {
        void handleBackgroundMessage(message)
          .then(sendResponse)
          .catch((err: unknown) =>
            sendResponse({
              ok: false,
              error: err instanceof Error ? err.message : 'Unknown background error',
            }),
          );
        return true;
      }
      return false;
    },
  );
}
