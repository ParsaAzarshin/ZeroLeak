import { evaluatePageAccess } from './localhostGuard';
import type {
  BackgroundDiscoveryResponse,
  BackgroundHighlightResponse,
  BackgroundScanResponse,
  ContentDiscoveryResponse,
  ContentHighlightResponse,
  ContentRequest,
  ContentScanResponse,
} from './messaging';
import { getSettings } from './settings';
import type { PageAccessStatus } from './types';

const INJECTION_SETTLE_DELAY_MS = 100;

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

function isMissingReceiverError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes('Receiving end does not exist');
}

/**
 * Programmatically injects the declared content script into an already-open
 * allowlisted localhost tab if static injection has not attached yet.
 */
async function ensureContentScriptInjected(tabId: number): Promise<void> {
  if (!chrome.scripting?.executeScript) {
    return;
  }

  const manifest = chrome.runtime?.getManifest?.();
  const contentFiles = manifest?.content_scripts?.[0]?.js ?? [];
  if (contentFiles.length === 0) {
    return;
  }

  await chrome.scripting.executeScript({
    target: { tabId },
    files: contentFiles,
  });

  // Allow CRXJS module loader a brief moment to import and register the listener
  await new Promise((resolve) => setTimeout(resolve, INJECTION_SETTLE_DELAY_MS));
}

async function sendTabMessageWithInjectionFallback<TResponse>(
  tabId: number,
  message: ContentRequest,
): Promise<TResponse | undefined> {
  try {
    return (await chrome.tabs.sendMessage(tabId, message)) as TResponse | undefined;
  } catch (err: unknown) {
    if (!isMissingReceiverError(err)) {
      throw err;
    }
    await ensureContentScriptInjected(tabId);
    return (await chrome.tabs.sendMessage(tabId, message)) as TResponse | undefined;
  }
}

/**
 * Discovers forms on the active tab after verifying localhost and port allowlist rules.
 */
export async function discoverFormsInActiveTab(): Promise<BackgroundDiscoveryResponse> {
  const { tabId, status } = await getActiveTabContext();
  if (!status.allowed || tabId === null) {
    return {
      ok: false,
      error: status.statusLabel,
    };
  }

  try {
    const response = await sendTabMessageWithInjectionFallback<ContentDiscoveryResponse>(tabId, {
      type: 'CONTENT_DISCOVER_FORMS',
    });

    if (!response) {
      return {
        ok: false,
        error: 'No response from page content script. Reload the localhost tab once and try again.',
      };
    }

    if (!response.ok) {
      return {
        ok: false,
        error: response.error,
      };
    }

    return { ok: true, status, discovery: response.discovery };
  } catch (err: unknown) {
    const details = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: `Could not reach the page content script. Reload the localhost tab once and try again. (${details})`,
    };
  }
}

/**
 * Runs a passive vulnerability scan on the active localhost tab after verifying
 * localhost, port allowlist, and passiveEnabled settings.
 */
export async function runPassiveScanInActiveTab(): Promise<BackgroundScanResponse> {
  const { tabId, status } = await getActiveTabContext();
  if (!status.allowed || tabId === null) {
    return {
      ok: false,
      error: status.statusLabel,
    };
  }
  if (!status.canScanPassive) {
    return {
      ok: false,
      error: 'Passive scanning is disabled in ZeroLeak Settings.',
    };
  }

  try {
    const response = await sendTabMessageWithInjectionFallback<ContentScanResponse>(tabId, {
      type: 'CONTENT_RUN_PASSIVE_SCAN',
    });

    if (!response) {
      return {
        ok: false,
        error: 'No response from page content script. Reload the localhost tab once and try again.',
      };
    }

    if (!response.ok) {
      return {
        ok: false,
        error: response.error,
      };
    }

    return { ok: true, status, report: response.report };
  } catch (err: unknown) {
    const details = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: `Could not reach the page content script. Reload the localhost tab once and try again. (${details})`,
    };
  }
}

/**
 * Runs an active canary scan on the active localhost tab after verifying
 * localhost, port allowlist, and activeEnabled settings.
 */
export async function runActiveScanInActiveTab(): Promise<BackgroundScanResponse> {
  const { tabId, status } = await getActiveTabContext();
  if (!status.allowed || tabId === null) {
    return {
      ok: false,
      error: status.statusLabel,
    };
  }
  if (!status.canScanActive) {
    return {
      ok: false,
      error: 'Active scanning is disabled in ZeroLeak Settings.',
    };
  }

  try {
    const response = await sendTabMessageWithInjectionFallback<ContentScanResponse>(tabId, {
      type: 'CONTENT_RUN_ACTIVE_SCAN',
    });

    if (!response) {
      return {
        ok: false,
        error: 'No response from page content script. Reload the localhost tab once and try again.',
      };
    }

    if (!response.ok) {
      return {
        ok: false,
        error: response.error,
      };
    }

    return { ok: true, status, report: response.report };
  } catch (err: unknown) {
    const details = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: `Could not reach the page content script. Reload the localhost tab once and try again. (${details})`,
    };
  }
}

/**
 * Requests the content script on the active localhost tab to highlight a matching element.
 */
export async function highlightElementInActiveTab(
  selector: string,
): Promise<BackgroundHighlightResponse> {
  const { tabId, status } = await getActiveTabContext();
  if (!status.allowed || tabId === null) {
    return {
      ok: false,
      error: status.statusLabel,
    };
  }

  try {
    const response = await sendTabMessageWithInjectionFallback<ContentHighlightResponse>(tabId, {
      type: 'CONTENT_HIGHLIGHT_ELEMENT',
      selector,
    });

    if (!response) {
      return {
        ok: false,
        error: 'No response from page content script. Reload the localhost tab once and try again.',
      };
    }

    if (!response.ok) {
      return {
        ok: false,
        error: response.error,
      };
    }

    return { ok: true, found: response.found };
  } catch (err: unknown) {
    const details = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: `Could not reach the page content script. Reload the localhost tab once and try again. (${details})`,
    };
  }
}
