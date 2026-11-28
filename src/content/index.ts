import { discoverForms } from '@core/formDiscovery';
import { evaluatePageAccess, parseLocalhostUrl } from '@core/localhostGuard';
import type {
  ContentDiscoveryResponse,
  ContentHighlightResponse,
  ContentRequest,
  ContentScanResponse,
} from '@core/messaging';
import { runActiveScan, runPassiveScan } from '@core/scanner';
import { getSettings } from '@core/settings';
import { clearHighlight, highlightElementOnPage } from './highlighter';

const CONTENT_BOOTSTRAPPED_FLAG = '__zlContentBootstrapped';

/**
 * Handles content script requests only after verifying both the runtime localhost
 * hostname/URL and the user's allowlisted port settings.
 */
export async function handleContentMessage(
  message: ContentRequest,
  pageUrl: string,
  doc: Document,
): Promise<ContentDiscoveryResponse | ContentScanResponse | ContentHighlightResponse> {
  if (!parseLocalhostUrl(pageUrl)) {
    return {
      ok: false,
      error: 'Refused: content script only runs on localhost, 127.0.0.1, or [::1].',
    };
  }

  const settings = await getSettings();
  const access = evaluatePageAccess(pageUrl, settings);
  if (!access.allowed) {
    return {
      ok: false,
      error: `Refused: port ${access.port ?? 'unknown'} is not enabled in ZeroLeak settings.`,
    };
  }

  if (message.type === 'CONTENT_DISCOVER_FORMS') {
    return {
      ok: true,
      discovery: discoverForms(doc, pageUrl),
    };
  }

  if (message.type === 'CONTENT_RUN_PASSIVE_SCAN') {
    const report = await runPassiveScan(doc, pageUrl, settings);
    return {
      ok: true,
      report,
    };
  }

  if (message.type === 'CONTENT_RUN_ACTIVE_SCAN') {
    if (!access.canScanActive) {
      return {
        ok: false,
        error: 'Refused: Active testing is disabled in ZeroLeak Settings.',
      };
    }
    const report = await runActiveScan(doc, pageUrl, settings);
    return {
      ok: true,
      report,
    };
  }

  if (message.type === 'CONTENT_HIGHLIGHT_ELEMENT') {
    const found = highlightElementOnPage(doc, message.selector);
    return { ok: true, found };
  }

  if (message.type === 'CONTENT_CLEAR_HIGHLIGHT') {
    clearHighlight(doc);
    return { ok: true, found: true };
  }

  return { ok: false, error: 'Unknown content script message type.' };
}

/**
 * Boots the content script listener only when the current window passes the
 * runtime localhost check. Prevents duplicate listener registration if injected on demand.
 */
export function bootstrapContentScript(
  pageUrl: string = window.location.href,
  doc: Document = document,
): boolean {
  if (!parseLocalhostUrl(pageUrl)) {
    return false;
  }

  const globalRecord = globalThis as Record<string, unknown>;
  if (globalRecord[CONTENT_BOOTSTRAPPED_FLAG] === true) {
    return true;
  }
  globalRecord[CONTENT_BOOTSTRAPPED_FLAG] = true;

  chrome.runtime.onMessage.addListener(
    (
      message: ContentRequest,
      _sender,
      sendResponse: (
        res: ContentDiscoveryResponse | ContentScanResponse | ContentHighlightResponse,
      ) => void,
    ) => {
      void handleContentMessage(message, window.location.href, doc)
        .then(sendResponse)
        .catch((err: unknown) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'Content script error',
          }),
        );
      return true;
    },
  );

  return true;
}

if (typeof window !== 'undefined' && typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  bootstrapContentScript(window.location.href, document);
}
