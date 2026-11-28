import type { ScanReport } from '@detectors/types';

export const LAST_REPORT_STORAGE_KEY = 'zeroLeakLastReport';

/**
 * Persists the most recent scan report in chrome.storage.local so the Side Panel
 * and Popup stay synchronized.
 */
export async function saveLatestReport(report: ScanReport): Promise<void> {
  if (!chrome.storage?.local) {
    return;
  }
  await chrome.storage.local.set({ [LAST_REPORT_STORAGE_KEY]: report });
}

/**
 * Loads the most recent scan report from chrome.storage.local if present.
 */
export async function getLatestReport(): Promise<ScanReport | null> {
  if (!chrome.storage?.local) {
    return null;
  }
  const stored = await chrome.storage.local.get(LAST_REPORT_STORAGE_KEY);
  const candidate = stored[LAST_REPORT_STORAGE_KEY];
  if (!candidate || typeof candidate !== 'object') {
    return null;
  }
  return candidate as ScanReport;
}
