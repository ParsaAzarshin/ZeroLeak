import type { ScanReport } from '@detectors/types';
import type { FormDiscoveryResult } from './formDiscovery';
import type { PageAccessStatus } from './types';

/**
 * Messages sent to the background service worker from extension UI pages.
 */
export type BackgroundRequest =
  | { type: 'GET_ACTIVE_TAB_STATUS' }
  | { type: 'DISCOVER_FORMS' }
  | { type: 'HIGHLIGHT_ELEMENT'; selector: string };

/**
 * Responses returned by the background service worker.
 */
export type BackgroundStatusResponse =
  { ok: true; status: PageAccessStatus } | { ok: false; error: string };

export type BackgroundDiscoveryResponse =
  | { ok: true; status: PageAccessStatus; discovery: FormDiscoveryResult }
  | { ok: false; error: string };

export type BackgroundScanResponse =
  { ok: true; status: PageAccessStatus; report: ScanReport } | { ok: false; error: string };

export type BackgroundHighlightResponse =
  { ok: true; found: boolean } | { ok: false; error: string };

export type BackgroundResponse =
  | BackgroundStatusResponse
  | BackgroundDiscoveryResponse
  | BackgroundScanResponse
  | BackgroundHighlightResponse;

/**
 * Messages sent from extension UI/background to the content script.
 */
export type ContentRequest =
  | { type: 'CONTENT_DISCOVER_FORMS' }
  | { type: 'CONTENT_RUN_PASSIVE_SCAN' }
  | { type: 'CONTENT_RUN_ACTIVE_SCAN' }
  | { type: 'CONTENT_HIGHLIGHT_ELEMENT'; selector: string }
  | { type: 'CONTENT_CLEAR_HIGHLIGHT' };

/**
 * Responses returned by the content script.
 */
export type ContentDiscoveryResponse =
  { ok: true; discovery: FormDiscoveryResult } | { ok: false; error: string };

export type ContentScanResponse = { ok: true; report: ScanReport } | { ok: false; error: string };

export type ContentHighlightResponse = { ok: true; found: boolean } | { ok: false; error: string };
