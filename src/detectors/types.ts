import type { DiscoveredForm } from '@core/formDiscovery';
import type { DetectorMode, Severity } from '@core/types';

/**
 * A single security weakness or hardening recommendation produced by a detector.
 */
export interface Finding {
  id: string;
  detectorId: string;
  detectorName: string;
  mode: DetectorMode;
  severity: Severity;
  title: string;
  explanation: string;
  formId: string;
  elementSelector: string;
  recommendation: string;
  codeExample: string;
  owaspRef: string;
  cweId: string;
  evidence?: string;
}

/**
 * Runtime context provided to every passive detector's `run(form, ctx)` call.
 */
export interface DetectorContext {
  pageUrl: string;
  document: Document;
  /** Lowercased HTTP response headers for the current localhost page (when available). */
  headers: Record<string, string>;
  /** Cookie string from document.cookie (injectable for deterministic tests). */
  cookies: string;
  /** First form id on the page, used by page-level detectors to avoid duplicate findings. */
  primaryFormId: string | null;
}

/**
 * Extended context provided to active detectors, including a localhost-guarded fetch client.
 */
export interface ActiveDetectorContext extends DetectorContext {
  /** Guarded fetch wrapper that aborts if any URL resolves outside localhost. */
  guardedFetch: typeof fetch;
  /** Unique per-scan prefix used to identify canary reflections cleanly. */
  canaryPrefix: string;
}

/**
 * Common interface implemented by passive detector modules.
 */
export interface Detector {
  id: string;
  name: string;
  severity: Severity;
  mode: DetectorMode;
  run: (form: DiscoveredForm, ctx: DetectorContext) => Finding[];
}

/**
 * Common interface implemented by active canary detector modules.
 */
export interface ActiveDetector {
  id: string;
  name: string;
  severity: Severity;
  mode: 'active';
  run: (form: DiscoveredForm, ctx: ActiveDetectorContext) => Promise<Finding[]>;
}

/**
 * Complete scan output returned to UI panels and exporters.
 */
export interface ScanReport {
  pageUrl: string;
  scannedAt: string;
  mode: DetectorMode | 'both';
  forms: DiscoveredForm[];
  findings: Finding[];
  score: number;
  headersCollected: boolean;
}
