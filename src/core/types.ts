/**
 * Severity levels aligned with common application security reporting.
 */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/**
 * Execution mode of a vulnerability detector.
 */
export type DetectorMode = 'passive' | 'active';

/**
 * Static metadata describing a detector module.
 */
export interface DetectorMetadata {
  id: string;
  name: string;
  mode: DetectorMode;
  defaultSeverity: Severity;
  description: string;
}

/**
 * User-configurable extension settings stored in chrome.storage.sync.
 */
export interface ExtensionSettings {
  /** Ports on localhost where scanning is permitted (1-65535). */
  allowedPorts: number[];
  /** Whether passive DOM/header checks are enabled. */
  passiveEnabled: boolean;
  /** Whether active canary payload testing is allowed on allowlisted ports. */
  activeEnabled: boolean;
  /** Per-detector enabled state keyed by detector id. Omitted keys default to true. */
  detectorToggles: Record<string, boolean>;
}

/**
 * Parsed representation of a verified localhost HTTP/HTTPS URL.
 */
export interface LocalhostTarget {
  url: string;
  origin: string;
  protocol: 'http:' | 'https:';
  hostname: 'localhost' | '127.0.0.1' | '::1';
  port: number;
}

/**
 * Result of validating user port input.
 */
export type PortValidationResult = { ok: true; port: number } | { ok: false; error: string };

/**
 * Reason why a page or form action is inactive or blocked.
 */
export type GuardBlockReason =
  'NOT_LOCALHOST' | 'PORT_NOT_ENABLED' | 'INVALID_URL' | 'EXTERNAL_HOST' | 'UNSAFE_PROTOCOL';

/**
 * Access evaluation result for the currently inspected page.
 */
export interface PageAccessStatus {
  allowed: boolean;
  isLocalhost: boolean;
  hostname: string | null;
  port: number | null;
  isPortAllowed: boolean;
  canScanPassive: boolean;
  canScanActive: boolean;
  statusLabel: string;
  reason?: GuardBlockReason;
}

/**
 * Validation result for a form's resolved action URL.
 */
export type FormActionValidation =
  | { validLocalhost: true; resolvedUrl: string; target: LocalhostTarget }
  | { validLocalhost: false; resolvedUrl: string; reason: GuardBlockReason };
