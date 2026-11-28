import type {
  ExtensionSettings,
  FormActionValidation,
  LocalhostTarget,
  PageAccessStatus,
  PortValidationResult,
} from './types';

export const MIN_PORT = 1;
export const MAX_PORT = 65535;

const ALLOWED_LOCALHOST_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);

/**
 * Normalizes a hostname by trimming, lowercasing, and removing IPv6 brackets.
 * Returns null if the hostname is not one of localhost, 127.0.0.1, or ::1.
 */
export function normalizeLocalhostHostname(hostname: string): LocalhostTarget['hostname'] | null {
  const cleaned = hostname.trim().toLowerCase();
  if (!ALLOWED_LOCALHOST_HOSTNAMES.has(cleaned)) {
    return null;
  }
  if (cleaned === '[::1]' || cleaned === '::1') {
    return '::1';
  }
  if (cleaned === '127.0.0.1') {
    return '127.0.0.1';
  }
  return 'localhost';
}

/**
 * Checks whether a hostname strictly refers to the local loopback machine.
 */
export function isLocalhostHostname(hostname: string): boolean {
  return normalizeLocalhostHostname(hostname) !== null;
}

/**
 * Validates user-supplied port input (must be an integer between 1 and 65535).
 */
export function validatePortInput(raw: string | number): PortValidationResult {
  const rawStr = typeof raw === 'number' ? String(raw) : raw.trim();
  if (!/^\d+$/.test(rawStr)) {
    return { ok: false, error: 'Port must be a whole number between 1 and 65535.' };
  }

  const port = Number(rawStr);
  if (!Number.isSafeInteger(port) || port < MIN_PORT || port > MAX_PORT) {
    return { ok: false, error: `Port must be between ${MIN_PORT} and ${MAX_PORT}.` };
  }

  return { ok: true, port };
}

/**
 * Resolves the effective port number from a URL's port string and protocol.
 */
export function resolveUrlPort(portString: string, protocol: string): number | null {
  if (portString === '') {
    if (protocol === 'http:') return 80;
    if (protocol === 'https:') return 443;
    return null;
  }

  const parsed = validatePortInput(portString);
  return parsed.ok ? parsed.port : null;
}

/**
 * Parses a URL and verifies that it targets an HTTP/HTTPS localhost origin.
 * Returns null for any public domain, non-loopback IP, or unsupported scheme.
 */
export function parseLocalhostUrl(rawUrl: string): LocalhostTarget | null {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return null;
  }

  const hostname = normalizeLocalhostHostname(parsed.hostname);
  if (!hostname) {
    return null;
  }

  const port = resolveUrlPort(parsed.port, parsed.protocol);
  if (port === null) {
    return null;
  }

  return {
    url: parsed.href,
    origin: parsed.origin,
    protocol: parsed.protocol as 'http:' | 'https:',
    hostname,
    port,
  };
}

/**
 * Runtime fail-closed guard for background service worker and content script.
 * Throws if the URL is not a valid localhost HTTP/HTTPS origin.
 */
export function assertLocalhostRuntime(rawUrl: string): LocalhostTarget {
  const target = parseLocalhostUrl(rawUrl);
  if (!target) {
    throw new Error(
      `[ZeroLeak] Aborted: "${rawUrl}" is not an allowed localhost origin (localhost, 127.0.0.1, or [::1]).`,
    );
  }
  return target;
}

/**
 * Formats host + port for UI status labels (wraps IPv6 ::1 in brackets).
 */
export function formatHostPort(hostname: LocalhostTarget['hostname'], port: number): string {
  const hostDisplay = hostname === '::1' ? '[::1]' : hostname;
  return `${hostDisplay}:${port}`;
}

/**
 * Evaluates whether the extension is active on a given page URL under current settings.
 * Enforces both the localhost-only boundary and the user's port allowlist.
 */
export function evaluatePageAccess(rawUrl: string, settings: ExtensionSettings): PageAccessStatus {
  const target = parseLocalhostUrl(rawUrl);
  if (!target) {
    return {
      allowed: false,
      isLocalhost: false,
      hostname: null,
      port: null,
      isPortAllowed: false,
      canScanPassive: false,
      canScanActive: false,
      statusLabel: 'Inactive: not a localhost page or port not enabled',
      reason: 'NOT_LOCALHOST',
    };
  }

  const isPortAllowed = settings.allowedPorts.includes(target.port);
  if (!isPortAllowed) {
    return {
      allowed: false,
      isLocalhost: true,
      hostname: target.hostname,
      port: target.port,
      isPortAllowed: false,
      canScanPassive: false,
      canScanActive: false,
      statusLabel: 'Inactive: not a localhost page or port not enabled',
      reason: 'PORT_NOT_ENABLED',
    };
  }

  return {
    allowed: true,
    isLocalhost: true,
    hostname: target.hostname,
    port: target.port,
    isPortAllowed: true,
    canScanPassive: settings.passiveEnabled,
    canScanActive: settings.activeEnabled,
    statusLabel: `Active on ${formatHostPort(target.hostname, target.port)}`,
  };
}

/**
 * Resolves a form's action attribute relative to the current page URL and verifies
 * that active tests will never submit to a non-localhost host.
 */
export function validateFormActionUrl(
  actionAttr: string | null | undefined,
  pageUrl: string,
): FormActionValidation {
  const baseTarget = parseLocalhostUrl(pageUrl);
  if (!baseTarget) {
    return {
      validLocalhost: false,
      resolvedUrl: actionAttr ?? '',
      reason: 'NOT_LOCALHOST',
    };
  }

  const trimmed = (actionAttr ?? '').trim();
  let resolved: URL;
  try {
    resolved = new URL(trimmed === '' ? baseTarget.url : trimmed, baseTarget.url);
  } catch {
    return {
      validLocalhost: false,
      resolvedUrl: trimmed,
      reason: 'INVALID_URL',
    };
  }

  if (!ALLOWED_PROTOCOLS.has(resolved.protocol)) {
    return {
      validLocalhost: false,
      resolvedUrl: resolved.href,
      reason: 'UNSAFE_PROTOCOL',
    };
  }

  const actionTarget = parseLocalhostUrl(resolved.href);
  if (!actionTarget) {
    return {
      validLocalhost: false,
      resolvedUrl: resolved.href,
      reason: 'EXTERNAL_HOST',
    };
  }

  return {
    validLocalhost: true,
    resolvedUrl: resolved.href,
    target: actionTarget,
  };
}
