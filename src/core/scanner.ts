import { discoverForms } from '@core/formDiscovery';
import {
  assertLocalhostRuntime,
  evaluatePageAccess,
  parseLocalhostUrl,
} from '@core/localhostGuard';
import { isDetectorEnabled } from '@core/settings';
import type { ExtensionSettings, Severity } from '@core/types';
import { ACTIVE_DETECTORS } from '@detectors/active';
import { PASSIVE_DETECTORS } from '@detectors/passive';
import type {
  ActiveDetector,
  ActiveDetectorContext,
  Detector,
  DetectorContext,
  Finding,
  ScanReport,
} from '@detectors/types';

const SEVERITY_WEIGHTS: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 0,
};

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

/**
 * Calculates a 0-100 security hygiene score from passive/active findings.
 */
export function calculateSecurityScore(findings: readonly Finding[]): number {
  let penalty = 0;
  for (const finding of findings) {
    penalty += SEVERITY_WEIGHTS[finding.severity];
  }
  return Math.max(0, Math.min(100, 100 - penalty));
}

/**
 * Sorts findings from highest severity (critical) to lowest (info).
 */
export function sortFindingsBySeverity(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
}

/**
 * Wraps fetch so every outgoing request is strictly verified to target localhost.
 */
export function createGuardedLocalhostFetch(fetchFn: typeof fetch = fetch): typeof fetch {
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl =
      typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    assertLocalhostRuntime(rawUrl);
    return fetchFn(input, init);
  };
}

/**
 * Safely fetches HTTP response headers for the current localhost page via HEAD
 * (only after verifying the URL is localhost). Never submits form data.
 */
export async function collectLocalhostHeaders(
  pageUrl: string,
  fetchFn: typeof fetch = fetch,
): Promise<{ headers: Record<string, string>; collected: boolean }> {
  if (!parseLocalhostUrl(pageUrl)) {
    return { headers: {}, collected: false };
  }

  try {
    const response = await fetchFn(pageUrl, {
      method: 'HEAD',
      credentials: 'same-origin',
      cache: 'no-store',
    });

    const headers: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });
    return { headers, collected: true };
  } catch {
    return { headers: {}, collected: false };
  }
}

export interface PassiveScanOptions {
  headers?: Record<string, string>;
  cookies?: string;
  detectors?: readonly Detector[];
  fetchFn?: typeof fetch;
}

export interface ActiveScanOptions extends PassiveScanOptions {
  activeDetectors?: readonly ActiveDetector[];
  canaryPrefix?: string;
  includePassive?: boolean;
}

/**
 * Runs passive security analysis across all discovered forms on a verified,
 * port-allowlisted localhost page.
 */
export async function runPassiveScan(
  doc: Document,
  pageUrl: string,
  settings: ExtensionSettings,
  options: PassiveScanOptions = {},
): Promise<ScanReport> {
  assertLocalhostRuntime(pageUrl);

  const access = evaluatePageAccess(pageUrl, settings);
  if (!access.allowed) {
    throw new Error(
      `[ZeroLeak] Refused scan: port ${access.port ?? 'unknown'} is not enabled in settings.`,
    );
  }

  if (!settings.passiveEnabled) {
    throw new Error('[ZeroLeak] Passive scanning is disabled in settings.');
  }

  const discovery = discoverForms(doc, pageUrl);
  const headerResult = options.headers
    ? { headers: options.headers, collected: true }
    : await collectLocalhostHeaders(pageUrl, options.fetchFn);

  const ctx: DetectorContext = {
    pageUrl,
    document: doc,
    headers: headerResult.headers,
    cookies: options.cookies ?? doc.cookie ?? '',
    primaryFormId: discovery.forms[0]?.id ?? null,
  };

  const detectorList = options.detectors ?? PASSIVE_DETECTORS;
  const activeDetectors = detectorList.filter((d) => isDetectorEnabled(settings, d.id));

  const rawFindings: Finding[] = [];
  for (const form of discovery.forms) {
    for (const detector of activeDetectors) {
      rawFindings.push(...detector.run(form, ctx));
    }
  }

  const findings = sortFindingsBySeverity(rawFindings);

  return {
    pageUrl,
    scannedAt: new Date().toISOString(),
    mode: 'passive',
    forms: discovery.forms,
    findings,
    score: calculateSecurityScore(findings),
    headersCollected: headerResult.collected,
  };
}

/**
 * Runs non-destructive active canary detectors on an allowlisted localhost port.
 * Refuses non-localhost origins, non-enabled ports, and external form actions.
 */
export async function runActiveScan(
  doc: Document,
  pageUrl: string,
  settings: ExtensionSettings,
  options: ActiveScanOptions = {},
): Promise<ScanReport> {
  assertLocalhostRuntime(pageUrl);

  const access = evaluatePageAccess(pageUrl, settings);
  if (!access.allowed) {
    throw new Error(
      `[ZeroLeak] Refused active scan: port ${access.port ?? 'unknown'} is not enabled in settings.`,
    );
  }

  if (!settings.activeEnabled) {
    throw new Error('[ZeroLeak] Active scanning is disabled in settings.');
  }

  const discovery = discoverForms(doc, pageUrl);
  const headerResult = options.headers
    ? { headers: options.headers, collected: true }
    : await collectLocalhostHeaders(pageUrl, options.fetchFn);

  const guardedFetch = createGuardedLocalhostFetch(options.fetchFn);
  const canaryPrefix = options.canaryPrefix ?? `zl-${Date.now().toString(36)}`;

  const ctx: ActiveDetectorContext = {
    pageUrl,
    document: doc,
    headers: headerResult.headers,
    cookies: options.cookies ?? doc.cookie ?? '',
    primaryFormId: discovery.forms[0]?.id ?? null,
    guardedFetch,
    canaryPrefix,
  };

  const rawFindings: Finding[] = [];
  const includePassive = options.includePassive ?? settings.passiveEnabled;

  if (includePassive) {
    const passiveList = (options.detectors ?? PASSIVE_DETECTORS).filter((d) =>
      isDetectorEnabled(settings, d.id),
    );
    for (const form of discovery.forms) {
      for (const detector of passiveList) {
        rawFindings.push(...detector.run(form, ctx));
      }
    }
  }

  const activeList = (options.activeDetectors ?? ACTIVE_DETECTORS).filter((d) =>
    isDetectorEnabled(settings, d.id),
  );

  for (const form of discovery.forms) {
    if (!form.actionValidation.validLocalhost) {
      rawFindings.push({
        id: `${form.id}-active-external-blocked`,
        detectorId: 'localhost-guard',
        detectorName: 'Localhost Safety Guard',
        mode: 'active',
        severity: 'info',
        title: `Active scan skipped form "${form.domId ?? form.id}" (external/unsafe action blocked)`,
        explanation:
          'Active tests never submit to non-localhost or unsafe form actions. This form was skipped by the runtime safety guard.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation: 'Point local dev forms to a localhost API endpoint before active testing.',
        codeExample: `<form method="POST" action="/api/submit">`,
        owaspRef: 'OWASP A01:2021 - Broken Access Control',
        cweId: 'CWE-284',
        evidence: form.resolvedAction,
      });
      continue;
    }

    for (const detector of activeList) {
      const detectorFindings = await detector.run(form, ctx);
      rawFindings.push(...detectorFindings);
    }
  }

  const findings = sortFindingsBySeverity(rawFindings);

  return {
    pageUrl,
    scannedAt: new Date().toISOString(),
    mode: includePassive ? 'both' : 'active',
    forms: discovery.forms,
    findings,
    score: calculateSecurityScore(findings),
    headersCollected: headerResult.collected,
  };
}
