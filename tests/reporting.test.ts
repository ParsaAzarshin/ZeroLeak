import { beforeEach, describe, expect, it } from 'vitest';
import {
  countFindingsBySeverity,
  formatReportAsJson,
  formatReportAsMarkdown,
  groupFindingsBySeverity,
} from '@core/reporting';
import { LAST_REPORT_STORAGE_KEY, getLatestReport, saveLatestReport } from '@core/reportStore';
import type { ScanReport } from '@detectors/types';

function createSampleReport(): ScanReport {
  return {
    pageUrl: 'http://localhost:3000/login',
    scannedAt: '2026-11-28T12:00:00.000Z',
    mode: 'passive',
    score: 77,
    headersCollected: true,
    forms: [
      {
        id: 'form-0',
        selector: '#login-form',
        domId: 'login-form',
        name: null,
        method: 'POST',
        rawAction: '/login',
        resolvedAction: 'http://localhost:3000/login',
        actionValidation: {
          validLocalhost: true,
          resolvedUrl: 'http://localhost:3000/login',
          target: {
            url: 'http://localhost:3000/login',
            origin: 'http://localhost:3000',
            protocol: 'http:',
            hostname: 'localhost',
            port: 3000,
          },
        },
        enctype: 'application/x-www-form-urlencoded',
        hasInlineSubmitHandler: false,
        isImplicitForm: false,
        fields: [],
      },
    ],
    findings: [
      {
        id: 'f-low',
        detectorId: 'cookie-flags',
        detectorName: 'JS-Readable Cookie Exposure',
        mode: 'passive',
        severity: 'low',
        title: 'Cookie readable',
        explanation: 'Cookie exposed.',
        formId: 'form-0',
        elementSelector: '#login-form',
        recommendation: 'Set HttpOnly.',
        codeExample: 'Set-Cookie: sid=1; HttpOnly',
        owaspRef: 'OWASP A05:2021',
        cweId: 'CWE-1004',
      },
      {
        id: 'f-high',
        detectorId: 'csrf-passive',
        detectorName: 'CSRF Protection Hints',
        mode: 'passive',
        severity: 'high',
        title: 'POST form missing anti-CSRF token',
        explanation: 'Missing hidden token.',
        formId: 'form-0',
        elementSelector: '#login-form',
        recommendation: 'Add hidden _csrf field.',
        codeExample: '<input type="hidden" name="_csrf" value="token" />',
        owaspRef: 'OWASP A01:2021',
        cweId: 'CWE-352',
        evidence: 'No token field',
      },
    ],
  };
}

describe('reporting & reportStore', () => {
  beforeEach(() => {
    let store: Record<string, unknown> = {};
    globalThis.chrome = {
      storage: {
        local: {
          get: async (key: string) => ({ [key]: store[key] }),
          set: async (items: Record<string, unknown>) => {
            store = { ...store, ...items };
          },
        },
      },
    } as unknown as typeof chrome;
  });

  it('counts and groups findings in descending severity order', () => {
    const report = createSampleReport();
    expect(countFindingsBySeverity(report.findings)).toEqual({
      critical: 0,
      high: 1,
      medium: 0,
      low: 1,
      info: 0,
    });

    const groups = groupFindingsBySeverity(report.findings);
    expect(groups.map((g) => g.severity)).toEqual(['high', 'low']);
    expect(groups[0].findings).toHaveLength(1);
  });

  it('formats report cleanly as JSON and Markdown', () => {
    const report = createSampleReport();

    const json = formatReportAsJson(report);
    expect(JSON.parse(json)).toEqual(report);

    const md = formatReportAsMarkdown(report);
    expect(md).toContain('# ZeroLeak Security Report');
    expect(md).toContain('**Security Score:** 77/100');
    expect(md).toContain('POST form missing anti-CSRF token');
    expect(md).toContain('OWASP A01:2021 / CWE-352');
    expect(md).toContain('<input type="hidden" name="_csrf" value="token" />');
  });

  it('persists and loads latest report from chrome.storage.local', async () => {
    expect(await getLatestReport()).toBeNull();

    const report = createSampleReport();
    await saveLatestReport(report);

    const loaded = await getLatestReport();
    expect(loaded).toEqual(report);
    expect(LAST_REPORT_STORAGE_KEY).toBe('zeroLeakLastReport');
  });
});
