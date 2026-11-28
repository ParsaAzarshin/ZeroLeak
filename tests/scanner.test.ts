import { describe, expect, it, vi } from 'vitest';
import {
  calculateSecurityScore,
  collectLocalhostHeaders,
  createGuardedLocalhostFetch,
  runActiveScan,
  runPassiveScan,
  sortFindingsBySeverity,
} from '@core/scanner';
import { DEFAULT_SETTINGS } from '@core/settings';
import type { ExtensionSettings } from '@core/types';
import type { Finding } from '@detectors/types';

describe('scanner & scoring', () => {
  const settings3000: ExtensionSettings = {
    ...DEFAULT_SETTINGS,
    allowedPorts: [3000],
  };

  it('refuses runPassiveScan on non-localhost origins and non-enabled ports', async () => {
    const doc = new DOMParser().parseFromString('<form><input name="q" /></form>', 'text/html');

    await expect(
      runPassiveScan(doc, 'https://example.com:3000/login', settings3000),
    ).rejects.toThrow(/Aborted/);

    await expect(runPassiveScan(doc, 'http://localhost:5173/login', settings3000)).rejects.toThrow(
      /not enabled/,
    );

    await expect(
      runPassiveScan(doc, 'http://localhost:3000/login', {
        ...settings3000,
        passiveEnabled: false,
      }),
    ).rejects.toThrow(/disabled/);
  });

  it('runs enabled passive detectors, sorts findings by severity, and computes score', async () => {
    const doc = new DOMParser().parseFromString(
      '<form method="post" action="/checkout"><input type="hidden" name="price" value="10" /><input type="password" name="pw" /></form>',
      'text/html',
    );

    const report = await runPassiveScan(doc, 'http://localhost:3000/checkout', settings3000, {
      headers: {
        'x-frame-options': 'DENY',
        'content-security-policy': "default-src 'self'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
      },
      cookies: '',
    });

    expect(report.mode).toBe('passive');
    expect(report.forms).toHaveLength(1);
    expect(report.findings.some((f) => f.detectorId === 'csrf-passive')).toBe(true);
    expect(report.findings.some((f) => f.detectorId === 'hidden-field-tampering')).toBe(true);
    expect(report.findings.some((f) => f.detectorId === 'clickjacking')).toBe(false);
    expect(report.score).toBeLessThan(100);
    expect(report.score).toBeGreaterThanOrEqual(0);
  });

  it('respects individual detectorToggles when running passive scan', async () => {
    const doc = new DOMParser().parseFromString(
      '<form method="post" action="/update"><input name="x" /></form>',
      'text/html',
    );

    const report = await runPassiveScan(
      doc,
      'http://localhost:3000/',
      {
        ...settings3000,
        detectorToggles: { 'csrf-passive': false },
      },
      {
        headers: {
          'x-frame-options': 'DENY',
          'content-security-policy': "default-src 'self'",
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
        },
        cookies: '',
      },
    );

    expect(report.findings.some((f) => f.detectorId === 'csrf-passive')).toBe(false);
  });

  it('never fetches headers for non-localhost URLs and handles localhost HEAD cleanly', async () => {
    const mockFetch = vi.fn(
      async () => new Response(null, { headers: { 'X-Frame-Options': 'DENY' } }),
    );

    const blocked = await collectLocalhostHeaders(
      'https://example.com/',
      mockFetch as unknown as typeof fetch,
    );
    expect(blocked).toEqual({ headers: {}, collected: false });
    expect(mockFetch).not.toHaveBeenCalled();

    const allowed = await collectLocalhostHeaders(
      'http://localhost:3000/',
      mockFetch as unknown as typeof fetch,
    );
    expect(allowed).toEqual({ headers: { 'x-frame-options': 'DENY' }, collected: true });
  });

  it('calculates bounded scores and sorts findings critical -> info', () => {
    const sample = [
      { severity: 'info' },
      { severity: 'critical' },
      { severity: 'low' },
      { severity: 'high' },
    ] as Finding[];

    const sorted = sortFindingsBySeverity(sample);
    expect(sorted.map((f) => f.severity)).toEqual(['critical', 'high', 'low', 'info']);
    expect(calculateSecurityScore(sample)).toBe(100 - (25 + 15 + 3 + 0));
  });

  it('guards outgoing active fetch against non-localhost URLs', async () => {
    const rawFetch = vi.fn(async () => new Response('ok'));
    const guarded = createGuardedLocalhostFetch(rawFetch as unknown as typeof fetch);

    await expect(guarded('https://evil.example/api')).rejects.toThrow(/Aborted/);
    expect(rawFetch).not.toHaveBeenCalled();

    await guarded('http://127.0.0.1:4180/search?q=1');
    expect(rawFetch).toHaveBeenCalledTimes(1);
  });

  it('refuses runActiveScan when non-localhost, port not enabled, or activeEnabled=false', async () => {
    const doc = new DOMParser().parseFromString('<form><input name="q" /></form>', 'text/html');

    await expect(
      runActiveScan(doc, 'https://example.com:4180/', {
        ...settings3000,
        allowedPorts: [4180],
        activeEnabled: true,
      }),
    ).rejects.toThrow(/Aborted/);

    await expect(
      runActiveScan(doc, 'http://127.0.0.1:4180/', {
        ...settings3000,
        activeEnabled: true,
      }),
    ).rejects.toThrow(/not enabled/);

    await expect(runActiveScan(doc, 'http://127.0.0.1:3000/', settings3000)).rejects.toThrow(
      /disabled/,
    );
  });

  it('skips external form actions during active scan and emits safety guard notice', async () => {
    const doc = new DOMParser().parseFromString(
      `
        <form id="ext" method="post" action="https://external.example/collect"><input name="x" /></form>
        <form id="loc" method="get" action="/search"><input name="q" /></form>
      `,
      'text/html',
    );

    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      expect(url.startsWith('http://127.0.0.1:4180')).toBe(true);
      const q = new URL(url).searchParams.get('q') ?? '';
      return new Response(`Results: ${q}`, { status: 200 });
    });

    const report = await runActiveScan(
      doc,
      'http://127.0.0.1:4180/',
      {
        ...settings3000,
        allowedPorts: [4180],
        activeEnabled: true,
      },
      {
        fetchFn: mockFetch as unknown as typeof fetch,
        includePassive: false,
        canaryPrefix: 'testcanary',
      },
    );

    expect(report.mode).toBe('active');
    expect(report.findings.some((f) => f.detectorId === 'localhost-guard')).toBe(true);
    expect(report.findings.some((f) => f.detectorId === 'xss-reflected-dom')).toBe(true);
  });
});
