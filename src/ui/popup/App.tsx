import { useEffect, useState } from 'react';
import { saveLatestReport } from '@core/reportStore';
import {
  getActiveTabContext,
  highlightElementInActiveTab,
  runPassiveScanInActiveTab,
} from '@core/tabClient';
import type { PageAccessStatus, Severity } from '@core/types';
import type { ScanReport } from '@detectors/types';

const FALLBACK_STATUS: PageAccessStatus = {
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

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#991b1b',
  high: '#dc2626',
  medium: '#d97706',
  low: '#2563eb',
  info: '#475569',
};

/**
 * Extension toolbar popup showing localhost/port status, passive scan summary,
 * and a button to open the full Side Panel report.
 */
export function App() {
  const [extensionVersion] = useState<string>(() => chrome.runtime?.getManifest?.().version ?? '');
  const [activeTabId, setActiveTabId] = useState<number | null>(null);
  const [status, setStatus] = useState<PageAccessStatus>(FALLBACK_STATUS);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);

  useEffect(() => {
    let active = true;

    void getActiveTabContext()
      .then((ctx) => {
        if (active) {
          setActiveTabId(ctx.tabId);
          setStatus(ctx.status);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : 'Failed to inspect active tab.');
        }
      });

    return () => {
      active = false;
    };
  }, []);

  const handleOpenOptions = () => {
    void chrome.runtime.openOptionsPage();
  };

  const handleOpenSidePanel = () => {
    if (activeTabId === null || !chrome.sidePanel?.open) {
      setError('Side Panel API is unavailable in this browser context.');
      return;
    }
    void chrome.sidePanel.open({ tabId: activeTabId });
  };

  const handleScanPage = async () => {
    setError(null);
    setScanning(true);
    try {
      const response = await runPassiveScanInActiveTab();
      if (!response.ok) {
        setError(response.error);
        return;
      }
      setStatus(response.status);
      setReport(response.report);
      await saveLatestReport(response.report);
    } finally {
      setScanning(false);
    }
  };

  const handleHighlight = async (selector: string) => {
    const response = await highlightElementInActiveTab(selector);
    if (!response.ok) {
      setError(response.error);
    }
  };

  return (
    <main
      style={{
        width: 360,
        padding: 16,
        fontFamily: 'system-ui, -apple-system, sans-serif',
        color: '#0f172a',
      }}
    >
      <h1 style={{ fontSize: 16, margin: '0 0 8px' }}>ZeroLeak</h1>

      <p
        data-testid="status-label"
        style={{
          fontSize: 13,
          margin: '0 0 12px',
          padding: '8px 10px',
          borderRadius: 6,
          backgroundColor: status.allowed ? '#f0fdf4' : '#f8fafc',
          border: `1px solid ${status.allowed ? '#bbf7d0' : '#e2e8f0'}`,
          color: status.allowed ? '#166534' : '#475569',
        }}
      >
        {status.statusLabel}
      </p>

      <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
        <button
          type="button"
          disabled={!status.allowed || !status.canScanPassive || scanning}
          onClick={() => void handleScanPage()}
          style={{
            flex: 1,
            padding: '8px 10px',
            borderRadius: 6,
            border: 'none',
            backgroundColor: status.allowed && status.canScanPassive ? '#0f172a' : '#cbd5e1',
            color: '#ffffff',
            cursor: status.allowed && status.canScanPassive ? 'pointer' : 'not-allowed',
            fontSize: 13,
          }}
        >
          {scanning ? 'Scanning...' : 'Scan page'}
        </button>

        <button
          type="button"
          onClick={handleOpenSidePanel}
          style={{
            padding: '8px 10px',
            borderRadius: 6,
            border: '1px solid #cbd5e1',
            backgroundColor: '#ffffff',
            cursor: 'pointer',
            fontSize: 13,
          }}
        >
          Side Panel
        </button>

        <button
          type="button"
          onClick={handleOpenOptions}
          style={{
            padding: '8px 10px',
            borderRadius: 6,
            border: '1px solid #cbd5e1',
            backgroundColor: '#ffffff',
            cursor: 'pointer',
            fontSize: 13,
          }}
        >
          Settings
        </button>
      </div>

      {error && (
        <p
          role="alert"
          style={{
            fontSize: 12,
            color: '#b91c1c',
            backgroundColor: '#fef2f2',
            border: '1px solid #fecaca',
            borderRadius: 6,
            padding: '6px 8px',
            margin: '0 0 12px',
          }}
        >
          {error}
        </p>
      )}

      {report && (
        <section style={{ marginBottom: 12 }}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: 8,
            }}
          >
            <strong style={{ fontSize: 13 }}>
              {report.forms.length} form(s) • {report.findings.length} finding(s)
            </strong>
            <span style={{ fontSize: 12, fontWeight: 600 }}>Score: {report.score}/100</span>
          </div>

          {report.findings.length === 0 ? (
            <p style={{ fontSize: 12, color: '#166534', margin: 0 }}>
              No passive weaknesses flagged across discovered forms.
            </p>
          ) : (
            <ul
              style={{
                listStyle: 'none',
                padding: 0,
                margin: 0,
                display: 'grid',
                gap: 6,
                maxHeight: 200,
                overflowY: 'auto',
              }}
            >
              {report.findings.slice(0, 5).map((finding) => (
                <li
                  key={finding.id}
                  style={{
                    padding: '6px 8px',
                    borderRadius: 6,
                    border: '1px solid #e2e8f0',
                    backgroundColor: '#f8fafc',
                    fontSize: 12,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                    <span
                      style={{
                        fontWeight: 700,
                        textTransform: 'uppercase',
                        fontSize: 10,
                        color: SEVERITY_COLORS[finding.severity],
                      }}
                    >
                      {finding.severity} • {finding.cweId}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleHighlight(finding.elementSelector)}
                      style={{
                        fontSize: 11,
                        padding: '1px 6px',
                        borderRadius: 4,
                        border: '1px solid #cbd5e1',
                        backgroundColor: '#ffffff',
                        cursor: 'pointer',
                      }}
                    >
                      Highlight
                    </button>
                  </div>
                  <div style={{ fontWeight: 600, marginTop: 2 }}>{finding.title}</div>
                </li>
              ))}
              {report.findings.length > 5 && (
                <li style={{ fontSize: 11, color: '#64748b' }}>
                  +{report.findings.length - 5} more finding(s) — open Side Panel for full fixes
                  &amp; export.
                </li>
              )}
            </ul>
          )}
        </section>
      )}

      <p style={{ fontSize: 11, margin: 0, color: '#64748b' }}>
        Version: {extensionVersion || 'loading...'} • Scope: localhost only
      </p>
    </main>
  );
}
