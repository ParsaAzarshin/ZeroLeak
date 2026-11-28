import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  SEVERITY_LEVELS,
  countFindingsBySeverity,
  downloadTextFile,
  formatReportAsJson,
  formatReportAsMarkdown,
  groupFindingsBySeverity,
} from '@core/reporting';
import { LAST_REPORT_STORAGE_KEY, getLatestReport, saveLatestReport } from '@core/reportStore';
import {
  getActiveTabContext,
  highlightElementInActiveTab,
  runActiveScanInActiveTab,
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

const SEVERITY_BADGE_STYLES: Record<Severity, { bg: string; fg: string; border: string }> = {
  critical: { bg: '#fef2f2', fg: '#991b1b', border: '#fecaca' },
  high: { bg: '#fff1f2', fg: '#be123c', border: '#fecdd3' },
  medium: { bg: '#fffbeb', fg: '#b45309', border: '#fde68a' },
  low: { bg: '#eff6ff', fg: '#1d4ed8', border: '#bfdbfe' },
  info: { bg: '#f8fafc', fg: '#475569', border: '#cbd5e1' },
};

function getScoreBadgeColors(score: number): { bg: string; fg: string; border: string } {
  if (score >= 80) {
    return { bg: '#f0fdf4', fg: '#166534', border: '#bbf7d0' };
  }
  if (score >= 50) {
    return { bg: '#fffbeb', fg: '#b45309', border: '#fde68a' };
  }
  return { bg: '#fef2f2', fg: '#991b1b', border: '#fecaca' };
}

/**
 * Persistent Chrome Side Panel displaying full scan results, severity breakdown,
 * element highlighting, concrete OWASP/CWE fix examples, and JSON/Markdown export.
 */
export function SidePanelApp() {
  const [status, setStatus] = useState<PageAccessStatus>(FALLBACK_STATUS);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [formFilter, setFormFilter] = useState<string>('all');
  const [scanning, setScanning] = useState(false);
  const [confirmActiveOpen, setConfirmActiveOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refreshStatus = useCallback(async () => {
    try {
      const ctx = await getActiveTabContext();
      setStatus(ctx.status);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to check active tab.');
    }
  }, []);

  useEffect(() => {
    let active = true;

    void getActiveTabContext()
      .then((ctx) => {
        if (active) {
          setStatus(ctx.status);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to check active tab.');
        }
      });

    void getLatestReport().then((loaded) => {
      if (active && loaded) {
        setReport(loaded);
      }
    });

    const handleStorageChange = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (areaName === 'local' && changes[LAST_REPORT_STORAGE_KEY]?.newValue) {
        setReport(changes[LAST_REPORT_STORAGE_KEY].newValue as ScanReport);
        setFormFilter('all');
      }
    };

    const handleTabActivated = () => {
      void refreshStatus();
    };

    const handleTabUpdated = (_tabId: number, changeInfo: { status?: string; url?: string }) => {
      if (changeInfo.url || changeInfo.status === 'complete') {
        void refreshStatus();
      }
    };

    chrome.storage?.onChanged?.addListener(handleStorageChange);
    chrome.tabs?.onActivated?.addListener(handleTabActivated);
    chrome.tabs?.onUpdated?.addListener(handleTabUpdated);

    return () => {
      active = false;
      chrome.storage?.onChanged?.removeListener(handleStorageChange);
      chrome.tabs?.onActivated?.removeListener(handleTabActivated);
      chrome.tabs?.onUpdated?.removeListener(handleTabUpdated);
    };
  }, [refreshStatus]);

  const handleScan = async () => {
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
      setFormFilter('all');
      await saveLatestReport(response.report);
    } finally {
      setScanning(false);
    }
  };

  const handleConfirmActiveScan = async () => {
    setConfirmActiveOpen(false);
    setError(null);
    setScanning(true);
    try {
      const response = await runActiveScanInActiveTab();
      if (!response.ok) {
        setError(response.error);
        return;
      }
      setStatus(response.status);
      setReport(response.report);
      setFormFilter('all');
      await saveLatestReport(response.report);
    } finally {
      setScanning(false);
    }
  };

  const handleHighlight = async (selector: string) => {
    setError(null);
    const res = await highlightElementInActiveTab(selector);
    if (!res.ok) {
      setError(res.error);
    }
  };

  const handleExportJson = () => {
    if (!report) return;
    downloadTextFile('zeroleak-report.json', formatReportAsJson(report), 'application/json');
  };

  const handleExportMarkdown = () => {
    if (!report) return;
    downloadTextFile('zeroleak-report.md', formatReportAsMarkdown(report), 'text/markdown');
  };

  const severityCounts = useMemo(() => countFindingsBySeverity(report?.findings ?? []), [report]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    return report.findings.filter((finding) => {
      if (severityFilter !== 'all' && finding.severity !== severityFilter) {
        return false;
      }
      if (formFilter !== 'all' && finding.formId !== formFilter) {
        return false;
      }
      return true;
    });
  }, [report, severityFilter, formFilter]);

  const groupedFindings = useMemo(
    () => groupFindingsBySeverity(filteredFindings),
    [filteredFindings],
  );

  return (
    <main
      style={{
        width: '100%',
        maxWidth: '100%',
        padding: 12,
        fontFamily: 'system-ui, -apple-system, sans-serif',
        color: '#0f172a',
        lineHeight: 1.45,
        overflowX: 'hidden',
      }}
    >
      <header style={{ marginBottom: 14 }}>
        <div
          style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}
        >
          <h1 style={{ fontSize: 18, margin: 0 }}>ZeroLeak</h1>
          <button
            type="button"
            onClick={() => void chrome.runtime.openOptionsPage()}
            style={{
              padding: '5px 10px',
              fontSize: 12,
              borderRadius: 6,
              border: '1px solid #cbd5e1',
              backgroundColor: '#ffffff',
              cursor: 'pointer',
            }}
          >
            Settings
          </button>
        </div>

        <p
          data-testid="sidepanel-status"
          style={{
            fontSize: 12,
            margin: '8px 0 10px',
            padding: '7px 10px',
            borderRadius: 6,
            backgroundColor: status.allowed ? '#f0fdf4' : '#f8fafc',
            border: `1px solid ${status.allowed ? '#bbf7d0' : '#e2e8f0'}`,
            color: status.allowed ? '#166534' : '#475569',
          }}
        >
          {status.statusLabel}
        </p>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            disabled={!status.allowed || !status.canScanPassive || scanning}
            onClick={() => void handleScan()}
            style={{
              flex: 1,
              minWidth: 120,
              padding: '8px 12px',
              borderRadius: 6,
              border: 'none',
              backgroundColor: status.allowed && status.canScanPassive ? '#0f172a' : '#cbd5e1',
              color: '#ffffff',
              cursor: status.allowed && status.canScanPassive ? 'pointer' : 'not-allowed',
              fontSize: 13,
              fontWeight: 600,
            }}
          >
            {scanning ? 'Scanning...' : 'Run passive scan'}
          </button>

          <button
            type="button"
            disabled={!status.allowed || !status.canScanActive || scanning}
            onClick={() => setConfirmActiveOpen(true)}
            title={
              status.canScanActive
                ? 'Submit non-destructive canary probes on allowlisted localhost ports'
                : 'Enable Active canary testing in Settings first'
            }
            style={{
              flex: 1,
              minWidth: 120,
              padding: '8px 12px',
              borderRadius: 6,
              border: 'none',
              backgroundColor: status.allowed && status.canScanActive ? '#b91c1c' : '#cbd5e1',
              color: '#ffffff',
              cursor: status.allowed && status.canScanActive ? 'pointer' : 'not-allowed',
              fontSize: 13,
              fontWeight: 600,
            }}
          >
            Run active scan
          </button>

          <button
            type="button"
            disabled={!report}
            onClick={handleExportJson}
            style={{
              padding: '8px 10px',
              borderRadius: 6,
              border: '1px solid #cbd5e1',
              backgroundColor: '#ffffff',
              cursor: report ? 'pointer' : 'not-allowed',
              fontSize: 12,
            }}
          >
            Export JSON
          </button>

          <button
            type="button"
            disabled={!report}
            onClick={handleExportMarkdown}
            style={{
              padding: '8px 10px',
              borderRadius: 6,
              border: '1px solid #cbd5e1',
              backgroundColor: '#ffffff',
              cursor: report ? 'pointer' : 'not-allowed',
              fontSize: 12,
            }}
          >
            Export MD
          </button>
        </div>
      </header>

      {confirmActiveOpen && (
        <section
          role="dialog"
          aria-label="Active scan confirmation"
          style={{
            border: '1px solid #fecaca',
            backgroundColor: '#fef2f2',
            borderRadius: 8,
            padding: 12,
            marginBottom: 12,
            fontSize: 12,
          }}
        >
          <p style={{ margin: '0 0 8px', color: '#991b1b', fontWeight: 600 }}>
            Warning: Active scanning submits harmless canary payloads to forms on this allowlisted
            localhost port and may create test records in your local database.
          </p>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              onClick={() => void handleConfirmActiveScan()}
              style={{
                padding: '6px 10px',
                borderRadius: 6,
                border: 'none',
                backgroundColor: '#b91c1c',
                color: '#ffffff',
                cursor: 'pointer',
                fontWeight: 600,
              }}
            >
              Confirm &amp; Run Active Scan
            </button>
            <button
              type="button"
              onClick={() => setConfirmActiveOpen(false)}
              style={{
                padding: '6px 10px',
                borderRadius: 6,
                border: '1px solid #cbd5e1',
                backgroundColor: '#ffffff',
                cursor: 'pointer',
              }}
            >
              Cancel
            </button>
          </div>
        </section>
      )}

      {error && (
        <p
          role="alert"
          style={{
            fontSize: 12,
            color: '#b91c1c',
            backgroundColor: '#fef2f2',
            border: '1px solid #fecaca',
            borderRadius: 6,
            padding: '8px 10px',
            margin: '0 0 12px',
          }}
        >
          {error}
        </p>
      )}

      {!report ? (
        <section
          style={{
            border: '1px dashed #cbd5e1',
            borderRadius: 8,
            padding: 16,
            fontSize: 13,
            color: '#475569',
          }}
        >
          No scan report yet. Open an allowlisted <code>localhost</code> page and click{' '}
          <strong>Run passive scan</strong>.
        </section>
      ) : (
        <>
          <section
            aria-label="Scan summary"
            style={{
              border: '1px solid #e2e8f0',
              borderRadius: 8,
              padding: 12,
              marginBottom: 14,
              backgroundColor: '#f8fafc',
            }}
          >
            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 8,
              }}
            >
              <div>
                <div style={{ fontSize: 12, color: '#64748b' }}>Security Score</div>
                <div
                  data-testid="security-score"
                  style={{
                    display: 'inline-block',
                    marginTop: 2,
                    padding: '2px 8px',
                    borderRadius: 6,
                    fontWeight: 700,
                    fontSize: 16,
                    backgroundColor: getScoreBadgeColors(report.score).bg,
                    color: getScoreBadgeColors(report.score).fg,
                    border: `1px solid ${getScoreBadgeColors(report.score).border}`,
                  }}
                >
                  {report.score}/100
                </div>
              </div>
              <div
                style={{
                  textAlign: 'right',
                  fontSize: 12,
                  color: '#475569',
                  minWidth: 0,
                  wordBreak: 'break-all',
                }}
              >
                <div>
                  <strong>{report.forms.length}</strong> form(s) •{' '}
                  <strong>{report.findings.length}</strong> finding(s)
                </div>
                <div style={{ fontSize: 11, color: '#64748b' }}>{report.pageUrl}</div>
              </div>
            </div>

            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
              <button
                type="button"
                onClick={() => setSeverityFilter('all')}
                style={{
                  fontSize: 11,
                  padding: '3px 8px',
                  borderRadius: 999,
                  border: '1px solid #cbd5e1',
                  backgroundColor: severityFilter === 'all' ? '#0f172a' : '#ffffff',
                  color: severityFilter === 'all' ? '#ffffff' : '#0f172a',
                  cursor: 'pointer',
                }}
              >
                All ({report.findings.length})
              </button>
              {SEVERITY_LEVELS.map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  style={{
                    fontSize: 11,
                    padding: '3px 8px',
                    borderRadius: 999,
                    border: `1px solid ${SEVERITY_BADGE_STYLES[sev].border}`,
                    backgroundColor:
                      severityFilter === sev
                        ? SEVERITY_BADGE_STYLES[sev].fg
                        : SEVERITY_BADGE_STYLES[sev].bg,
                    color: severityFilter === sev ? '#ffffff' : SEVERITY_BADGE_STYLES[sev].fg,
                    cursor: 'pointer',
                  }}
                >
                  {sev.toUpperCase()} ({severityCounts[sev]})
                </button>
              ))}
            </div>

            {report.forms.length > 0 && (
              <div style={{ marginTop: 10 }}>
                <label
                  htmlFor="form-filter"
                  style={{ fontSize: 12, color: '#475569', marginRight: 6 }}
                >
                  Filter by form:
                </label>
                <select
                  id="form-filter"
                  value={formFilter}
                  onChange={(e) => setFormFilter(e.target.value)}
                  style={{
                    fontSize: 12,
                    padding: '4px 6px',
                    borderRadius: 6,
                    border: '1px solid #cbd5e1',
                    maxWidth: '100%',
                  }}
                >
                  <option value="all">All forms ({report.forms.length})</option>
                  {report.forms.map((form) => (
                    <option key={form.id} value={form.id}>
                      {form.method} {form.domId ? `#${form.domId}` : form.id}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </section>

          <section aria-label="Discovered forms" style={{ marginBottom: 16 }}>
            <h2 style={{ fontSize: 14, margin: '0 0 8px' }}>Discovered Forms</h2>
            {report.forms.length === 0 ? (
              <p style={{ fontSize: 12, color: '#64748b', margin: 0 }}>
                No forms detected on this page.
              </p>
            ) : (
              <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 6 }}>
                {report.forms.map((form) => (
                  <div
                    key={form.id}
                    style={{
                      padding: 8,
                      borderRadius: 6,
                      border: '1px solid #e2e8f0',
                      fontSize: 12,
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 8,
                      minWidth: 0,
                    }}
                  >
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ fontWeight: 600, overflowWrap: 'anywhere' }}>
                        {form.isImplicitForm ? 'SPA Form' : form.method}{' '}
                        {form.domId ? `#${form.domId}` : form.id}
                      </div>
                      <div
                        style={{
                          color: '#475569',
                          overflowWrap: 'anywhere',
                          wordBreak: 'break-all',
                        }}
                      >
                        {form.fields.length} field(s) • {form.resolvedAction}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleHighlight(form.selector)}
                      style={{
                        fontSize: 11,
                        padding: '4px 8px',
                        borderRadius: 4,
                        border: '1px solid #cbd5e1',
                        backgroundColor: '#ffffff',
                        cursor: 'pointer',
                        flexShrink: 0,
                      }}
                    >
                      Highlight on page
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section aria-label="Security findings">
            <h2 style={{ fontSize: 14, margin: '0 0 8px' }}>Findings by Severity</h2>
            {groupedFindings.length === 0 ? (
              <p style={{ fontSize: 13, color: '#166534', margin: 0 }}>
                No findings match the current filter.
              </p>
            ) : (
              groupedFindings.map((group) => (
                <div key={group.severity} style={{ marginBottom: 14 }}>
                  <h3
                    style={{
                      fontSize: 12,
                      textTransform: 'uppercase',
                      letterSpacing: '0.04em',
                      color: SEVERITY_BADGE_STYLES[group.severity].fg,
                      margin: '0 0 6px',
                    }}
                  >
                    {group.severity} ({group.findings.length})
                  </h3>

                  <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 8 }}>
                    {group.findings.map((finding) => {
                      const badge = SEVERITY_BADGE_STYLES[finding.severity];
                      return (
                        <article
                          key={finding.id}
                          style={{
                            border: `1px solid ${badge.border}`,
                            borderRadius: 8,
                            padding: 10,
                            backgroundColor: '#ffffff',
                            fontSize: 12,
                            minWidth: 0,
                            overflowWrap: 'anywhere',
                          }}
                        >
                          <div
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              gap: 8,
                              marginBottom: 4,
                              minWidth: 0,
                            }}
                          >
                            <span
                              style={{
                                fontSize: 10,
                                fontWeight: 700,
                                padding: '2px 6px',
                                borderRadius: 4,
                                backgroundColor: badge.bg,
                                color: badge.fg,
                                minWidth: 0,
                                overflowWrap: 'anywhere',
                              }}
                            >
                              {finding.severity.toUpperCase()} • {finding.cweId}
                            </span>

                            <button
                              type="button"
                              onClick={() => void handleHighlight(finding.elementSelector)}
                              style={{
                                fontSize: 11,
                                padding: '3px 8px',
                                borderRadius: 4,
                                border: '1px solid #cbd5e1',
                                backgroundColor: '#ffffff',
                                cursor: 'pointer',
                                flexShrink: 0,
                              }}
                            >
                              Highlight on page
                            </button>
                          </div>

                          <div style={{ fontWeight: 700, fontSize: 13, marginBottom: 4 }}>
                            {finding.title}
                          </div>

                          <div
                            style={{
                              color: '#64748b',
                              fontSize: 11,
                              marginBottom: 6,
                              overflowWrap: 'anywhere',
                            }}
                          >
                            Form: <code>{finding.formId}</code> • Element:{' '}
                            <code style={{ wordBreak: 'break-all' }}>
                              {finding.elementSelector}
                            </code>{' '}
                            • {finding.owaspRef}
                          </div>

                          <p style={{ margin: '0 0 6px', color: '#334155' }}>
                            {finding.explanation}
                          </p>

                          {finding.evidence && (
                            <p
                              style={{
                                margin: '0 0 6px',
                                color: '#475569',
                                fontSize: 11,
                                overflowWrap: 'anywhere',
                              }}
                            >
                              <strong>Evidence:</strong>{' '}
                              <code style={{ wordBreak: 'break-all' }}>{finding.evidence}</code>
                            </p>
                          )}

                          <p style={{ margin: '0 0 6px', color: '#0f172a' }}>
                            <strong>Fix:</strong> {finding.recommendation}
                          </p>

                          <pre
                            style={{
                              margin: 0,
                              padding: 8,
                              borderRadius: 6,
                              backgroundColor: '#0f172a',
                              color: '#e2e8f0',
                              fontSize: 11,
                              maxWidth: '100%',
                              overflowX: 'auto',
                              whiteSpace: 'pre-wrap',
                              wordBreak: 'break-word',
                            }}
                          >
                            <code>{finding.codeExample}</code>
                          </pre>
                        </article>
                      );
                    })}
                  </div>
                </div>
              ))
            )}
          </section>
        </>
      )}
    </main>
  );
}
