import type { Severity } from './types';
import type { Finding, ScanReport } from '@detectors/types';

export const SEVERITY_LEVELS: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export interface SeverityGroup {
  severity: Severity;
  findings: Finding[];
}

/**
 * Counts findings across all severity levels.
 */
export function countFindingsBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  for (const finding of findings) {
    counts[finding.severity] += 1;
  }

  return counts;
}

/**
 * Groups findings in descending severity order (Critical -> Info), omitting empty groups.
 */
export function groupFindingsBySeverity(findings: readonly Finding[]): SeverityGroup[] {
  const buckets: Record<Severity, Finding[]> = {
    critical: [],
    high: [],
    medium: [],
    low: [],
    info: [],
  };

  for (const finding of findings) {
    buckets[finding.severity].push(finding);
  }

  return SEVERITY_LEVELS.map((severity) => ({
    severity,
    findings: buckets[severity],
  })).filter((group) => group.findings.length > 0);
}

/**
 * Serializes a ScanReport as formatted JSON.
 */
export function formatReportAsJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

/**
 * Formats a ScanReport as human-readable GitHub-flavored Markdown.
 */
export function formatReportAsMarkdown(report: ScanReport): string {
  const counts = countFindingsBySeverity(report.findings);
  const groups = groupFindingsBySeverity(report.findings);

  const lines: string[] = [
    '# ZeroLeak Security Report',
    '',
    `- **Target URL:** \`${report.pageUrl}\``,
    `- **Scanned At:** ${report.scannedAt}`,
    `- **Mode:** ${report.mode}`,
    `- **Security Score:** ${report.score}/100`,
    `- **Forms Discovered:** ${report.forms.length}`,
    `- **Total Findings:** ${report.findings.length}`,
    '',
    '## Severity Summary',
    '',
    '| Severity | Count |',
    '| :--- | ---: |',
    ...SEVERITY_LEVELS.map((sev) => `| ${sev.toUpperCase()} | ${counts[sev]} |`),
    '',
    '## Discovered Forms',
    '',
  ];

  if (report.forms.length === 0) {
    lines.push('_No forms discovered on this page._', '');
  } else {
    lines.push(
      '| Form ID | Method | Action | Fields | Localhost Valid |',
      '| :--- | :--- | :--- | ---: | :--- |',
    );
    for (const form of report.forms) {
      const label = form.domId ? `${form.id} (#${form.domId})` : form.id;
      const valid = form.actionValidation.validLocalhost
        ? 'Yes'
        : `No (${form.actionValidation.reason})`;
      lines.push(
        `| \`${label}\` | ${form.method} | \`${form.resolvedAction}\` | ${form.fields.length} | ${valid} |`,
      );
    }
    lines.push('');
  }

  lines.push('## Findings by Severity', '');

  if (groups.length === 0) {
    lines.push('_No security weaknesses detected._', '');
    return lines.join('\n');
  }

  for (const group of groups) {
    lines.push(`### ${group.severity.toUpperCase()} (${group.findings.length})`, '');
    for (const finding of group.findings) {
      lines.push(
        `#### ${finding.title}`,
        `- **Detector:** \`${finding.detectorId}\` (${finding.mode})`,
        `- **Reference:** ${finding.owaspRef} / ${finding.cweId}`,
        `- **Form / Element:** \`${finding.formId}\` (\`${finding.elementSelector}\`)`,
        `- **Explanation:** ${finding.explanation}`,
      );
      if (finding.evidence) {
        lines.push(`- **Evidence:** \`${finding.evidence}\``);
      }
      lines.push(
        `- **How to fix:** ${finding.recommendation}`,
        '',
        '```html',
        finding.codeExample,
        '```',
        '',
      );
    }
  }

  return lines.join('\n');
}

/**
 * Triggers a client-side file download for exported JSON or Markdown reports.
 */
export function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
