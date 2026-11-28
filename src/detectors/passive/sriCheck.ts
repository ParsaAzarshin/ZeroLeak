import { getElementSelector } from '@core/formDiscovery';
import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

function isExternalResource(rawSrc: string, pageOrigin: string): boolean {
  try {
    const resolved = new URL(rawSrc, pageOrigin);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      return false;
    }
    return resolved.origin !== pageOrigin;
  } catch {
    return false;
  }
}

/**
 * Passive detector for third-party scripts and stylesheets missing Subresource Integrity (SRI).
 */
export const sriCheckDetector: Detector = {
  id: 'sri-check',
  name: 'Subresource Integrity (SRI)',
  severity: 'low',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    if (ctx.primaryFormId && form.id !== ctx.primaryFormId) {
      return [];
    }

    let pageOrigin = '';
    try {
      pageOrigin = new URL(ctx.pageUrl).origin;
    } catch {
      return [];
    }

    const findings: Finding[] = [];
    const externalScripts = Array.from(ctx.document.querySelectorAll('script[src]')).filter(
      (el) => {
        const src = el.getAttribute('src') ?? '';
        return isExternalResource(src, pageOrigin) && !el.getAttribute('integrity');
      },
    );

    const externalStyles = Array.from(
      ctx.document.querySelectorAll('link[rel~="stylesheet"][href]'),
    ).filter((el) => {
      const href = el.getAttribute('href') ?? '';
      return isExternalResource(href, pageOrigin) && !el.getAttribute('integrity');
    });

    const missingSri = [...externalScripts, ...externalStyles];
    if (missingSri.length > 0) {
      const examples = missingSri
        .slice(0, 3)
        .map((el) => el.getAttribute('src') ?? el.getAttribute('href') ?? '')
        .join(', ');

      findings.push({
        id: `${form.id}-missing-sri`,
        detectorId: 'sri-check',
        detectorName: 'Subresource Integrity (SRI)',
        mode: 'passive',
        severity: 'low',
        title: `${missingSri.length} third-party resource(s) missing integrity attribute (SRI)`,
        explanation:
          'Third-party CDN scripts or stylesheets without an integrity hash allow a compromised CDN to inject malicious code or CSS into your page.',
        formId: form.id,
        elementSelector: getElementSelector(missingSri[0]),
        recommendation:
          'Add integrity="sha384-..." and crossorigin="anonymous" to third-party scripts and stylesheets, or self-host dependencies.',
        codeExample: `<script src="https://cdn.example.com/lib.js" integrity="sha384-..." crossorigin="anonymous"></script>`,
        owaspRef: 'OWASP A08:2021 - Software and Data Integrity Failures',
        cweId: 'CWE-353',
        evidence: examples,
      });
    }

    return findings;
  },
};
