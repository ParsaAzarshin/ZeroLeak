import { getElementSelector } from '@core/formDiscovery';
import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

const INLINE_EVENT_REGEX = /^on[a-z]+$/i;
const DANGEROUS_SINK_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'innerHTML', regex: /\.innerHTML\s*=/ },
  { label: 'outerHTML', regex: /\.outerHTML\s*=/ },
  { label: 'dangerouslySetInnerHTML', regex: /dangerouslySetInnerHTML/ },
  { label: 'document.write', regex: /document\.write(?:ln)?\s*\(/ },
  { label: 'eval()', regex: /\beval\s*\(/ },
  { label: 'new Function()', regex: /new\s+Function\s*\(/ },
];

/**
 * Passive detector for dangerous DOM sinks, inline handlers, javascript: URLs,
 * and unsafe target="_blank" links.
 */
export const dangerousDomDetector: Detector = {
  id: 'dangerous-dom',
  name: 'Dangerous DOM Patterns',
  severity: 'high',
  mode: 'passive',
  run(form: DiscoveredForm, ctx: DetectorContext): Finding[] {
    const findings: Finding[] = [];
    const isPrimary = !ctx.primaryFormId || form.id === ctx.primaryFormId;

    // Form-scoped checks (javascript: action)
    if ((form.rawAction ?? '').trim().toLowerCase().startsWith('javascript:')) {
      findings.push({
        id: `${form.id}-js-action`,
        detectorId: 'dangerous-dom',
        detectorName: 'Dangerous DOM Patterns',
        mode: 'passive',
        severity: 'high',
        title: 'Form uses javascript: protocol in action attribute',
        explanation:
          'Using javascript: URLs bypasses clean separation of code and data and complicates strict CSP adoption.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          'Use an event listener in bundled TypeScript/JavaScript instead of javascript: URLs.',
        codeExample: `form.addEventListener('submit', (e) => {\n  e.preventDefault();\n  handleSubmit();\n});`,
        owaspRef: 'OWASP A03:2021 - Injection',
        cweId: 'CWE-79',
        evidence: form.rawAction ?? '',
      });
    }

    if (!isPrimary) {
      return findings;
    }

    // Inline event handlers across document
    const allElements = Array.from(ctx.document.querySelectorAll('*'));
    const inlineHandlerElements: Array<{ selector: string; attr: string }> = [];
    for (const el of allElements) {
      for (const attr of Array.from(el.attributes)) {
        if (INLINE_EVENT_REGEX.test(attr.name)) {
          inlineHandlerElements.push({ selector: getElementSelector(el), attr: attr.name });
          break;
        }
      }
      if (inlineHandlerElements.length >= 5) break;
    }

    if (inlineHandlerElements.length > 0) {
      findings.push({
        id: `${form.id}-inline-handlers`,
        detectorId: 'dangerous-dom',
        detectorName: 'Dangerous DOM Patterns',
        mode: 'passive',
        severity: 'medium',
        title: `Inline DOM event handler(s) detected (${inlineHandlerElements.map((i) => i.attr).join(', ')})`,
        explanation:
          'Inline HTML event attributes (like onclick or onsubmit) require unsafe-inline in CSP and increase XSS surface.',
        formId: form.id,
        elementSelector: inlineHandlerElements[0].selector,
        recommendation:
          'Attach event listeners programmatically with addEventListener or React props.',
        codeExample: `button.addEventListener('click', handleClick);`,
        owaspRef: 'OWASP A03:2021 - Injection',
        cweId: 'CWE-79',
        evidence: inlineHandlerElements.map((i) => `${i.selector}[${i.attr}]`).join('; '),
      });
    }

    // javascript: links or formaction
    const jsLinks = Array.from(
      ctx.document.querySelectorAll('a[href], button[formaction], input[formaction]'),
    ).filter((el) => {
      const val = (el.getAttribute('href') ?? el.getAttribute('formaction') ?? '')
        .trim()
        .toLowerCase();
      return val.startsWith('javascript:');
    });
    if (jsLinks.length > 0) {
      findings.push({
        id: `${form.id}-javascript-urls`,
        detectorId: 'dangerous-dom',
        detectorName: 'Dangerous DOM Patterns',
        mode: 'passive',
        severity: 'high',
        title: `Found ${jsLinks.length} javascript: URL(s) in DOM`,
        explanation:
          'javascript: URLs execute arbitrary script strings when activated and are unsafe if any part of the URL is user-controlled.',
        formId: form.id,
        elementSelector: getElementSelector(jsLinks[0]),
        recommendation:
          'Replace javascript: href/formaction values with <button type="button"> click handlers.',
        codeExample: `<button type="button" onClick={handleAction}>Run</button>`,
        owaspRef: 'OWASP A03:2021 - Injection',
        cweId: 'CWE-79',
      });
    }

    // Inline script sink heuristic
    const inlineScripts = Array.from(ctx.document.querySelectorAll('script:not([src])'));
    const matchedSinks = new Set<string>();
    for (const script of inlineScripts) {
      const text = script.textContent ?? '';
      for (const pattern of DANGEROUS_SINK_PATTERNS) {
        if (pattern.regex.test(text)) {
          matchedSinks.add(pattern.label);
        }
      }
    }

    if (matchedSinks.size > 0) {
      findings.push({
        id: `${form.id}-dom-sinks`,
        detectorId: 'dangerous-dom',
        detectorName: 'Dangerous DOM Patterns',
        mode: 'passive',
        severity: 'high',
        title: `Potentially unsafe DOM sinks in inline scripts (${Array.from(matchedSinks).join(', ')})`,
        explanation:
          'Heuristics detected HTML/JS execution sinks such as innerHTML, document.write, dangerouslySetInnerHTML, or eval() in page scripts. If untrusted input reaches these sinks, DOM XSS occurs.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation:
          'Use textContent instead of innerHTML, avoid eval()/document.write(), and sanitize HTML with DOMPurify if rich HTML is strictly required.',
        codeExample: `element.textContent = userInput; // safe text rendering`,
        owaspRef: 'OWASP A03:2021 - Injection',
        cweId: 'CWE-79',
        evidence: Array.from(matchedSinks).join(', '),
      });
    }

    // Links with target="_blank" without rel="noopener"
    const unsafeBlankLinks = Array.from(ctx.document.querySelectorAll('a[target="_blank"]')).filter(
      (link) => {
        const relTokens = (link.getAttribute('rel') ?? '')
          .toLowerCase()
          .split(/\s+/)
          .filter(Boolean);
        return !relTokens.includes('noopener') && !relTokens.includes('noreferrer');
      },
    );

    if (unsafeBlankLinks.length > 0) {
      findings.push({
        id: `${form.id}-unsafe-target-blank`,
        detectorId: 'dangerous-dom',
        detectorName: 'Dangerous DOM Patterns',
        mode: 'passive',
        severity: 'low',
        title: `${unsafeBlankLinks.length} link(s) use target="_blank" without rel="noopener"`,
        explanation:
          'Older browsers expose window.opener to newly opened tabs unless rel="noopener" or rel="noreferrer" is set, enabling reverse tabnabbing.',
        formId: form.id,
        elementSelector: getElementSelector(unsafeBlankLinks[0]),
        recommendation: 'Add rel="noopener noreferrer" to all links with target="_blank".',
        codeExample: `<a href="https://example.com" target="_blank" rel="noopener noreferrer">Open</a>`,
        owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
        cweId: 'CWE-1022',
      });
    }

    return findings;
  },
};
