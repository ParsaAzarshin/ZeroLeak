const HIGHLIGHT_ATTR = 'data-zl-highlighted';
const HIGHLIGHT_BADGE_ID = 'zl-highlight-badge';

let activeCleanupTimer: number | null = null;

/**
 * Removes any active ZeroLeak highlight outline and badge from the document.
 */
export function clearHighlight(doc: Document): void {
  if (activeCleanupTimer !== null) {
    window.clearTimeout(activeCleanupTimer);
    activeCleanupTimer = null;
  }

  const prev = doc.querySelector<HTMLElement>(`[${HIGHLIGHT_ATTR}="true"]`);
  if (prev) {
    const previousOutline = prev.getAttribute('data-zl-prev-outline') ?? '';
    const previousOffset = prev.getAttribute('data-zl-prev-offset') ?? '';
    prev.style.outline = previousOutline;
    prev.style.outlineOffset = previousOffset;
    prev.removeAttribute(HIGHLIGHT_ATTR);
    prev.removeAttribute('data-zl-prev-outline');
    prev.removeAttribute('data-zl-prev-offset');
  }

  doc.getElementById(HIGHLIGHT_BADGE_ID)?.remove();
}

/**
 * Scrolls to the element matching `selector` and outlines it temporarily for inspection.
 */
export function highlightElementOnPage(
  doc: Document,
  selector: string,
  durationMs = 4000,
): boolean {
  clearHighlight(doc);

  let target: HTMLElement | null;
  try {
    target = doc.querySelector<HTMLElement>(selector);
  } catch {
    return false;
  }

  if (!target) {
    return false;
  }

  target.setAttribute(HIGHLIGHT_ATTR, 'true');
  target.setAttribute('data-zl-prev-outline', target.style.outline);
  target.setAttribute('data-zl-prev-offset', target.style.outlineOffset);
  target.style.outline = '3px solid #dc2626';
  target.style.outlineOffset = '3px';

  if (typeof target.scrollIntoView === 'function') {
    target.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  const badge = doc.createElement('div');
  badge.id = HIGHLIGHT_BADGE_ID;
  badge.textContent = 'ZeroLeak target';
  Object.assign(badge.style, {
    position: 'fixed',
    bottom: '16px',
    right: '16px',
    zIndex: '2147483647',
    backgroundColor: '#0f172a',
    color: '#ffffff',
    padding: '8px 12px',
    borderRadius: '6px',
    fontFamily: 'system-ui, sans-serif',
    fontSize: '12px',
    boxShadow: '0 4px 12px rgba(0, 0, 0, 0.25)',
  });
  doc.body?.appendChild(badge);

  activeCleanupTimer = window.setTimeout(() => {
    clearHighlight(doc);
  }, durationMs);

  return true;
}
