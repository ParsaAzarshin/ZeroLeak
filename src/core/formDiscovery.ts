import { validateFormActionUrl } from './localhostGuard';
import type { FormActionValidation } from './types';

/**
 * Serializable snapshot of an individual form control discovered in the DOM.
 */
export interface DiscoveredField {
  selector: string;
  tagName: 'input' | 'textarea' | 'select';
  type: string;
  name: string | null;
  id: string | null;
  autocomplete: string | null;
  required: boolean;
  maxLength: number | null;
  pattern: string | null;
  accept: string | null;
  /** Redacted for password fields so secrets are never sent across extension messages. */
  valuePreview: string;
}

/**
 * Serializable snapshot of a discovered HTML <form> element or implicit React form container.
 */
export interface DiscoveredForm {
  id: string;
  selector: string;
  domId: string | null;
  name: string | null;
  method: string;
  rawAction: string | null;
  resolvedAction: string;
  actionValidation: FormActionValidation;
  enctype: string;
  hasInlineSubmitHandler: boolean;
  /** True when inputs are grouped inside a JS-driven container (e.g. a modal) without a <form> tag. */
  isImplicitForm: boolean;
  fields: DiscoveredField[];
}

/**
 * Result returned by form discovery on a page.
 */
export interface FormDiscoveryResult {
  pageUrl: string;
  scannedAt: string;
  forms: DiscoveredForm[];
  orphanSensitiveInputCount: number;
}

const MAX_VALUE_PREVIEW_LENGTH = 40;
const CONTROL_SELECTOR = 'input, textarea, select';
const NON_DATA_INPUT_TYPES = new Set(['hidden', 'submit', 'button', 'reset', 'image']);

/**
 * Escapes a CSS identifier safely in environments with or without CSS.escape.
 */
function escapeCssIdent(value: string): string {
  if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
    return CSS.escape(value);
  }
  return value.replace(/[^a-zA-Z0-9_-]/g, (ch) => `\\${ch}`);
}

/**
 * Generates a deterministic CSS selector for an element inside the document.
 */
export function getElementSelector(element: Element): string {
  const id = element.getAttribute('id');
  if (id && id.trim() !== '') {
    return `#${escapeCssIdent(id.trim())}`;
  }

  const segments: string[] = [];
  let current: Element | null = element;

  while (current && current.nodeType === 1 && current.tagName.toLowerCase() !== 'html') {
    const tag = current.tagName.toLowerCase();
    const currentId = current.getAttribute('id');
    if (currentId && currentId.trim() !== '') {
      segments.unshift(`#${escapeCssIdent(currentId.trim())}`);
      break;
    }

    const parent: Element | null = current.parentElement;
    if (!parent) {
      segments.unshift(tag);
      break;
    }

    const siblingsSameTag = Array.from(parent.children).filter(
      (child) => child.tagName === current!.tagName,
    );
    if (siblingsSameTag.length > 1) {
      const position = siblingsSameTag.indexOf(current) + 1;
      segments.unshift(`${tag}:nth-of-type(${position})`);
    } else {
      segments.unshift(tag);
    }
    current = parent;
  }

  return segments.join(' > ');
}

function getFieldValuePreview(
  el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement,
  fieldType: string,
): string {
  if (fieldType === 'password') {
    return el.value ? '[REDACTED]' : '';
  }
  const raw = el.value ?? '';
  if (raw.length <= MAX_VALUE_PREVIEW_LENGTH) {
    return raw;
  }
  return `${raw.slice(0, MAX_VALUE_PREVIEW_LENGTH)}...`;
}

function parseMaxLength(el: Element): number | null {
  const attr = el.getAttribute('maxlength');
  if (attr === null) {
    return null;
  }
  const parsed = Number.parseInt(attr, 10);
  return Number.isNaN(parsed) || parsed < 0 ? null : parsed;
}

/**
 * Extracts serializable metadata for a single form control element.
 */
export function extractFieldSnapshot(
  el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement,
): DiscoveredField {
  const tagName = el.tagName.toLowerCase() as 'input' | 'textarea' | 'select';
  const fieldType =
    tagName === 'input'
      ? (el.getAttribute('type') ?? 'text').trim().toLowerCase() || 'text'
      : tagName;

  return {
    selector: getElementSelector(el),
    tagName,
    type: fieldType,
    name: el.getAttribute('name'),
    id: el.getAttribute('id'),
    autocomplete: el.getAttribute('autocomplete'),
    required: el.hasAttribute('required'),
    maxLength: parseMaxLength(el),
    pattern: el.getAttribute('pattern'),
    accept: el.getAttribute('accept'),
    valuePreview: getFieldValuePreview(el, fieldType),
  };
}

/**
 * Collects elements matching a selector across the document and any open Shadow DOMs.
 */
function queryAllIncludingOpenShadow<T extends Element>(
  root: Document | ShadowRoot,
  selector: string,
): T[] {
  const results: T[] = Array.from(root.querySelectorAll<T>(selector));
  const allElements = Array.from(root.querySelectorAll('*'));
  for (const el of allElements) {
    if (el.shadowRoot) {
      results.push(...queryAllIncludingOpenShadow<T>(el.shadowRoot, selector));
    }
  }
  return results;
}

/**
 * Finds the best container element for an orphan input (e.g. a modal dialog or div card with buttons).
 */
function findImplicitFormContainer(control: Element): Element {
  const dialogAncestor = control.closest('dialog, [role="dialog"], [aria-modal="true"]');
  if (dialogAncestor) {
    return dialogAncestor;
  }

  let current: Element | null = control.parentElement;
  let fallback: Element = current ?? control;
  for (let depth = 0; depth < 5 && current; depth += 1) {
    const tag = current.tagName.toLowerCase();
    if (tag === 'body' || tag === 'html') {
      break;
    }
    fallback = current;
    if (current.querySelector('button, [role="button"], input[type="submit"]')) {
      return current;
    }
    current = current.parentElement;
  }

  return fallback;
}

/**
 * Discovers all <form> elements AND implicit JS-driven form containers (e.g. React modals
 * without a <form> tag) in the provided Document, validating action URLs against localhost.
 */
export function discoverForms(doc: Document, pageUrl: string): FormDiscoveryResult {
  const formElements = queryAllIncludingOpenShadow<HTMLFormElement>(doc, 'form');
  const explicitForms: DiscoveredForm[] = formElements.map((form, index) => {
    const rawMethod = (form.getAttribute('method') ?? 'GET').trim().toUpperCase();
    const method = rawMethod === '' ? 'GET' : rawMethod;
    const rawAction = form.getAttribute('action');
    const actionValidation = validateFormActionUrl(rawAction, pageUrl);

    const controls = Array.from(form.querySelectorAll(CONTROL_SELECTOR)).filter(
      (node): node is HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement =>
        ['INPUT', 'TEXTAREA', 'SELECT'].includes(node.tagName.toUpperCase()),
    );

    return {
      id: `form-${index}`,
      selector: getElementSelector(form),
      domId: form.getAttribute('id'),
      name: form.getAttribute('name'),
      method,
      rawAction,
      resolvedAction: actionValidation.resolvedUrl,
      actionValidation,
      enctype: (form.getAttribute('enctype') ?? 'application/x-www-form-urlencoded').toLowerCase(),
      hasInlineSubmitHandler: form.hasAttribute('onsubmit'),
      isImplicitForm: false,
      fields: controls.map(extractFieldSnapshot),
    };
  });

  // Discover React/SPA form-like containers (such as modals) that omit the <form> tag
  const allControls = queryAllIncludingOpenShadow<
    HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement
  >(doc, CONTROL_SELECTOR);

  const orphanControls = allControls.filter((el) => {
    if (el.closest('form') !== null) {
      return false;
    }
    const tag = el.tagName.toLowerCase();
    if (tag === 'input') {
      const inputType = (el.getAttribute('type') ?? 'text').trim().toLowerCase() || 'text';
      if (NON_DATA_INPUT_TYPES.has(inputType)) {
        return false;
      }
    }
    return true;
  });

  const containerGroups = new Map<
    Element,
    Array<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>
  >();
  for (const control of orphanControls) {
    const container = findImplicitFormContainer(control);
    const group = containerGroups.get(container) ?? [];
    group.push(control);
    containerGroups.set(container, group);
  }

  const implicitForms: DiscoveredForm[] = [];
  let implicitIndex = 0;
  for (const [container, controls] of containerGroups.entries()) {
    const actionValidation = validateFormActionUrl(null, pageUrl);
    implicitForms.push({
      id: `implicit-form-${implicitIndex}`,
      selector: getElementSelector(container),
      domId: container.getAttribute('id'),
      name: container.getAttribute('aria-label'),
      method: 'IMPLICIT',
      rawAction: null,
      resolvedAction: actionValidation.resolvedUrl,
      actionValidation,
      enctype: 'application/json',
      hasInlineSubmitHandler: false,
      isImplicitForm: true,
      fields: controls.map(extractFieldSnapshot),
    });
    implicitIndex += 1;
  }

  const allSensitiveInputs = queryAllIncludingOpenShadow<HTMLInputElement>(
    doc,
    'input[type="password"], input[type="file"]',
  );
  const orphanSensitiveInputCount = allSensitiveInputs.filter(
    (input) => input.closest('form') === null,
  ).length;

  return {
    pageUrl,
    scannedAt: new Date().toISOString(),
    forms: [...explicitForms, ...implicitForms],
    orphanSensitiveInputCount,
  };
}
