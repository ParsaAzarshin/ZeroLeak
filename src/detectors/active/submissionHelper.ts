import type { DiscoveredField, DiscoveredForm } from '@core/formDiscovery';
import { assertLocalhostRuntime } from '@core/localhostGuard';

const NON_PROBE_TYPES = new Set(['hidden', 'submit', 'button', 'reset', 'image', 'file']);

/**
 * Returns form fields suitable for injecting non-destructive text/canary probes.
 */
export function getTestableFields(form: DiscoveredForm): DiscoveredField[] {
  return form.fields.filter(
    (field) =>
      Boolean(field.name) && !NON_PROBE_TYPES.has(field.type) && field.tagName !== 'select',
  );
}

/**
 * Produces a benign baseline value matching the field's HTML type.
 */
export function getBaselineValue(field: DiscoveredField): string {
  switch (field.type) {
    case 'email':
      return 'canary@localhost.test';
    case 'url':
      return 'http://localhost/canary';
    case 'number':
    case 'range':
      return '1';
    case 'date':
      return '2026-01-01';
    case 'password':
      return 'CanaryTest123!';
    default:
      return field.valuePreview && field.valuePreview !== '[REDACTED]'
        ? field.valuePreview
        : 'zl_baseline';
  }
}

export interface SubmissionOptions {
  omitHiddenCsrf?: boolean;
  overrideFieldName?: string;
  overrideValue?: string;
  extraHeaders?: Record<string, string>;
  bodyMode?: 'form' | 'json';
}

export interface SubmissionResult {
  status: number;
  headers: Record<string, string>;
  bodyText: string;
}

const CSRF_NAME_HINTS = [
  'csrf',
  'xsrf',
  '_token',
  'authenticity_token',
  'requestverificationtoken',
];

function isCsrfFieldName(name: string): boolean {
  const lower = name.toLowerCase();
  return CSRF_NAME_HINTS.some((hint) => lower.includes(hint));
}

/**
 * Builds and dispatches a localhost-guarded form submission using fetch.
 * Aborts if the form is implicit (no HTTP endpoint) or points to a non-localhost host.
 */
export async function submitFormProbe(
  form: DiscoveredForm,
  guardedFetch: typeof fetch,
  options: SubmissionOptions = {},
): Promise<SubmissionResult | null> {
  if (form.isImplicitForm || !form.actionValidation.validLocalhost) {
    return null;
  }

  const targetUrl = assertLocalhostRuntime(form.resolvedAction).url;
  const params = new URLSearchParams();
  const jsonPayload: Record<string, unknown> = {};

  for (const field of form.fields) {
    if (!field.name) continue;
    if (options.omitHiddenCsrf && field.type === 'hidden' && isCsrfFieldName(field.name)) {
      continue;
    }

    const value =
      options.overrideFieldName === field.name && options.overrideValue !== undefined
        ? options.overrideValue
        : field.type === 'hidden'
          ? field.valuePreview
          : getBaselineValue(field);

    params.set(field.name, value);
    jsonPayload[field.name] = value;
  }

  if (options.overrideFieldName && options.overrideValue !== undefined) {
    if (!params.has(options.overrideFieldName)) {
      params.set(options.overrideFieldName, options.overrideValue);
    }
    if (options.bodyMode === 'json') {
      try {
        jsonPayload[options.overrideFieldName] = JSON.parse(options.overrideValue);
      } catch {
        jsonPayload[options.overrideFieldName] = options.overrideValue;
      }
    }
  }

  const method = form.method === 'GET' ? 'GET' : 'POST';
  let requestUrl = targetUrl;
  let init: RequestInit;

  if (method === 'GET') {
    const urlObj = new URL(targetUrl);
    for (const [k, v] of params.entries()) {
      urlObj.searchParams.set(k, v);
    }
    requestUrl = assertLocalhostRuntime(urlObj.href).url;
    init = {
      method: 'GET',
      credentials: 'same-origin',
      headers: options.extraHeaders,
    };
  } else if (options.bodyMode === 'json') {
    init = {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        ...options.extraHeaders,
      },
      body: JSON.stringify(jsonPayload),
    };
  } else {
    init = {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        ...options.extraHeaders,
      },
      body: params.toString(),
    };
  }

  const response = await guardedFetch(requestUrl, init);
  const headers: Record<string, string> = {};
  response.headers.forEach((val, key) => {
    headers[key.toLowerCase()] = val;
  });
  const bodyText = await response.text();

  return {
    status: response.status,
    headers,
    bodyText,
  };
}
