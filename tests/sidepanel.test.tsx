import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LAST_REPORT_STORAGE_KEY } from '@core/reportStore';
import type { ScanReport } from '@detectors/types';
import { SidePanelApp } from '@ui/sidepanel/SidePanelApp';

const SAMPLE_REPORT: ScanReport = {
  pageUrl: 'http://localhost:4173/',
  scannedAt: '2026-11-28T12:00:00.000Z',
  mode: 'passive',
  score: 62,
  headersCollected: true,
  forms: [
    {
      id: 'form-0',
      selector: '#login-form',
      domId: 'login-form',
      name: null,
      method: 'POST',
      rawAction: '/login',
      resolvedAction: 'http://localhost:4173/login',
      actionValidation: {
        validLocalhost: true,
        resolvedUrl: 'http://localhost:4173/login',
        target: {
          url: 'http://localhost:4173/login',
          origin: 'http://localhost:4173',
          protocol: 'http:',
          hostname: 'localhost',
          port: 4173,
        },
      },
      enctype: 'application/x-www-form-urlencoded',
      hasInlineSubmitHandler: false,
      isImplicitForm: false,
      fields: [],
    },
    {
      id: 'form-1',
      selector: '#search-form',
      domId: 'search-form',
      name: null,
      method: 'GET',
      rawAction: '/search',
      resolvedAction: 'http://localhost:4173/search',
      actionValidation: {
        validLocalhost: true,
        resolvedUrl: 'http://localhost:4173/search',
        target: {
          url: 'http://localhost:4173/search',
          origin: 'http://localhost:4173',
          protocol: 'http:',
          hostname: 'localhost',
          port: 4173,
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
      id: 'f-1',
      detectorId: 'csrf-passive',
      detectorName: 'CSRF Protection Hints',
      mode: 'passive',
      severity: 'high',
      title: 'POST form missing anti-CSRF token',
      explanation: 'No hidden CSRF token.',
      formId: 'form-0',
      elementSelector: '#login-form',
      recommendation: 'Add hidden _csrf token.',
      codeExample: '<input type="hidden" name="_csrf" value="abc" />',
      owaspRef: 'OWASP A01:2021 - Broken Access Control',
      cweId: 'CWE-352',
    },
    {
      id: 'f-2',
      detectorId: 'client-validation',
      detectorName: 'Client-Side Validation Attributes',
      mode: 'passive',
      severity: 'info',
      title: 'Search input missing maxlength',
      explanation: 'Add maxlength hint.',
      formId: 'form-1',
      elementSelector: '#search-form > input',
      recommendation: 'Set maxlength="100".',
      codeExample: '<input name="q" maxlength="100" />',
      owaspRef: 'OWASP A03:2021 - Injection',
      cweId: 'CWE-20',
    },
  ],
};

describe('SidePanelApp', () => {
  let sendMessageMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    sendMessageMock = vi.fn(async () => ({ ok: true, found: true }));
    globalThis.chrome = {
      runtime: {
        openOptionsPage: vi.fn(async () => undefined),
      },
      tabs: {
        query: vi.fn(async () => [{ id: 5, url: 'http://localhost:4173/' }]),
        sendMessage: sendMessageMock,
        onActivated: { addListener: vi.fn(), removeListener: vi.fn() },
        onUpdated: { addListener: vi.fn(), removeListener: vi.fn() },
      },
      storage: {
        sync: {
          get: async (key: string) => ({
            [key]: {
              allowedPorts: [4173],
              passiveEnabled: true,
              activeEnabled: false,
              detectorToggles: {},
            },
          }),
        },
        local: {
          get: async (key: string) => ({ [key]: SAMPLE_REPORT }),
          set: vi.fn(async () => undefined),
        },
        onChanged: { addListener: vi.fn(), removeListener: vi.fn() },
      },
    } as unknown as typeof chrome;

    expect(LAST_REPORT_STORAGE_KEY).toBeTruthy();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('displays score, forms, grouped findings, OWASP/CWE refs, and filters by severity/form', async () => {
    render(<SidePanelApp />);

    expect(await screen.findByText('Active on localhost:4173')).toBeTruthy();
    expect(screen.getByTestId('security-score').textContent).toBe('62/100');
    expect(screen.getByText('POST form missing anti-CSRF token')).toBeTruthy();
    expect(screen.getByText('Search input missing maxlength')).toBeTruthy();
    expect(screen.getByText(/OWASP A01:2021/)).toBeTruthy();

    // Filter to Info only
    fireEvent.click(screen.getByRole('button', { name: 'INFO (1)' }));
    expect(screen.queryByText('POST form missing anti-CSRF token')).toBeNull();
    expect(screen.getByText('Search input missing maxlength')).toBeTruthy();

    // Reset severity and filter by form-0
    fireEvent.click(screen.getByRole('button', { name: 'All (2)' }));
    fireEvent.change(screen.getByLabelText('Filter by form:'), { target: { value: 'form-0' } });
    expect(screen.getByText('POST form missing anti-CSRF token')).toBeTruthy();
    expect(screen.queryByText('Search input missing maxlength')).toBeNull();
  });

  it('highlights elements on page and exports JSON & Markdown', async () => {
    const createObjectURL = vi.fn(() => 'blob:mock');
    const revokeObjectURL = vi.fn();
    URL.createObjectURL = createObjectURL;
    URL.revokeObjectURL = revokeObjectURL;
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    render(<SidePanelApp />);
    await screen.findByTestId('security-score');

    const highlightButtons = screen.getAllByRole('button', { name: 'Highlight on page' });
    fireEvent.click(highlightButtons[0]);

    await waitFor(() => {
      expect(sendMessageMock).toHaveBeenCalledWith(5, {
        type: 'CONTENT_HIGHLIGHT_ELEMENT',
        selector: '#login-form',
      });
    });

    fireEvent.click(screen.getByRole('button', { name: 'Export JSON' }));
    fireEvent.click(screen.getByRole('button', { name: 'Export MD' }));

    expect(createObjectURL).toHaveBeenCalledTimes(2);
    expect(clickSpy).toHaveBeenCalledTimes(2);
    expect(revokeObjectURL).toHaveBeenCalledTimes(2);
  });

  it('requires explicit confirmation before running active scan when active mode is enabled', async () => {
    globalThis.chrome = {
      runtime: {
        openOptionsPage: vi.fn(async () => undefined),
      },
      tabs: {
        query: vi.fn(async () => [{ id: 5, url: 'http://localhost:4173/' }]),
        sendMessage: sendMessageMock,
        onActivated: { addListener: vi.fn(), removeListener: vi.fn() },
        onUpdated: { addListener: vi.fn(), removeListener: vi.fn() },
      },
      storage: {
        sync: {
          get: async (key: string) => ({
            [key]: {
              allowedPorts: [4173],
              passiveEnabled: true,
              activeEnabled: true,
              detectorToggles: {},
            },
          }),
        },
        local: {
          get: async (key: string) => ({ [key]: SAMPLE_REPORT }),
          set: vi.fn(async () => undefined),
        },
        onChanged: { addListener: vi.fn(), removeListener: vi.fn() },
      },
    } as unknown as typeof chrome;

    render(<SidePanelApp />);
    const activeBtn = await screen.findByRole('button', { name: 'Run active scan' });
    await waitFor(() => {
      expect((activeBtn as HTMLButtonElement).disabled).toBe(false);
    });

    fireEvent.click(activeBtn);
    expect(await screen.findByText(/may create test records in your local database/i)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Confirm & Run Active Scan' }));
    await waitFor(() => {
      expect(sendMessageMock).toHaveBeenCalledWith(5, { type: 'CONTENT_RUN_ACTIVE_SCAN' });
    });
  });
});
