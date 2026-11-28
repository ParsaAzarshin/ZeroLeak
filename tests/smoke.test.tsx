import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '@ui/popup/App';

describe('Popup Smoke Test', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders status and runs passive scan on an enabled localhost port', async () => {
    globalThis.chrome = {
      runtime: {
        getManifest: () => ({ version: '0.1.0' }) as chrome.runtime.Manifest,
        openOptionsPage: async () => undefined,
      },
      storage: {
        sync: {
          get: async (key: string) => ({
            [key]: {
              allowedPorts: [3000],
              passiveEnabled: true,
              activeEnabled: false,
              detectorToggles: {},
            },
          }),
        },
      },
      tabs: {
        query: vi.fn(async () => [{ id: 10, url: 'http://localhost:3000/login' }]),
        sendMessage: vi.fn(async () => ({
          ok: true,
          report: {
            pageUrl: 'http://localhost:3000/login',
            scannedAt: '2026-01-01T00:00:00.000Z',
            mode: 'passive',
            score: 85,
            headersCollected: true,
            forms: [
              {
                id: 'form-0',
                selector: '#login-form',
                domId: 'login-form',
                name: null,
                method: 'POST',
                rawAction: '/login',
                resolvedAction: 'http://localhost:3000/login',
                actionValidation: {
                  validLocalhost: true,
                  resolvedUrl: 'http://localhost:3000/login',
                  target: {
                    url: 'http://localhost:3000/login',
                    origin: 'http://localhost:3000',
                    protocol: 'http:',
                    hostname: 'localhost',
                    port: 3000,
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
                title: 'POST form has no visible anti-CSRF token',
                explanation: 'Missing CSRF token.',
                formId: 'form-0',
                elementSelector: '#login-form',
                recommendation: 'Add hidden _csrf token.',
                codeExample: '<input type="hidden" name="_csrf" />',
                owaspRef: 'OWASP A01:2021',
                cweId: 'CWE-352',
              },
            ],
          },
        })),
      },
    } as unknown as typeof chrome;

    render(<App />);

    expect(screen.getByRole('heading', { name: 'ZeroLeak' })).toBeTruthy();
    expect(await screen.findByText('Active on localhost:3000')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Scan page' }));
    expect(await screen.findByText('1 form(s) • 1 finding(s)')).toBeTruthy();
    expect(screen.getByText('Score: 85/100')).toBeTruthy();
    expect(screen.getByText('POST form has no visible anti-CSRF token')).toBeTruthy();
  });
});
