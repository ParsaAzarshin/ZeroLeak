import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { OptionsApp } from '@ui/options/OptionsApp';

function installMockChromeSync() {
  let store: Record<string, unknown> = {};
  globalThis.chrome = {
    storage: {
      sync: {
        get: async (key: string) => ({ [key]: store[key] }),
        set: async (items: Record<string, unknown>) => {
          store = { ...store, ...items };
        },
      },
    },
  } as unknown as typeof chrome;
}

describe('OptionsApp', () => {
  beforeEach(() => {
    installMockChromeSync();
  });

  afterEach(() => {
    cleanup();
  });

  it('shows onboarding banner when no ports are enabled and allows adding/removing a port', async () => {
    render(<OptionsApp />);

    expect(await screen.findByText(/Getting Started: No ports are enabled yet/)).toBeTruthy();

    const input = screen.getByLabelText('Port number');
    fireEvent.change(input, { target: { value: '3000' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add port' }));

    expect(await screen.findByText('localhost:3000')).toBeTruthy();
    expect(screen.queryByText(/Getting Started: No ports are enabled yet/)).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Remove port 3000' }));

    await waitFor(() => {
      expect(screen.queryByText('localhost:3000')).toBeNull();
    });
  });

  it('shows a validation error when an invalid port is submitted', async () => {
    render(<OptionsApp />);
    await screen.findByLabelText('Port number');

    fireEvent.change(screen.getByLabelText('Port number'), { target: { value: '70000' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add port' }));

    expect(await screen.findByRole('alert')).toBeTruthy();
  });
});
