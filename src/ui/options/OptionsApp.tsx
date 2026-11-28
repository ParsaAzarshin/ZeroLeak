import { useEffect, useState, type FormEvent } from 'react';
import { DETECTOR_CATALOG } from '@core/detectorCatalog';
import {
  DEFAULT_SETTINGS,
  addAllowedPort,
  getSettings,
  isDetectorEnabled,
  removeAllowedPort,
  saveSettings,
} from '@core/settings';
import type { ExtensionSettings } from '@core/types';

const COMMON_DEV_PORTS = [3000, 5173, 8080, 4200];

/**
 * Options page for configuring allowlisted localhost ports, scan modes,
 * and individual vulnerability detectors.
 */
export function OptionsApp() {
  const [settings, setSettings] = useState<ExtensionSettings>(DEFAULT_SETTINGS);
  const [loading, setLoading] = useState(true);
  const [portInput, setPortInput] = useState('');
  const [portError, setPortError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void getSettings().then((loaded) => {
      if (active) {
        setSettings(loaded);
        setLoading(false);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  const showSavedToast = (text = 'Settings saved to chrome.storage.sync') => {
    setStatusMessage(text);
  };

  const handleAddPort = async (event: FormEvent) => {
    event.preventDefault();
    setPortError(null);
    const result = await addAllowedPort(portInput);
    if (result.error) {
      setPortError(result.error);
      return;
    }
    setSettings(result.settings);
    setPortInput('');
    showSavedToast(`Added port ${result.settings.allowedPorts.at(-1)}`);
  };

  const handleQuickAddPort = async (port: number) => {
    setPortError(null);
    const result = await addAllowedPort(port);
    if (result.error) {
      setPortError(result.error);
      return;
    }
    setSettings(result.settings);
    showSavedToast(`Added port ${port}`);
  };

  const handleRemovePort = async (port: number) => {
    setPortError(null);
    const updated = await removeAllowedPort(port);
    setSettings(updated);
    showSavedToast(`Removed port ${port}`);
  };

  const handleToggleMode = async (mode: 'passiveEnabled' | 'activeEnabled') => {
    const nextSettings: ExtensionSettings = {
      ...settings,
      [mode]: !settings[mode],
    };
    setSettings(nextSettings);
    const updated = await saveSettings(nextSettings);
    setSettings(updated);
    showSavedToast();
  };

  const handleToggleDetector = async (detectorId: string) => {
    const currentEnabled = isDetectorEnabled(settings, detectorId);
    const nextSettings: ExtensionSettings = {
      ...settings,
      detectorToggles: {
        ...settings.detectorToggles,
        [detectorId]: !currentEnabled,
      },
    };
    setSettings(nextSettings);
    const updated = await saveSettings(nextSettings);
    setSettings(updated);
    showSavedToast();
  };

  if (loading) {
    return (
      <main
        style={{
          maxWidth: 760,
          margin: '32px auto',
          padding: '0 16px',
          fontFamily: 'system-ui, sans-serif',
        }}
      >
        <p>Loading settings...</p>
      </main>
    );
  }

  const passiveDetectors = DETECTOR_CATALOG.filter((d) => d.mode === 'passive');
  const activeDetectors = DETECTOR_CATALOG.filter((d) => d.mode === 'active');

  return (
    <main
      style={{
        maxWidth: 760,
        margin: '32px auto',
        padding: '0 16px 48px',
        fontFamily: 'system-ui, -apple-system, sans-serif',
        color: '#0f172a',
        lineHeight: 1.5,
      }}
    >
      <header style={{ marginBottom: 24 }}>
        <h1 style={{ margin: '0 0 6px', fontSize: 24 }}>ZeroLeak Settings</h1>
        <p style={{ margin: 0, color: '#475569', fontSize: 14 }}>
          Hard safety boundary: scans only run on <code>localhost</code>, <code>127.0.0.1</code>, or{' '}
          <code>[::1]</code> on ports you explicitly allow below.
        </p>
      </header>

      {settings.allowedPorts.length === 0 && (
        <section
          role="region"
          aria-label="Onboarding"
          style={{
            backgroundColor: '#eff6ff',
            border: '1px solid #bfdbfe',
            borderRadius: 8,
            padding: 16,
            marginBottom: 24,
          }}
        >
          <h2 style={{ margin: '0 0 8px', fontSize: 16, color: '#1e3a8a' }}>
            Getting Started: No ports are enabled yet
          </h2>
          <p style={{ margin: 0, fontSize: 14, color: '#1e40af' }}>
            By default, ZeroLeak stays idle with no ports enabled and only passive analysis turned
            on. Add your local dev server port below (for example <code>3000</code>,{' '}
            <code>5173</code>, or <code>8080</code>) to activate scanning on that port.
          </p>
        </section>
      )}

      {statusMessage && (
        <p
          role="status"
          style={{
            backgroundColor: '#f0fdf4',
            border: '1px solid #bbf7d0',
            color: '#166534',
            padding: '8px 12px',
            borderRadius: 6,
            fontSize: 13,
            marginBottom: 20,
          }}
        >
          {statusMessage}
        </p>
      )}

      <section
        style={{
          border: '1px solid #e2e8f0',
          borderRadius: 8,
          padding: 16,
          marginBottom: 20,
        }}
      >
        <h2 style={{ margin: '0 0 8px', fontSize: 18 }}>Allowed Localhost Ports</h2>
        <p style={{ margin: '0 0 12px', fontSize: 13, color: '#475569' }}>
          Enter a port number between 1 and 65535.
        </p>

        <form onSubmit={handleAddPort} style={{ display: 'flex', gap: 8, marginBottom: 10 }}>
          <label htmlFor="port-input" style={{ position: 'absolute', left: -9999 }}>
            Port number
          </label>
          <input
            id="port-input"
            type="text"
            inputMode="numeric"
            placeholder="e.g. 3000"
            value={portInput}
            onChange={(e) => setPortInput(e.target.value)}
            style={{
              padding: '8px 10px',
              borderRadius: 6,
              border: '1px solid #cbd5e1',
              width: 140,
            }}
          />
          <button
            type="submit"
            style={{
              padding: '8px 14px',
              borderRadius: 6,
              border: 'none',
              backgroundColor: '#0f172a',
              color: '#ffffff',
              cursor: 'pointer',
            }}
          >
            Add port
          </button>
        </form>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
          <span style={{ fontSize: 12, color: '#64748b', alignSelf: 'center' }}>Quick add:</span>
          {COMMON_DEV_PORTS.map((port) => {
            const alreadyAdded = settings.allowedPorts.includes(port);
            return (
              <button
                key={port}
                type="button"
                disabled={alreadyAdded}
                onClick={() => void handleQuickAddPort(port)}
                style={{
                  padding: '4px 10px',
                  fontSize: 12,
                  borderRadius: 999,
                  border: '1px solid #cbd5e1',
                  backgroundColor: alreadyAdded ? '#f1f5f9' : '#ffffff',
                  cursor: alreadyAdded ? 'not-allowed' : 'pointer',
                }}
              >
                +{port}
              </button>
            );
          })}
        </div>

        {portError && (
          <p role="alert" style={{ color: '#b91c1c', fontSize: 13, margin: '0 0 12px' }}>
            {portError}
          </p>
        )}

        {settings.allowedPorts.length === 0 ? (
          <p style={{ fontSize: 13, color: '#64748b', margin: 0 }}>No ports enabled.</p>
        ) : (
          <ul
            style={{
              listStyle: 'none',
              padding: 0,
              margin: 0,
              display: 'flex',
              gap: 8,
              flexWrap: 'wrap',
            }}
          >
            {settings.allowedPorts.map((port) => (
              <li
                key={port}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 8,
                  padding: '4px 10px',
                  backgroundColor: '#f8fafc',
                  border: '1px solid #cbd5e1',
                  borderRadius: 6,
                  fontSize: 13,
                }}
              >
                <span>localhost:{port}</span>
                <button
                  type="button"
                  aria-label={`Remove port ${port}`}
                  onClick={() => void handleRemovePort(port)}
                  style={{
                    border: 'none',
                    background: 'transparent',
                    color: '#dc2626',
                    cursor: 'pointer',
                    fontWeight: 600,
                  }}
                >
                  ×
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section
        style={{
          border: '1px solid #e2e8f0',
          borderRadius: 8,
          padding: 16,
          marginBottom: 20,
        }}
      >
        <h2 style={{ margin: '0 0 12px', fontSize: 18 }}>Scan Modes</h2>

        <label style={{ display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 12 }}>
          <input
            type="checkbox"
            checked={settings.passiveEnabled}
            onChange={() => void handleToggleMode('passiveEnabled')}
          />
          <span>
            <strong>Passive analysis</strong> — Inspects DOM attributes, headers, and scripts
            without submitting any forms.
          </span>
        </label>

        <label style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
          <input
            type="checkbox"
            checked={settings.activeEnabled}
            onChange={() => void handleToggleMode('activeEnabled')}
          />
          <span>
            <strong>Active canary testing</strong> — Enables manual &quot;Run active scan&quot; on
            allowlisted localhost ports. Sends benign detection probes and may create test records
            in your local database.
          </span>
        </label>
      </section>

      <section
        style={{
          border: '1px solid #e2e8f0',
          borderRadius: 8,
          padding: 16,
        }}
      >
        <h2 style={{ margin: '0 0 12px', fontSize: 18 }}>Detectors</h2>

        <h3 style={{ margin: '0 0 8px', fontSize: 14, color: '#334155' }}>Passive Detectors</h3>
        <div style={{ display: 'grid', gap: 8, marginBottom: 16 }}>
          {passiveDetectors.map((detector) => (
            <label key={detector.id} style={{ display: 'flex', alignItems: 'flex-start', gap: 8 }}>
              <input
                type="checkbox"
                checked={isDetectorEnabled(settings, detector.id)}
                onChange={() => void handleToggleDetector(detector.id)}
              />
              <span style={{ fontSize: 13 }}>
                <strong>{detector.name}</strong> ({detector.defaultSeverity}) —{' '}
                {detector.description}
              </span>
            </label>
          ))}
        </div>

        <h3 style={{ margin: '0 0 8px', fontSize: 14, color: '#334155' }}>Active Detectors</h3>
        <div style={{ display: 'grid', gap: 8 }}>
          {activeDetectors.map((detector) => (
            <label key={detector.id} style={{ display: 'flex', alignItems: 'flex-start', gap: 8 }}>
              <input
                type="checkbox"
                checked={isDetectorEnabled(settings, detector.id)}
                onChange={() => void handleToggleDetector(detector.id)}
              />
              <span style={{ fontSize: 13 }}>
                <strong>{detector.name}</strong> ({detector.defaultSeverity}) —{' '}
                {detector.description}
              </span>
            </label>
          ))}
        </div>
      </section>
    </main>
  );
}
