import { validatePortInput } from './localhostGuard';
import type { ExtensionSettings } from './types';

export const SETTINGS_STORAGE_KEY = 'zeroLeakSettings';

export const DEFAULT_SETTINGS: ExtensionSettings = {
  allowedPorts: [],
  passiveEnabled: true,
  activeEnabled: false,
  detectorToggles: {},
};

/**
 * Sanitizes an unknown object loaded from storage into a valid ExtensionSettings object.
 */
export function normalizeSettings(raw: unknown): ExtensionSettings {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_SETTINGS, allowedPorts: [], detectorToggles: {} };
  }

  const record = raw as Record<string, unknown>;
  const rawPorts = Array.isArray(record.allowedPorts) ? record.allowedPorts : [];
  const validPortSet = new Set<number>();

  for (const item of rawPorts) {
    if (typeof item === 'number' || typeof item === 'string') {
      const result = validatePortInput(item);
      if (result.ok) {
        validPortSet.add(result.port);
      }
    }
  }

  const detectorToggles: Record<string, boolean> = {};
  if (record.detectorToggles && typeof record.detectorToggles === 'object') {
    for (const [key, value] of Object.entries(record.detectorToggles as Record<string, unknown>)) {
      if (typeof value === 'boolean') {
        detectorToggles[key] = value;
      }
    }
  }

  return {
    allowedPorts: Array.from(validPortSet).sort((a, b) => a - b),
    passiveEnabled:
      typeof record.passiveEnabled === 'boolean'
        ? record.passiveEnabled
        : DEFAULT_SETTINGS.passiveEnabled,
    activeEnabled:
      typeof record.activeEnabled === 'boolean'
        ? record.activeEnabled
        : DEFAULT_SETTINGS.activeEnabled,
    detectorToggles,
  };
}

/**
 * Reads extension settings from chrome.storage.sync with safe defaults.
 */
export async function getSettings(): Promise<ExtensionSettings> {
  const stored = await chrome.storage.sync.get(SETTINGS_STORAGE_KEY);
  return normalizeSettings(stored[SETTINGS_STORAGE_KEY]);
}

/**
 * Validates and persists extension settings to chrome.storage.sync.
 */
export async function saveSettings(settings: ExtensionSettings): Promise<ExtensionSettings> {
  const normalized = normalizeSettings(settings);
  await chrome.storage.sync.set({ [SETTINGS_STORAGE_KEY]: normalized });
  return normalized;
}

/**
 * Ensures default settings exist on initial install without overwriting existing user preferences.
 */
export async function initializeDefaultSettings(): Promise<ExtensionSettings> {
  const stored = await chrome.storage.sync.get(SETTINGS_STORAGE_KEY);
  if (stored[SETTINGS_STORAGE_KEY] !== undefined) {
    return normalizeSettings(stored[SETTINGS_STORAGE_KEY]);
  }
  return saveSettings(DEFAULT_SETTINGS);
}

/**
 * Validates and adds a port to the user's localhost allowlist.
 */
export async function addAllowedPort(
  rawPort: string | number,
): Promise<{ settings: ExtensionSettings; error?: string }> {
  const current = await getSettings();
  const validation = validatePortInput(rawPort);
  if (!validation.ok) {
    return { settings: current, error: validation.error };
  }

  if (current.allowedPorts.includes(validation.port)) {
    return { settings: current, error: `Port ${validation.port} is already enabled.` };
  }

  const updated = await saveSettings({
    ...current,
    allowedPorts: [...current.allowedPorts, validation.port],
  });
  return { settings: updated };
}

/**
 * Removes a port from the user's localhost allowlist.
 */
export async function removeAllowedPort(port: number): Promise<ExtensionSettings> {
  const current = await getSettings();
  return saveSettings({
    ...current,
    allowedPorts: current.allowedPorts.filter((p) => p !== port),
  });
}

/**
 * Returns whether a specific detector is enabled (defaults to true if not explicitly toggled off).
 */
export function isDetectorEnabled(settings: ExtensionSettings, detectorId: string): boolean {
  return settings.detectorToggles[detectorId] !== false;
}
