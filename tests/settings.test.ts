import { beforeEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_SETTINGS,
  SETTINGS_STORAGE_KEY,
  addAllowedPort,
  getSettings,
  initializeDefaultSettings,
  isDetectorEnabled,
  normalizeSettings,
  removeAllowedPort,
  saveSettings,
} from '@core/settings';

function createMemoryChromeStorage() {
  let store: Record<string, unknown> = {};

  return {
    get: async (key: string) => ({ [key]: store[key] }),
    set: async (items: Record<string, unknown>) => {
      store = { ...store, ...items };
    },
    clear: () => {
      store = {};
    },
  };
}

describe('settings storage', () => {
  const memorySync = createMemoryChromeStorage();

  beforeEach(() => {
    memorySync.clear();
    globalThis.chrome = {
      storage: {
        sync: memorySync,
      },
    } as unknown as typeof chrome;
  });

  it('returns default settings (no ports enabled, passive only) when storage is empty', async () => {
    const settings = await getSettings();
    expect(settings).toEqual(DEFAULT_SETTINGS);
    expect(settings.allowedPorts).toEqual([]);
    expect(settings.passiveEnabled).toBe(true);
    expect(settings.activeEnabled).toBe(false);
  });

  it('normalizes corrupted storage payloads safely', () => {
    const normalized = normalizeSettings({
      allowedPorts: [5173, '3000', -5, 99999, 'abc', 3000],
      passiveEnabled: 'yes',
      activeEnabled: true,
      detectorToggles: { 'csrf-passive': false, invalid: 'nope' },
    });

    expect(normalized).toEqual({
      allowedPorts: [3000, 5173],
      passiveEnabled: true,
      activeEnabled: true,
      detectorToggles: { 'csrf-passive': false },
    });
  });

  it('initializes defaults only when key does not yet exist', async () => {
    const initial = await initializeDefaultSettings();
    expect(initial).toEqual(DEFAULT_SETTINGS);

    await saveSettings({ ...DEFAULT_SETTINGS, allowedPorts: [3000] });
    const secondRun = await initializeDefaultSettings();
    expect(secondRun.allowedPorts).toEqual([3000]);
  });

  it('adds, deduplicates, validates, and removes ports', async () => {
    const invalid = await addAllowedPort('70000');
    expect(invalid.error).toMatch(/between 1 and 65535/);
    expect(invalid.settings.allowedPorts).toEqual([]);

    const added = await addAllowedPort('3000');
    expect(added.error).toBeUndefined();
    expect(added.settings.allowedPorts).toEqual([3000]);

    const duplicate = await addAllowedPort(3000);
    expect(duplicate.error).toMatch(/already enabled/);

    const afterRemove = await removeAllowedPort(3000);
    expect(afterRemove.allowedPorts).toEqual([]);

    const raw = await memorySync.get(SETTINGS_STORAGE_KEY);
    expect(raw[SETTINGS_STORAGE_KEY]).toMatchObject({ allowedPorts: [] });
  });

  it('treats omitted detector toggles as enabled by default', () => {
    expect(isDetectorEnabled(DEFAULT_SETTINGS, 'csrf-passive')).toBe(true);
    expect(
      isDetectorEnabled(
        { ...DEFAULT_SETTINGS, detectorToggles: { 'csrf-passive': false } },
        'csrf-passive',
      ),
    ).toBe(false);
  });
});
