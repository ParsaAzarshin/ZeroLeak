import { describe, expect, it } from 'vitest';
import {
  assertLocalhostRuntime,
  evaluatePageAccess,
  formatHostPort,
  isLocalhostHostname,
  normalizeLocalhostHostname,
  parseLocalhostUrl,
  resolveUrlPort,
  validateFormActionUrl,
  validatePortInput,
} from '@core/localhostGuard';
import { DEFAULT_SETTINGS } from '@core/settings';
import type { ExtensionSettings } from '@core/types';

describe('localhostGuard', () => {
  describe('normalizeLocalhostHostname & isLocalhostHostname', () => {
    it('accepts localhost, 127.0.0.1, ::1, and [::1] case-insensitively', () => {
      expect(normalizeLocalhostHostname('localhost')).toBe('localhost');
      expect(normalizeLocalhostHostname('LOCALHOST')).toBe('localhost');
      expect(normalizeLocalhostHostname('127.0.0.1')).toBe('127.0.0.1');
      expect(normalizeLocalhostHostname('[::1]')).toBe('::1');
      expect(normalizeLocalhostHostname('::1')).toBe('::1');
      expect(isLocalhostHostname('localhost')).toBe(true);
    });

    it('rejects public domains, spoofs, and non-loopback IPs', () => {
      const rejected = [
        'example.com',
        'localhost.evil.com',
        'evil-localhost.com',
        '127.0.0.2',
        '192.168.1.10',
        '10.0.0.1',
        '0.0.0.0',
        '::2',
        '',
        'localhost.',
      ];

      for (const host of rejected) {
        expect(normalizeLocalhostHostname(host)).toBeNull();
        expect(isLocalhostHostname(host)).toBe(false);
      }
    });
  });

  describe('validatePortInput', () => {
    it('accepts valid integer ports 1..65535', () => {
      expect(validatePortInput('1')).toEqual({ ok: true, port: 1 });
      expect(validatePortInput('3000')).toEqual({ ok: true, port: 3000 });
      expect(validatePortInput(' 5173 ')).toEqual({ ok: true, port: 5173 });
      expect(validatePortInput(65535)).toEqual({ ok: true, port: 65535 });
    });

    it('rejects out-of-range or malformed ports', () => {
      for (const bad of ['0', '-1', '65536', '3000abc', '3.14', '', 'abc', 0, 70000]) {
        const result = validatePortInput(bad);
        expect(result.ok).toBe(false);
      }
    });
  });

  describe('resolveUrlPort & parseLocalhostUrl', () => {
    it('parses http and https localhost URLs and resolves default ports', () => {
      expect(resolveUrlPort('', 'http:')).toBe(80);
      expect(resolveUrlPort('', 'https:')).toBe(443);
      expect(resolveUrlPort('', 'ftp:')).toBeNull();

      expect(parseLocalhostUrl('http://localhost:3000/login')).toEqual({
        url: 'http://localhost:3000/login',
        origin: 'http://localhost:3000',
        protocol: 'http:',
        hostname: 'localhost',
        port: 3000,
      });

      expect(parseLocalhostUrl('http://127.0.0.1:5173/')).toMatchObject({
        hostname: '127.0.0.1',
        port: 5173,
      });

      expect(parseLocalhostUrl('http://[::1]:8080/form')).toMatchObject({
        hostname: '::1',
        port: 8080,
      });

      expect(parseLocalhostUrl('http://localhost/')).toMatchObject({
        hostname: 'localhost',
        port: 80,
      });
    });

    it('refuses non-localhost origins and non-http(s) protocols', () => {
      const blockedUrls = [
        'https://example.com/login',
        'http://app.localhost.attacker.com:3000/',
        'http://127.0.0.2:3000/',
        'file:///Users/test/index.html',
        'chrome://extensions/',
        'javascript:alert(1)',
        'not-a-url',
        '',
      ];

      for (const url of blockedUrls) {
        expect(parseLocalhostUrl(url)).toBeNull();
        expect(() => assertLocalhostRuntime(url)).toThrow(/Aborted/);
      }
    });
  });

  describe('evaluatePageAccess', () => {
    const settingsWith3000: ExtensionSettings = {
      ...DEFAULT_SETTINGS,
      allowedPorts: [3000],
    };

    it('refuses non-localhost origins even when port matches an enabled port', () => {
      const status = evaluatePageAccess('https://example.com:3000/login', settingsWith3000);
      expect(status.allowed).toBe(false);
      expect(status.isLocalhost).toBe(false);
      expect(status.reason).toBe('NOT_LOCALHOST');
      expect(status.statusLabel).toBe('Inactive: not a localhost page or port not enabled');
    });

    it('refuses localhost pages whose port is not in the allowlist', () => {
      const status = evaluatePageAccess('http://localhost:5173/', settingsWith3000);
      expect(status.allowed).toBe(false);
      expect(status.isLocalhost).toBe(true);
      expect(status.isPortAllowed).toBe(false);
      expect(status.canScanPassive).toBe(false);
      expect(status.canScanActive).toBe(false);
      expect(status.reason).toBe('PORT_NOT_ENABLED');
      expect(status.statusLabel).toBe('Inactive: not a localhost page or port not enabled');
    });

    it('allows passive scan by default on enabled localhost port and keeps active disabled', () => {
      const status = evaluatePageAccess('http://localhost:3000/signup', settingsWith3000);
      expect(status.allowed).toBe(true);
      expect(status.isLocalhost).toBe(true);
      expect(status.isPortAllowed).toBe(true);
      expect(status.canScanPassive).toBe(true);
      expect(status.canScanActive).toBe(false);
      expect(status.statusLabel).toBe('Active on localhost:3000');
    });

    it('formats IPv6 loopback cleanly in status label', () => {
      expect(formatHostPort('::1', 8080)).toBe('[::1]:8080');
      const status = evaluatePageAccess('http://[::1]:8080/', {
        ...DEFAULT_SETTINGS,
        allowedPorts: [8080],
        activeEnabled: true,
      });
      expect(status.statusLabel).toBe('Active on [::1]:8080');
      expect(status.canScanActive).toBe(true);
    });
  });

  describe('validateFormActionUrl', () => {
    it('allows relative and same-localhost form actions', () => {
      expect(validateFormActionUrl('/api/login', 'http://localhost:3000/login')).toMatchObject({
        validLocalhost: true,
        resolvedUrl: 'http://localhost:3000/api/login',
      });

      expect(validateFormActionUrl('', 'http://localhost:3000/login')).toMatchObject({
        validLocalhost: true,
        resolvedUrl: 'http://localhost:3000/login',
      });
    });

    it('blocks external host and unsafe protocol form actions', () => {
      expect(
        validateFormActionUrl('https://evil.example/collect', 'http://localhost:3000/'),
      ).toEqual({
        validLocalhost: false,
        resolvedUrl: 'https://evil.example/collect',
        reason: 'EXTERNAL_HOST',
      });

      expect(validateFormActionUrl('javascript:void(0)', 'http://localhost:3000/')).toEqual({
        validLocalhost: false,
        resolvedUrl: 'javascript:void(0)',
        reason: 'UNSAFE_PROTOCOL',
      });
    });
  });
});
