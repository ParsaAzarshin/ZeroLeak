/// <reference types="node" />
import http from 'node:http';
import { chromium, expect, test, type Worker } from '@playwright/test';
import { createVulnerableDemoServer } from '../../examples/vulnerable-app/server.mjs';

const DIST_PATH = decodeURIComponent(new URL('../../dist', import.meta.url).pathname);
const DEMO_PORT = 4181;
const DISABLED_PORT = 4182;

async function sendContentMessage(
  serviceWorker: Worker,
  urlPattern: string,
  payload: Record<string, unknown>,
) {
  return serviceWorker.evaluate(
    async ({ pattern, message }) => {
      const tabs = await chrome.tabs.query({ url: pattern });
      const tabId = tabs[0]?.id;
      if (!tabId) return { ok: false, error: 'no tab' };

      // CRXJS loads the content script asynchronously via dynamic import() at document_idle.
      for (let attempt = 0; attempt < 20; attempt++) {
        try {
          return await chrome.tabs.sendMessage(tabId, message);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (!msg.includes('Receiving end does not exist') || attempt === 19) {
            throw err;
          }
          await new Promise((resolve) => setTimeout(resolve, 100));
        }
      }
      return { ok: false, error: 'no response' };
    },
    { pattern: urlPattern, message: payload },
  );
}

test.describe('ZeroLeak Extension E2E', () => {
  let demoServer: http.Server;
  let idleServer: http.Server;

  test.beforeAll(async () => {
    demoServer = createVulnerableDemoServer();
    await new Promise<void>((resolve) => demoServer.listen(DEMO_PORT, '127.0.0.1', resolve));

    idleServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<form id="idle-form" method="post"><input name="x" /></form>');
    });
    await new Promise<void>((resolve) => idleServer.listen(DISABLED_PORT, '127.0.0.1', resolve));
  });

  test.afterAll(async () => {
    await new Promise<void>((resolve) => demoServer.close(() => resolve()));
    await new Promise<void>((resolve) => idleServer.close(() => resolve()));
  });

  test('refuses non-localhost and disabled ports, and scans vulnerable local app on enabled port', async () => {
    const context = await chromium.launchPersistentContext('', {
      headless: false,
      args: [`--disable-extensions-except=${DIST_PATH}`, `--load-extension=${DIST_PATH}`],
    });

    try {
      let [serviceWorker] = context.serviceWorkers();
      if (!serviceWorker) {
        serviceWorker = await context.waitForEvent('serviceworker');
      }
      const extensionId = serviceWorker.url().split('/')[2];

      // 1. Configure allowed port 4181 and enable Active mode via Options UI
      const optionsPage = await context.newPage();
      await optionsPage.goto(`chrome-extension://${extensionId}/src/ui/options/index.html`);
      await expect(
        optionsPage.getByText('Getting Started: No ports are enabled yet'),
      ).toBeVisible();

      await optionsPage.getByLabel('Port number').fill(String(DEMO_PORT));
      await optionsPage.getByRole('button', { name: 'Add port' }).click();
      await expect(optionsPage.getByText(`localhost:${DEMO_PORT}`)).toBeVisible();

      await optionsPage.getByLabel(/Active canary testing/i).check();
      await expect(optionsPage.getByText('Settings saved to chrome.storage.sync')).toBeVisible();
      await optionsPage.close();

      // 2. Verify extension REFUSES to run on non-localhost origin
      const publicPage = await context.newPage();
      await publicPage.route('https://example.com/**', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'text/html',
          body: '<form id="public-form" method="post"><input name="secret" /></form>',
        }),
      );
      await publicPage.goto('https://example.com/login');

      const publicResult = await serviceWorker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: 'https://example.com/*' });
        const tabId = tabs[0]?.id;
        if (!tabId) return { refused: true };
        try {
          await chrome.tabs.sendMessage(tabId, { type: 'CONTENT_RUN_PASSIVE_SCAN' });
          return { refused: false };
        } catch {
          return { refused: true };
        }
      });
      expect(publicResult.refused).toBe(true);
      await publicPage.close();

      // 3. Verify extension REFUSES to run on localhost port NOT in allowlist (4182)
      const disabledPortPage = await context.newPage();
      await disabledPortPage.goto(`http://127.0.0.1:${DISABLED_PORT}/`);

      const disabledPortResult = await sendContentMessage(
        serviceWorker,
        `http://127.0.0.1:${DISABLED_PORT}/*`,
        { type: 'CONTENT_RUN_PASSIVE_SCAN' },
      );

      expect(disabledPortResult.ok).toBe(false);
      await disabledPortPage.close();

      // 4. Verify passive & active scans run cleanly on enabled port 4181
      const demoPage = await context.newPage();
      await demoPage.goto(`http://127.0.0.1:${DEMO_PORT}/`);

      const activeScanResponse = await sendContentMessage(
        serviceWorker,
        `http://127.0.0.1:${DEMO_PORT}/*`,
        { type: 'CONTENT_RUN_ACTIVE_SCAN' },
      );

      expect(activeScanResponse?.ok).toBe(true);
      const detectorIds = new Set(
        (activeScanResponse?.report?.findings ?? []).map(
          (f: { detectorId: string }) => f.detectorId,
        ),
      );
      expect(detectorIds.has('xss-reflected-dom')).toBe(true);
      expect(detectorIds.has('xss-stored-indicator')).toBe(true);
      expect(detectorIds.has('sqli-nosqli-indicator')).toBe(true);
      expect(detectorIds.has('template-injection')).toBe(true);
      expect(detectorIds.has('csrf-active-replay')).toBe(true);
      expect(detectorIds.has('validation-bypass')).toBe(true);
      expect(detectorIds.has('localhost-guard')).toBe(true);

      // 5. Verify Side Panel renders stored report
      await serviceWorker.evaluate(async (report) => {
        await chrome.storage.local.set({ zeroLeakLastReport: report });
      }, activeScanResponse.report);

      const sidePanelPage = await context.newPage();
      await sidePanelPage.goto(`chrome-extension://${extensionId}/src/ui/sidepanel/index.html`);
      await expect(sidePanelPage.getByTestId('security-score')).toBeVisible();
      await expect(sidePanelPage.getByRole('button', { name: 'Export JSON' })).toBeEnabled();
      await expect(sidePanelPage.getByRole('button', { name: 'Export MD' })).toBeEnabled();
    } finally {
      await context.close();
    }
  });
});
