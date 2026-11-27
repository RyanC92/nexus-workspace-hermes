import { expect, test } from '@playwright/test';
import { signIn } from './helpers';

type Device = { id: number; name: string; protocol: string; host: string | null };
type Session = { id: number; status: string };

test.describe('login + workspace smoke', () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test('password and TOTP reach the live workspace with real inventory', async ({ page }) => {
    await signIn(page);

    expect(new URL(page.url()).pathname).toBe('/');
    await expect(page.locator('#dataBanner')).toBeVisible();
    await expect(page.locator('#dataBanner')).toContainText(/Live workspace data|Demo/i);
    await expect(page.locator('#errorBanner')).toBeHidden();

    const response = await page.request.get('/api/devices');
    expect(response.status()).toBe(200);
    const devices = (await response.json()).devices as Device[];
    expect(devices.length).toBeGreaterThanOrEqual(2);
    expect(devices.map((device) => device.name)).toEqual(
      expect.arrayContaining(['e2e-ssh', 'e2e-rdp']),
    );

    // Device metrics are derived from the API response, not hardcoded.
    await expect(page.locator('#metricDevices')).toHaveText(String(devices.length));

    const fleetBuckets = await Promise.all(
      ['#fleetSeen', '#fleetStale', '#fleetNever'].map(async (selector) =>
        Number(await page.locator(selector).innerText()),
      ),
    );
    expect(fleetBuckets.reduce((sum, value) => sum + value, 0)).toBe(devices.length);

    const sessionResponse = await page.request.get('/api/sessions');
    expect(sessionResponse.status()).toBe(200);
    const sessions = (await sessionResponse.json()).sessions as Session[];
    const activeSessions = sessions.filter((session) => session.status === 'active').length;
    await expect(page.locator('#activeCount')).toHaveText(String(activeSessions));

    // The server-rendered banner is the real-data contract; no demo fleet exists.
    const body = await page.locator('body').innerText();
    expect(body).not.toContain('Demo data');
    expect(body).not.toContain('prod-app-01');
    expect(body).not.toContain('10.10.10.21');
    expect(body.toLowerCase()).not.toContain('uptime');
    expect(body).not.toContain('systemctl status nginx');

    // Mirror the static-asset assertions from tests/test_ui_data.py in the browser context.
    const scriptResponse = await page.request.get('/static/js/workspace.js');
    expect(scriptResponse.status()).toBe(200);
    const workspaceScript = await scriptResponse.text();
    expect(workspaceScript).not.toContain('DEMO_DEVICES');
    expect(workspaceScript).not.toContain('prod-app-01');
    expect(workspaceScript).not.toContain('systemctl status nginx');
    expect(workspaceScript).toContain('Transport pending');

    // The inventory table renders the seeded, server-provided devices.
    await page.locator('#nav button[data-nav="devices"]').click();
    await expect(page.locator('.devicegrid')).toBeVisible();
    for (const name of ['e2e-ssh', 'e2e-rdp']) {
      await expect(page.locator('article.device-card', { hasText: name })).toBeVisible();
    }
  });
});
