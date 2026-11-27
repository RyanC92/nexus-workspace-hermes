import { expect, test } from '@playwright/test';
import { csrfToken } from './helpers';

type Device = { id: number; name: string; protocol: string };

test.describe('authenticated dashboard smoke', () => {
  test('devices render, sessions expose a close control and RDP reports the unconfigured gateway', async ({
    page,
  }) => {
    const devicesResponse = page.waitForResponse(
      (response) =>
        response.request().method() === 'GET' &&
        new URL(response.url()).pathname === '/api/devices' &&
        response.status() === 200,
    );
    const navigation = await page.goto('/');
    expect(navigation?.status()).toBe(200);
    await devicesResponse;

    await expect(page.locator('#dataBanner')).toBeVisible();
    await expect(page.locator('#errorBanner')).toBeHidden();
    await expect(page.locator('#metricDevices')).not.toHaveText('0');

    const response = await page.request.get('/api/devices');
    expect(response.status()).toBe(200);
    const devices = (await response.json()).devices as Device[];
    const ssh = devices.find((device) => device.protocol === 'ssh');
    const rdp = devices.find((device) => device.protocol === 'rdp');
    expect(ssh, 'the seed script must create an SSH device').toBeTruthy();
    expect(rdp, 'the seed script must create an RDP device').toBeTruthy();

    // Authorize a real SSH session, then let the workspace render its tab.
    const token = await csrfToken(page);
    const launched = await page.request.post(`/api/devices/${ssh!.id}/ssh-launch`, {
      headers: { 'X-CSRFToken': token },
      data: {},
    });
    expect(launched.status()).toBe(200);
    const sessionId = (await launched.json()).session_id as number;

    await page.reload();
    await expect(page.locator('#errorBanner')).toBeHidden();
    await expect(page.locator('#sessionTabs [role="tab"]').first()).toBeVisible();
    const closeButton = page.locator('#sessionTabs .tab-close').first();
    await expect(closeButton).toBeVisible();
    await expect(closeButton).toHaveAttribute('aria-label', /^Close session for /);

    // The close control maps to the real, idempotent session endpoint.
    const refreshedToken = await csrfToken(page);
    const closed = await page.request.delete(`/api/sessions/${sessionId}/close`, {
      headers: { 'X-CSRFToken': refreshedToken },
    });
    expect(closed.status()).toBe(200);

    // Guacamole is intentionally unconfigured in smoke runs: RDP must fail
    // honestly with a 503 instead of pretending to launch a desktop.
    await page.locator('#nav button[data-nav="devices"]').click();
    const rdpCard = page.locator('article.device-card', { hasText: rdp!.name });
    await expect(rdpCard).toBeVisible();

    const launchResponse = page.waitForResponse(
      (candidate) =>
        candidate.request().method() === 'POST' &&
        new URL(candidate.url()).pathname === `/api/devices/${rdp!.id}/rdp-launch`,
    );
    await rdpCard.getByRole('button', { name: 'Connect' }).click();
    expect((await launchResponse).status()).toBe(503);

    const errorBanner = page.locator('#errorBanner');
    await expect(errorBanner).toBeVisible();
    await expect(errorBanner).toContainText(/not configured/i);
    await expect(errorBanner).toContainText('GUAC_API_URL');
    await expect(errorBanner).toContainText('GUAC_ADMIN_USER');
  });
});
