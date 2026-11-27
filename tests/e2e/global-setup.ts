import { chromium, expect, type FullConfig } from '@playwright/test';
import { baseURL, requiredEnv, signIn } from './helpers';

/**
 * Log in once and persist the server-side session for the dashboard project.
 * The auth spec clears this state so it still exercises the full login flow.
 */
export default async function globalSetup(_config: FullConfig): Promise<void> {
  requiredEnv('TEST_USER_EMAIL');
  requiredEnv('TEST_USER_PASSWORD');
  requiredEnv('TEST_TOTP_SECRET');

  const browser = await chromium.launch();
  try {
    const context = await browser.newContext({ baseURL: baseURL() });
    const page = await context.newPage();
    await signIn(page);

    const devices = await context.request.get('/api/devices');
    expect(devices.status(), 'authenticated storageState must reach /api/devices').toBe(200);

    await context.storageState({ path: 'storageState.json' });
  } finally {
    await browser.close();
  }
}
