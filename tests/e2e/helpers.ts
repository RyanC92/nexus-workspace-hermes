import { expect, type Page } from '@playwright/test';
import { totp } from './totp';

export function requiredEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} must be set for the NEXUS E2E smoke tests`);
  }
  return value;
}

export function baseURL(): string {
  return (process.env.BASE_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
}

/**
 * Sign in through the real forms: password first, then the seeded TOTP seed.
 * No storage state or API shortcut is used, so the login flow itself is covered.
 */
export async function signIn(page: Page): Promise<void> {
  const email = requiredEnv('TEST_USER_EMAIL');
  const password = requiredEnv('TEST_USER_PASSWORD');
  const secret = requiredEnv('TEST_TOTP_SECRET');

  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Continue' }).click();

  await expect(page).toHaveURL(/\/mfa$/);
  await page.getByLabel('6-digit authenticator code').fill(totp(secret));
  await page.getByRole('button', { name: 'Verify' }).click();

  // A seeded MFA user skips first-enrollment and lands on the workspace.
  await expect(page).toHaveURL(/\/$/);
  await expect(page.locator('#dataBanner')).toBeVisible();
  expect(new URL(page.url()).pathname).toBe('/');
}

export async function csrfToken(page: Page): Promise<string> {
  const token = await page.locator('meta[name="csrf-token"]').getAttribute('content');
  expect(token, 'the workspace page must expose its CSRF token').toBeTruthy();
  return token as string;
}
