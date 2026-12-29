/**
 * The wallet QR page (#471): its poller is a file from 'self', not an inline
 * script with a nonce as on the auth server's page today.
 */
import { expect, test } from '@playwright/test';

import { CLIENT_ORIGIN, ORIGINS, record, violationsOf } from './support';

test('the poller loads as a file from the origin and finishes the sign-in', async ({
  page,
}, testInfo) => {
  const violations = violationsOf(page, 'static');
  await violations.start();
  const poller = page.waitForResponse((r) =>
    /\/ui\/assets\/wallet-poll-[\w-]+\.js$/.test(r.url())
  );
  await page.goto(`${ORIGINS.static}/authorize?start=wallet`);
  await expect(
    page.getByRole('heading', { name: 'Present a credential' })
  ).toBeVisible();
  await expect(
    page.getByRole('img', { name: 'QR code for your wallet' })
  ).toBeVisible();
  const script = await poller;
  expect(script.status()).toBe(200);
  expect(new URL(script.url()).origin).toBe(ORIGINS.static);
  expect(script.headers()['content-type']).toMatch(/javascript/);

  // Wait for one poll that finds the wallet still pending, then let the wallet answer.
  await page.waitForResponse((r) => r.url().endsWith('/wallet-status'));
  const id = new URL(page.url()).pathname.split('/').pop() ?? '';
  await page.request.post(`${ORIGINS.static}/stub/wallet/${id}/complete`);
  await expect(page).toHaveURL(
    new RegExp(`^${CLIENT_ORIGIN}/callback\\?code=`)
  );
  const seen = await violations.read();
  await record(testInfo, 'violations', seen);
  expect(seen).toEqual([]);
});

test.describe('JavaScript off', () => {
  test.use({ javaScriptEnabled: false });

  test('the page offers the link to check by hand', async ({ page }) => {
    await page.goto(`${ORIGINS.static}/authorize?start=wallet`);
    await expect(
      page.getByRole('link', {
        name: 'Check whether your wallet has responded',
      })
    ).toBeVisible();
  });
});
