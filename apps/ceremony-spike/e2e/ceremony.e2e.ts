/**
 * The ceremony with JavaScript off and on, behind the proxy's policy
 * (#471): identifier, password, a wrong password's error page, the redirect
 * to the client. `static` renders no framework script; `hydrate` renders
 * TanStack Start's `<Scripts />`, as a Start app does by default.
 */
import { expect, type Page, test } from '@playwright/test';

import {
  CLIENT_ORIGIN,
  csrfOf,
  ORIGINS,
  PORTS,
  record,
  type Setup,
  startSignIn,
  STUB_PASSWORD,
  violationsOf,
} from './support';

/** Identifier, a wrong password, the error page, the right password, the client. */
async function runCeremony(page: Page): Promise<void> {
  const identifierCsrf = await csrfOf(page);
  await page.getByLabel('Email or username').fill('alice@example.com');
  await page.getByRole('button', { name: 'Continue' }).click();

  await expect(
    page.getByRole('heading', { name: 'Enter your password' })
  ).toBeVisible();
  const passwordCsrf = await csrfOf(page);
  expect(passwordCsrf).not.toBe(identifierCsrf);
  await page.getByLabel('Password').fill('not the password');
  await page.getByRole('button', { name: 'Sign in' }).click();

  // The error page: the same step again, the error, an empty password field
  // and a new CSRF value. The form holds nothing else to refill.
  await expect(page.getByTestId('step-error')).toBeVisible();
  await expect(page.getByRole('alert')).toContainText(
    'That password is not right'
  );
  await expect(page.getByLabel('Password')).toHaveValue('');
  await expect(page.getByLabel('Password')).toHaveAttribute(
    'aria-invalid',
    'true'
  );
  expect(await csrfOf(page)).not.toBe(passwordCsrf);
  await expect(page.locator('form input')).toHaveCount(3);

  await page.getByLabel('Password').fill(STUB_PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).toHaveURL(
    new RegExp(`^${CLIENT_ORIGIN}/callback\\?code=`)
  );
  await expect(page.locator('#code')).toHaveText('code received');
}

for (const setup of ['static', 'hydrate'] as const satisfies readonly Setup[]) {
  test.describe(`${setup}, JavaScript off`, () => {
    test.use({ javaScriptEnabled: false });

    test('every step renders, every form posts, the error and the redirect work', async ({
      page,
    }) => {
      await startSignIn(page, setup);
      await runCeremony(page);
    });

    test('the page shows no one signed in: the step read carries no personal data', async ({
      page,
    }) => {
      await startSignIn(page, setup);
      await page.getByLabel('Email or username').fill('alice@example.com');
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(
        page.getByRole('heading', { name: 'Enter your password' })
      ).toBeVisible();
      await expect(page.getByText('alice@example.com')).toHaveCount(0);
    });
  });
}

test.describe('static, JavaScript on', () => {
  test('the ceremony runs with no CSP violation', async ({
    page,
  }, testInfo) => {
    const violations = violationsOf(page, 'static');
    await violations.start();
    await startSignIn(page, 'static');
    await page.getByLabel('Email or username').fill('alice@example.com');
    await page.getByRole('button', { name: 'Continue' }).click();
    // The page's own script, a file from 'self', reads the personal data.
    await expect(
      page.getByText('Signing in as alice@example.com')
    ).toBeVisible();
    await page.getByLabel('Password').fill('not the password');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByRole('alert')).toBeVisible();
    await page.getByLabel('Password').fill(STUB_PASSWORD);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).toHaveURL(new RegExp(`^${CLIENT_ORIGIN}/callback`));
    const seen = await violations.read();
    await record(testInfo, 'violations', seen);
    expect(seen).toEqual([]);
  });

  test('a form still posts when the page script fails to load', async ({
    page,
  }) => {
    await page.route('**/ui/assets/*.js', (route) => route.abort());
    await startSignIn(page, 'static');
    await runCeremony(page);
  });
});

test.describe('hydrate, JavaScript on', () => {
  test("Start's inline scripts are refused, its client throws and the form is gone", async ({
    page,
  }, testInfo) => {
    const errors: string[] = [];
    page.on('pageerror', (error) => errors.push(String(error)));
    const violations = violationsOf(page, 'hydrate');
    await violations.start();
    await page.goto(`${ORIGINS.hydrate}/authorize`);
    await expect(page).toHaveURL(/\/ui\/interaction\//);
    // The module entry is a file from 'self' and runs; the state it reads,
    // `$_TSR`, was an inline script the browser refused. The client throws,
    // React gives up on the server's markup, and the page has no form left.
    await page.waitForLoadState('networkidle');
    await expect(page.locator('form')).toHaveCount(0);
    await expect(page.locator('html')).not.toHaveAttribute(
      'data-hydrated',
      'true'
    );
    const seen = await violations.read();
    await record(testInfo, 'violations', seen);
    await record(testInfo, 'page errors', errors);
    expect(
      seen.filter((v) => v.directive === 'script-src-elem').length
    ).toBeGreaterThan(0);
    expect(seen.every((v) => v.directive.startsWith('script-src'))).toBe(true);
    expect(errors.length).toBeGreaterThan(0);
  });

  test('without the policy the same page hydrates', async ({ page }) => {
    // Straight to the app server, past the proxy: no CSP at all.
    const start = await page.request.get(`${ORIGINS.hydrate}/authorize`, {
      maxRedirects: 0,
    });
    const location = start.headers()['location'] ?? '';
    await page.goto(`http://127.0.0.1:${PORTS.hydrateApp}${location}`);
    await expect(page.locator('html')).toHaveAttribute('data-hydrated', 'true');
    await expect(page.locator('form')).toHaveCount(1);
  });

  test('a form still posts when the script fails to load', async ({ page }) => {
    await page.route('**/ui/assets/*.js', (route) => route.abort());
    await startSignIn(page, 'hydrate');
    await runCeremony(page);
  });
});

test.describe("the policy with form-action 'self' (#575)", () => {
  test('refuses the redirect to the client after the last form post', async ({
    page,
  }, testInfo) => {
    const violations = violationsOf(page, 'formAction');
    await violations.start();
    await startSignIn(page, 'formAction');
    await page.getByLabel('Email or username').fill('alice@example.com');
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(
      page.getByRole('heading', { name: 'Enter your password' })
    ).toBeVisible();
    await page.getByLabel('Password').fill(STUB_PASSWORD);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.waitForTimeout(1000);
    expect(page.url()).not.toContain(CLIENT_ORIGIN);
    const seen = await violations.read();
    await record(testInfo, 'violations', seen);
    expect(seen.some((v) => v.directive === 'form-action')).toBe(true);
  });
});

test('the app refuses a request that carries a QAuth cookie, and only that', async ({
  request,
}) => {
  // Straight to the app, past the proxy that strips them.
  const page = `http://127.0.0.1:${PORTS.staticApp}/ui/aria`;
  const other = await request.get(page, {
    headers: { cookie: '_ga=GA1.1.1; theme=dark' },
  });
  expect(other.status()).toBe(200);
  const qauth = await request.get(page, {
    headers: { cookie: 'theme=dark; __Host-qauth_session=x' },
  });
  expect(qauth.status()).toBe(400);
});
