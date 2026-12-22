import { randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { wireConfig } from '../../config';
import { createUser } from '../../fixtures/users';
import { CookieJar } from '../../helpers/cookie-jar';
import { findForm, formBody, type HtmlForm } from '../../helpers/html-form';
import { waitForVerificationToken } from '../../helpers/mail';
import { call, operationUrl } from '../../helpers/operations';

/**
 * The page of the emailed verification link and the form it posts, as a
 * browser without scripts uses them: opening the link verifies nothing, the
 * form needs the browser's CSRF pair, the token and the account's password.
 * Every answer is an HTML page that is never stored, sends no referrer (the
 * page's URL holds the token) and redirects nowhere.
 *
 * Interim: the email-code step (#638) replaces link verification.
 */

const FORM_ACTION = '/auth/verify/form';

/** A token of the right shape (64 hex digits) that the server never issued. */
function unknownToken(): string {
  return randomBytes(32).toString('hex');
}

/** Assert one of the pages, and return its HTML. */
async function expectPage(response: Response, status: number): Promise<string> {
  const html = await response.text();
  expect(response.status, html.slice(0, 300)).toBe(status);
  expect(response.headers.get('content-type') ?? '').toMatch(/^text\/html\b/i);
  expect(response.headers.get('cache-control')).toBe('no-store');
  expect(response.headers.get('referrer-policy')).toBe('no-referrer');
  expect(response.headers.get('location')).toBeNull();
  return html;
}

/** Open the link of `token` in the browser of `jar`, and return the form it shows. */
async function openLink(jar: CookieJar, token: string): Promise<HtmlForm> {
  const response = await call('GET /auth/verify', { query: { token } });
  jar.storeFrom(operationUrl('GET /auth/verify'), response);
  const html = await expectPage(response, 200);
  const form = findForm(html, FORM_ACTION);
  if (form === undefined) throw new Error(`the page has no form: ${html.slice(0, 300)}`);
  expect(form.method).toBe('POST');
  return form;
}

/** Submit `form` with `password` typed, from the browser of `jar`. */
function submit(jar: CookieJar, form: HtmlForm, password: string): Promise<Response> {
  const cookie = jar.headerFor(operationUrl('POST /auth/verify/form'));
  return call('POST /auth/verify/form', {
    form: formBody(form, { set: { password } }),
    headers: cookie === undefined ? {} : { cookie },
  });
}

describe('[GET /auth/verify] the page of the emailed verification link', () => {
  it('answers a link with no token, or a damaged one, with 400 and no form, repeating nothing of it', async () => {
    for (const query of ['', 'token=wire-damaged-token']) {
      const html = await expectPage(
        await call('GET /auth/verify', { query: new URLSearchParams(query) }),
        400
      );
      expect(findForm(html, FORM_ACTION)).toBeUndefined();
      expect(html).not.toContain('wire-damaged-token');
    }
  });
});

describe('[GET /auth/verify] [POST /auth/verify/form] the form of the emailed verification link', () => {
  it('answers a token the server never issued with 400 and no form', async () => {
    const jar = new CookieJar();
    const form = await openLink(jar, unknownToken());

    const html = await expectPage(await submit(jar, form, 'wire-any-password'), 400);

    expect(findForm(html, FORM_ACTION)).toBeUndefined();
  });

  it('refuses a post without the browser’s CSRF cookie with 403, before it looks at the token', async () => {
    const form = await openLink(new CookieJar(), unknownToken());

    const html = await expectPage(await submit(new CookieJar(), form, 'wire-any-password'), 403);

    // The form again, with a fresh pair, so a person can try once more.
    expect(findForm(html, FORM_ACTION)).toBeDefined();
  });

  it.skipIf(wireConfig().mailUrl === undefined)(
    'verifies the address with the mailed token and the account’s password, once; a wrong password consumes nothing',
    async () => {
      const user = await createUser();
      const token = await waitForVerificationToken(wireConfig().mailUrl as string, user.email);
      const jar = new CookieJar();
      const form = await openLink(jar, token);

      const refused = await expectPage(await submit(jar, form, `${user.password}-wrong`), 401);
      expect(findForm(refused, FORM_ACTION)).toBeDefined();

      expect(await expectPage(await submit(jar, form, user.password), 200)).toContain(user.email);

      const again = await expectPage(await submit(jar, form, user.password), 400);
      expect(findForm(again, FORM_ACTION)).toBeUndefined();
    }
  );
});
