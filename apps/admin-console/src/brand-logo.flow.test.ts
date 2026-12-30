import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import {
  BRAND_LOGO_ACTION_PATH,
  brandLogoImageHref,
} from './server/brand-logo-path';
import { csrfValue } from './server/csrf';
import {
  type FakeOperatorRealm,
  OPERATOR_REALM_ID,
} from './testing/fake-operator-realm';
import { flowAnswer } from './testing/flow-answer';
import { ONE_PIXEL_PNG } from './testing/png';
import { CONSOLE_ORIGIN } from './testing/render';
import {
  createSignedInApp,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * What the console's server answers of the realm's logos (graphs/flows/admin/brand-logo), signed in to the fake
 * realm: the brand page whose logos cannot be read, and the picture of a stored one. What an admin does in the
 * section is walked in a browser, by src/components/brand-logo.flow.browser.test.tsx.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');
const { id: flowId, walk } = flowWalks('admin/brand-logo');

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text.replaceAll('&', '&amp;').replaceAll("'", '&#x27;');

const LOGOS = 'GET brand/logos';
const PICTURE = 'GET brand/logos/light';
const REFUSED = escaped(en.t('admin.brand.logo.refused-read'));
const FAILED = escaped(en.t('admin.administration.failed'));

type Failure = NonNullable<Parameters<FakeOperatorRealm['failAdminApi']>[1]>;

// outside replay: the admin API of the checks answers every read of the logos
describe(`${flowId}, the brand page whose logos cannot be read`, () => {
  /** The brand page, once the admin API fails its read of the logos alone. */
  const opened = async (failure: Failure) => {
    const { browser, realm } = await createSignedInApp();
    await browser.signIn();
    realm.failAdminApi('the flow test', { route: LOGOS, ...failure });
    return flowAnswer(await browser.fetch('/settings/brand'));
  };

  it.each([
    [403, 'forbidden'],
    [404, 'not_found'],
  ])(
    'says in the section that the role may not read them (%i)',
    (status, code) =>
      walk(
        {
          events: ['OPEN_PAGE', 'FAIL.refused'],
          ends: 'brand_logo_section.refused',
        },
        async () => {
          const answer = await opened({ status, code });
          expect(answer.body).toContain(REFUSED);
          expect(answer.body).not.toContain('data-brand-logo');
          return answer;
        }
      )
  );

  it.each([
    ['fails', { status: 503, code: 'unavailable' }],
    ['is not reached', { unreachable: true }],
  ])('says in the section that the admin API %s', (_what, failure) =>
    walk(
      {
        events: ['OPEN_PAGE', 'FAIL.failed'],
        ends: 'brand_logo_section.failed',
      },
      async () => {
        const answer = await opened(failure);
        expect(answer.body).toContain('role="alert"');
        expect(answer.body).toContain(FAILED);
        expect(answer.body).not.toContain(REFUSED);
        expect(answer.body).not.toContain('data-brand-logo');
        return answer;
      }
    )
  );

  it('sends a browser whose session ended to the signed-out page', () =>
    walk(
      {
        events: ['OPEN_PAGE', 'FAIL.signedOut'],
        ends: 'sign_in_required.session_ended',
      },
      () => opened({ status: 401, code: 'invalid_token' })
    ));
});

// outside replay: the picture has no page of its own, and a browser says itself which site asks for it
describe(`${flowId}, the picture of a stored logo`, () => {
  /** A picture asked for by one of the console's own pages, of a scheme that has a logo. */
  const OWN = { stored: 'some', site: 'own' };

  /** A signed-in admin, once the realm has a light mode logo: their browser, and the picture's address. */
  async function stored() {
    const setup = await createSignedInApp();
    const { browser } = setup;
    await browser.signIn();
    const answer = await browser.fetch(BRAND_LOGO_ACTION_PATH, {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrfValue(
          TEST_SESSION_SECRET,
          browser.cookies.get('__Host-qauth-session') ?? ''
        ),
        realmId: OPERATOR_REALM_ID,
        scheme: 'light',
        action: 'put',
        ifMatch: '"none"',
        image: ONE_PIXEL_PNG,
      }),
    });
    const { logo } = (await answer.json()) as { logo: { sha256: string } };
    return { ...setup, picture: brandLogoImageHref('light', logo.sha256) };
  }
  const load = (browser: TestBrowser, path: string, site?: string) =>
    browser.fetch(path, {
      headers: site === undefined ? {} : { 'sec-fetch-site': site },
    });

  it.each([
    ['one of the console’s pages', 'same-origin'],
    ['an address the admin typed', 'none'],
  ])('is served to %s, as it is stored', (_who, site) =>
    walk(
      {
        given: OWN,
        events: ['LOAD_PICTURE', 'DONE'],
        ends: 'logo_picture.served',
      },
      async () => {
        const { browser, picture } = await stored();
        const answer = await load(browser, picture, site);
        const served = Buffer.from(await answer.clone().arrayBuffer());
        expect(served.toString('base64')).toBe(ONE_PIXEL_PNG);
        return flowAnswer(answer);
      }
    )
  );

  it.each([
    ['another site', 'cross-site'],
    ['another host of the site', 'same-site'],
    ['a browser that names no site', undefined],
  ])('is refused to %s, with nothing read', (_who, site) =>
    walk(
      {
        given: { stored: 'some', site: 'other' },
        events: ['LOAD_PICTURE'],
        ends: 'forbidden.other_site',
      },
      async () => {
        const { browser, picture, realm } = await stored();
        // A read would fail, and answer another page.
        realm.failAdminApi('the flow test', { status: 503 });
        const answer = await flowAnswer(await load(browser, picture, site));
        expect(answer.body).toBe('Forbidden.');
        return answer;
      }
    )
  );

  it('is not found for a scheme with no logo', () =>
    walk(
      {
        given: { ...OWN, stored: 'none' },
        events: ['LOAD_PICTURE', 'FAIL.absent'],
        ends: 'logo_picture.none',
      },
      async () => {
        const { browser } = await stored();
        const dark = brandLogoImageHref('dark', 'a'.repeat(64));
        return flowAnswer(await load(browser, dark, 'same-origin'));
      }
    ));

  const FAILURES: readonly (readonly [string, string, string, Failure])[] = [
    [
      'not found for an admin who may not read it',
      'FAIL.absent',
      'logo_picture.none',
      { status: 403, code: 'forbidden' },
    ],
    [
      'unavailable while the admin API fails',
      'FAIL.failed',
      'logo_picture.failed',
      { status: 503, code: 'unavailable' },
    ],
    [
      'unavailable while the admin API is not reached',
      'FAIL.failed',
      'logo_picture.failed',
      { unreachable: true },
    ],
  ];
  it.each(FAILURES)('is %s', (_what, event, ends, failure) =>
    walk({ given: OWN, events: ['LOAD_PICTURE', event], ends }, async () => {
      const { browser, picture, realm } = await stored();
      realm.failAdminApi('the flow test', { route: PICTURE, ...failure });
      return flowAnswer(await load(browser, picture, 'same-origin'));
    })
  );

  it('is refused to a request with no session', () =>
    walk(
      {
        given: OWN,
        events: ['LOAD_PICTURE', 'FAIL.signedOut'],
        ends: 'sign_in_required.no_session',
      },
      async () => {
        const { newBrowser, picture } = await stored();
        const answer = await flowAnswer(
          await load(newBrowser(), picture, 'same-origin')
        );
        expect(answer.body).toBe('Sign in to see the logo.');
        return answer;
      }
    ));
});
