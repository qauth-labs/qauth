import { flowWalks, type WalkPlan } from '@qauth-labs/shared-testing/flow-walk';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import {
  CLIENT_LOGO_ACTION_PATH,
  clientLogoImageHref,
} from './server/client-logo-path';
import { csrfValue } from './server/csrf';
import { DOCS_APP_ID } from './testing/fake-clients';
import {
  EMPTY_REALM_ID,
  type FakeOperatorRealm,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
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
 * WHAT THE CONSOLE'S SERVER ANSWERS when an admin opens the client list, a client's logo section and the
 * service accounts (graphs/flows/admin/{clients,client-logo,service-accounts}), signed in to the fake realm:
 * the page, the page of a role that may not read it, the error, and the way out of a session that ended.
 * What a person does on the pages is walked in a browser.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

const CLIENT = `/clients/${DOCS_APP_ID}`;
const FAILED = escaped(en.t('admin.administration.failed'));
/** A picture asked for by one of the console's own pages, of a client that has a logo. */
const OWN = { stored: 'some', site: 'own' };

interface Opening {
  /** What the walk is about, for the test's name. */
  readonly what: string;
  readonly path: string;
  /** Brings the walk's `given` about at the realm. */
  readonly before?: (realm: FakeOperatorRealm) => void;
  /** What only the page of this walk holds; none for a redirect. */
  readonly shows?: readonly string[];
  /** What the page of this walk leaves out. */
  readonly lacks?: readonly string[];
  readonly plan: Omit<WalkPlan, 'events'> & {
    readonly events?: WalkPlan['events'];
  };
}

/** The walks every page has where the admin API does not answer `call`. */
const troubles = (
  page: string,
  path: string,
  call: string,
  refused: string,
  given: WalkPlan['given'] = {}
): readonly Opening[] => {
  const fails = (status: number, code: string) => (realm: FakeOperatorRealm) =>
    realm.failAdminApi('the flow test', { route: call, status, code });
  return [
    ...([403, 404] as const)
      // A client with no logo is no refusal.
      .filter((status) => status === 403 || page !== 'client_logo_section')
      .map((status) => ({
        what: `the admin API refuses it with ${status}`,
        path,
        before: fails(status, status === 403 ? 'forbidden' : 'not_found'),
        shows: [escaped(refused)],
        plan: {
          given,
          events: ['OPEN_PAGE', 'FAIL.refused'],
          ends: `${page}.refused`,
        },
      })),
    {
      what: 'the admin API fails',
      path,
      before: fails(503, 'unavailable'),
      shows: ['role="alert"', FAILED],
      lacks: [escaped(refused)],
      plan: {
        given,
        events: ['OPEN_PAGE', 'FAIL.failed'],
        ends: `${page}.failed`,
      },
    },
    {
      what: 'the session ended',
      path,
      before: fails(401, 'invalid_token'),
      plan: {
        given,
        events: ['OPEN_PAGE', 'FAIL.signedOut'],
        ends: 'sign_in_required.session_ended',
      },
    },
  ];
};

const PAGES: Readonly<Record<string, readonly Opening[]>> = {
  'admin/clients': [
    {
      what: 'the realm’s clients',
      path: '/clients',
      shows: ['data-client="docs-app"', 'role="search"', 'href="/clients/new"'],
      plan: { ends: 'clients_page.listed' },
    },
    {
      what: 'the realm’s clients, once one was deleted',
      path: '/clients?done=deleted',
      shows: [
        'data-client="docs-app"',
        escaped(en.t('admin.clients.done.deleted')),
      ],
      plan: { given: { deletedBefore: true }, ends: 'clients_page.listed' },
    },
    {
      what: 'a realm that holds no client',
      path: `/clients?realm=${EMPTY_REALM_ID}`,
      shows: [escaped(en.t('admin.empty-state.clients.heading'))],
      lacks: ['role="search"', 'data-client='],
      plan: { given: { answer: 'emptyRealm' }, ends: 'clients_page.empty' },
    },
    {
      what: 'a search nothing matches',
      path: '/clients?q=nothing-matches-this',
      shows: [
        'value="nothing-matches-this"',
        escaped(en.t('admin.clients.none-match')),
      ],
      lacks: ['data-client='],
      plan: { given: { answer: 'noMatch' }, ends: 'clients_page.no_match' },
    },
    ...troubles(
      'clients_page',
      '/clients',
      'GET clients',
      en.t('admin.clients.refused')
    ),
  ],
  'admin/client-logo': [
    ...troubles(
      'client_logo_section',
      CLIENT,
      `GET clients/${DOCS_APP_ID}/logo`,
      en.t('admin.clients.logo.refused-read')
    ).filter(({ plan }) => plan.ends.startsWith('client_logo_section')),
    {
      what: 'the session ended as the logo was read',
      path: CLIENT,
      before: (realm) =>
        realm.failAdminApi('the flow test', {
          route: `GET clients/${DOCS_APP_ID}/logo`,
          status: 401,
          code: 'invalid_token',
        }),
      shows: ['role="alert"', FAILED],
      lacks: ['data-client-logo', 'name="name"'],
      plan: {
        events: ['OPEN_PAGE', 'FAIL.signedOut'],
        ends: 'client_page.failed',
      },
    },
  ],
  'admin/service-accounts': [
    {
      what: 'another realm than the operator’s',
      path: `/service-accounts?realm=${TENANT_REALM_ID}`,
      // Nothing is asked of the admin API: a list that fails is not seen.
      before: (realm) =>
        realm.failAdminApi('the flow test', {
          route: 'GET service-accounts',
          status: 503,
        }),
      shows: [escaped(en.t('admin.service-accounts.operator-only'))],
      plan: {
        given: { pageRealm: 'other' },
        events: ['OPEN_PAGE'],
        ends: 'service_accounts_page.operator_only',
      },
    },
    ...troubles(
      'service_accounts_page',
      '/service-accounts',
      'GET service-accounts',
      en.t('admin.service-accounts.refused')
    ),
  ],
};

for (const [flow, openings] of Object.entries(PAGES)) {
  const { id, walk } = flowWalks(flow);

  // outside replay: the server answers these before a browser has a page
  describe(`${id}, opened`, () => {
    it.each(openings)('$what', ({ path, before, shows, lacks, plan }) =>
      walk({ events: ['OPEN_PAGE', 'DONE'], ...plan }, async () => {
        const { browser, realm } = await createSignedInApp();
        await browser.signIn();
        before?.(realm);
        const answer = await flowAnswer(await browser.fetch(path));
        for (const text of shows ?? []) expect(answer.body).toContain(text);
        for (const text of lacks ?? []) expect(answer.body).not.toContain(text);
        return answer;
      })
    );
  });
}

const logo = flowWalks('admin/client-logo');

// outside replay: the picture has no page of its own, and a browser says itself which site asks for it
describe(`${logo.id}, the picture of a stored logo`, () => {
  /** A signed-in admin, once Documentation has a logo: their browser, and the picture's address. */
  async function stored() {
    const setup = await createSignedInApp();
    const { browser } = setup;
    await browser.signIn();
    const answer = await browser.fetch(CLIENT_LOGO_ACTION_PATH, {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrfValue(
          TEST_SESSION_SECRET,
          browser.cookies.get('__Host-qauth-session') ?? ''
        ),
        realmId: OPERATOR_REALM_ID,
        clientId: DOCS_APP_ID,
        action: 'put',
        ifMatch: '"none"',
        image: ONE_PIXEL_PNG,
      }),
    });
    const { logo } = (await answer.json()) as { logo: { sha256: string } };
    return { ...setup, picture: clientLogoImageHref(DOCS_APP_ID, logo.sha256) };
  }
  const load = (browser: TestBrowser, path: string, site?: string) =>
    browser.fetch(path, {
      headers: site === undefined ? {} : { 'sec-fetch-site': site },
    });

  it.each([
    ['one of the console’s pages', 'same-origin'],
    ['an address the admin typed', 'none'],
  ])('is served to %s, as it is stored', (_who, site) =>
    logo.walk(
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
    logo.walk(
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

  it('is not found for a client with no logo', () =>
    logo.walk(
      {
        given: { ...OWN, stored: 'none' },
        events: ['LOAD_PICTURE', 'FAIL.absent'],
        ends: 'logo_picture.none',
      },
      async () => {
        const { browser } = await createSignedInApp();
        await browser.signIn();
        return flowAnswer(
          await load(
            browser,
            clientLogoImageHref(DOCS_APP_ID, 'a'.repeat(64)),
            'same-origin'
          )
        );
      }
    ));

  it('is not found for an admin who may not read it', () =>
    logo.walk(
      {
        given: OWN,
        events: ['LOAD_PICTURE', 'FAIL.absent'],
        ends: 'logo_picture.none',
      },
      async () => {
        const { browser, picture, realm } = await stored();
        realm.failAdminApi('the flow test', {
          route: `GET clients/${DOCS_APP_ID}/logo`,
          status: 403,
          code: 'forbidden',
        });
        return flowAnswer(await load(browser, picture, 'same-origin'));
      }
    ));

  it.each([
    ['fails', { status: 503 }],
    ['is not reached', { unreachable: true }],
  ])('is unavailable while the admin API %s', (_what, failure) =>
    logo.walk(
      {
        given: OWN,
        events: ['LOAD_PICTURE', 'FAIL.failed'],
        ends: 'logo_picture.failed',
      },
      async () => {
        const { browser, picture, realm } = await stored();
        realm.failAdminApi('the flow test', {
          route: `GET clients/${DOCS_APP_ID}/logo`,
          ...failure,
        });
        return flowAnswer(await load(browser, picture, 'same-origin'));
      }
    )
  );

  it('is refused to a request with no session', () =>
    logo.walk(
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
