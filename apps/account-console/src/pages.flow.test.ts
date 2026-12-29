import { flowWalks, type WalkPlan } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it, vi } from 'vitest';

import {
  DEFAULT_SIGN_IN_METHODS,
  FAKE_CONTACT_ADDRESS,
  type FakeAccountRealm,
  type FakeConsent,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { flowAnswer } from './testing/flow-answer';
import { createSignedInApp } from './testing/signed-in';

/**
 * WHAT THE CONSOLE'S SERVER ANSWERS WHEN A PAGE OF THE ACCOUNT IS OPENED (graphs/flows/account), signed in to
 * the fake realm through the console's own sign-in: the page, the page that says it is not the person's to
 * change, the error state, and the way out of a session that ended. What a person does on the page is
 * replayed in a browser, by each flow's binding.yaml.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

interface Opening {
  /** What the walk is about, for the test's name. */
  readonly what: string;
  readonly path?: string;
  /** Brings the walk's `given` about at the realm. */
  readonly before?: (realm: FakeAccountRealm) => void;
  /** What only the page of this walk holds; none for a redirect. */
  readonly shows?: string;
  readonly plan: Omit<WalkPlan, 'events'> & {
    readonly events?: WalkPlan['events'];
  };
}

const ERROR = 'data-section-state="error"';
const down = (realm: FakeAccountRealm) => realm.failAccountApi({ status: 503 });
const ended = (realm: FakeAccountRealm) =>
  realm.failAccountApi({ status: 401 });

/** The walks every page has: an account API that fails, and one that no longer takes the session's token. */
const troubles = (
  page: string,
  given: WalkPlan['given'] = {}
): readonly Opening[] => [
  {
    what: 'the account API fails',
    before: down,
    shows: ERROR,
    plan: {
      given,
      events: ['OPEN_PAGE', 'FAIL.failed'],
      ends: `${page}.failed`,
    },
  },
  {
    what: 'the session ended',
    before: ended,
    plan: {
      given,
      events: ['OPEN_PAGE', 'FAIL.signedOut'],
      ends: 'sign_in_required.session_ended',
    },
  },
];

const MANY_APPS: readonly FakeConsent[] = Array.from(
  { length: 60 },
  (_, n) => ({
    id: `b${String(n).padStart(7, '0')}-1a2b-4c3d-8e4f-5a6b7c8d9e0f`,
    client_id: `dcr-${n}`,
    client_name: `App ${n}`,
    client: { kind: 'unverified', declaredName: `App ${n}`, newClient: false },
    scopes: ['openid'],
    grantedAt: '2026-12-01T10:05:00Z',
  })
);

const LINKS = {
  providers: 'left',
  wallets: 'linkable',
  linked: 'none',
  ownFactor: true,
  target: 'account',
  result: 'linked',
};

const PAGES: Readonly<
  Record<string, { readonly path: string; readonly walks: readonly Opening[] }>
> = {
  'console-account-deletion': {
    path: '/security/delete-account',
    walks: [
      {
        what: 'the person may delete the account',
        shows: 'data-deletion-form',
        plan: { ends: 'account_deletion_page.shown' },
      },
      {
        what: 'the realm keeps deletions for an admin',
        before: (realm) => realm.blockSelfDeletion(true),
        shows: 'data-account-deletion="blocked"',
        plan: {
          given: { allowed: false },
          ends: 'account_deletion_page.blocked',
        },
      },
      ...troubles('account_deletion_page'),
    ],
  },
  'console-address': {
    path: '/profile/address',
    walks: [
      {
        what: 'the person may change the address',
        shows: 'Send code',
        plan: { ends: 'address_page.shown' },
      },
      {
        what: 'the account has a contact address alone',
        before: (realm) =>
          realm.setAddresses(PERSON_SUBJECT, {
            signInAddress: null,
            contactAddress: FAKE_CONTACT_ADDRESS,
          }),
        shows: FAKE_CONTACT_ADDRESS,
        plan: { given: { use: 'contact' }, ends: 'address_page.shown' },
      },
      {
        what: 'only an admin changes the address',
        before: (realm) => realm.blockAddressChanges(true),
        plan: { given: { blocked: true }, ends: 'address_page.blocked' },
      },
      ...troubles('address_page'),
    ],
  },
  'console-authenticator-app': {
    path: '/security/authenticator-app',
    walks: [
      {
        what: 'the account has no app',
        shows: 'data-totp-status="off"',
        plan: { ends: 'authenticator_app_page.shown' },
      },
      {
        what: 'the account has an app',
        before: (realm) =>
          realm.setSignInMethods(PERSON_SUBJECT, {
            ...DEFAULT_SIGN_IN_METHODS,
            totp: { enabled: true },
          }),
        shows: 'data-totp-status="on"',
        plan: {
          given: { enabled: true },
          ends: 'authenticator_app_page.shown',
        },
      },
      ...troubles('authenticator_app_page'),
    ],
  },
  'console-connected-apps': {
    path: '/connected-apps',
    walks: [
      {
        what: 'the person let apps use the account',
        before: (realm) => realm.setConsents(PERSON_SUBJECT, MANY_APPS),
        shows: 'data-connected-app=',
        plan: { ends: 'connected_apps_section.shown' },
      },
      {
        what: 'the realm refuses the cursor',
        path: '/connected-apps?cursor=bm9wZQ',
        plan: {
          events: ['OPEN_PAGE', 'FAIL.staleCursor'],
          ends: 'connected_apps_section.restarted',
        },
      },
      ...troubles('connected_apps_section'),
    ],
  },
  'console-linked-sign-ins': {
    path: '/security/linked-sign-ins',
    walks: [
      {
        what: 'nothing is linked yet',
        before: (realm) =>
          realm.offerLinks({
            providers: [
              { provider: 'oidc_work', providerName: 'Example Work' },
            ],
            wallets: true,
          }),
        shows: 'Example Work',
        plan: { given: LINKS, ends: 'linked_page.shown' },
      },
      ...troubles('linked_page', LINKS),
    ],
  },
  'console-passkeys': {
    path: '/security/passkeys',
    walks: [
      {
        what: 'the realm offers passkeys',
        shows: 'Add a passkey',
        plan: { given: { name: 'valid' }, ends: 'passkeys_page.shown' },
      },
      ...troubles('passkeys_page', { name: 'valid' }),
    ],
  },
};

for (const [folder, { path, walks }] of Object.entries(PAGES)) {
  const { id: flowId, walk } = flowWalks(`account/${folder}`);
  // outside replay: delurio replays a flow with screens in a browser alone, and these are the server's own answers
  describe(`${flowId}, what the server answers a browser that opens the page`, () => {
    it.each(walks.map((opening) => [opening.what, opening] as const))(
      '%s',
      (_what, opening) =>
        walk({ events: ['OPEN_PAGE'], ...opening.plan }, async () => {
          const { browser, realm } = await createSignedInApp();
          await browser.signIn();
          opening.before?.(realm);
          const answer = await flowAnswer(
            await browser.fetch(opening.path ?? path)
          );
          if (opening.shows !== undefined)
            expect(answer.body).toContain(opening.shows);
          return answer;
        })
    );
  });
}

const address = flowWalks('account/console-address');

// outside replay: the profile section reads the addresses on the server, before a browser has a page
describe(`${address.id}, the address on the profile section`, () => {
  /** The section with its address part, from a console whose account API answers as `before` says. */
  async function profile(before?: (realm: FakeAccountRealm) => void) {
    const { browser, realm } = await createSignedInApp();
    await browser.signIn();
    before?.(realm);
    return flowAnswer(await browser.fetch('/profile'));
  }

  it('says the address, with the way to change it', () =>
    address.walk(
      { events: ['OPEN_PROFILE'], ends: 'profile_page.shown' },
      async () => {
        const answer = await profile();
        expect(answer.body).toContain('data-profile-email="sign-in"');
        expect(answer.body).toContain('href="/profile/address"');
        return answer;
      }
    ));

  it('says that only an admin changes it', () =>
    address.walk(
      {
        given: { blocked: true },
        events: ['OPEN_PROFILE'],
        ends: 'profile_page.blocked',
      },
      async () => {
        const answer = await profile((realm) =>
          realm.blockAddressChanges(true)
        );
        expect(answer.body).toContain('data-profile-email="sign-in"');
        expect(answer.body).not.toContain('href="/profile/address"');
        return answer;
      }
    ));

  it('fails with its error state', () =>
    address.walk(
      {
        events: ['OPEN_PROFILE', 'FAIL.failed'],
        ends: 'profile_page.failed',
      },
      async () => {
        const answer = await profile(down);
        expect(answer.body).toContain(ERROR);
        return answer;
      }
    ));

  it('leaves for the signed-out page once the session ended', () =>
    address.walk(
      {
        events: ['OPEN_PROFILE', 'FAIL.signedOut'],
        ends: 'sign_in_required.session_ended',
      },
      () => profile(ended)
    ));
});
