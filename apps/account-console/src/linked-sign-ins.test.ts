import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  DEFAULT_SIGN_IN_METHODS,
  FAKE_LINK_LABEL,
  FAKE_LINKED_AT,
  type FakeLinkedAccount,
  type FakeWallet,
  OTHER_SUBJECT,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { readPage, wordsOf } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import {
  createSignedInApp,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * THE LINKED SIGN-INS PAGE (#1507; ADR-020 §1, §3), signed in to the fake
 * realm through the console's own sign-in, with the console's own actions:
 * the lists, linking an account at another provider (`qauth_link`) or a
 * wallet (`qauth_action=link_wallet`) through the realm, a sign-in the person
 * cancels there, and removing one after a recent sign-in, refused for the
 * account's last way to sign in. The fake realm answers the account API's
 * linked accounts and wallets as QAuth does.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';
const PATH = '/security/linked-sign-ins';

const WORK = { provider: 'oidc_work', providerName: 'Example Work' };
const SCHOOL = { provider: 'oidc_school', providerName: 'Example School' };

const WORK_ACCOUNT: FakeLinkedAccount = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4b01',
  provider: 'oidc_work',
  label: 'ada@work.example',
  createdAt: '2026-11-18T16:45:12Z',
};

/** Linked before the server kept a label, at a provider the realm has turned off. */
const FORMER_ACCOUNT: FakeLinkedAccount = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4b02',
  provider: 'oidc_former',
  createdAt: '2026-10-02T09:30:00Z',
};

const WALLET: FakeWallet = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4b03',
  credentialType: 'urn:eudi:pid:1',
  issuer: 'https://pid.example',
  linkedAt: '2026-12-01T10:00:00Z',
};

const THEIRS: FakeLinkedAccount = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4b04',
  provider: 'oidc_work',
  label: 'grace@work.example',
  createdAt: '2026-12-03T10:00:00Z',
};

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

async function signedIn({
  accounts = [],
  wallets = [],
  walletsOffered = true,
}: {
  readonly accounts?: readonly FakeLinkedAccount[];
  readonly wallets?: readonly FakeWallet[];
  readonly walletsOffered?: boolean;
} = {}) {
  const setup = await createSignedInApp();
  setup.realm.offerLinks({
    providers: [WORK, SCHOOL],
    wallets: walletsOffered,
  });
  setup.realm.setLinkedAccounts(PERSON_SUBJECT, accounts);
  setup.realm.setWallets(PERSON_SUBJECT, wallets);
  setup.realm.setLinkedAccounts(OTHER_SUBJECT, [THEIRS]);
  await setup.browser.signIn();
  const csrfOf = (browser: TestBrowser) =>
    csrfValue(TEST_SESSION_SECRET, browser.cookies.get(SESSION_COOKIE) ?? '');
  const post = async (
    body: Record<string, unknown>,
    browser: TestBrowser = setup.browser
  ) => {
    const response = await browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf: csrfOf(browser), returnTo: PATH, ...body }),
    });
    return (await response.json()) as ActionResult;
  };
  const run = (name: string, input?: unknown) =>
    post({ action: 'run', name, ...(input === undefined ? {} : { input }) });
  const page = async (path = PATH) => {
    const response = await setup.browser.fetch(path);
    return { status: response.status, html: await response.text() };
  };
  return { ...setup, post, run, page };
}

/** The account with nothing but its linked sign-ins, or with these methods beside them. */
const WITHOUT_PASSWORD = {
  ...DEFAULT_SIGN_IN_METHODS,
  password: {
    ...DEFAULT_SIGN_IN_METHODS.password,
    set: false,
    changedAt: null,
  },
};

const urlOf = (result: ActionResult) =>
  (result as { readonly url: string }).url;

/** The `renewed` or `resume` id a console sign-in URL comes back with. */
function idOf(url: string): string {
  const back = new URL(url, CONSOLE_ORIGIN).searchParams.get('returnTo') ?? '';
  const params = new URL(back, CONSOLE_ORIGIN).searchParams;
  return params.get('renewed') ?? params.get('resume') ?? '';
}

/** The `<li>` of one linked sign-in in the page's HTML. */
function entryOf(html: string, id: string): string {
  const at = html.indexOf(`data-linked-sign-in="${id}"`);
  if (at === -1) return '';
  return html.slice(
    html.lastIndexOf('<li', at),
    html.indexOf('</li>', at) + '</li>'.length
  );
}

describe('the linked sign-ins page', () => {
  it('lists the person’s accounts and wallets with what each one is', async () => {
    const { page } = await signedIn({
      accounts: [FORMER_ACCOUNT, WORK_ACCOUNT],
      wallets: [WALLET],
    });
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toContain(escaped(en.t('account.linked-sign-ins.what')));
    expect(html).not.toContain(THEIRS.id);
    expect(html).not.toContain('grace@work.example');

    const work = entryOf(html, WORK_ACCOUNT.id);
    expect(work).toContain('>Example Work</h3>');
    expect(work).toMatch(/data-provider-mark=""[^>]*>E</);
    expect(work).toContain('<bdi>ada@work.example</bdi>');
    expect(work).toContain(
      `<time dateTime="${WORK_ACCOUNT.createdAt}">Nov 18, 2026</time>`
    );
    expect(work).toMatch(/aria-describedby="[^"]+"[^>]*>Remove</);
    expect(work).not.toContain('data-provider-off');

    // A provider the realm has off, and a link older than its label: what is known.
    const former = entryOf(html, FORMER_ACCOUNT.id);
    expect(former).toContain('>oidc_former</h3>');
    expect(former).toContain('data-provider-off=""');
    expect(former).not.toContain('<bdi>');

    const wallet = entryOf(html, WALLET.id);
    expect(wallet).toContain('>Wallet</h3>');
    expect(wallet).toContain('urn:eudi:pid:1');
    expect(wallet).toContain('https://pid.example');
    expect(wallet).toContain(
      `<time dateTime="${WALLET.linkedAt}">Dec 1, 2026</time>`
    );

    // One way to link each provider left, disabled until the page's script runs.
    expect(html).not.toContain('data-link-provider="oidc_work"');
    expect(html).toContain('data-link-provider="oidc_school"');
    expect(html).toMatch(
      /<button[^>]*disabled=""[^>]*>Link Example School<\/button>/
    );
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*>Add a wallet<\/button>/);
    expect(html).toContain(
      escaped(en.t('account.linked-sign-ins.needs-script'))
    );
    expect(html).not.toContain('role="alertdialog"');
    const code = readPage(html);
    for (const script of code.scripts) expect(script.nonce).toBe(NONCE);
    expect(code.inlineStyles).toEqual([]);
  });

  it('shows nothing about wallets while the realm offers no wallet sign-in', async () => {
    const { page, realm } = await signedIn({
      accounts: [WORK_ACCOUNT],
      wallets: [WALLET],
      walletsOffered: false,
    });
    const from = realm.requests.length;
    const { html } = await page();
    expect(wordsOf(html)).toContain('Example Work');
    expect(wordsOf(html)).not.toMatch(/wallet/i);
    expect(html).not.toContain(WALLET.id);
    expect(
      realm.requests.slice(from).some(({ url }) => url.includes('/wallets'))
    ).toBe(false);
    // Nor in the section that links here, whose count leaves the wallet out.
    const security = (await page('/security')).html;
    expect(wordsOf(security)).not.toMatch(/wallet/i);
    expect(security).toContain(
      escaped(en.t('account.security.linked-sign-ins.status', { count: 1 }))
    );
  });

  it('offers a wallet only to an account with a password', async () => {
    const { page, realm } = await signedIn({ accounts: [WORK_ACCOUNT] });
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...WITHOUT_PASSWORD,
      passkeys: { count: 1, available: true },
    });
    const { html } = await page();
    expect(html).toContain(
      escaped(en.t('account.linked-sign-ins.wallet.needs-password'))
    );
    expect(html).not.toContain('>Add a wallet</button>');
  });

  it('offers no removal to an account whose sign-in could not confirm one, and says what to add', async () => {
    const { page, realm } = await signedIn({ accounts: [WORK_ACCOUNT] });
    realm.setSignInMethods(PERSON_SUBJECT, WITHOUT_PASSWORD);
    const { html } = await page();
    expect(html).toContain('data-not-removable=""');
    expect(html).toContain(
      escaped(en.t('account.linked-sign-ins.not-removable'))
    );
    expect(html).toMatch(/href="\/security\/passkeys"[^>]*>Add a passkey</);
    expect(entryOf(html, WORK_ACCOUNT.id)).not.toContain('>Remove<');
  });

  it('is linked to from the security section when there is anything to link or to see', async () => {
    const { page, realm } = await signedIn();
    expect((await page('/security')).html).toMatch(
      /href="\/security\/linked-sign-ins"[^>]*>Link a sign-in</
    );
    realm.setLinkedAccounts(PERSON_SUBJECT, [WORK_ACCOUNT]);
    expect((await page('/security')).html).toMatch(
      /href="\/security\/linked-sign-ins"[^>]*>Manage linked sign-ins</
    );
    realm.setLinkedAccounts(PERSON_SUBJECT, []);
    realm.offerLinks({ providers: [], wallets: false });
    expect((await page('/security')).html).not.toContain(
      'data-method="linked-sign-ins"'
    );
    const { html } = await page();
    expect(html).toContain(escaped(en.t('account.linked-sign-ins.none')));
    expect(html).not.toContain('data-link-account');
    expect(html).not.toContain('data-add-wallet');
  });

  it('shows its error state when the account API fails', async () => {
    const { page, realm } = await signedIn();
    realm.failAccountApi({ status: 503 });
    expect((await page()).html).toContain('data-section-state="error"');
  });
});

describe('linking', () => {
  it('sends the person to the provider through the realm, then lists the new account', async () => {
    const { run, post, realm, browser, page } = await signedIn({
      accounts: [],
    });
    const asked = await run('linkedAccounts.add', { provider: 'oidc_work' });
    expect(asked.kind).toBe('link');
    // Nothing is linked before the realm's own sign-in.
    expect(realm.changes()).toEqual([]);

    const start = await browser.fetch(urlOf(asked));
    const authorization = new URL(start.headers.get('location') ?? '');
    expect(authorization.pathname).toBe('/oauth/authorize');
    expect(authorization.searchParams.get('qauth_link')).toBe('oidc_work');
    expect(authorization.searchParams.has('qauth_action')).toBe(false);
    expect(authorization.searchParams.get('code_challenge_method')).toBe(
      'S256'
    );

    const id = idOf(urlOf(asked));
    const back = await browser.signIn(urlOf(asked));
    expect(back.headers.get('location')).toBe(`${PATH}?renewed=${id}`);
    const linked = realm.linkedAccountsOf(PERSON_SUBJECT);
    expect(linked).toMatchObject([
      { provider: 'oidc_work', label: FAKE_LINK_LABEL },
    ]);
    const { html } = await page();
    expect(entryOf(html, linked[0]?.id ?? '')).toContain(FAKE_LINK_LABEL);
    expect(await post({ action: 'resume', id, confirmed: true })).toEqual({
      kind: 'done',
      name: 'linkedAccounts.add',
      data: {
        kind: 'account',
        provider: 'oidc_work',
        name: 'Example Work',
        known: [],
      },
    });
  });

  it('links a wallet through the realm’s own request, and notes the ones the account had', async () => {
    const { run, post, realm, browser } = await signedIn({ wallets: [WALLET] });
    const asked = await run('wallets.add');
    expect(asked.kind).toBe('link');
    const start = await browser.fetch(urlOf(asked));
    const authorization = new URL(start.headers.get('location') ?? '');
    expect(authorization.searchParams.get('qauth_action')).toBe('link_wallet');
    expect(authorization.searchParams.has('qauth_link')).toBe(false);

    await browser.signIn(urlOf(asked));
    // As QAuth links by default: the credential takes the place of the one there was.
    expect(realm.walletsOf(PERSON_SUBJECT)).toMatchObject([
      { id: WALLET.id, linkedAt: FAKE_LINKED_AT },
    ]);
    expect(
      await post({ action: 'resume', id: idOf(urlOf(asked)), confirmed: true })
    ).toEqual({
      kind: 'done',
      name: 'wallets.add',
      data: {
        kind: 'wallet',
        known: [{ id: WALLET.id, linkedAt: WALLET.linkedAt }],
      },
    });
  });

  it('comes back to the page, still signed in, when the person cancels at the realm', async () => {
    const { run, post, realm, browser, page } = await signedIn();
    const cookie = browser.cookies.get(SESSION_COOKIE);
    const asked = await run('linkedAccounts.add', { provider: 'oidc_work' });
    realm.cancelSignIns(true);
    const back = await browser.signIn(urlOf(asked));
    expect(back.status).toBe(303);
    expect(back.headers.get('location')).toBe(
      `${PATH}?renewed=${idOf(urlOf(asked))}`
    );
    expect(browser.cookies.get(SESSION_COOKIE)).toBe(cookie);
    // The sign-in that was cancelled is over: its login cookie is gone.
    expect([...browser.cookies.keys()]).toEqual([SESSION_COOKIE]);
    expect((await page()).status).toBe(200);
    expect(
      await post({ action: 'resume', id: idOf(urlOf(asked)), confirmed: true })
    ).toMatchObject({
      kind: 'done',
      data: { known: [] },
    });
    expect(realm.linkedAccountsOf(PERSON_SUBJECT)).toEqual([]);
  });

  it('ends a cancelled sign-in that asked for nothing on the signed-out page', async () => {
    const { realm, browser } = await signedIn();
    realm.cancelSignIns(true);
    const back = await browser.signIn();
    expect(back.headers.get('location')).toBe('/signed-out?failed=true');
  });

  it('takes no forged refusal back to a page: the callback’s state is checked first', async () => {
    const { run, browser } = await signedIn();
    const asked = await run('linkedAccounts.add', { provider: 'oidc_work' });
    await browser.fetch(urlOf(asked));
    const forged = await browser.fetch(
      '/auth/callback?error=access_denied&state=not-the-state'
    );
    expect(forged.headers.get('location')).toBe('/signed-out?failed=true');
  });

  it('is refused before the person leaves when it could not be done', async () => {
    const { run, realm } = await signedIn({ accounts: [WORK_ACCOUNT] });
    const refused = async (name: string, input?: unknown) => {
      const result = await run(name, input);
      return result.kind === 'refused' ? result.code : result.kind;
    };
    expect(await refused('linkedAccounts.add', { provider: 'oidc_work' })).toBe(
      'provider_linked'
    );
    expect(
      await refused('linkedAccounts.add', { provider: 'oidc_other' })
    ).toBe('provider_unavailable');
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...WITHOUT_PASSWORD,
      passkeys: { count: 1, available: true },
    });
    expect(await refused('wallets.add')).toBe('password_required');
    realm.offerLinks({ providers: [WORK], wallets: false });
    expect(await refused('wallets.add')).toBe('wallets_unavailable');
  });

  it('takes nothing but a provider’s type into the authorization request', async () => {
    const { browser } = await signedIn();
    for (const query of [
      'link=Oidc',
      'link=a%26b',
      'link=',
      'action=unlink',
      'link=a%20b',
    ]) {
      const start = await browser.fetch(`/auth/login?${query}`);
      const authorization = new URL(start.headers.get('location') ?? '');
      expect(authorization.searchParams.has('qauth_link'), query).toBe(false);
      expect(authorization.searchParams.has('qauth_action'), query).toBe(false);
    }
  });
});

describe('removing', () => {
  it('removes an account and a wallet, each by its own operation', async () => {
    const { run, realm } = await signedIn({
      accounts: [WORK_ACCOUNT],
      wallets: [WALLET],
    });
    expect(await run('linkedAccounts.remove', { id: WORK_ACCOUNT.id })).toEqual(
      {
        kind: 'done',
        name: 'linkedAccounts.remove',
        data: { removed: WORK_ACCOUNT.id },
      }
    );
    expect(await run('wallets.remove', { id: WALLET.id })).toEqual({
      kind: 'done',
      name: 'wallets.remove',
      data: { removed: WALLET.id },
    });
    expect(
      realm.changes().map(({ method, path }) => `${method} ${path}`)
    ).toEqual([
      `DELETE /linked-accounts/${WORK_ACCOUNT.id}`,
      `DELETE /wallets/${WALLET.id}`,
    ]);
  });

  it('asks for a recent sign-in first, then removes on the resume', async () => {
    const { run, post, realm, browser } = await signedIn({
      accounts: [WORK_ACCOUNT],
    });
    realm.ageSignIn(600);
    const asked = await run('linkedAccounts.remove', { id: WORK_ACCOUNT.id });
    expect(asked.kind).toBe('signInAgain');
    expect(realm.changes()).toEqual([]);
    await browser.signIn(urlOf(asked));
    expect(
      await post({ action: 'resume', id: idOf(urlOf(asked)), confirmed: true })
    ).toMatchObject({
      kind: 'done',
      data: { removed: WORK_ACCOUNT.id },
    });
    expect(realm.linkedAccountsOf(PERSON_SUBJECT)).toEqual([]);
  });

  it('keeps the account’s last way to sign in, and finds nobody else’s link', async () => {
    const { run, realm } = await signedIn({ accounts: [WORK_ACCOUNT] });
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...WITHOUT_PASSWORD,
      totp: { enabled: true },
    });
    expect(
      await run('linkedAccounts.remove', { id: WORK_ACCOUNT.id })
    ).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'last_credential',
    });
    expect(await run('linkedAccounts.remove', { id: THEIRS.id })).toMatchObject(
      {
        kind: 'refused',
        status: 404,
        code: 'not_found',
      }
    );
    expect(realm.linkedAccountsOf(PERSON_SUBJECT)).toHaveLength(1);
    expect(realm.linkedAccountsOf(OTHER_SUBJECT)).toHaveLength(1);
  });

  it('takes no input but a link’s id', async () => {
    const { run, realm } = await signedIn({ accounts: [WORK_ACCOUNT] });
    for (const input of [
      undefined,
      {},
      { id: '../passkeys' },
      { id: WORK_ACCOUNT.id, x: 1 },
    ]) {
      expect(await run('linkedAccounts.remove', input)).toMatchObject({
        kind: 'refused',
        code: 'bad_request',
      });
    }
    expect(realm.changes()).toEqual([]);
  });
});
