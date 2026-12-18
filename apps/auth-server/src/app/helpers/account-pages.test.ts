import { describe, expect, it } from 'vitest';

import type { AccountOverview } from './account-changes';
import {
  ACCOUNT_NOTICES,
  ACCOUNT_PAGE_PATH,
  accountMessagePage,
  accountPage,
  newRecoveryCodesPage,
  passwordChangePage,
  reauthenticatePage,
  shownTime,
} from './account-pages';

const CSRF = 'csrf-token-of-the-session';
const NONCE = 'style-nonce';
const REALM_HOST = 'auth.example.com';
const PASSKEY_ID = '00000000-0000-4000-8000-0000000000a1';
const SID = '00000000-0000-4000-8000-0000000000c1';
const OTHER_SID = '00000000-0000-4000-8000-0000000000c2';
const APP_SID = '00000000-0000-4000-8000-0000000000c3';
const LINKED_ID = '00000000-0000-4000-8000-0000000000d1';

/** An account with every method, so the overview draws every form. */
function overview(overrides: Partial<AccountOverview> = {}): AccountOverview {
  return {
    password: { set: true, address: 'ada@example.com' },
    passkeys: [
      {
        id: PASSKEY_ID,
        nickname: 'Laptop <script>alert(1)</script>',
        createdAt: Date.UTC(2026, 10, 1),
        lastUsedAt: null,
        backedUp: true,
        disabled: false,
      },
    ],
    totp: { set: true },
    newBindings: [],
    recoveryCodes: { issued: true, unused: 9 },
    linkedAccounts: [
      { id: LINKED_ID, provider: 'acme', providerName: 'Acme', createdAt: Date.UTC(2026, 10, 2) },
    ],
    linkable: [{ provider: 'globex', name: 'Globex "SSO"' }],
    sessions: [
      {
        sid: SID,
        kind: 'browser',
        current: true,
        createdAt: Date.UTC(2026, 10, 3),
        lastSeenAt: Date.UTC(2026, 10, 3),
        userAgent: 'Firefox',
        ipAddress: '192.0.2.1',
        clients: [],
      },
      {
        sid: OTHER_SID,
        kind: 'browser',
        current: false,
        createdAt: Date.UTC(2026, 10, 4),
        lastSeenAt: Date.UTC(2026, 10, 4),
        userAgent: '<img src=x onerror=alert(1)>',
        ipAddress: null,
        clients: ['Photos'],
      },
    ],
    requiredFactor: 'pop',
    ...overrides,
  };
}

/** Every `<form …>…</form>` of a page. */
function formsOf(page: string): string[] {
  return page.match(/<form\b[\s\S]*?<\/form>/g) ?? [];
}

/** Every form posts to the account pages with the session's CSRF value, and the page runs no script. */
function expectPlainForms(page: string, expected: number): void {
  const forms = formsOf(page);
  expect(forms).toHaveLength(expected);
  for (const form of forms) {
    expect(form).toMatch(/^<form method="post" action="\/ui\/account[^"]*"/);
    expect(form).toContain(`<input type="hidden" name="csrf" value="${CSRF}" />`);
  }
  expect(page).not.toMatch(/<script\b/i);
  expect(page).not.toMatch(/<[^>]*\son[a-z]+=/i);
}

describe('accountPage (#844)', () => {
  it('draws every action as a plain form that carries the CSRF value', () => {
    const page = accountPage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      overview: overview(),
      passkeysOn: true,
    });
    // Rename + remove the passkey, add one, turn TOTP off, regenerate the
    // codes, unlink, link, end each of two sessions, sign out everywhere.
    expectPlainForms(page, 10);
    for (const action of [
      `${ACCOUNT_PAGE_PATH}/passkeys/${PASSKEY_ID}/rename`,
      `${ACCOUNT_PAGE_PATH}/passkeys/${PASSKEY_ID}/remove`,
      `${ACCOUNT_PAGE_PATH}/passkeys/add`,
      `${ACCOUNT_PAGE_PATH}/totp/remove`,
      `${ACCOUNT_PAGE_PATH}/recovery-codes/regenerate`,
      `${ACCOUNT_PAGE_PATH}/linked-accounts/${LINKED_ID}/unlink`,
      `${ACCOUNT_PAGE_PATH}/linked-accounts/link`,
      `${ACCOUNT_PAGE_PATH}/sessions/${SID}/end`,
      `${ACCOUNT_PAGE_PATH}/sessions/${OTHER_SID}/end`,
      `${ACCOUNT_PAGE_PATH}/sessions/end-all`,
    ]) {
      expect(page).toContain(`action="${action}"`);
    }
    expect(page).toContain(`href="${ACCOUNT_PAGE_PATH}/password"`);
    expect(page).toContain(`nonce="${NONCE}"`);
  });

  it('escapes what the person, a browser or an operator wrote', () => {
    const page = accountPage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      overview: overview(),
      passkeysOn: true,
    });
    expect(page).toContain('Laptop &lt;script&gt;alert(1)&lt;/script&gt;');
    expect(page).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(page).toContain('Globex &quot;SSO&quot;');
    expect(page).not.toContain('<script>alert(1)');
  });

  it('offers to set up what the account lacks, and no passkey form while passkeys are off', () => {
    const page = accountPage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      overview: overview({
        passkeys: [],
        totp: { set: false },
        recoveryCodes: { issued: false, unused: 0 },
        linkedAccounts: [],
        linkable: [],
        sessions: [],
        requiredFactor: 'pwd',
      }),
      passkeysOn: false,
    });
    expect(page).toContain(`action="${ACCOUNT_PAGE_PATH}/totp/setup"`);
    expect(page).not.toContain(`action="${ACCOUNT_PAGE_PATH}/passkeys/add"`);
    expect(page).not.toContain(`action="${ACCOUNT_PAGE_PATH}/totp/remove"`);
    for (const form of formsOf(page)) expect(form).toContain(`name="csrf" value="${CSRF}"`);
  });

  it('tells of a factor bound after a password-only sign-in, with "not you? remove it" (#1064)', () => {
    const newUntil = Date.UTC(2026, 10, 9);
    const page = accountPage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      overview: overview({
        passkeys: [
          {
            id: PASSKEY_ID,
            nickname: null,
            createdAt: Date.UTC(2026, 10, 2),
            lastUsedAt: null,
            backedUp: false,
            disabled: false,
            newUntil,
          },
        ],
        totp: { set: true, newUntil },
        newBindings: [
          { type: 'passkey', id: PASSKEY_ID, addedAt: Date.UTC(2026, 10, 2), newUntil },
          { type: 'totp', id: 'totp-1', addedAt: Date.UTC(2026, 10, 2), newUntil },
        ],
      }),
      passkeysOn: true,
    });
    expect(page).toContain('A passkey was added to your account');
    expect(page).toContain('An authenticator app was added to your account');
    expect(page).toContain('Not you? Remove it');
    expect(page).toContain(`new until ${shownTime(newUntil)}`);
    // Each notice removes its own factor, with the CSRF value.
    const removals = formsOf(page).filter((form) => form.includes('Not you? Remove it'));
    expect(removals).toHaveLength(2);
    expect(removals[0]).toContain(`action="${ACCOUNT_PAGE_PATH}/passkeys/${PASSKEY_ID}/remove"`);
    expect(removals[1]).toContain(`action="${ACCOUNT_PAGE_PATH}/totp/remove"`);
    for (const form of removals) expect(form).toContain(`name="csrf" value="${CSRF}"`);
  });

  it('shows no such notice when no new factor is left to tell of', () => {
    const page = accountPage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      overview: overview(),
      passkeysOn: true,
    });
    expect(page).not.toContain('Not you? Remove it');
    expect(page).not.toContain('new until');
  });

  it('shows a known notice', () => {
    const page = accountPage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      overview: overview(),
      passkeysOn: true,
      notice: 'password_changed',
    });
    expect(page).toContain(ACCOUNT_NOTICES.password_changed);
  });
});

describe('a logout-only session on the overview (#1144)', () => {
  it('names a sign-up, a reset or an app sign-in, never "This browser", and can end it', () => {
    const page = accountPage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      passkeysOn: true,
      overview: overview({
        sessions: [
          {
            sid: SID,
            kind: 'registration',
            current: false,
            createdAt: Date.UTC(2026, 10, 3),
            lastSeenAt: Date.UTC(2026, 10, 3),
            userAgent: 'Firefox',
            ipAddress: '192.0.2.1',
            clients: ['Photos'],
          },
          {
            sid: OTHER_SID,
            kind: 'reset',
            current: false,
            createdAt: Date.UTC(2026, 10, 4),
            lastSeenAt: Date.UTC(2026, 10, 4),
            userAgent: null,
            ipAddress: null,
            clients: [],
          },
          {
            sid: APP_SID,
            kind: 'app_sign_in',
            current: false,
            createdAt: Date.UTC(2026, 10, 5),
            lastSeenAt: Date.UTC(2026, 10, 5),
            userAgent: null,
            ipAddress: '192.0.2.9',
            clients: ['Notes'],
          },
        ],
      }),
    });

    expect(page).toContain('<strong>A sign-up</strong>');
    expect(page).toContain('<strong>A password reset</strong>');
    // An app's sign-in at the authorization challenge endpoint (#665).
    expect(page).toContain('<strong>A sign-in in an app</strong>');
    expect(page).toContain('Signed in to: Notes');
    expect(page).toContain(`action="${ACCOUNT_PAGE_PATH}/sessions/${APP_SID}/end"`);
    expect(page).not.toContain('This browser');
    expect(page).not.toContain('<strong>Firefox</strong>');
    expect(page).toContain('Signed in to: Photos');
    expect(page).toContain(`action="${ACCOUNT_PAGE_PATH}/sessions/${SID}/end"`);
    expect(page).toContain(`action="${ACCOUNT_PAGE_PATH}/sessions/${OTHER_SID}/end"`);
  });
});

describe('the realm the account pages name', () => {
  it('the overview names the realm’s host in its heading and its title', () => {
    const page = accountPage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      overview: overview(),
      passkeysOn: true,
    });
    expect(page).toContain(`<title>Your account — ${REALM_HOST}</title>`);
    expect(page).toContain(`<h1>Your account on <span class="domain">${REALM_HOST}</span></h1>`);
    expect(page).not.toContain('— QAuth');
  });

  it('every other page names the realm’s host in its title', () => {
    const pages = [
      passwordChangePage({ cspNonce: NONCE, realmHost: REALM_HOST, csrf: CSRF }),
      newRecoveryCodesPage({
        cspNonce: NONCE,
        realmHost: REALM_HOST,
        csrf: CSRF,
        codes: ['AAAA-BBBB'],
        setId: 'set-1',
      }),
      reauthenticatePage({
        cspNonce: NONCE,
        realmHost: REALM_HOST,
        csrf: CSRF,
        requiredFactor: 'pwd',
        returnTo: ACCOUNT_PAGE_PATH,
      }),
      accountMessagePage({
        cspNonce: NONCE,
        realmHost: REALM_HOST,
        title: 'Not found',
        message: 'Gone',
      }),
    ];
    for (const page of pages) {
      expect(page).toContain(` — ${REALM_HOST}</title>`);
    }
  });
});

describe('the other account pages (#844)', () => {
  it('the password form carries the CSRF value and shows the policy’s messages escaped', () => {
    const page = passwordChangePage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      address: 'ada@example.com',
      errors: ['Add another word or two. Uncommon words are better.', '<b>bold</b>'],
    });
    expectPlainForms(page, 1);
    expect(page).toContain('Add another word or two. Uncommon words are better.');
    expect(page).toContain('&lt;b&gt;bold&lt;/b&gt;');
    expect(page).toContain('name="current_password"');
    expect(page).toContain('name="new_password"');
  });

  it('the new recovery codes are shown once, with the set to confirm', () => {
    const page = newRecoveryCodesPage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      codes: ['AAAA-BBBB', 'CCCC-DDDD'],
      setId: 'set-1',
    });
    expectPlainForms(page, 1);
    expect(page).toContain('<code>AAAA-BBBB</code>');
    expect(page).toContain('<code>CCCC-DDDD</code>');
    expect(page).toContain('name="set_id" value="set-1"');
  });

  it('"confirm it’s you" names the factor and where to come back to', () => {
    const page = reauthenticatePage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      csrf: CSRF,
      requiredFactor: 'otp',
      returnTo: `${ACCOUNT_PAGE_PATH}/password`,
    });
    expectPlainForms(page, 1);
    expect(page).toContain('your authenticator app');
    expect(page).toContain(`name="return_to" value="${ACCOUNT_PAGE_PATH}/password"`);
  });

  it('a message page links back to the overview', () => {
    const page = accountMessagePage({
      cspNonce: NONCE,
      realmHost: REALM_HOST,
      title: 'Not found',
      message: 'Gone <now>',
    });
    expect(page).toContain(`href="${ACCOUNT_PAGE_PATH}"`);
    expect(page).toContain('Gone &lt;now&gt;');
    expect(formsOf(page)).toHaveLength(0);
  });
});
