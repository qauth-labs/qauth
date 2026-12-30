import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  exportedUserOf,
  exportFileName,
  userExportPath,
} from './server/user-export-path';
import { userTabOf } from './server/users';
import {
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  ALAN_USER_ID,
  ANNIE_LINKED_ID,
  ANNIE_USER_ID,
  CHRISTINE_CONSENT_ID,
  CHRISTINE_OTHER_CONSENT_ID,
  CHRISTINE_USER_ID,
  GRACE_CONSENT_ID,
  GRACE_LOGOUT_SESSION_ID,
  GRACE_SESSION_ID,
  GRACE_UNVERIFIED_CONSENT_ID,
  GRACE_USER_ID,
} from './testing/fake-users';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE SESSIONS, CONSENTS AND LINKED ACCOUNTS TABS of an account's page, and
 * its export (#699, ADR-020 §3), signed in to the fake operator realm: what
 * each tab shows, each client named as the admin API's display rules name it,
 * and the operations they run through the console's step-up function. One
 * session's end and one consent's revocation are writes the admin API
 * answers at once; the sign-out everywhere is a security operation that runs
 * only once approved, against the account's version. The export is a JSON
 * file the console serves to its own pages alone.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get(SESSION_COOKIE) ?? ''
  );
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: '/users', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** The account's `tab`. */
  const tab = (realmId: string, userId: string, name: string) =>
    page(
      `/users/${userId}?${realmId === OPERATOR_REALM_ID ? '' : `realm=${realmId}&`}tab=${name}`
    );
  /** The account's ETag, as its page holds it for the changes it sends. */
  const etagOf = async (realmId: string, userId: string) => {
    const version = new RegExp(`user-${userId}-(\\d+)`).exec(
      await tab(realmId, userId, 'sessions')
    )?.[1];
    expect(version, 'the page holds the account’s version').toBeDefined();
    return `"user-${userId}-${String(version)}"`;
  };
  return { ...setup, post, page, tab, etagOf };
}

describe('the account’s data tabs', () => {
  it('are the tabs ?tab= names, in the page’s order', async () => {
    for (const name of ['sessions', 'consents', 'linked-accounts']) {
      expect(
        userTabOf(new URL(`https://console.example/users/x?tab=${name}`))
      ).toBe(name);
    }
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, GRACE_USER_ID, 'consents');
    const order = [
      'overview',
      'credentials',
      'sessions',
      'consents',
      'linked-accounts',
      'roles',
    ].map((name) =>
      html.indexOf(
        name === 'overview'
          ? `<a href="/users/${GRACE_USER_ID}"`
          : `<a href="/users/${GRACE_USER_ID}?tab=${name}"`
      )
    );
    expect(order.every((at) => at >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(html).toContain(
      `<a href="/users/${GRACE_USER_ID}?tab=consents" aria-current="page"`
    );
  });

  it('says what the change before the page load did, on its tab', async () => {
    const { page } = await signedIn();
    for (const [name, done] of [
      ['sessions', 'session-ended'],
      ['sessions', 'signed-out'],
      ['consents', 'consent-revoked'],
    ] as const) {
      const html = await page(
        `/users/${GRACE_USER_ID}?tab=${name}&done=${done}`
      );
      expect(html, done).toContain(escaped(en.t(`admin.users.done.${done}`)));
    }
  });
});

describe('the Sessions tab', () => {
  it('lists the live sessions, each client by what the server verified, and its end', async () => {
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, GRACE_USER_ID, 'sessions');
    expect(html).toContain(`data-session="${GRACE_SESSION_ID}"`);
    expect(html).toContain(`data-session="${GRACE_LOGOUT_SESSION_ID}"`);
    expect(html).toContain(en.t('admin.users.sessions.kind.registration'));
    expect(html).toContain('192.0.2.10');
    expect(html).toContain('pwd, otp');
    // The client an admin registered: its verified domain first, its name only as declared.
    expect(html).toMatch(
      /data-client="notes"(?:(?!<\/li>).)*notes\.<\/span><strong[^>]*>example\.com/s
    );
    expect(html).toMatch(
      new RegExp(
        `data-client="notes"(?:(?!</li>).)*${escaped(en.t('admin.users.client.declared'))}`,
        's'
      )
    );
    // A client nothing verified: "Unverified app", never its declared name as its name.
    expect(html).toMatch(
      /data-client="0190f0a0-0000-7000-8000-0000000000d9"(?:(?!<\/li>).)*Unverified app(?:(?!<\/li>).)*Bank of Example/s
    );
    expect(html).toContain('data-new-client=""');
    expect(html).toContain(
      `aria-label="${en.t('admin.users.sessions.end-label', { time: 'November 20, 2026 at 9:30 AM' })}"`
    );
    expect(html).toContain(en.t('admin.users.sign-out.open'));
  });

  it('says an account with no live session has none', async () => {
    const { tab } = await signedIn();
    expect(await tab(OPERATOR_REALM_ID, ALAN_USER_ID, 'sessions')).toContain(
      en.t('admin.users.sessions.none')
    );
  });

  it('ends one session at once, a write, and leaves the others', async () => {
    const { post, realm, tab } = await signedIn();
    const done = await post({
      action: 'start',
      operation: 'users.sessions.delete',
      request: {
        path: {
          realmId: OPERATOR_REALM_ID,
          userId: GRACE_USER_ID,
          sessionId: GRACE_SESSION_ID,
        },
      },
    });
    expect(done).toMatchObject({ kind: 'done', status: 204 });
    expect(realm.approvals()).toEqual(
      expect.not.arrayContaining([
        expect.objectContaining({ status: 'pending' }),
      ])
    );
    const html = await tab(OPERATOR_REALM_ID, GRACE_USER_ID, 'sessions');
    expect(html).not.toContain(`data-session="${GRACE_SESSION_ID}"`);
    expect(html).toContain(`data-session="${GRACE_LOGOUT_SESSION_ID}"`);
    // Ended already: not found.
    expect(
      await post({
        action: 'start',
        operation: 'users.sessions.delete',
        request: {
          path: {
            realmId: OPERATOR_REALM_ID,
            userId: GRACE_USER_ID,
            sessionId: GRACE_SESSION_ID,
          },
        },
      })
    ).toMatchObject({ kind: 'refused', status: 404 });
  });

  it('signs the account out everywhere only once approved, against its version', async () => {
    const { post, realm, tab, etagOf } = await signedIn();
    const path = { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID };
    // Without the account's version it is refused at once, and no approval is asked.
    const asked = realm.approvals().length;
    expect(
      await post({
        action: 'start',
        operation: 'users.sessions.revokeAll',
        request: { path, body: {} },
      })
    ).toMatchObject({ kind: 'refused', status: 428 });
    expect(realm.approvals()).toHaveLength(asked);

    const request = {
      path,
      headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, GRACE_USER_ID) },
      body: {},
    };
    const started = await post({
      action: 'start',
      operation: 'users.sessions.revokeAll',
      request,
    });
    expect(started).toMatchObject({
      kind: 'approval',
      approval: { title: 'Sign an account out everywhere' },
    });
    // Nothing ran before the approval.
    expect(await tab(OPERATOR_REALM_ID, GRACE_USER_ID, 'sessions')).toContain(
      `data-session="${GRACE_SESSION_ID}"`
    );
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    realm.decide(approvalId, 'approved');
    expect(await post({ action: 'continue', approvalId })).toMatchObject({
      kind: 'done',
      status: 200,
      data: { endedSessions: 2 },
    });
    expect(await tab(OPERATOR_REALM_ID, GRACE_USER_ID, 'sessions')).toContain(
      en.t('admin.users.sessions.none')
    );
  });
});

describe('the Consents tab', () => {
  it('lists the consents, each client by what the server verified, with its scopes', async () => {
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, GRACE_USER_ID, 'consents');
    expect(html).toContain(`data-consent="${GRACE_CONSENT_ID}"`);
    expect(html).toContain(`data-consent="${GRACE_UNVERIFIED_CONSENT_ID}"`);
    expect(html).toContain(
      en.t('admin.users.consents.scopes', { scopes: 'openid profile email' })
    );
    expect(html).toContain(
      en.t('admin.users.consents.resource', {
        resourceUri: 'https://api.notes.example.com',
        scopes: 'notes:read',
      })
    );
    // The revoke button names the client by its verified host, or as unverified by its client ID.
    expect(html).toContain(
      `aria-label="${en.t('admin.users.consents.revoke-label', { client: 'notes.example.com' })}"`
    );
    expect(html).toContain(
      `aria-label="${en.t('admin.users.consents.revoke-label', {
        client: en.t('admin.users.client.unverified-id', {
          clientId: '0190f0a0-0000-7000-8000-0000000000d9',
        }),
      })}"`
    );
    expect(html).not.toContain('Revoke the consent to Bank of Example');
  });

  it('warns of a verified address on a shared hosting service', async () => {
    const { tab } = await signedIn();
    const html = await tab(TENANT_REALM_ID, ANNIE_USER_ID, 'consents');
    expect(html).toContain('data-shared-hosting=""');
    expect(html).toContain(escaped(en.t('admin.users.client.how.cimd')));
  });

  it('revokes one consent at once, a write, and leaves the others', async () => {
    const { post, tab } = await signedIn();
    const done = await post({
      action: 'start',
      operation: 'users.consents.delete',
      request: {
        path: {
          realmId: TENANT_REALM_ID,
          userId: CHRISTINE_USER_ID,
          consentId: CHRISTINE_CONSENT_ID,
        },
      },
    });
    expect(done).toMatchObject({ kind: 'done', status: 204 });
    const html = await tab(TENANT_REALM_ID, CHRISTINE_USER_ID, 'consents');
    expect(html).not.toContain(`data-consent="${CHRISTINE_CONSENT_ID}"`);
    expect(html).toContain(`data-consent="${CHRISTINE_OTHER_CONSENT_ID}"`);
    // Another account's consent is not found under this one.
    expect(
      await post({
        action: 'start',
        operation: 'users.consents.delete',
        request: {
          path: {
            realmId: OPERATOR_REALM_ID,
            userId: GRACE_USER_ID,
            consentId: CHRISTINE_OTHER_CONSENT_ID,
          },
        },
      })
    ).toMatchObject({ kind: 'refused', status: 404 });
  });
});

describe('the Linked accounts tab', () => {
  it('lists the upstream and wallet accounts alone, with each provider’s name, and links to the credentials tab', async () => {
    const { tab } = await signedIn();
    const html = await tab(TENANT_REALM_ID, ANNIE_USER_ID, 'linked-accounts');
    expect(html).toContain(`data-linked-account="${ANNIE_LINKED_ID}"`);
    expect(html.match(/data-linked-account="/g)).toHaveLength(1);
    expect(html).toContain(
      en.t('admin.users.linked.provider', {
        provider: 'Acme SSO',
        type: 'oidc_acme-sso',
      })
    );
    // The tab, and the link in the text: the same account in the same realm, and the same words.
    const toCredentials = html.matchAll(
      /<a href="([^"]*tab=credentials)"[^>]*>([^<]*)<\/a>/g
    );
    const credentials = [
      `/users/${ANNIE_USER_ID}?realm=${TENANT_REALM_ID}&amp;tab=credentials`,
      en.t('admin.users.tab.credentials'),
    ];
    expect([...toCredentials].map(([, href, name]) => [href, name])).toEqual([
      credentials,
      credentials,
    ]);
    // Read only: nothing here unlinks one.
    expect(html).not.toMatch(/data-linked-account="(?:(?!<\/li>).)*<button/s);
  });

  it('says an account with none has none', async () => {
    const { tab } = await signedIn();
    expect(
      await tab(OPERATOR_REALM_ID, GRACE_USER_ID, 'linked-accounts')
    ).toContain(en.t('admin.users.linked.none'));
  });
});

describe('the export', () => {
  it('is linked from the overview as a download of the realm the page acts on', async () => {
    const { page } = await signedIn();
    const html = await page(`/users/${ANNIE_USER_ID}?realm=${TENANT_REALM_ID}`);
    expect(html).toContain(
      `href="${userExportPath(ANNIE_USER_ID)}?realm=${TENANT_REALM_ID}" download="${exportFileName(ANNIE_USER_ID)}"`
    );
    expect(exportedUserOf(userExportPath(ANNIE_USER_ID))).toBe(ANNIE_USER_ID);
    expect(exportedUserOf(`/users/${ANNIE_USER_ID}`)).toBeUndefined();
    expect(exportedUserOf(`/users/not-a-uuid/export`)).toBeUndefined();
  });

  it('answers the account’s data as a JSON file, no-store, to the console’s own pages', async () => {
    const { browser } = await signedIn();
    const response = await browser.fetch(
      `${userExportPath(ANNIE_USER_ID)}?realm=${TENANT_REALM_ID}`,
      { headers: { 'sec-fetch-site': 'same-origin' } }
    );
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toBe(
      'application/json; charset=utf-8'
    );
    expect(response.headers.get('content-disposition')).toBe(
      `attachment; filename="${exportFileName(ANNIE_USER_ID)}"`
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
    const document = (await response.json()) as Record<string, unknown>;
    expect(document).toMatchObject({
      format: 'qauth-user-export/1-rc.0',
      realmId: TENANT_REALM_ID,
      account: { id: ANNIE_USER_ID },
      linkedAccounts: [{ id: ANNIE_LINKED_ID }],
    });
  });

  it('refuses a request another site made, and reads nothing for it', async () => {
    const { browser, realm } = await signedIn();
    const sent = realm.requests.length;
    for (const site of ['cross-site', 'same-site', null]) {
      const response = await browser.fetch(userExportPath(GRACE_USER_ID), {
        headers: site === null ? {} : { 'sec-fetch-site': site },
      });
      expect(response.status, String(site)).toBe(403);
    }
    expect(
      realm.requests
        .slice(sent)
        .some((request) => request.url.includes('/export'))
    ).toBe(false);
  });

  it('answers the not-found page for an account the realm does not hold', async () => {
    const { browser } = await signedIn();
    // Annie is Acme's: the operator realm holds no such account.
    const response = await browser.fetch(userExportPath(ANNIE_USER_ID), {
      headers: { 'sec-fetch-site': 'same-origin' },
    });
    expect(response.status).toBe(404);
    expect(response.headers.get('content-type')).toContain('text/html');
  });

  it('sends a request with no session to the signed-out page', async () => {
    const { app } = await signedIn();
    const response = await app.fetch(userExportPath(GRACE_USER_ID), {
      headers: { 'sec-fetch-site': 'same-origin' },
    });
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('/signed-out');
  });
});
