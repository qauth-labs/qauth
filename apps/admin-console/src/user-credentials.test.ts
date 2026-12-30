import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { userTabOf } from './server/users';
import {
  ADMIN_SUBJECT,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  ALAN_USER_ID,
  ANNIE_LINKED_ID,
  ANNIE_PASSKEY_ID,
  ANNIE_SUBJECT_ID,
  ANNIE_USER_ID,
  CHRISTINE_USER_ID,
  GRACE_USER_ID,
  KATHERINE_USER_ID,
  PASSKEY_USER_ID,
  SERVICE_ACCOUNT_USER_ID,
  TRUSTED_ID_JAG_ISSUER,
} from './testing/fake-users';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE CREDENTIALS TAB OF AN ACCOUNT'S PAGE (#682, ADR-020 §3, ADR-019
 * Decision 7), signed in to the fake operator realm: what the tab shows of
 * how an account signs in and recovers, and the admin operations it runs
 * through the console's step-up function (#1323, #432). The send is a write
 * the admin API answers at once; every other change is a security operation
 * that runs only once its approval is approved, and the copy answers its link
 * once, to the page that asked.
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
  /** Start `operation`, approve its approval as the approval page would, and run it. */
  const runApproved = async (
    operation: string,
    request: Record<string, unknown>
  ) => {
    const started = await post({ action: 'start', operation, request });
    expect(started['kind'], JSON.stringify(started)).toBe('approval');
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    setup.realm.decide(approvalId, 'approved');
    return post({ action: 'continue', approvalId });
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** The account's credentials tab. */
  const tab = (realmId: string, userId: string) =>
    page(
      `/users/${userId}?${realmId === OPERATOR_REALM_ID ? '' : `realm=${realmId}&`}tab=credentials`
    );
  /** The account's ETag, as its page holds it for the changes it sends. */
  const etagOf = async (realmId: string, userId: string) => {
    const version = new RegExp(`user-${userId}-(\\d+)`).exec(
      await tab(realmId, userId)
    )?.[1];
    expect(version, 'the page holds the account’s version').toBeDefined();
    return `"user-${userId}-${String(version)}"`;
  };
  return { ...setup, post, runApproved, page, tab, etagOf };
}

describe('the credentials tab', () => {
  it('is the tab ?tab=credentials names, and the overview otherwise', () => {
    expect(
      userTabOf(new URL('https://console.example/users/x?tab=credentials'))
    ).toBe('credentials');
    expect(
      userTabOf(new URL('https://console.example/users/x?tab=anything'))
    ).toBe('overview');
    expect(userTabOf(undefined)).toBe('overview');
  });

  it('shows each credential with its change, and the password with none', async () => {
    const { tab } = await signedIn();
    const html = await tab(TENANT_REALM_ID, ANNIE_USER_ID);
    expect(html).toContain(
      `<a href="/users/${ANNIE_USER_ID}?realm=${TENANT_REALM_ID}&amp;tab=credentials" aria-current="page"`
    );
    for (const type of ['password', 'webauthn', 'totp', 'oidc_acme-sso']) {
      expect(html, type).toContain(`data-credential="${type}"`);
    }
    // The password signs in with its address, and no admin removes it.
    expect(html).toMatch(
      /data-credential="password"(?:(?!<\/li>).)*annie@acme\.example/s
    );
    expect(html).not.toMatch(
      /data-credential="password"(?:(?!<\/li>).)*<button/s
    );
    expect(html).toContain(
      `aria-label="${en.t('admin.users.credentials.passkey.remove-label', { time: 'November 7, 2026 at 8:00 AM' })}"`
    );
    expect(html).toContain(
      `aria-label="${en.t('admin.users.credentials.totp.remove-label')}"`
    );
    expect(html).toContain(
      `aria-label="${en.t('admin.users.credentials.linked.unlink-label', { label: 'oidc_acme-sso' })}"`
    );
    // The enterprise subject, in its own section, with the form that links another.
    expect(html).toContain(`data-subject="${ANNIE_SUBJECT_ID}"`);
    expect(html).toContain(`00u1a2b3c4d5e6f7 at ${TRUSTED_ID_JAG_ISSUER}`);
    expect(html).toContain(
      en.t('admin.users.credentials.subject.link-heading')
    );
    // The recovery codes, the link, the address.
    expect(html).toContain('10 unused codes');
    expect(html).toContain(en.t('admin.users.credentials.codes.remove'));
    expect(html).toContain(en.t('admin.users.link.copy.open'));
    // A mailed reset does not replace a password a passkey or an authenticator app guards.
    expect(html).toContain(
      escaped(en.t('admin.users.link.send.stronger-factor'))
    );
    expect(html).toMatch(
      new RegExp(
        `<button[^>]*disabled=""[^>]*>${en.t('admin.users.link.send.open')}`
      )
    );
    expect(html).toContain(en.t('admin.users.address.new'));
  });

  it('offers a mailed link to an account a mailbox can serve, to its contact address', async () => {
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, KATHERINE_USER_ID);
    expect(html).toContain(
      escaped(
        en.t('admin.users.link.send.help', { address: 'katherine@example.com' })
      )
    );
    expect(html).not.toMatch(
      new RegExp(
        `<button[^>]*disabled=""[^>]*>${en.t('admin.users.link.send.open')}`
      )
    );
  });

  it('offers no mailed link to an account with no contact address, and copies one instead', async () => {
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, PASSKEY_USER_ID);
    expect(html).toContain(escaped(en.t('admin.users.link.send.no-address')));
    expect(html).toMatch(
      new RegExp(
        `<button[^>]*disabled=""[^>]*>${en.t('admin.users.link.send.open')}`
      )
    );
    expect(html).toContain(en.t('admin.users.link.copy.open'));
  });

  it('changes nothing of a service account’s account', async () => {
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, SERVICE_ACCOUNT_USER_ID);
    expect(html).toContain(escaped(en.t('admin.users.service-account.notice')));
    expect(html).not.toContain(en.t('admin.users.link.copy.open'));
    expect(html).not.toContain(en.t('admin.users.address.new'));
    expect(html).not.toContain(
      en.t('admin.users.credentials.subject.link-heading')
    );
  });

  it('says what the change before the page load did, on the credentials tab', async () => {
    const { page } = await signedIn();
    for (const done of [
      'link-sent',
      'link-copied',
      'address-changed',
      'passkey-removed',
      'totp-removed',
      'recovery-codes-removed',
      'account-unlinked',
      'subject-linked',
      'subject-unlinked',
    ] as const) {
      const html = await page(
        `/users/${GRACE_USER_ID}?tab=credentials&done=${done}`
      );
      expect(html, done).toContain(escaped(en.t(`admin.users.done.${done}`)));
      expect(html, done).toContain('data-credential="webauthn"');
    }
  });
});

describe('the set-up or reset link', () => {
  it('mails a link at once, a write, to the account’s own contact address alone', async () => {
    const { post, realm, tab } = await signedIn();
    const done = await post({
      action: 'start',
      operation: 'users.links.send',
      // An address in the request is no part of the operation: the admin API takes none.
      request: { path: { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID } },
    });
    expect(done).toMatchObject({
      kind: 'done',
      status: 200,
      data: { id: GRACE_USER_ID },
    });
    expect(realm.approvals()).toEqual(
      expect.not.arrayContaining([
        expect.objectContaining({ status: 'pending' }),
      ])
    );
    expect(realm.invitationMails()).toEqual([
      {
        realmId: OPERATOR_REALM_ID,
        userId: GRACE_USER_ID,
        to: 'grace@example.com',
      },
    ]);
    expect(JSON.stringify(done)).not.toMatch(/pass=|token=/);
    expect(await tab(OPERATOR_REALM_ID, GRACE_USER_ID)).not.toMatch(
      /pass=|token=/
    );
  });

  it('refuses an address in the request: the admin API takes none, and mails nobody', async () => {
    const { post, realm } = await signedIn();
    const refused = await post({
      action: 'start',
      operation: 'users.links.send',
      request: {
        path: { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID },
        body: { address: 'someone@elsewhere.example' },
      },
    });
    expect(refused).toMatchObject({ kind: 'refused', status: 400 });
    expect(realm.invitationMails()).toEqual([]);
  });

  it('refuses to mail an address no mailbox proved', async () => {
    const { post, runApproved, etagOf, realm } = await signedIn();
    // A changed address is unconfirmed until its mailbox proves it.
    expect(
      await runApproved('users.identifiers.update', {
        path: { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID },
        headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, GRACE_USER_ID) },
        body: { email: 'grace.hopper@example.com' },
      })
    ).toMatchObject({ kind: 'done' });
    const sent = realm.invitationMails().length;
    expect(
      await post({
        action: 'start',
        operation: 'users.links.send',
        request: {
          path: { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID },
        },
      })
    ).toMatchObject({ kind: 'refused', status: 409, code: 'address_unproved' });
    expect(realm.invitationMails()).toHaveLength(sent);
  });

  it('copies a one-time link only once approved, and answers it once: no later read holds it', async () => {
    const { post, runApproved, etagOf, realm, tab, page } = await signedIn();
    const request = {
      path: { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID },
      headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, GRACE_USER_ID) },
      body: { expiresInMinutes: 30 },
    };
    const started = await post({
      action: 'start',
      operation: 'users.links.copy',
      request,
    });
    expect(started).toMatchObject({
      kind: 'approval',
      approval: { title: 'Copy a set-up or reset link' },
    });
    const ran = await runApproved('users.links.copy', request);
    expect(ran).toMatchObject({ kind: 'done', status: 200 });
    const link = (ran['data'] as { link: { url: string; expiresAt: string } })
      .link;
    expect(link.url).toMatch(/\/auth\/pass\?pass=[0-9a-f]{32}$/);
    const token = new URL(link.url).searchParams.get('pass') as string;
    // The account says a link was copied, and no page or read of it holds the link.
    expect(account(realm, GRACE_USER_ID)).toMatchObject({
      invitation: { delivery: 'copy' },
    });
    const shown = await tab(OPERATOR_REALM_ID, GRACE_USER_ID);
    expect(shown).toContain(en.t('admin.users.invitation.copied'));
    for (const html of [
      shown,
      await page(`/users/${GRACE_USER_ID}`),
      await page('/users'),
    ]) {
      expect(html).not.toContain(token);
    }
    expect(JSON.stringify(realm.userAccounts(OPERATOR_REALM_ID))).not.toContain(
      token
    );
    // No mail went out for a copied link.
    expect(realm.invitationMails()).toEqual([]);
  });
});

describe('the email address', () => {
  it('changes the address only once approved, with the account’s version', async () => {
    const { post, runApproved, etagOf, realm } = await signedIn();
    const request = {
      path: { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID },
      headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, GRACE_USER_ID) },
      body: { email: 'grace.hopper@example.com' },
    };
    expect(
      await post({
        action: 'start',
        operation: 'users.identifiers.update',
        request,
      })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: "Change an account's email address" },
    });
    expect(
      await runApproved('users.identifiers.update', request)
    ).toMatchObject({
      kind: 'done',
      status: 200,
    });
    const credentials = account(realm, GRACE_USER_ID)?.['credentials'] as {
      type: string;
      identifier: string | null;
    }[];
    expect(
      credentials.find((credential) => credential.type === 'password')
        ?.identifier
    ).toBe('grace.hopper@example.com');
    // The version it named moved: it is refused at once, and no approval is asked.
    const asked = realm.approvals().length;
    expect(
      await post({
        action: 'start',
        operation: 'users.identifiers.update',
        request,
      })
    ).toMatchObject({ kind: 'refused', status: 412 });
    expect(realm.approvals()).toHaveLength(asked);
  });
});

describe('removing a credential', () => {
  it('removes the authenticator app once approved, and refuses a version that moved', async () => {
    const { post, runApproved, etagOf, realm, tab } = await signedIn();
    const request = {
      path: { realmId: TENANT_REALM_ID, userId: CHRISTINE_USER_ID },
      headers: { 'if-match': await etagOf(TENANT_REALM_ID, CHRISTINE_USER_ID) },
    };
    const started = await post({
      action: 'start',
      operation: 'users.totp.delete',
      request,
    });
    expect(started).toMatchObject({
      kind: 'approval',
      approval: {
        title: 'Remove an authenticator app',
        twoAdmin: 'recommended',
      },
    });
    // Nothing ran before the approval.
    expect(
      JSON.stringify(account(realm, CHRISTINE_USER_ID, TENANT_REALM_ID))
    ).toContain('"totp"');
    expect(await runApproved('users.totp.delete', request)).toMatchObject({
      kind: 'done',
      status: 200,
    });
    expect(
      JSON.stringify(account(realm, CHRISTINE_USER_ID, TENANT_REALM_ID))
    ).not.toContain('"totp"');
    expect(await tab(TENANT_REALM_ID, CHRISTINE_USER_ID)).not.toContain(
      'data-credential="totp"'
    );
    // The version it named moved: it is refused at once, and no approval is asked.
    const asked = realm.approvals().length;
    expect(
      await post({ action: 'start', operation: 'users.totp.delete', request })
    ).toMatchObject({
      kind: 'refused',
      status: 412,
    });
    expect(realm.approvals()).toHaveLength(asked);
  });

  it('refuses at once a credential the account does not hold', async () => {
    const { post, etagOf, realm } = await signedIn();
    const asked = realm.approvals().length;
    expect(
      await post({
        action: 'start',
        operation: 'users.passkeys.delete',
        request: {
          path: {
            realmId: TENANT_REALM_ID,
            userId: CHRISTINE_USER_ID,
            credentialId: ANNIE_PASSKEY_ID,
          },
          headers: {
            'if-match': await etagOf(TENANT_REALM_ID, CHRISTINE_USER_ID),
          },
        },
      })
    ).toMatchObject({ kind: 'refused', status: 404 });
    expect(realm.approvals()).toHaveLength(asked);
  });

  it('waits for a second admin where the realm makes the removal mandatory', async () => {
    const { post, etagOf } = await signedIn();
    // The operator realm makes removing a passkey or the authenticator app two-admin.
    const started = await post({
      action: 'start',
      operation: 'users.passkeys.delete',
      request: {
        path: {
          realmId: OPERATOR_REALM_ID,
          userId: GRACE_USER_ID,
          credentialId: 'e2000000-0000-4000-8000-000000000002',
        },
        headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, GRACE_USER_ID) },
      },
    });
    expect(started).toMatchObject({
      kind: 'approval',
      approval: { twoAdmin: 'mandatory', approvalsRequired: 2 },
    });
  });

  it('removes a passkey, the recovery codes, a linked account and an enterprise subject, each once approved', async () => {
    const { runApproved, etagOf, realm } = await signedIn();
    const path = { realmId: TENANT_REALM_ID, userId: ANNIE_USER_ID };
    const run = async (operation: string, credentialId?: string) =>
      runApproved(operation, {
        path: credentialId === undefined ? path : { ...path, credentialId },
        headers: { 'if-match': await etagOf(TENANT_REALM_ID, ANNIE_USER_ID) },
      });
    expect(await run('users.passkeys.delete', ANNIE_PASSKEY_ID)).toMatchObject({
      kind: 'done',
    });
    expect(await run('users.recoveryCodes.delete')).toMatchObject({
      kind: 'done',
    });
    expect(
      await run('users.linkedAccounts.delete', ANNIE_LINKED_ID)
    ).toMatchObject({
      kind: 'done',
    });
    expect(
      await run('users.idJagSubjects.delete', ANNIE_SUBJECT_ID)
    ).toMatchObject({
      kind: 'done',
    });
    const held = account(realm, ANNIE_USER_ID, TENANT_REALM_ID) as {
      credentials: { type: string }[];
      recoveryCodes: unknown;
    };
    expect(held.credentials.map((credential) => credential.type)).toEqual([
      'password',
      'totp',
    ]);
    expect(held.recoveryCodes).toBeNull();
  });

  it('refuses a change of an admin’s credentials: they change through the admin operations', async () => {
    const { post, etagOf, realm } = await signedIn();
    const started = await post({
      action: 'start',
      operation: 'users.links.send',
      request: { path: { realmId: OPERATOR_REALM_ID, userId: ADMIN_SUBJECT } },
    });
    expect(started).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'administrator_credentials',
    });
    expect(realm.invitationMails()).toEqual([]);
    // A security operation is refused before it asks an approval.
    const asked = realm.approvals().length;
    expect(
      await post({
        action: 'start',
        operation: 'users.recoveryCodes.delete',
        request: {
          path: { realmId: OPERATOR_REALM_ID, userId: ADMIN_SUBJECT },
          headers: {
            'if-match': await etagOf(OPERATOR_REALM_ID, ADMIN_SUBJECT),
          },
        },
      })
    ).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'administrator_credentials',
    });
    expect(realm.approvals()).toHaveLength(asked);
  });
});

describe('an enterprise subject', () => {
  it('is linked once approved, for an issuer the server trusts alone', async () => {
    const { post, runApproved, etagOf, realm } = await signedIn();
    const request = async (issuer: string) => ({
      path: { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID },
      headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, GRACE_USER_ID) },
      body: { issuer, subject: 'grace-0042' },
    });
    // An issuer the server does not trust is refused at once, before any approval.
    expect(
      await post({
        action: 'start',
        operation: 'users.idJagSubjects.create',
        request: await request('https://idp.elsewhere.example'),
      })
    ).toMatchObject({ kind: 'refused', status: 422 });
    expect(
      await runApproved(
        'users.idJagSubjects.create',
        await request(TRUSTED_ID_JAG_ISSUER)
      )
    ).toMatchObject({ kind: 'done', status: 200 });
    expect(JSON.stringify(account(realm, GRACE_USER_ID))).toContain(
      `"type":"oidc_${TRUSTED_ID_JAG_ISSUER}"`
    );
  });

  it('is refused to an account whose mailed invitation is open, and to one no mailbox claimed', async () => {
    const { post, etagOf, realm } = await signedIn();
    const asked = realm.approvals().length;
    const start = async (userId: string) =>
      post({
        action: 'start',
        operation: 'users.idJagSubjects.create',
        request: {
          path: { realmId: OPERATOR_REALM_ID, userId },
          headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, userId) },
          body: { issuer: TRUSTED_ID_JAG_ISSUER, subject: 'someone-0042' },
        },
      });
    expect(await start(KATHERINE_USER_ID)).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'invitation_open',
    });
    expect(await start(ALAN_USER_ID)).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'account_unclaimed',
    });
    expect(realm.approvals()).toHaveLength(asked);
  });

  it('is offered no link on an account whose mailed invitation is open', async () => {
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, KATHERINE_USER_ID);
    expect(html).toContain(
      escaped(en.t('admin.users.credentials.subject.invitation-open'))
    );
    expect(html).not.toContain(
      en.t('admin.users.credentials.subject.link-heading')
    );
  });
});

/** An account of `realmId` as the fake realm holds it. */
function account(
  realm: Awaited<ReturnType<typeof createSignedInApp>>['realm'],
  userId: string,
  realmId: string = OPERATOR_REALM_ID
): Record<string, unknown> | undefined {
  return realm.userAccounts(realmId).find((entry) => entry['id'] === userId);
}
