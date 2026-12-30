import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { WRITE_OPERATIONS } from './server/step-up';
import { filtersOf, listQueryOf } from './server/users';
import {
  ADMIN_SUBJECT,
  EMPTY_REALM_ID,
  OPERATOR_REALM_ID,
  type RecordedRequest,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  ALAN_USER_ID,
  GRACE_USER_ID,
  KATHERINE_USER_ID,
  MARY_USER_ID,
  PASSKEY_USER_ID,
  SERVICE_ACCOUNT_USER_ID,
  SUPPORT_ROLE_ID,
} from './testing/fake-users';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import {
  createSignedInApp,
  TEST_ADMIN_API_URL,
  TEST_SESSION_SECRET,
} from './testing/signed-in';

/**
 * THE USERS SCREENS (#681, ADR-020 §3), signed in to the fake operator realm:
 * the list with its search, filters and empty state, an account's page, and
 * their changes through the console's step-up function: the invitation, the
 * profile and the disablement, writes the admin API answers at once, and the
 * enablement and the deletion, security operations that run only once their
 * approval is approved.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

/** The session cookie's name: `__Host-` on an https origin. */
const SESSION_COOKIE = '__Host-qauth-session';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

/** The `users.list` calls the realm saw, by their query. */
const listQueries = (requests: readonly RecordedRequest[]) =>
  requests
    .filter(
      (request) =>
        request.method === 'GET' &&
        new URL(request.url).pathname.endsWith('/users') &&
        request.url.startsWith(`${TEST_ADMIN_API_URL}/admin/`)
    )
    .map((request) => Object.fromEntries(new URL(request.url).searchParams));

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
    return {
      status: response.status,
      body: (await response.json()) as Record<string, unknown>,
    };
  };
  /** Start `operation`, approve its approval as the approval page would, and run it. */
  const runApproved = async (
    operation: string,
    request: Record<string, unknown>
  ) => {
    const started = await post({ action: 'start', operation, request });
    expect(started.body['kind'], JSON.stringify(started.body)).toBe('approval');
    const approvalId = (started.body['approval'] as { approvalId: string })
      .approvalId;
    setup.realm.decide(approvalId, 'approved');
    return (await post({ action: 'continue', approvalId })).body;
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** The account's ETag, as its page holds it for the changes it sends. */
  const etagOf = async (realmId: string, userId: string) => {
    const html = await page(
      `/users/${userId}${realmId === OPERATOR_REALM_ID ? '' : `?realm=${realmId}`}`
    );
    const version = new RegExp(`user-${userId}-(\\d+)`).exec(html)?.[1];
    expect(version, 'the page holds the account’s version').toBeDefined();
    return `"user-${userId}-${String(version)}"`;
  };
  return { ...setup, csrf, post, runApproved, page, etagOf };
}

describe('the users page', () => {
  it('lists the realm’s accounts, newest first, each with its state, sign-in methods and set-up link', async () => {
    const { page } = await signedIn();
    const html = await page('/users');
    expect(html).toContain('<title>Users · Admin console</title>');
    expect(html).toMatch(/<a href="\/users" aria-current="page">Users<\/a>/);
    expect(html).toContain(
      escaped(en.t('admin.users.body', { realm: 'Operator' }))
    );
    // Newest first: Katherine (12 Nov), Grace (10 Nov), the passkey account (8 Nov), Alan (5 Nov).
    const order = [
      KATHERINE_USER_ID,
      GRACE_USER_ID,
      PASSKEY_USER_ID,
      ALAN_USER_ID,
    ].map((id) => html.indexOf(`data-user="${id}"`));
    expect(order.every((at) => at > 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    // Each links to its page; an account with no name is named by its id.
    expect(html).toContain(`href="/users/${GRACE_USER_ID}"`);
    expect(html).toContain(`>Grace Hopper</a>`);
    expect(html).toContain(`>${PASSKEY_USER_ID}</a>`);
    // State, methods and the set-up link of an invited account.
    expect(html).toContain('data-enabled="false"');
    expect(html).toContain('Password, Passkey');
    expect(html).toContain(en.t('admin.users.methods.none'));
    expect(html).toContain('Sent, good until January 1, 2099 at 12:00 AM');
    expect(html).toContain(en.t('admin.users.service-account'));
    // The search form is a GET form to the page, so it works without JavaScript.
    expect(html).toMatch(
      /<form(?=[^>]*method="get")(?=[^>]*action="\/users")[^>]*role="search"/
    );
    // The page carries no script but the nonce's, and no style attribute.
    const parsed = readPage(html);
    for (const script of parsed.scripts) expect(script.nonce).toBe(NONCE);
    expect(parsed.inlineStyles).toEqual([]);
  });

  it('lists another realm’s accounts when that realm is picked, and only them', async () => {
    const { page } = await signedIn();
    const html = await page(`/users?realm=${TENANT_REALM_ID}`);
    expect(html).toContain(`data-user="${MARY_USER_ID}"`);
    expect(html).not.toContain(`data-user="${GRACE_USER_ID}"`);
    expect(html).toContain(
      `href="/users/${MARY_USER_ID}?realm=${TENANT_REALM_ID}"`
    );
    expect(html).toContain(
      `<input type="hidden" name="realm" value="${TENANT_REALM_ID}"/>`
    );
  });

  it('searches by name, sign-in address, set-up address or id, and says when nothing matches', async () => {
    const { page, realm } = await signedIn();
    const byName = await page('/users?q=hopper');
    expect(byName).toContain(`data-user="${GRACE_USER_ID}"`);
    expect(byName).not.toContain(`data-user="${ALAN_USER_ID}"`);
    expect(await page('/users?q=katherine%40example.com')).toContain(
      `data-user="${KATHERINE_USER_ID}"`
    );
    expect(await page(`/users?q=${PASSKEY_USER_ID}`)).toContain(
      `data-user="${PASSKEY_USER_ID}"`
    );
    const none = await page('/users?q=nobody');
    expect(none).toContain(en.t('admin.users.empty.filtered'));
    expect(none).not.toContain(en.t('admin.users.empty.heading'));
    // The search reaches the admin API as its q, and the box keeps it.
    expect(listQueries(realm.requests)).toContainEqual({
      limit: '200',
      q: 'nobody',
    });
    expect(none).toContain('value="nobody"');
  });

  it('filters by state, sign-in method, realm role and days, as the admin API takes them', async () => {
    const { page, realm } = await signedIn();
    const disabled = await page('/users?enabled=false');
    expect(disabled).toContain(`data-user="${ALAN_USER_ID}"`);
    expect(disabled).not.toContain(`data-user="${GRACE_USER_ID}"`);
    // An open disclosure while a filter other than the search is set.
    expect(disabled).toMatch(/<details open=""/);

    const passkeys = await page('/users?credentialType=webauthn');
    expect(passkeys).toContain(`data-user="${PASSKEY_USER_ID}"`);
    expect(passkeys).not.toContain(`data-user="${ALAN_USER_ID}"`);

    const support = await page(`/users?role=${SUPPORT_ROLE_ID}`);
    expect(support).toContain(`data-user="${GRACE_USER_ID}"`);
    expect(support).not.toContain(`data-user="${KATHERINE_USER_ID}"`);

    const days = await page(
      '/users?createdFrom=2026-11-08&createdTo=2026-11-10'
    );
    expect(days).toContain(`data-user="${GRACE_USER_ID}"`);
    expect(days).toContain(`data-user="${PASSKEY_USER_ID}"`);
    expect(days).not.toContain(`data-user="${KATHERINE_USER_ID}"`);
    expect(days).not.toContain(`data-user="${ALAN_USER_ID}"`);
    expect(listQueries(realm.requests)).toContainEqual({
      limit: '200',
      createdAfter: '2026-11-08T00:00:00.000Z',
      createdBefore: '2026-11-11T00:00:00.000Z',
    });

    const attribute = await page(
      '/users?attribute=department&attributeValue=Engineering'
    );
    expect(attribute).toContain(`data-user="${GRACE_USER_ID}"`);
    expect(attribute).not.toContain(`data-user="${ALAN_USER_ID}"`);
  });

  it('offers the realm roles in the role filter, never a client’s', async () => {
    const { page } = await signedIn();
    const html = await page('/users');
    expect(html).toContain(
      `<option value="${SUPPORT_ROLE_ID}">support</option>`
    );
    expect(html).toContain('>billing</option>');
    expect(html).not.toContain('>editor</option>');
  });

  it('leaves out, unsent, a filter the admin API would refuse', async () => {
    const { page, realm } = await signedIn();
    const sent = realm.requests.length;
    await page(
      '/users?enabled=maybe&role=not-a-role&createdFrom=2026-02-30&attributeValue=x&q=%20%20'
    );
    expect(listQueries(realm.requests.slice(sent))).toEqual([{ limit: '200' }]);
  });

  it('shows a realm with no account its empty state, with the invitation as the next step', async () => {
    const { page } = await signedIn();
    const html = await page(`/users?realm=${EMPTY_REALM_ID}`);
    expect(html).toContain(en.t('admin.users.empty.heading'));
    expect(html).toContain(
      escaped(en.t('admin.users.empty.body', { realm: 'Globex' }))
    );
    expect(html).toContain(en.t('admin.users.invite.open'));
    expect(html).not.toContain('role="search"');
  });

  it('says so when the admin’s role does not let them read the accounts, or the admin API fails', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('the role lacks users.read', {
      route: 'GET users',
      status: 403,
      code: 'forbidden',
    });
    expect(await page('/users')).toContain(
      escaped(en.t('admin.users.refused'))
    );
    realm.failAdminApi('the database is down', {
      route: 'GET users',
      status: 500,
    });
    const failed = await page('/users');
    expect(failed).toContain(en.t('admin.administration.failed'));
    expect(failed).not.toContain('the database is down');
  });

  it('shows the list without the role filter when the roles cannot be read', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('the roles table is locked', {
      route: 'GET roles',
      status: 503,
    });
    const html = await page('/users');
    expect(html).toContain('Grace Hopper');
    expect(html).not.toContain('name="role"');
    expect(html).not.toContain(en.t('admin.administration.failed'));
    expect(html).not.toContain('the roles table is locked');
  });

  it('keeps a role filter it cannot name chosen, by its id', async () => {
    const { page, realm } = await signedIn();
    const unnamed = 'f1000000-0000-4000-8000-0000000000ff';
    const html = await page(`/users?role=${unnamed}`);
    expect(html).toMatch(
      new RegExp(`<option value="${unnamed}" selected="">${unnamed}</option>`)
    );
    realm.failAdminApi('the roles table is locked', {
      route: 'GET roles',
      status: 503,
    });
    const unread = await page(`/users?role=${SUPPORT_ROLE_ID}`);
    expect(unread).toMatch(
      new RegExp(
        `<option value="${SUPPORT_ROLE_ID}" selected="">${SUPPORT_ROLE_ID}</option>`
      )
    );
  });

  it('says the account was deleted on the page a deletion leads to', async () => {
    const { page } = await signedIn();
    expect(await page('/users?done=deleted')).toContain(
      en.t('admin.users.done.deleted')
    );
    expect(await page('/users?done=<b>')).not.toContain('data-outcome');
  });
});

describe('the list’s filters', () => {
  it('take a day the calendar holds, and send "on or before" as before the next day, in UTC', () => {
    const filters = filtersOf(
      new URLSearchParams({
        signedInFrom: '2026-12-31',
        signedInTo: '2026-12-31',
        createdTo: '2024-02-29',
      })
    );
    expect(listQueryOf(filters)).toEqual({
      lastSignInAfter: '2026-12-31T00:00:00.000Z',
      lastSignInBefore: '2027-01-01T00:00:00.000Z',
      createdBefore: '2024-03-01T00:00:00.000Z',
    });
    expect(filtersOf(new URLSearchParams({ createdTo: '2025-02-29' }))).toEqual(
      {}
    );
  });

  it('take no control character, and text no longer than the admin API takes', () => {
    expect(filtersOf(new URLSearchParams({ q: 'a\u0000b' }))).toEqual({});
    expect(filtersOf(new URLSearchParams({ q: 'x'.repeat(256) }))).toEqual({});
    expect(filtersOf(new URLSearchParams({ q: ' Grace ' }))).toEqual({
      q: 'Grace',
    });
    expect(
      filtersOf(new URLSearchParams({ credentialType: 'x'.repeat(65) }))
    ).toEqual({});
  });
});

describe('an account’s page', () => {
  it('shows what the account holds: its attributes on the overview, its sign-in methods and recovery codes on the credentials tab, never a secret', async () => {
    const { page } = await signedIn();
    const html = await page(`/users/${GRACE_USER_ID}`);
    expect(html).toContain('<title>Overview · Account · Admin console</title>');
    expect(html).toMatch(/<a href="\/users" aria-current="page">Users<\/a>/);
    expect(html).toMatch(/<h1[^>]*id="user-heading"/);
    expect(html).toContain('Grace Hopper');
    expect(html).toContain('department');
    expect(html).toContain('Engineering');
    expect(html).toContain(
      en.t('admin.users.attribute.verified', { label: 'upstream:acme-sso' })
    );
    // The profile form, the enabled switch and the deletion.
    expect(html).toContain('role="switch"');
    expect(html).toMatch(/role="switch" [^>]*checked=""/);
    expect(html).toContain(en.t('admin.users.delete.open'));
    // The overview is the tab shown; the credentials are the other tab's.
    expect(html).toContain(
      `<a href="/users/${GRACE_USER_ID}" aria-current="page" class="border-primary`
    );
    expect(html).toContain(`href="/users/${GRACE_USER_ID}?tab=credentials"`);
    expect(html).not.toContain('data-credential="webauthn"');
    const credentials = await page(`/users/${GRACE_USER_ID}?tab=credentials`);
    expect(credentials).toContain('grace@example.com');
    expect(credentials).toContain('data-credential="webauthn"');
    expect(credentials).toContain('8 unused codes');
    expect(credentials).not.toContain('role="switch"');
  });

  it('shows an invited account’s set-up link by where it went and until when, never the link', async () => {
    const { page } = await signedIn();
    const html = await page(`/users/${KATHERINE_USER_ID}?tab=credentials`);
    expect(html).toContain('katherine@example.com');
    expect(html).toContain('Sent, good until January 1, 2099 at 12:00 AM');
    expect(html).toContain(en.t('admin.users.methods.empty'));
    expect(html).not.toMatch(/pass=|token=/);
  });

  it('offers no change of a service account’s account', async () => {
    const { page } = await signedIn();
    const html = await page(`/users/${SERVICE_ACCOUNT_USER_ID}`);
    expect(html).toContain(escaped(en.t('admin.users.service-account.notice')));
    expect(html).not.toContain('role="switch"');
    expect(html).not.toContain(en.t('admin.users.delete.open'));
  });

  it('is not found for an id the realm does not hold: unknown, malformed, or another realm’s', async () => {
    const { page, realm } = await signedIn();
    for (const id of ['e1000000-0000-4000-8000-0000000000ff', MARY_USER_ID]) {
      const html = await page(`/users/${id}`);
      expect(html, id).toContain(en.t('admin.users.not-found.heading'));
      expect(html, id).not.toContain('role="switch"');
    }
    const sent = realm.requests.length;
    expect(await page('/users/not-an-id')).toContain(
      en.t('admin.users.not-found.heading')
    );
    expect(
      realm.requests
        .slice(sent)
        .some((request) => request.url.includes('/users/not-an-id'))
    ).toBe(false);
    // The account of the realm picked is found there.
    expect(
      await page(`/users/${MARY_USER_ID}?realm=${TENANT_REALM_ID}`)
    ).toContain('Mary Jackson');
  });

  it('says what the change before the page load did, from a closed set of words', async () => {
    const { page } = await signedIn();
    expect(await page(`/users/${ALAN_USER_ID}?done=disabled`)).toContain(
      en.t('admin.users.done.disabled')
    );
    expect(await page(`/users/${ALAN_USER_ID}?done=updated`)).toContain(
      en.t('admin.users.done.updated')
    );
    expect(await page(`/users/${ALAN_USER_ID}?done=anything`)).not.toContain(
      'data-outcome'
    );
  });
});

describe('inviting a user', () => {
  it('runs users.create at once, with no approval, and mails one set-up link to the address given alone', async () => {
    const { post, realm, page } = await signedIn();
    const request = {
      path: { realmId: TENANT_REALM_ID },
      body: {
        firstName: 'Dorothy',
        lastName: 'Vaughan',
        email: 'Dorothy@Acme.example',
      },
    };
    const done = await post({
      action: 'start',
      operation: 'users.create',
      request,
    });
    expect(done.body).toMatchObject({ kind: 'done', status: 201 });
    const created = done.body['data'] as Record<string, unknown>;
    expect(created).toMatchObject({
      firstName: 'Dorothy',
      lastName: 'Vaughan',
      credentials: [],
      invitation: {
        address: 'dorothy@acme.example',
        delivery: 'mail',
        usedAt: null,
      },
    });
    // No approval was filed, and the answer carries no link.
    expect(realm.approvals()).toEqual(
      expect.not.arrayContaining([
        expect.objectContaining({ status: 'pending' }),
      ])
    );
    expect(JSON.stringify(done.body)).not.toMatch(/pass=|token=|https?:\/\//);
    expect(realm.invitationMails()).toEqual([
      {
        realmId: TENANT_REALM_ID,
        userId: created['id'],
        to: 'dorothy@acme.example',
      },
    ]);
    // The list finds the new account by search.
    expect(await page(`/users?realm=${TENANT_REALM_ID}&q=vaughan`)).toContain(
      `data-user="${String(created['id'])}"`
    );
  });

  it('sends no mail for an account with no address', async () => {
    const { post, realm } = await signedIn();
    const done = await post({
      action: 'start',
      operation: 'users.create',
      request: { path: { realmId: EMPTY_REALM_ID }, body: {} },
    });
    expect(done.body).toMatchObject({
      kind: 'done',
      status: 201,
      data: { invitation: null },
    });
    expect(realm.invitationMails()).toEqual([]);
  });

  it('says the admin API’s refusal, such as a realm that cannot send mail', async () => {
    const { post, realm } = await signedIn();
    realm.failAdminApi('the transport cannot be opened', {
      route: 'POST users',
      status: 409,
      code: 'mail_unavailable',
    });
    const refused = await post({
      action: 'start',
      operation: 'users.create',
      request: {
        path: { realmId: OPERATOR_REALM_ID },
        body: { email: 'x@example.com' },
      },
    });
    expect(refused.body).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'mail_unavailable',
    });
  });
});

describe('editing, disabling and enabling an account', () => {
  it('edits the names with the account’s version, and refuses a version that moved', async () => {
    const { post, etagOf, realm } = await signedIn();
    const etag = await etagOf(OPERATOR_REALM_ID, ALAN_USER_ID);
    const request = {
      path: { realmId: OPERATOR_REALM_ID, userId: ALAN_USER_ID },
      headers: { 'if-match': etag },
      body: { firstName: 'Alan M.', lastName: null },
    };
    const done = await post({
      action: 'start',
      operation: 'users.update',
      request,
    });
    expect(done.body).toMatchObject({
      kind: 'done',
      status: 200,
      data: { firstName: 'Alan M.', lastName: null },
      etag: expect.stringMatching(/^"user-/),
    });
    expect(done.body['etag']).not.toBe(etag);
    // The same version again: the account moved since.
    expect(
      (await post({ action: 'start', operation: 'users.update', request })).body
    ).toMatchObject({ kind: 'refused', status: 412 });
    expect(
      realm
        .userAccounts(OPERATOR_REALM_ID)
        .find((account) => account['id'] === ALAN_USER_ID)
    ).toMatchObject({ firstName: 'Alan M.', lastName: null });
  });

  it('disables at once, a write that answers no version, then enables only once approved', async () => {
    const { post, runApproved, etagOf, realm, page } = await signedIn();
    const path = { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID };
    const disabled = await post({
      action: 'start',
      operation: 'users.disable',
      request: {
        path,
        headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, GRACE_USER_ID) },
      },
    });
    expect(disabled.body).toMatchObject({
      kind: 'done',
      status: 200,
      data: { enabled: false },
    });
    expect(disabled.body['etag']).toBeUndefined();
    expect(await page(`/users/${GRACE_USER_ID}`)).toMatch(
      /role="switch" (?![^>]*checked="")/
    );

    // Enabling gives the account its credentials back: a security operation, with an approval.
    const request = {
      path,
      headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, GRACE_USER_ID) },
    };
    const started = await post({
      action: 'start',
      operation: 'users.enable',
      request,
    });
    expect(started.body).toMatchObject({
      kind: 'approval',
      approval: { title: 'Enable an account' },
    });
    expect(
      realm
        .userAccounts(OPERATOR_REALM_ID)
        .find((account) => account['id'] === GRACE_USER_ID)
    ).toMatchObject({ enabled: false });
    expect(await runApproved('users.enable', request)).toMatchObject({
      kind: 'done',
      data: { enabled: true },
    });
  });

  it('refuses to disable an admin’s account', async () => {
    const { post, etagOf } = await signedIn();
    const refused = await post({
      action: 'start',
      operation: 'users.disable',
      request: {
        path: { realmId: OPERATOR_REALM_ID, userId: ADMIN_SUBJECT },
        headers: { 'if-match': await etagOf(OPERATOR_REALM_ID, ADMIN_SUBJECT) },
      },
    });
    expect(refused.body).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'admin_account',
    });
  });
});

describe('deleting an account', () => {
  it('runs users.delete only once approved, and the account is gone', async () => {
    const { post, runApproved, realm, page } = await signedIn();
    const request = {
      path: { realmId: OPERATOR_REALM_ID, userId: PASSKEY_USER_ID },
      headers: { 'if-match': '*' },
    };
    const started = await post({
      action: 'start',
      operation: 'users.delete',
      request,
    });
    expect(started.body).toMatchObject({
      kind: 'approval',
      approval: { title: 'Delete an account' },
    });
    expect(
      realm
        .userAccounts(OPERATOR_REALM_ID)
        .some((account) => account['id'] === PASSKEY_USER_ID)
    ).toBe(true);
    expect(await runApproved('users.delete', request)).toMatchObject({
      kind: 'done',
      status: 204,
    });
    expect(await page(`/users/${PASSKEY_USER_ID}`)).toContain(
      en.t('admin.users.not-found.heading')
    );
  });
});

describe('the step-up function’s writes', () => {
  it('are the users, client and realm screens’ writes, a new role and a sealed secret alone: any other write is still refused', async () => {
    expect([...WRITE_OPERATIONS].sort()).toEqual([
      // One of a client's refresh families revoked, its part of one session ended (#701).
      'clients.refreshFamilies.delete',
      'clients.sessions.delete',
      // An action required of every member of a group (#700).
      'groups.requiredActionJobs.create',
      // A realm disabled or enabled again, an endpoint host added or removed (#1505).
      'realms.disable',
      'realms.enable',
      'realms.hosts.add',
      'realms.hosts.remove',
      'roles.create',
      // A secret sealed for a realm policy, which sets nothing until the policy update runs (#695).
      'secrets.seal',
      // One of an account's consents revoked, one of its sessions ended (#699).
      'users.consents.delete',
      'users.create',
      'users.disable',
      'users.links.send',
      // An action required of an account, or cleared (#700).
      'users.requiredActions.add',
      'users.requiredActions.delete',
      'users.sessions.delete',
      'users.update',
    ]);
    const { post, realm } = await signedIn();
    const sent = realm.requests.length;
    for (const operation of [
      'realms.imports.plan',
      'users.list',
      'users.get',
    ]) {
      expect(
        (
          await post({
            action: 'start',
            operation,
            request: {
              path: { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID },
            },
          })
        ).body,
        operation
      ).toEqual({
        kind: 'refused',
        status: 400,
        code: 'not_a_security_operation',
      });
    }
    expect(realm.requests.length).toBe(sent);
  });

  it('answers a write the admin API asks an approval of as an answer it does not read', async () => {
    const { post, realm } = await signedIn();
    realm.failAdminApi('a write that asks an approval', {
      route: `POST users/${GRACE_USER_ID}/disable`,
      status: 403,
      code: 'approval_required',
    });
    const sent = realm.requests.length;
    const answer = await post({
      action: 'start',
      operation: 'users.disable',
      request: {
        path: { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID },
        headers: { 'if-match': '*' },
      },
    });
    expect(answer.body).toEqual({
      kind: 'refused',
      status: 502,
      code: 'bad_response',
    });
    // No approval was filed for it.
    expect(
      realm.requests
        .slice(sent)
        .some((request) => request.url.includes('/approvals'))
    ).toBe(false);
  });

  it('runs a write even with as many security operations waiting as an admin may keep', async () => {
    const setup = await createSignedInApp({ maxWaitingPerAdmin: 1 });
    await setup.browser.signIn();
    const csrf = csrfValue(
      TEST_SESSION_SECRET,
      setup.browser.cookies.get(SESSION_COOKIE) ?? ''
    );
    const post = async (body: Record<string, unknown>) =>
      (await (
        await setup.browser.fetch('/actions/step-up', {
          method: 'POST',
          headers: {
            origin: CONSOLE_ORIGIN,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ csrf, returnTo: '/users', ...body }),
        })
      ).json()) as Record<string, unknown>;
    const path = { realmId: OPERATOR_REALM_ID, userId: KATHERINE_USER_ID };
    expect(
      await post({
        action: 'start',
        operation: 'users.delete',
        request: { path, headers: { 'if-match': '*' } },
      })
    ).toMatchObject({ kind: 'approval' });
    expect(
      await post({
        action: 'start',
        operation: 'users.update',
        request: {
          path,
          headers: { 'if-match': '*' },
          body: { lastName: 'Goble' },
        },
      })
    ).toMatchObject({ kind: 'done', status: 200 });
  });
});
