import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { userTabOf } from './server/users';
import {
  EMPTY_REALM_ID,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  ANALYST_ROLE_ID,
  BILLING_ROLE_ID,
  EDITOR_ROLE_ID,
  EVERYONE_GROUP_ID,
  SUPPORT_GROUP_ID,
  SUPPORT_ROLE_ID,
} from './testing/fake-roles-groups';
import {
  ALAN_USER_ID,
  GRACE_USER_ID,
  MARY_USER_ID,
} from './testing/fake-users';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE ROLES AND GROUPS SCREENS (#683, ADR-020 §2 D, ADR-019 Decision 7),
 * signed in to the fake operator realm: the roles and groups pages, a role's
 * and a group's page, and the Roles and Groups tabs of an account's page,
 * and the admin operations they run through the console's step-up function.
 * A new role is a write the admin API answers at once; every other change is
 * a security operation that runs only once its approval is approved, and is
 * refused before an approval is filed when the admin API would refuse it.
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

/** `text` as a regular expression matches it. */
const literal = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** A role or a group as the fake realm names its version. */
const versionOf = (html: string, kind: 'role' | 'group', id: string) => {
  const version = new RegExp(`${kind}-${id}-(\\d+)`).exec(html)?.[1];
  expect(version, `the page holds the ${kind}’s version`).toBeDefined();
  return `"${kind}-${id}-${String(version)}"`;
};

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
      body: JSON.stringify({ csrf, returnTo: '/groups', ...body }),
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
  /** Start `operation`, expecting it refused at once, with no approval filed. */
  const refusedAtOnce = async (
    operation: string,
    request: Record<string, unknown>
  ) => {
    const asked = setup.realm.approvals().length;
    const answer = await post({ action: 'start', operation, request });
    expect(setup.realm.approvals(), operation).toHaveLength(asked);
    return answer;
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  return { ...setup, post, runApproved, refusedAtOnce, page };
}

describe('the roles page', () => {
  it('lists the realm’s roles, realm and client roles, each linked to its page', async () => {
    const { page } = await signedIn();
    const html = await page('/roles');
    expect(html).toContain('<title>Roles · Admin console</title>');
    expect(html).toContain('href="/roles" aria-current="page"');
    expect(html).toContain('href="/groups"');
    for (const id of [SUPPORT_ROLE_ID, BILLING_ROLE_ID, EDITOR_ROLE_ID]) {
      expect(html, id).toContain(`href="/roles/${id}"`);
    }
    expect(html).toContain(
      en.t('admin.realm-roles.kind.client', { client: 'docs-app' })
    );
    // Another realm's role is not this realm's.
    expect(html).not.toContain(ANALYST_ROLE_ID);
  });

  it('narrows to one client’s roles, and keeps the realm picked', async () => {
    const { page } = await signedIn();
    const html = await page('/roles?client_id=docs-app');
    expect(html).toContain(`href="/roles/${EDITOR_ROLE_ID}"`);
    expect(html).not.toContain(`href="/roles/${SUPPORT_ROLE_ID}"`);
    expect(html).toContain(en.t('admin.realm-roles.filter.clear'));
    const acme = await page(`/roles?realm=${TENANT_REALM_ID}`);
    expect(acme).toContain(
      `href="/roles/${ANALYST_ROLE_ID}?realm=${TENANT_REALM_ID}"`
    );
    expect(acme).toContain(
      `<input type="hidden" name="realm" value="${TENANT_REALM_ID}"/>`
    );
  });

  it('creates a role at once, a write, and refuses a name taken and a client the realm lacks', async () => {
    const { post, page, realm } = await signedIn();
    const create = (body: Record<string, unknown>) =>
      post({
        action: 'start',
        operation: 'roles.create',
        request: { path: { realmId: OPERATOR_REALM_ID }, body },
      });
    const asked = realm.approvals().length;
    const created = await create({
      name: 'auditor',
      description: 'Reads the audit log',
    });
    expect(created).toMatchObject({
      kind: 'done',
      status: 201,
      data: { name: 'auditor' },
    });
    expect(realm.approvals()).toHaveLength(asked);
    const id = (created['data'] as { id: string }).id;
    expect(await page('/roles')).toContain(`href="/roles/${id}"`);
    expect(await page(`/roles/${id}?done=created`)).toContain(
      en.t('admin.realm-roles.done.created')
    );
    expect(await create({ name: 'auditor' })).toMatchObject({
      kind: 'refused',
      status: 409,
    });
    expect(
      await create({ name: 'auditor', client_id: 'docs-app' })
    ).toMatchObject({
      kind: 'done',
      status: 201,
    });
    expect(
      await create({ name: 'reader', client_id: 'nowhere' })
    ).toMatchObject({
      kind: 'refused',
      status: 422,
    });
  });
});

describe('a role’s page', () => {
  it('shows the role with its version and its changes, and another realm’s role as none', async () => {
    const { page } = await signedIn();
    const html = await page(`/roles/${SUPPORT_ROLE_ID}`);
    expect(html).toContain('<title>Role · Admin console</title>');
    expect(html).toContain(`role-${SUPPORT_ROLE_ID}-1`);
    expect(html).toContain(`href="/users?role=${SUPPORT_ROLE_ID}"`);
    expect(html).toContain(en.t('admin.realm-roles.update.heading'));
    expect(html).toContain(en.t('admin.realm-roles.delete.open'));
    // A client role keeps its client, and the accounts list filters by realm roles alone.
    const client = await page(`/roles/${EDITOR_ROLE_ID}`);
    expect(client).toContain(
      escaped(
        en.t('admin.realm-roles.client-role-label', {
          role: 'editor',
          client: 'docs-app',
        })
      )
    );
    expect(client).not.toContain(`href="/users?role=${EDITOR_ROLE_ID}"`);
    expect(await page(`/roles/${ANALYST_ROLE_ID}`)).toContain(
      en.t('admin.realm-roles.not-found.heading')
    );
    expect(await page('/roles/not-a-role')).toContain(
      en.t('admin.realm-roles.not-found.heading')
    );
  });

  it('renames a role only once approved, with its version, and refuses a stale or taken one at once', async () => {
    const { page, runApproved, refusedAtOnce } = await signedIn();
    const etag = versionOf(
      await page(`/roles/${BILLING_ROLE_ID}`),
      'role',
      BILLING_ROLE_ID
    );
    const request = {
      path: { realmId: OPERATOR_REALM_ID, roleId: BILLING_ROLE_ID },
      headers: { 'if-match': etag },
      body: { name: 'invoicing' },
    };
    expect(
      await refusedAtOnce('roles.update', {
        ...request,
        body: { name: 'support' },
      })
    ).toMatchObject({ kind: 'refused', status: 409 });
    expect(
      await refusedAtOnce('roles.update', { ...request, headers: {} })
    ).toMatchObject({
      kind: 'refused',
      status: 428,
    });
    expect(await runApproved('roles.update', request)).toMatchObject({
      kind: 'done',
      status: 200,
      data: { name: 'invoicing' },
    });
    // The version it named moved.
    expect(await refusedAtOnce('roles.update', request)).toMatchObject({
      kind: 'refused',
      status: 412,
    });
    expect(await page(`/groups/${SUPPORT_GROUP_ID}`)).toContain('invoicing');
  });

  it('deletes a role once approved: no account holds it and no group carries it', async () => {
    const { page, post, runApproved } = await signedIn();
    const etag = versionOf(
      await page(`/roles/${SUPPORT_ROLE_ID}`),
      'role',
      SUPPORT_ROLE_ID
    );
    const request = {
      path: { realmId: OPERATOR_REALM_ID, roleId: SUPPORT_ROLE_ID },
      headers: { 'if-match': etag },
    };
    expect(
      await post({ action: 'start', operation: 'roles.delete', request })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: 'Delete a role' },
    });
    expect(await runApproved('roles.delete', request)).toMatchObject({
      kind: 'done',
      status: 204,
    });
    expect(await page('/roles?done=deleted')).toContain(
      en.t('admin.realm-roles.done.deleted')
    );
    expect(await page(`/roles/${SUPPORT_ROLE_ID}`)).toContain(
      en.t('admin.realm-roles.not-found.heading')
    );
    const tab = await page(`/users/${GRACE_USER_ID}?tab=roles`);
    expect(tab).not.toContain(`data-held="${SUPPORT_ROLE_ID}"`);
    expect(tab).toContain(`data-held="${BILLING_ROLE_ID}"`);
  });
});

describe('the groups page', () => {
  it('lists the realm’s groups with the roles each carries', async () => {
    const { page } = await signedIn();
    const html = await page('/groups');
    expect(html).toContain('<title>Groups · Admin console</title>');
    expect(html).toContain('href="/groups" aria-current="page"');
    expect(html).toContain(`href="/groups/${SUPPORT_GROUP_ID}"`);
    expect(html).toContain(`href="/groups/${EVERYONE_GROUP_ID}"`);
    expect(html).toContain('billing, support');
    expect(html).toContain(en.t('admin.groups.default.yes'));
    // Globex holds no group yet.
    expect(await page(`/groups?realm=${EMPTY_REALM_ID}`)).toContain(
      en.t('admin.groups.empty.heading')
    );
  });

  it('creates a group only once approved, and refuses a name taken once approved', async () => {
    const { post, runApproved, page } = await signedIn();
    const request = {
      path: { realmId: TENANT_REALM_ID },
      body: { name: 'Analysts', attributes: { team: 'data' }, default: true },
    };
    expect(
      await post({ action: 'start', operation: 'groups.create', request })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: 'Create a group' },
    });
    const created = await runApproved('groups.create', request);
    expect(created).toMatchObject({
      kind: 'done',
      status: 201,
      data: { name: 'Analysts' },
    });
    const id = (created['data'] as { id: string }).id;
    expect(await page(`/groups?realm=${TENANT_REALM_ID}`)).toContain(
      `href="/groups/${id}?realm=${TENANT_REALM_ID}"`
    );
    // Only its handler reads the name taken: the refusal comes once approved.
    expect(await runApproved('groups.create', request)).toMatchObject({
      kind: 'refused',
      status: 409,
    });
  });

  it('refuses a group the admin API would refuse before an approval is filed', async () => {
    const { refusedAtOnce } = await signedIn();
    expect(
      await refusedAtOnce('groups.create', {
        path: { realmId: OPERATOR_REALM_ID },
        body: { name: ' spaced  name ' },
      })
    ).toMatchObject({ kind: 'refused', status: 400 });
  });
});

describe('a group’s page', () => {
  it('shows its settings, the roles it carries, its members and what the pickers offer', async () => {
    const { page } = await signedIn();
    const html = await page(`/groups/${SUPPORT_GROUP_ID}`);
    expect(html).toContain('<title>Group · Admin console</title>');
    expect(html).toContain(`group-${SUPPORT_GROUP_ID}-3`);
    expect(html).toContain(`data-carried="${SUPPORT_ROLE_ID}"`);
    expect(html).toContain(`data-carried="${BILLING_ROLE_ID}"`);
    expect(html).toContain(
      `aria-label="${en.t('admin.groups.roles.remove-label', { role: 'support' })}"`
    );
    // The role picker offers what the group does not carry.
    expect(html).toMatch(
      new RegExp(
        `<option value="${EDITOR_ROLE_ID}"[^>]*>${literal(escaped(en.t('admin.realm-roles.client-role-label', { role: 'editor', client: 'docs-app' })))}`
      )
    );
    expect(html).not.toContain(`<option value="${SUPPORT_ROLE_ID}"`);
    expect(html).toContain(`data-member="${GRACE_USER_ID}"`);
    expect(html).toContain(`href="/users/${GRACE_USER_ID}?tab=groups"`);
    expect(html).toContain(
      `aria-label="${en.t('admin.groups.members.remove-label', { person: `Grace Hopper, grace@example.com, ${GRACE_USER_ID}` })}"`
    );
    // Beside the name, which another account may carry too.
    expect(html).toContain('<bdi>grace@example.com</bdi>');
    expect(html).toContain(`<bdi>${GRACE_USER_ID}</bdi>`);
    expect(html).toContain('team');
    expect(html).toContain(en.t('admin.groups.picker.heading'));
    expect(html).not.toContain('data-found=');
    expect(
      await page(`/groups/${SUPPORT_GROUP_ID}?realm=${TENANT_REALM_ID}`)
    ).toContain(en.t('admin.groups.not-found.heading'));
  });

  it('finds accounts to add with the member picker, and marks a member as one', async () => {
    const { page } = await signedIn();
    const html = await page(`/groups/${SUPPORT_GROUP_ID}?q=a`);
    expect(html).toContain(`data-found="${GRACE_USER_ID}"`);
    expect(html).toContain(`data-found="${ALAN_USER_ID}"`);
    expect(html).toMatch(
      new RegExp(
        `data-found="${GRACE_USER_ID}"(?:(?!</li>).)*${en.t('admin.groups.picker.member')}`,
        's'
      )
    );
    expect(html).toContain(
      `aria-label="${en.t('admin.groups.picker.add-label', { person: `Alan Turing, alan@example.com, ${ALAN_USER_ID}` })}"`
    );
    expect(html).toContain('<bdi>alan@example.com</bdi>');
    expect(html).toContain(`<bdi>${ALAN_USER_ID}</bdi>`);
    expect(await page(`/groups/${SUPPORT_GROUP_ID}?q=nobody-at-all`)).toContain(
      escaped(en.t('admin.groups.picker.none', { phrase: 'nobody-at-all' }))
    );
  });

  it('says a member search failed rather than that no account matches', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('the member search', {
      route: 'GET users',
      status: 500,
    });
    const html = await page(`/groups/${SUPPORT_GROUP_ID}?q=grace`);
    expect(html).toContain(en.t('admin.groups.picker.failed'));
    expect(html).not.toContain(
      escaped(en.t('admin.groups.picker.none', { phrase: 'grace' }))
    );
    expect(html).toContain(`data-member="${GRACE_USER_ID}"`);
  });

  it('carries a role and adds a member only once approved, and each member then holds it', async () => {
    const { page, post, runApproved } = await signedIn();
    const role = {
      path: {
        realmId: OPERATOR_REALM_ID,
        groupId: SUPPORT_GROUP_ID,
        roleId: EDITOR_ROLE_ID,
      },
      headers: { 'if-match': '*' },
    };
    expect(
      await post({
        action: 'start',
        operation: 'groups.roles.assign',
        request: role,
      })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: 'Make a group carry a role' },
    });
    expect(await runApproved('groups.roles.assign', role)).toMatchObject({
      kind: 'done',
      data: { carried: true, changed: true },
    });
    const member = {
      path: {
        realmId: OPERATOR_REALM_ID,
        groupId: SUPPORT_GROUP_ID,
        userId: ALAN_USER_ID,
      },
      headers: { 'if-match': '*' },
    };
    expect(await runApproved('groups.members.add', member)).toMatchObject({
      kind: 'done',
      data: { member: true, changed: true },
    });
    const group = await page(`/groups/${SUPPORT_GROUP_ID}?done=member-added`);
    expect(group).toContain(en.t('admin.groups.done.member-added'));
    expect(group).toContain(`data-member="${ALAN_USER_ID}"`);
    const tab = await page(`/users/${ALAN_USER_ID}?tab=roles`);
    expect(tab).toContain(`data-held="${EDITOR_ROLE_ID}"`);
    expect(tab).toContain(
      escaped(en.t('admin.users.roles.through', { group: 'Support team' }))
    );
    // Taken out once approved, it holds none of them.
    expect(await runApproved('groups.members.remove', member)).toMatchObject({
      kind: 'done',
      data: { member: false, changed: true },
    });
    expect(await page(`/users/${ALAN_USER_ID}?tab=roles`)).toContain(
      en.t('admin.users.roles.none')
    );
  });

  it('refuses at once an assignment with no If-Match, or of a role or account of another realm', async () => {
    const { refusedAtOnce } = await signedIn();
    const path = { realmId: OPERATOR_REALM_ID, groupId: SUPPORT_GROUP_ID };
    expect(
      await refusedAtOnce('groups.roles.assign', {
        path: { ...path, roleId: EDITOR_ROLE_ID },
      })
    ).toMatchObject({ kind: 'refused', status: 428 });
    expect(
      await refusedAtOnce('groups.roles.assign', {
        path: { ...path, roleId: ANALYST_ROLE_ID },
        headers: { 'if-match': '*' },
      })
    ).toMatchObject({ kind: 'refused', status: 404 });
    expect(
      await refusedAtOnce('groups.members.add', {
        path: { ...path, userId: MARY_USER_ID },
        headers: { 'if-match': '*' },
      })
    ).toMatchObject({ kind: 'refused', status: 404 });
  });

  it('changes its settings and deletes it once approved, with its version', async () => {
    const { page, runApproved, refusedAtOnce } = await signedIn();
    const etag = versionOf(
      await page(`/groups/${EVERYONE_GROUP_ID}`),
      'group',
      EVERYONE_GROUP_ID
    );
    const path = { realmId: OPERATOR_REALM_ID, groupId: EVERYONE_GROUP_ID };
    expect(
      await refusedAtOnce('groups.update', {
        path,
        headers: { 'if-match': etag },
        body: { name: 'Support team' },
      })
    ).toMatchObject({ kind: 'refused', status: 409 });
    expect(
      await runApproved('groups.update', {
        path,
        headers: { 'if-match': etag },
        body: { default: false, attributes: { site: 'all' } },
      })
    ).toMatchObject({
      kind: 'done',
      data: { default: false, attributes: { site: 'all' } },
    });
    expect(
      await refusedAtOnce('groups.delete', {
        path,
        headers: { 'if-match': etag },
      })
    ).toMatchObject({ kind: 'refused', status: 412 });
    const moved = versionOf(
      await page(`/groups/${EVERYONE_GROUP_ID}`),
      'group',
      EVERYONE_GROUP_ID
    );
    expect(
      await runApproved('groups.delete', {
        path,
        headers: { 'if-match': moved },
      })
    ).toMatchObject({
      kind: 'done',
      status: 204,
    });
    expect(await page(`/groups/${EVERYONE_GROUP_ID}`)).toContain(
      en.t('admin.groups.not-found.heading')
    );
  });
});

describe('the Roles and Groups tabs of an account’s page', () => {
  it('are the tabs ?tab=roles and ?tab=groups name', () => {
    expect(
      userTabOf(new URL('https://console.example/users/x?tab=roles'))
    ).toBe('roles');
    expect(
      userTabOf(new URL('https://console.example/users/x?tab=groups'))
    ).toBe('groups');
  });

  it('shows every role the account holds and how, with a removal for direct roles alone', async () => {
    const { page } = await signedIn();
    const html = await page(`/users/${GRACE_USER_ID}?tab=roles`);
    expect(html).toContain(
      `href="/users/${GRACE_USER_ID}?tab=roles" aria-current="page"`
    );
    expect(html).toContain(`data-held="${SUPPORT_ROLE_ID}" data-direct="true"`);
    expect(html).toContain(
      `data-held="${BILLING_ROLE_ID}" data-direct="false"`
    );
    expect(html).toContain(
      escaped(
        en.t('admin.users.roles.direct-and-through', { group: 'Support team' })
      )
    );
    expect(html).toContain(
      `aria-label="${en.t('admin.users.roles.remove-label', { role: 'support' })}"`
    );
    expect(html).not.toContain(
      `aria-label="${en.t('admin.users.roles.remove-label', { role: 'billing' })}"`
    );
    // The picker offers what it does not hold directly: billing, held through a group, too.
    expect(html).toContain(`<option value="${BILLING_ROLE_ID}"`);
    expect(html).not.toContain(`<option value="${SUPPORT_ROLE_ID}"`);
  });

  it('assigns and removes a direct role only once approved, and says it was done', async () => {
    const { page, post, runApproved } = await signedIn();
    const request = {
      path: {
        realmId: OPERATOR_REALM_ID,
        userId: ALAN_USER_ID,
        roleId: BILLING_ROLE_ID,
      },
      headers: { 'if-match': '*' },
    };
    expect(
      await post({ action: 'start', operation: 'users.roles.assign', request })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: 'Assign a role to an account' },
    });
    expect(await page(`/users/${ALAN_USER_ID}?tab=roles`)).not.toContain(
      'data-held='
    );
    expect(await runApproved('users.roles.assign', request)).toMatchObject({
      kind: 'done',
      data: { held: true, changed: true },
    });
    const html = await page(
      `/users/${ALAN_USER_ID}?tab=roles&done=role-assigned`
    );
    expect(html).toContain(en.t('admin.users.done.role-assigned'));
    expect(html).toContain(`data-held="${BILLING_ROLE_ID}" data-direct="true"`);
    // The role filter of the accounts list reads direct roles.
    expect(await page(`/users?role=${BILLING_ROLE_ID}`)).toContain(
      `href="/users/${ALAN_USER_ID}"`
    );
    expect(await runApproved('users.roles.remove', request)).toMatchObject({
      kind: 'done',
      data: { held: false, changed: true },
    });
  });

  it('shows the groups the account belongs to, and joins one only once approved', async () => {
    const { page, runApproved } = await signedIn();
    const html = await page(`/users/${GRACE_USER_ID}?tab=groups`);
    expect(html).toContain(`data-member-of="${SUPPORT_GROUP_ID}"`);
    expect(html).toContain(
      `aria-label="${en.t('admin.users.groups.leave-label', { group: 'Support team' })}"`
    );
    expect(html).toContain(`<option value="${EVERYONE_GROUP_ID}"`);
    expect(html).not.toContain(`<option value="${SUPPORT_GROUP_ID}"`);
    expect(
      await runApproved('groups.members.add', {
        path: {
          realmId: OPERATOR_REALM_ID,
          groupId: EVERYONE_GROUP_ID,
          userId: GRACE_USER_ID,
        },
        headers: { 'if-match': '*' },
      })
    ).toMatchObject({ kind: 'done', data: { member: true } });
    const joined = await page(
      `/users/${GRACE_USER_ID}?tab=groups&done=group-joined`
    );
    expect(joined).toContain(en.t('admin.users.done.group-joined'));
    expect(joined).toContain(`data-member-of="${EVERYONE_GROUP_ID}"`);
    expect(joined).toContain(en.t('admin.users.groups.all-joined'));
  });

  it('puts a new account in the realm’s default groups', async () => {
    const { post, page } = await signedIn();
    const created = await post({
      action: 'start',
      operation: 'users.create',
      request: {
        path: { realmId: OPERATOR_REALM_ID },
        body: {
          email: 'joan@example.com',
          firstName: 'Joan',
          lastName: 'Clarke',
        },
      },
    });
    expect(created).toMatchObject({ kind: 'done', status: 201 });
    const id = (created['data'] as { id: string }).id;
    expect(await page(`/users/${id}?tab=groups`)).toContain(
      `data-member-of="${EVERYONE_GROUP_ID}"`
    );
  });

  it('says on the tab alone what the admin API failed to answer', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('what the account holds', {
      route: `GET users/${GRACE_USER_ID}/roles`,
      status: 500,
    });
    const html = await page(`/users/${GRACE_USER_ID}?tab=roles`);
    expect(html).toContain('Grace Hopper');
    expect(html).not.toContain('data-held=');
    expect(html).toContain(escaped(en.t('admin.administration.failed')));
  });
});
