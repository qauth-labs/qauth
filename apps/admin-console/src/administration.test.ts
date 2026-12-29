import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  ADMIN_SUBJECT,
  OPERATOR_REALM_ID,
  type RecordedRequest,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import {
  createSignedInApp,
  TEST_ADMIN_API_URL,
  TEST_ISSUER,
  TEST_SESSION_SECRET,
} from './testing/signed-in';

/**
 * THE ADMINISTRATION SCREENS (#679), signed in to the fake operator realm:
 * the admins, the admin roles and the service accounts pages as the server
 * renders them, and their changes through the step-up function, each a
 * security operation that runs only once its approval is approved.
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

/** The admin API requests the realm saw. */
/** The permissions a server-rendered picker has checked, in its order. */
const pickedPermissions = (html: string) => {
  const checked = new Set(
    [
      ...html.matchAll(/<input id="([^"]+)" type="checkbox"[^>]* checked=""/g),
    ].map((match) => match[1])
  );
  return [
    ...html.matchAll(/<label for="([^"]+)"[^>]*><code[^>]*>([^<]+)<\/code>/g),
  ]
    .filter((match) => checked.has(match[1]))
    .map((match) => match[2]);
};

const adminRequests = (requests: readonly RecordedRequest[]) =>
  requests.filter((request) =>
    request.url.startsWith(`${TEST_ADMIN_API_URL}/admin/`)
  );

async function signedIn(options: Parameters<typeof createSignedInApp>[0] = {}) {
  const setup = await createSignedInApp(options);
  await setup.browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get(SESSION_COOKIE) ?? ''
  );
  const post = async (
    body: Record<string, unknown>,
    headers: Record<string, string> = {}
  ) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: {
        origin: CONSOLE_ORIGIN,
        'content-type': 'application/json',
        ...headers,
      },
      body: JSON.stringify({ csrf, returnTo: '/admins', ...body }),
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
  return { ...setup, csrf, post, runApproved, page };
}

describe('the admins page', () => {
  it('lists the realm’s admins with their roles, credentials and from when each approves', async () => {
    const { page } = await signedIn();
    const html = await page('/admins');
    expect(html).toContain('<title>Admins · Admin console</title>');
    expect(html).toMatch(/<a href="\/admins" aria-current="page">Admins<\/a>/);
    // The signed-in admin, marked; approves now, as the week since its grant is over.
    expect(html).toContain(`${ADMIN_SUBJECT} ${en.t('admin.admins.you')}`);
    expect(html).toContain('data-approves="now"');
    expect(html).toContain(en.t('admin.admins.approves.now'));
    // A security admin granted later approves only once 7 days have passed, said in UTC.
    expect(html).toContain('data-approves="later"');
    expect(html).toContain('Can approve from January 1, 2030 at 9:00 AM (UTC)');
    // A role that gives no approval right approves nothing.
    expect(html).toContain('data-approves="never"');
    // Roles, by name and where they apply; a custom role by its name.
    expect(html).toContain(
      escaped(
        en.t('admin.admins.grant-text', {
          role: 'security-admin',
          target: 'Every realm',
        })
      )
    );
    expect(html).toContain(
      escaped(
        en.t('admin.admins.grant-text', { role: 'auditor', target: 'Operator' })
      )
    );
    // A service account's account is listed as one.
    expect(html).toContain(en.t('admin.admins.kind.service-account'));
    expect(html).toContain(
      en.t('admin.admins.credentials.count', { count: 0 })
    );
  });

  it('lists another realm’s admins when that realm is picked, and only them', async () => {
    const { page } = await signedIn();
    const html = await page(`/admins?realm=${TENANT_REALM_ID}`);
    expect(html).toContain('9f0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c');
    expect(html).not.toContain(`data-admin="${ADMIN_SUBJECT}"`);
    expect(html).toContain(
      escaped(
        en.t('admin.admins.grant-text', { role: 'viewer', target: 'Acme' })
      )
    );
    expect(html).toContain(`href="/admins?realm=${TENANT_REALM_ID}"`);
  });

  it('says so when the admin’s role does not let them read the admins, or the admin API fails', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('the role lacks admins.read', {
      route: 'GET admins',
      status: 403,
      code: 'forbidden',
    });
    expect(await page('/admins')).toContain(
      escaped(en.t('admin.admins.refused'))
    );
    realm.failAdminApi('the database is down', {
      route: 'GET admins',
      status: 500,
    });
    const failed = await page('/admins');
    expect(failed).toContain(en.t('admin.administration.failed'));
    expect(failed).not.toContain('the database is down');
  });
});

describe('adding a realm-local admin', () => {
  it('runs admins.create once approved, and answers the one-time enrolment link and approvesFrom', async () => {
    const { runApproved, page, realm, post } = await signedIn();
    const request = {
      path: { realmId: TENANT_REALM_ID },
      headers: { 'if-match': '*' },
      body: { role: { builtIn: 'security-admin' }, expiresInMinutes: 30 },
    };
    // Before its approval, nothing is created.
    const started = await post({
      action: 'start',
      operation: 'admins.create',
      request,
    });
    expect(started.body['approval']).toMatchObject({
      approvalUrl: expect.stringMatching(
        new RegExp(`^${TEST_ISSUER}/approvals/${TENANT_REALM_ID}/`)
      ),
      title: 'Add an admin',
    });
    expect(realm.adminAccounts(TENANT_REALM_ID)).toHaveLength(1);

    const done = await runApproved('admins.create', request);
    expect(done).toMatchObject({ kind: 'done', status: 201 });
    const created = (
      done as {
        data: {
          admin: Record<string, unknown>;
          enrolment: Record<string, string>;
        };
      }
    ).data;
    expect(created.admin).toMatchObject({
      realmId: TENANT_REALM_ID,
      kind: 'person',
      credentials: [],
    });
    expect(created.enrolment['url']).toMatch(
      new RegExp(`^${TEST_ISSUER}/enrol#token=`)
    );
    // A new security admin approves 7 days after it was added.
    const approvesFrom = Date.parse(String(created.admin['approvesFrom']));
    expect(approvesFrom - Date.now()).toBeGreaterThan(6.9 * 24 * 3600_000);

    // The list now holds it; the link is nowhere on the page.
    const html = await page(`/admins?realm=${TENANT_REALM_ID}`);
    expect(html).toContain(String(created.admin['id']));
    expect(html).not.toContain(created.enrolment['url']);
  });

  it('removes a role, and deletes the account once it holds none', async () => {
    const { runApproved, realm } = await signedIn();
    const accountId = '9f0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c';
    const grantId = 'a1000000-0000-4000-8000-000000000004';
    // The account still holds a role: the admin API refuses to delete it.
    expect(
      await runApproved('admins.delete', {
        path: { realmId: TENANT_REALM_ID, accountId },
        headers: { 'if-match': '*' },
      })
    ).toMatchObject({ kind: 'refused', status: 409 });
    expect(
      await runApproved('adminGrants.delete', {
        path: { realmId: TENANT_REALM_ID, accountId, grantId },
        headers: { 'if-match': '*' },
      })
    ).toMatchObject({ kind: 'done', status: 204 });
    expect(
      await runApproved('admins.delete', {
        path: { realmId: TENANT_REALM_ID, accountId },
        headers: { 'if-match': '*' },
      })
    ).toMatchObject({ kind: 'done', status: 204 });
    expect(realm.adminAccounts(TENANT_REALM_ID)).toEqual([]);
  });

  it('binds the approval to the account and the grant its path names', async () => {
    const { post, realm } = await signedIn();
    const started = await post({
      action: 'start',
      operation: 'adminGrants.delete',
      request: {
        path: {
          realmId: TENANT_REALM_ID,
          accountId: '9f0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c',
          grantId: 'a1000000-0000-4000-8000-000000000004',
        },
        headers: { 'if-match': '*' },
      },
    });
    const filed = adminRequests(realm.requests).find((request) =>
      request.url.endsWith('/approvals')
    );
    expect(JSON.parse(filed?.body ?? '{}')).toMatchObject({
      operation: 'adminGrants.delete',
      params: {
        accountId: '9f0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c',
        grantId: 'a1000000-0000-4000-8000-000000000004',
      },
    });
    expect(started.body['kind']).toBe('approval');
  });
});

describe('the admin roles page', () => {
  it('shows the built-in roles, read-only, and the realm’s custom roles', async () => {
    const { page } = await signedIn();
    const html = await page('/admin-roles');
    expect(html).toContain('<title>Admin roles · Admin console</title>');
    for (const name of [
      'viewer',
      'editor',
      'security-admin',
      'account-closer',
    ]) {
      expect(html).toContain(`data-built-in-role="${name}"`);
    }
    expect(html).toContain('data-custom-role="auditor"');
    expect(html).toContain('data-custom-role="user-support"');
    expect(html).toContain(escaped(en.t('admin.roles.state.disabled')));
    // A role's permissions open without JavaScript.
    expect(html).toContain('<details');
    expect(html).toContain('approvals.read');
  });

  it('opens the editor of the role ?edit names, from the role as the admin API holds it now', async () => {
    const { runApproved, page } = await signedIn();
    const auditor = 'b2000000-0000-4000-8000-000000000001';
    const heading = escaped(
      en.t('admin.roles.edit.heading', { role: 'auditor' })
    );
    expect(await page('/admin-roles')).not.toContain(heading);
    // Another admin takes a permission away after this page was first read.
    await runApproved('adminRoles.update', {
      path: { realmId: OPERATOR_REALM_ID, roleId: auditor },
      headers: { 'if-match': '*' },
      body: { permissions: ['realms.read', 'admins.read', 'approvals.read'] },
    });
    const html = await page(`/admin-roles?edit=${auditor.toUpperCase()}`);
    expect(html).toContain(heading);
    expect(pickedPermissions(html)).toEqual([
      'realms.read',
      'admins.read',
      'approvals.read',
    ]);
    expect(await page('/admin-roles?edit=auditor')).not.toContain(heading);
  });

  it('creates a custom role, changes its permissions, disables it and deletes it, each once approved', async () => {
    const { runApproved, page } = await signedIn();
    const created = await runApproved('adminRoles.create', {
      path: { realmId: TENANT_REALM_ID },
      body: {
        name: 'release-manager',
        permissions: ['realms.read', 'clients.write'],
      },
    });
    expect(created).toMatchObject({
      kind: 'done',
      status: 201,
      data: { name: 'release-manager' },
    });
    const roleId = (created as { data: { id: string } }).data.id;
    expect(
      await runApproved('adminRoles.update', {
        path: { realmId: TENANT_REALM_ID, roleId },
        headers: { 'if-match': '*' },
        body: { permissions: ['realms.read'] },
      })
    ).toMatchObject({ kind: 'done', data: { permissions: ['realms.read'] } });
    expect(
      await runApproved('adminRoles.update', {
        path: { realmId: TENANT_REALM_ID, roleId },
        headers: { 'if-match': '*' },
        body: { disabled: true },
      })
    ).toMatchObject({ kind: 'done', data: { disabled: true } });
    expect(await page(`/admin-roles?realm=${TENANT_REALM_ID}`)).toContain(
      'data-custom-role="release-manager"'
    );
    expect(
      await runApproved('adminRoles.delete', {
        path: { realmId: TENANT_REALM_ID, roleId },
        headers: { 'if-match': '*' },
      })
    ).toMatchObject({ kind: 'done', status: 204 });
    expect(await page(`/admin-roles?realm=${TENANT_REALM_ID}`)).not.toContain(
      'release-manager'
    );
  });
});

describe('the service accounts page', () => {
  it('lists the operator realm’s service accounts, each with the grants of its own account, and the workload issuers', async () => {
    const { page } = await signedIn();
    const html = await page('/service-accounts');
    expect(html).toContain('<title>Service accounts · Admin console</title>');
    expect(html).toContain('data-service-account="ci-deployer"');
    // Its grant is on its account, which the admins list names by its userId.
    expect(html).toContain(
      escaped(
        en.t('admin.admins.grant-text', { role: 'editor', target: 'Acme' })
      )
    );
    expect(html).toContain(
      'data-workload-issuer="https://token.actions.githubusercontent.com"'
    );
    expect(html).toContain('repo:acme/infra:ref:refs/heads/main');
    // No key of it reaches the page.
    expect(html).not.toMatch(/"(?:kty|jwks)"/);
  });

  it('says service accounts are the operator realm’s on another realm, and asks the admin API nothing for them', async () => {
    const { page, realm } = await signedIn();
    const html = await page(`/service-accounts?realm=${TENANT_REALM_ID}`);
    expect(html).toContain(
      escaped(en.t('admin.service-accounts.operator-only'))
    );
    expect(
      realm.requests.some((request) =>
        request.url.includes('/service-accounts')
      )
    ).toBe(false);
  });

  it('is not in a realm-local admin’s navigation', async () => {
    const { page } = await signedIn({ operator: false });
    const html = await page('/');
    expect(html).toContain('href="/admins"');
    expect(html).toContain('href="/admin-roles"');
    expect(html).not.toContain('href="/service-accounts"');
  });

  it('creates a service account with public keys once approved; the admin API refuses a private one', async () => {
    const { runApproved } = await signedIn();
    const publicKey = {
      kty: 'OKP',
      crv: 'Ed25519',
      x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
      kid: 'ci-1',
    };
    expect(
      await runApproved('serviceAccounts.create', {
        path: { realmId: OPERATOR_REALM_ID },
        body: {
          name: 'nightly-export',
          client_id: 'nightly-export',
          jwks: { keys: [publicKey] },
        },
      })
    ).toMatchObject({
      kind: 'done',
      status: 201,
      data: { name: 'nightly-export', enabled: true },
    });
    expect(
      await runApproved('serviceAccounts.create', {
        path: { realmId: OPERATOR_REALM_ID },
        body: {
          name: 'leaky',
          client_id: 'leaky',
          jwks: {
            keys: [
              {
                ...publicKey,
                d: 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A',
              },
            ],
          },
        },
      })
    ).toMatchObject({ kind: 'refused', status: 400 });
  });
});

describe('the preview of a workload issuer change', () => {
  const issuers = [
    {
      issuer: 'https://token.actions.githubusercontent.com',
      audience: 'qauth-admin',
      subject: 'repo:acme/infra:ref:refs/heads/main',
      serviceAccount: 'ci-deployer',
    },
    {
      issuer: 'https://gitlab.example',
      audience: 'qauth',
      subject: 'project_path:acme/infra:*',
      serviceAccount: 'ci-deployer',
    },
  ];
  const update = (workloadIssuers: unknown[]) => ({
    path: { realmId: OPERATOR_REALM_ID },
    body: { admin: { workloadIssuers } },
  });

  it('answers the admin API’s preview, whose ETag the save then names', async () => {
    const { post, runApproved, page } = await signedIn();
    const previewed = await post({
      action: 'preview',
      operation: 'realms.policies.update',
      request: update(issuers),
    });
    expect(previewed.status).toBe(200);
    expect(previewed.body).toMatchObject({
      kind: 'preview',
      preview: {
        class: 'security',
        approvalRequired: true,
        changes: [
          {
            path: 'admin.workloadIssuers',
            direction: 'loosening',
            class: 'security',
          },
        ],
      },
    });
    const etag = (previewed.body['preview'] as { etag: string }).etag;
    const saved = await runApproved('realms.policies.update', {
      ...update(issuers),
      headers: { 'if-match': etag },
    });
    expect(saved).toMatchObject({ kind: 'done', status: 200 });
    expect(await page('/service-accounts')).toContain(
      'data-workload-issuer="https://gitlab.example"'
    );
    // The realm moved on: a save against the old preview is refused, not applied.
    expect(
      await runApproved('realms.policies.update', {
        ...update([]),
        headers: { 'if-match': etag },
      })
    ).toMatchObject({ kind: 'refused', status: 412 });
  });

  it('previews nothing but the operations it names, and calls nothing else of the admin API', async () => {
    const { post, realm } = await signedIn();
    const sent = adminRequests(realm.requests).length;
    for (const operation of [
      'clients.create',
      'realms.get',
      'admins.create',
      'realms.policies.preview',
    ]) {
      expect(
        (
          await post({
            action: 'preview',
            operation,
            request: { path: { realmId: OPERATOR_REALM_ID }, body: {} },
          })
        ).body,
        operation
      ).toEqual({ kind: 'refused', status: 400, code: 'bad_request' });
    }
    expect(adminRequests(realm.requests).length).toBe(sent);
  });

  it('refuses a preview from another site or without the check value', async () => {
    const { browser, post, realm } = await signedIn();
    const sent = adminRequests(realm.requests).length;
    const body = {
      action: 'preview',
      operation: 'realms.policies.update',
      request: update([]),
    };
    expect(
      (await post(body, { origin: 'https://attacker.example' })).status
    ).toBe(403);
    const unchecked = await browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ ...body, csrf: 'not-the-value' }),
    });
    expect(unchecked.status).toBe(403);
    expect(adminRequests(realm.requests).length).toBe(sent);
  });
});

describe('the administration pages', () => {
  it('run only scripts the answer’s nonce allows', async () => {
    const { page } = await signedIn();
    for (const path of ['/admins', '/admin-roles', '/service-accounts']) {
      const parsed = readPage(await page(path));
      for (const script of parsed.scripts)
        expect(script.nonce, path).toBe(NONCE);
      expect(parsed.scriptAttributes).toEqual([]);
      expect(parsed.inlineStyles).toEqual([]);
    }
  });
});
