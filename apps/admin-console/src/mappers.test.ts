import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { MAPPER_PREVIEW_ACTION_PATH } from './server/mapper-preview-path';
import {
  DEPARTMENT_MAPPER_ID,
  ROLES_MAPPER_ID,
  TIER_MAPPER_ID,
} from './testing/fake-mappers';
import {
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import { INVOICES_SCOPE_ID } from './testing/fake-scopes';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE TOKEN MAPPER SCREENS (#704), signed in to the fake operator realm: the
 * Mappers tab of a client's page and of a scope's page, the admin operations
 * they run through the console's step-up function, and the preview's action.
 * Every change of a mapper is a security operation that runs only once its
 * approval is approved; what the admin API's classification refuses (a
 * reserved claim, a version the page did not read) is refused at once, with
 * no approval filed.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';
const DOCS_APP_ID = 'c1000000-0000-4000-8000-000000000001';
const ACME_MOBILE_ID = 'c1000000-0000-4000-8000-000000000012';
const GRACE_USER_ID = 'e1000000-0000-4000-8000-000000000001';
const MARY_USER_ID = 'e1000000-0000-4000-8000-000000000011';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

const groupMapper = {
  type: 'group',
  claim: ['groups'],
  tokens: ['access_token', 'id_token'],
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
      body: JSON.stringify({ csrf, returnTo: '/clients', ...body }),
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
  /** The preview's action, from the console's own page unless `headers` say otherwise. */
  const preview = async (
    body: Record<string, unknown>,
    headers: Record<string, string> = {}
  ) =>
    setup.browser.fetch(MAPPER_PREVIEW_ACTION_PATH, {
      method: 'POST',
      headers: {
        origin: CONSOLE_ORIGIN,
        'content-type': 'application/json',
        ...headers,
      },
      body: JSON.stringify({ csrf, ...body }),
    });
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  return { ...setup, csrf, post, runApproved, refusedAtOnce, preview, page };
}

describe('the Mappers tab of a client’s page', () => {
  it('lists the client’s mappers in the order they apply, with what each writes', async () => {
    const { page } = await signedIn();
    const html = await page(`/clients/${DOCS_APP_ID}?tab=mappers`);
    expect(html).toContain(en.t('admin.mappers.heading'));
    expect(html).toContain(`data-mapper="${DEPARTMENT_MAPPER_ID}"`);
    expect(html).toContain(`data-mapper="${ROLES_MAPPER_ID}"`);
    expect(html.indexOf(DEPARTMENT_MAPPER_ID)).toBeLessThan(
      html.indexOf(ROLES_MAPPER_ID)
    );
    expect(html).toContain(
      escaped(en.t('admin.mappers.entry', { count: 1, mapper: 'Department' }))
    );
    expect(html).toContain('app.roles');
    expect(html).toContain(en.t('admin.mappers.roles.realm'));
    expect(html).toContain(en.t('admin.mappers.create.open'));
    expect(html).toContain(en.t('admin.mappers.preview.heading'));
    // The scope's mapper is not the client's.
    expect(html).not.toContain(TIER_MAPPER_ID);
    // The tab is in the client's tabs, and the Settings tab shows no mapper.
    expect(html).toContain(`href="/clients/${DOCS_APP_ID}?tab=mappers"`);
    expect(await page(`/clients/${DOCS_APP_ID}`)).not.toContain(
      DEPARTMENT_MAPPER_ID
    );
  });

  it('says a client with no mapper has none', async () => {
    const { page } = await signedIn();
    const html = await page(
      `/clients/${ACME_MOBILE_ID}?realm=${TENANT_REALM_ID}&tab=mappers`
    );
    expect(html).toContain(escaped(en.t('admin.mappers.none')));
  });

  it('says what the change before the page load did', async () => {
    const { page } = await signedIn();
    expect(
      await page(`/clients/${DOCS_APP_ID}?tab=mappers&done=mapper-created`)
    ).toContain(en.t('admin.mappers.done.created'));
    expect(
      await page(`/clients/${DOCS_APP_ID}?tab=mappers&done=mapper-deleted`)
    ).toContain(en.t('admin.mappers.done.deleted'));
  });
});

describe('the Mappers tab of a scope’s page', () => {
  it('shows the scope’s tabs, and its mappers on the Mappers tab', async () => {
    const { page } = await signedIn();
    const settings = await page(`/scopes/${INVOICES_SCOPE_ID}`);
    expect(settings).toContain(en.t('admin.scopes.tab.settings'));
    expect(settings).toContain(
      `href="/scopes/${INVOICES_SCOPE_ID}?tab=mappers"`
    );
    expect(settings).not.toContain(TIER_MAPPER_ID);
    const html = await page(`/scopes/${INVOICES_SCOPE_ID}?tab=mappers`);
    expect(html).toContain(`data-mapper="${TIER_MAPPER_ID}"`);
    expect(html).toContain('billing_tier');
    expect(html).toContain(
      escaped(en.t('admin.mappers.body.scope', { scope: 'invoices:read' }))
    );
    // The form of the consent texts is the Settings tab's.
    expect(html).not.toContain(en.t('admin.scopes.update.heading'));
  });
});

describe('a mapper’s change', () => {
  const createRequest = (body: Record<string, unknown>) => ({
    path: { realmId: OPERATOR_REALM_ID },
    body,
  });

  it('adds a mapper only once approved, and refuses a name taken once approved', async () => {
    const { post, runApproved, page } = await signedIn();
    const added = {
      client_id: 'docs-app',
      name: 'Groups',
      definition: groupMapper,
    };
    expect(
      await post({
        action: 'start',
        operation: 'mappers.create',
        request: createRequest(added),
      })
    ).toMatchObject({
      kind: 'approval',
      approval: {
        title:
          'Add a token mapper: a claim or an audience every matching token gets',
      },
    });
    const created = await runApproved('mappers.create', createRequest(added));
    expect(created).toMatchObject({
      kind: 'done',
      status: 201,
      data: { name: 'Groups' },
    });
    const id = (created['data'] as { id: string }).id;
    expect(await page(`/clients/${DOCS_APP_ID}?tab=mappers`)).toContain(
      `data-mapper="${id}"`
    );
    expect(
      await runApproved('mappers.create', createRequest(added))
    ).toMatchObject({
      kind: 'refused',
      status: 409,
    });
  });

  it('adds a scope’s mapper, and an audience only of a resource the realm approved', async () => {
    const { runApproved } = await signedIn();
    expect(
      await runApproved(
        'mappers.create',
        createRequest({
          scope: 'calendar:read',
          name: 'Calendar audience',
          definition: {
            type: 'audience',
            resource: 'https://calendar.example.com/api',
          },
        })
      )
    ).toMatchObject({
      kind: 'done',
      status: 201,
      data: { scope: 'calendar:read' },
    });
    expect(
      await runApproved(
        'mappers.create',
        createRequest({
          scope: 'calendar:read',
          name: 'Unknown audience',
          definition: {
            type: 'audience',
            resource: 'https://unknown.example.com/api',
          },
        })
      )
    ).toMatchObject({ kind: 'refused', status: 422 });
  });

  it('refuses a reserved claim at once, in any spelling, with no approval filed', async () => {
    const { refusedAtOnce } = await signedIn();
    for (const claim of [
      'email',
      'Email',
      'auth-time',
      'qauth_upstream',
      'urn:qauth:x',
    ]) {
      expect(
        await refusedAtOnce(
          'mappers.create',
          createRequest({
            client_id: 'docs-app',
            name: `Writes ${claim}`,
            definition: { ...groupMapper, claim: [claim] },
          })
        ),
        claim
      ).toMatchObject({ kind: 'refused', status: 400 });
    }
  });

  it('changes a mapper only once approved, naming the version its page read', async () => {
    const { runApproved, refusedAtOnce, page } = await signedIn();
    const request = (
      headers: Record<string, string>,
      body: Record<string, unknown>
    ) => ({
      path: { realmId: OPERATOR_REALM_ID, mapperId: DEPARTMENT_MAPPER_ID },
      headers,
      body,
    });
    const changed = {
      definition: {
        type: 'attribute',
        claim: ['org', 'department'],
        tokens: ['access_token'],
        attribute: 'department',
        transform: 'lowercase',
      },
    };
    expect(
      await refusedAtOnce('mappers.update', request({}, changed))
    ).toMatchObject({
      kind: 'refused',
      status: 428,
    });
    expect(
      await refusedAtOnce(
        'mappers.update',
        request({ 'if-match': '"7"' }, changed)
      )
    ).toMatchObject({ kind: 'refused', status: 412 });
    expect(
      await refusedAtOnce(
        'mappers.update',
        request(
          { 'if-match': '"1"' },
          { definition: { ...changed.definition, claim: ['sub'] } }
        )
      )
    ).toMatchObject({ kind: 'refused', status: 400 });
    expect(
      await runApproved(
        'mappers.update',
        request({ 'if-match': '"1"' }, changed)
      )
    ).toMatchObject({ kind: 'done', status: 200, data: { version: 2 } });
    expect(await page(`/clients/${DOCS_APP_ID}?tab=mappers`)).toContain(
      'org.department'
    );
    // The name of a sibling is taken: refused once approved.
    expect(
      await runApproved(
        'mappers.update',
        request({ 'if-match': '"2"' }, { name: 'Realm roles' })
      )
    ).toMatchObject({ kind: 'refused', status: 409 });
  });

  it('deletes a mapper only once approved, and refuses an old version at once', async () => {
    const { runApproved, refusedAtOnce, page } = await signedIn();
    const request = (headers: Record<string, string>) => ({
      path: { realmId: OPERATOR_REALM_ID, mapperId: ROLES_MAPPER_ID },
      headers,
    });
    expect(await refusedAtOnce('mappers.delete', request({}))).toMatchObject({
      status: 428,
    });
    expect(
      await refusedAtOnce('mappers.delete', request({ 'if-match': '"9"' }))
    ).toMatchObject({
      status: 412,
    });
    expect(
      await runApproved('mappers.delete', request({ 'if-match': '"1"' }))
    ).toMatchObject({
      kind: 'done',
      status: 204,
    });
    expect(await page(`/clients/${DOCS_APP_ID}?tab=mappers`)).not.toContain(
      ROLES_MAPPER_ID
    );
    expect(
      await refusedAtOnce('mappers.delete', request({ 'if-match': '"1"' }))
    ).toMatchObject({
      status: 404,
    });
  });
});

describe('the mapper preview', () => {
  it('finds the realm’s accounts, and runs a mapper for one: claims, never a token', async () => {
    const { preview } = await signedIn();
    const found = await preview({ realmId: TENANT_REALM_ID, q: 'Mary' });
    expect(found.status).toBe(200);
    const accounts = (await found.json()) as {
      kind: string;
      accounts: { id: string; name: string | null }[];
    };
    expect(accounts.kind).toBe('accounts');
    expect(accounts.accounts.map((account) => account.id)).toContain(
      MARY_USER_ID
    );

    const ran = await preview({
      realmId: TENANT_REALM_ID,
      userId: MARY_USER_ID,
      definition: groupMapper,
    });
    const answer = (await ran.json()) as {
      kind: string;
      claims: Record<string, unknown>;
    };
    expect(answer.kind).toBe('claims');
    expect(answer.claims).toMatchObject({
      accessToken: { groups: expect.arrayContaining(['Auditors']) },
      idToken: { groups: expect.arrayContaining(['Auditors']) },
      userinfo: {},
      audiences: [],
    });
    expect(JSON.stringify(answer)).not.toMatch(/eyJ/);
  });

  it('reads the account’s roles, through its groups too, and its attributes', async () => {
    const { preview } = await signedIn();
    const roles = await preview({
      realmId: OPERATOR_REALM_ID,
      userId: GRACE_USER_ID,
      definition: { type: 'role', claim: ['roles'], tokens: ['userinfo'] },
    });
    expect(await roles.json()).toMatchObject({
      kind: 'claims',
      claims: {
        userinfo: { roles: expect.arrayContaining(['billing', 'support']) },
      },
    });
    const attribute = await preview({
      realmId: OPERATOR_REALM_ID,
      userId: GRACE_USER_ID,
      definition: {
        type: 'attribute',
        claim: ['team', 'department'],
        tokens: ['access_token'],
        attribute: 'department',
        transform: 'uppercase',
      },
    });
    expect(await attribute.json()).toMatchObject({
      kind: 'claims',
      claims: { accessToken: { team: { department: 'ENGINEERING' } } },
    });
  });

  it('says what the admin API refused of the mapper or the account', async () => {
    const { preview } = await signedIn();
    const reserved = await preview({
      realmId: OPERATOR_REALM_ID,
      userId: GRACE_USER_ID,
      definition: { ...groupMapper, claim: ['sub'] },
    });
    expect(await reserved.json()).toMatchObject({
      kind: 'refused',
      status: 400,
    });
    const gone = await preview({
      realmId: OPERATOR_REALM_ID,
      userId: 'e1000000-0000-4000-8000-0000000000ff',
      definition: groupMapper,
    });
    expect(await gone.json()).toMatchObject({ kind: 'refused', status: 404 });
    const unapproved = await preview({
      realmId: OPERATOR_REALM_ID,
      userId: GRACE_USER_ID,
      definition: {
        type: 'audience',
        resource: 'https://unknown.example.com/api',
      },
    });
    expect(await unapproved.json()).toMatchObject({
      kind: 'refused',
      status: 422,
    });
  });

  it('refuses a request that is not one, or comes from another origin or without the token', async () => {
    const { preview, browser } = await signedIn();
    const bad = await preview({ realmId: 'not-a-realm', q: 'Mary' });
    expect(bad.status).toBe(400);
    const foreign = await preview(
      { realmId: TENANT_REALM_ID, q: 'Mary' },
      { origin: 'https://evil.example' }
    );
    expect(foreign.status).toBe(403);
    const unsigned = await browser.fetch(MAPPER_PREVIEW_ACTION_PATH, {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: 'wrong',
        realmId: TENANT_REALM_ID,
        q: 'Mary',
      }),
    });
    expect(unsigned.status).toBe(403);
  });
});
