import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  ACME_MOBILE_ID,
  ACME_PORTAL_ID,
  BILLING_PORTAL_ID,
  CIMD_CLIENT_ID,
  CIMD_CLIENT_UUID,
  DOCS_APP_ID,
  REPORT_AGENT_ID,
} from './testing/fake-clients';
import { EMPTY_REALM_ID, OPERATOR_REALM_ID, TENANT_REALM_ID } from './testing/fake-operator-realm';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE CLIENT SCREENS (#701, ADR-020 §3), signed in to the fake operator realm:
 * the client list, the new-client page and a client's tabs, and the admin
 * operations they run through the console's step-up function. A change of a
 * client is previewed first and names the version its page read; a security
 * change runs only once its approval is approved; ending one session or
 * revoking one refresh family is a write, which runs at once.
 */

vi.mock('./styles/stylesheet', () => ({ STYLESHEET_URL: '/assets/app-T3sTHa5h.css' }));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text.replaceAll('&', '&amp;').replaceAll("'", '&#x27;').replaceAll('"', '&quot;');

/** A client as the fake realm names its version, read from its page. */
const versionOf = (html: string, id: string) => {
  const version = new RegExp(`client-${id}-(\\d+)`).exec(html)?.[1];
  expect(version, 'the page holds the client’s version').toBeDefined();
  return `"client-${id}-${String(version)}"`;
};

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const csrf = csrfValue(TEST_SESSION_SECRET, setup.browser.cookies.get(SESSION_COOKIE) ?? '');
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: '/clients', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  /** Start `operation`, approve its approval as the approval page would, and run it. */
  const runApproved = async (operation: string, request: Record<string, unknown>) => {
    const started = await post({ action: 'start', operation, request });
    expect(started['kind'], JSON.stringify(started)).toBe('approval');
    const approvalId = (started['approval'] as { approvalId: string }).approvalId;
    setup.realm.decide(approvalId, 'approved');
    return post({ action: 'continue', approvalId });
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  return { ...setup, post, runApproved, page };
}

describe('the client list', () => {
  it('lists every client of the realm, each linked to its page, with its kind and status', async () => {
    const { page } = await signedIn();
    const html = await page('/clients');
    expect(html).toContain('<title>Clients · Admin console</title>');
    expect(html).toContain('href="/clients" aria-current="page"');
    for (const id of [DOCS_APP_ID, BILLING_PORTAL_ID, CIMD_CLIENT_UUID, REPORT_AGENT_ID]) {
      expect(html, id).toContain(`href="/clients/${id}"`);
    }
    // Another realm's clients are not listed.
    expect(html).not.toContain(ACME_PORTAL_ID);
    expect(html).toContain(en.t('admin.clients.kind.cimd'));
    expect(html).toContain(en.t('admin.clients.kind.agent'));
    expect(html).toContain(en.t('admin.clients.status.suspended'));
    expect(html).toContain('href="/clients/new"');
    expect(html).toContain('role="search"');
    // Each row shows the environment the client runs in: the operator realm's ceiling makes the
    // report agent's declared development production.
    expect(html).toContain('data-client="report-agent" data-effective-environment="production"');
  });

  it('searches by name or client ID, and filters by kind and status', async () => {
    const { page } = await signedIn();
    const searched = await page('/clients?q=report');
    expect(searched).toContain(`href="/clients/${REPORT_AGENT_ID}"`);
    expect(searched).not.toContain(`href="/clients/${DOCS_APP_ID}"`);
    expect(searched).toContain('value="report"');

    const agents = await page('/clients?kind=agent');
    expect(agents).toContain(`href="/clients/${REPORT_AGENT_ID}"`);
    expect(agents).not.toContain(`href="/clients/${DOCS_APP_ID}"`);

    const suspended = await page('/clients?status=suspended');
    expect(suspended).toContain(`href="/clients/${BILLING_PORTAL_ID}"`);
    expect(suspended).not.toContain(`href="/clients/${REPORT_AGENT_ID}"`);

    const none = await page('/clients?q=nothing-matches-this');
    expect(none).toContain(escaped(en.t('admin.clients.none-match')));
    // An unknown filter value filters nothing.
    const unknown = await page('/clients?kind=nonsense');
    expect(unknown).toContain(`href="/clients/${DOCS_APP_ID}"`);
  });

  it('shows the next step and the SDK code on a realm with no client', async () => {
    const { page } = await signedIn();
    const html = await page(`/clients?realm=${EMPTY_REALM_ID}`);
    expect(html).toContain(en.t('admin.empty-state.clients.heading'));
    expect(html).not.toContain('role="search"');
  });

  it('lists Acme’s clients on Acme', async () => {
    const { page } = await signedIn();
    const html = await page(`/clients?realm=${TENANT_REALM_ID}`);
    expect(html).toContain(`href="/clients/${ACME_PORTAL_ID}?realm=${TENANT_REALM_ID}"`);
    expect(html).toContain(`href="/clients/${ACME_MOBILE_ID}?realm=${TENANT_REALM_ID}"`);
    // Acme's ceiling is development, so a staging client stays staging.
    expect(html).toContain('data-client="acme-portal" data-effective-environment="staging"');
  });
});

describe('the new-client page', () => {
  it('shows the type-first wizard, and the full form on request', async () => {
    const { page } = await signedIn();
    const wizard = await page('/clients/new');
    expect(wizard).toContain('<title>New client · Admin console</title>');
    expect(wizard).toContain('href="/clients/new?form=advanced"');
    const advanced = await page('/clients/new?form=advanced');
    expect(advanced).toContain(en.t('admin.clients.advanced.heading'));
    // The device grant is offered: discovery lists it. ID-JAG is not.
    expect(advanced).toContain(en.t('admin.clients.grant.device'));
    expect(advanced).not.toContain(escaped(en.t('admin.clients.grant.id-jag')));
  });
});

describe('a client’s page', () => {
  it('shows its facts, the environment it runs in and its tabs, Settings first', async () => {
    const { page } = await signedIn();
    const html = await page(`/clients/${DOCS_APP_ID}`);
    expect(html).toContain('<title>Client · Admin console</title>');
    expect(html).toContain('docs-app');
    expect(html).toContain(
      escaped(en.t('admin.clients.effective.same', { environment: 'Production' }))
    );
    expect(html).toContain(`href="/clients/${DOCS_APP_ID}" aria-current="page"`);
    for (const tab of ['access', 'credentials', 'sessions', 'roles', 'danger']) {
      expect(html, tab).toContain(`href="/clients/${DOCS_APP_ID}?tab=${tab}"`);
    }
    // Every field links its explanation in the docs.
    expect(html).toContain('https://docs.qauth.dev/operate/clients/#token-lifetimes');
    expect(html).toContain(escaped(en.t('admin.clients.summary.access-lifetime')));
  });

  it('shows the environment the realm’s ceiling makes stricter', async () => {
    const { page } = await signedIn();
    // The report agent declares development; the operator realm allows nothing laxer than production.
    const html = await page(`/clients/${REPORT_AGENT_ID}`);
    expect(html).toContain('data-effective-environment="production"');
    // On Acme, whose ceiling is development, a staging client runs as staging.
    const acme = await page(`/clients/${ACME_PORTAL_ID}?realm=${TENANT_REALM_ID}`);
    expect(acme).toContain('data-effective-environment="staging"');
  });

  it('offers the device grant, which discovery lists, and not ID-JAG', async () => {
    const { page } = await signedIn();
    const html = await page(`/clients/${DOCS_APP_ID}?tab=access`);
    expect(html).toContain(en.t('admin.clients.grant.device'));
    expect(html).not.toContain(escaped(en.t('admin.clients.grant.id-jag')));
  });

  it('is read-only for a client registered from its metadata document, which it links', async () => {
    const { page } = await signedIn();
    for (const tab of ['', '?tab=access', '?tab=credentials']) {
      const html = await page(`/clients/${CIMD_CLIENT_UUID}${tab}`);
      expect(html, tab).toContain('data-cimd=""');
      expect(html, tab).toContain(`href="${CIMD_CLIENT_ID}"`);
      expect(html, tab).toMatch(/<button(?=[^>]*type="submit")(?=[^>]*disabled="")/);
    }
    const danger = await page(`/clients/${CIMD_CLIENT_UUID}?tab=danger`);
    expect(danger).toContain(escaped(en.t('admin.clients.delete.cimd')));
    expect(danger).not.toContain(`>${escaped(en.t('admin.clients.delete.open'))}</button>`);
  });

  it('lists the secrets, sessions, refresh families and client roles', async () => {
    const { page } = await signedIn();
    const secrets = await page(`/clients/${DOCS_APP_ID}?tab=credentials`);
    expect(secrets).toContain('data-client-secrets=""');
    expect(secrets).toContain('Production');
    const sessions = await page(`/clients/${DOCS_APP_ID}?tab=sessions`);
    expect(sessions).toContain('data-client-sessions=""');
    expect(sessions).toContain('Ada Lovelace');
    expect(sessions).toContain('Grace Hopper');
    const roles = await page(`/clients/${DOCS_APP_ID}?tab=roles`);
    expect(roles).toContain('editor');
    expect(roles).toContain(en.t('admin.clients.roles.new'));
    // A developer's client holds no client role.
    const developers = await page(`/clients/${BILLING_PORTAL_ID}?tab=roles`);
    expect(developers).toContain(escaped(en.t('admin.clients.roles.not-managed')));
  });

  it('says a client the realm does not hold, or another realm’s, is not found', async () => {
    const { page } = await signedIn();
    for (const id of ['c1000000-0000-4000-8000-0000000000ff', ACME_PORTAL_ID, 'not-a-uuid']) {
      expect(await page(`/clients/${id}`), id).toContain(en.t('admin.clients.not-found.heading'));
    }
  });
});

describe('the client operations of the step-up function', () => {
  const docsPath = { realmId: OPERATOR_REALM_ID, clientId: DOCS_APP_ID };

  it('previews a change, then runs it once approved, naming the version the page read', async () => {
    const { page, post, runApproved } = await signedIn();
    const etag = versionOf(await page(`/clients/${DOCS_APP_ID}`), DOCS_APP_ID);
    const body = {
      redirectUris: ['https://docs.example.com/callback', 'https://docs.example.com/other'],
    };
    const preview = await post({
      action: 'preview',
      operation: 'clients.update',
      request: { path: docsPath, body },
    });
    expect(preview['kind']).toBe('preview');
    expect(preview['preview']).toMatchObject({
      etag,
      class: 'security',
      approvalRequired: true,
      changes: [{ path: 'redirectUris', direction: 'loosening', class: 'security' }],
    });
    const done = await runApproved('clients.update', {
      path: docsPath,
      headers: { 'if-match': etag },
      body,
    });
    expect(done).toMatchObject({ kind: 'done', status: 200 });
    // The version moved: the old one is refused before any approval, never overwritten.
    const again = await post({
      action: 'start',
      operation: 'clients.update',
      request: { path: docsPath, headers: { 'if-match': etag }, body: { redirectUris: [] } },
    });
    expect(again).toMatchObject({ kind: 'refused', status: 412 });
  });

  it('refuses a token lifetime longer than the realm’s', async () => {
    const { post } = await signedIn();
    const preview = await post({
      action: 'preview',
      operation: 'clients.update',
      request: { path: docsPath, body: { accessTokenLifespanSeconds: 86_400 } },
    });
    expect(preview).toMatchObject({ kind: 'refused', status: 422 });
  });

  it('refuses any change of a client registered from its metadata document', async () => {
    const { post } = await signedIn();
    const preview = await post({
      action: 'preview',
      operation: 'clients.update',
      request: {
        path: { realmId: OPERATOR_REALM_ID, clientId: CIMD_CLIENT_UUID },
        body: { name: 'Renamed' },
      },
    });
    expect(preview).toMatchObject({ kind: 'refused', status: 409 });
  });

  it('adds a second secret once approved, and refuses a third', async () => {
    const { page, runApproved } = await signedIn();
    const etag = versionOf(await page(`/clients/${DOCS_APP_ID}`), DOCS_APP_ID);
    const added = await runApproved('clients.secrets.create', {
      path: docsPath,
      headers: { 'if-match': etag },
      body: { label: 'Rotation' },
    });
    expect(added).toMatchObject({ kind: 'done', status: 201 });
    expect((added['data'] as Record<string, unknown>)['clientSecret']).toMatch(/^qcs_/);
    const moved = versionOf(await page(`/clients/${DOCS_APP_ID}`), DOCS_APP_ID);
    const third = await runApproved('clients.secrets.create', {
      path: docsPath,
      headers: { 'if-match': moved },
    });
    expect(third).toMatchObject({ kind: 'refused', status: 409 });
  });

  it('ends one session and revokes one refresh family at once, as writes', async () => {
    const { post, realm } = await signedIn();
    const asked = realm.approvals().length;
    const session = await post({
      action: 'start',
      operation: 'clients.sessions.delete',
      request: { path: { ...docsPath, sessionId: 'e1000000-0000-4000-8000-000000000001' } },
    });
    expect(session).toMatchObject({ kind: 'done', status: 204 });
    const family = await post({
      action: 'start',
      operation: 'clients.refreshFamilies.delete',
      request: { path: { ...docsPath, familyId: 'e1000000-0000-4000-8000-000000000011' } },
    });
    expect(family).toMatchObject({ kind: 'done', status: 204 });
    expect(realm.approvals()).toHaveLength(asked);
    // One no longer live is not found.
    const gone = await post({
      action: 'start',
      operation: 'clients.refreshFamilies.delete',
      request: { path: { ...docsPath, familyId: 'e1000000-0000-4000-8000-000000000011' } },
    });
    expect(gone).toMatchObject({ kind: 'refused', status: 404 });
  });

  it('revokes all of a client’s access only once approved', async () => {
    const { page, runApproved } = await signedIn();
    const etag = versionOf(await page(`/clients/${DOCS_APP_ID}`), DOCS_APP_ID);
    const done = await runApproved('clients.sessions.revokeAll', {
      path: docsPath,
      headers: { 'if-match': etag },
    });
    expect(done).toMatchObject({
      kind: 'done',
      status: 200,
      data: { revokedRefreshTokens: 2, endedSessions: 2 },
    });
    expect(await page(`/clients/${DOCS_APP_ID}?tab=sessions`)).toContain(
      escaped(en.t('ui.client-sessions.sessions-empty'))
    );
  });

  it('creates a client once approved, its secret answered once', async () => {
    const { runApproved, realm } = await signedIn();
    const done = await runApproved('clients.create', {
      path: { realmId: OPERATOR_REALM_ID },
      body: {
        name: 'Ledger',
        grantTypes: ['authorization_code', 'refresh_token'],
        responseTypes: ['code'],
        redirectUris: ['https://ledger.example.com/callback'],
        scopes: ['openid'],
        tokenEndpointAuthMethod: 'client_secret_basic',
      },
    });
    expect(done).toMatchObject({ kind: 'done', status: 201, data: { name: 'Ledger' } });
    expect(realm.createdClients()).toHaveLength(1);
  });
});
