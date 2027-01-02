import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import {
  CLIENT_LOGO_ACTION_PATH,
  clientLogoImageHref,
} from './server/client-logo-path';
import { csrfValue } from './server/csrf';
import {
  ACME_MOBILE_ID,
  ACME_PORTAL_ID,
  BILLING_PORTAL_ID,
  CIMD_CLIENT_ID,
  CIMD_CLIENT_UUID,
  DOCS_APP_ID,
  NIGHTLY_EXPORT_ID,
  REPORT_AGENT_ID,
} from './testing/fake-clients';
import {
  EMPTY_REALM_ID,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  BILLING_ROLE_ID,
  EDITOR_ROLE_ID,
  SUPPORT_ROLE_ID,
} from './testing/fake-roles-groups';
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

/** A client as the fake realm names its version, read from its page. */
const versionOf = (html: string, id: string) => {
  const version = new RegExp(`client-${id}-(\\d+)`).exec(html)?.[1];
  expect(version, 'the page holds the client’s version').toBeDefined();
  return `"client-${id}-${String(version)}"`;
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
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  return { ...setup, post, runApproved, page };
}

describe('the client list', () => {
  it('lists every client of the realm, each linked to its page, with its kind and status', async () => {
    const { page } = await signedIn();
    const html = await page('/clients');
    expect(html).toContain('<title>Clients · Admin console</title>');
    expect(html).toContain('href="/clients" aria-current="page"');
    for (const id of [
      DOCS_APP_ID,
      BILLING_PORTAL_ID,
      CIMD_CLIENT_UUID,
      REPORT_AGENT_ID,
    ]) {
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
    expect(html).toContain(
      'data-client="report-agent" data-effective-environment="production"'
    );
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
    expect(html).toContain(
      `href="/clients/${ACME_PORTAL_ID}?realm=${TENANT_REALM_ID}"`
    );
    expect(html).toContain(
      `href="/clients/${ACME_MOBILE_ID}?realm=${TENANT_REALM_ID}"`
    );
    // Acme's ceiling is development, so a staging client stays staging.
    expect(html).toContain(
      'data-client="acme-portal" data-effective-environment="staging"'
    );
  });
});

describe('the new-client page', () => {
  it('shows the type-first wizard, and the full form on request', async () => {
    const { page } = await signedIn();
    const wizard = await page('/clients/new');
    expect(wizard).toContain('<title>Add a client · Admin console</title>');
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
    expect(html).toContain('<title>Settings · Client · Admin console</title>');
    expect(html).toContain('docs-app');
    expect(html).toContain(
      escaped(
        en.t('admin.clients.effective.same', { environment: 'Production' })
      )
    );
    expect(html).toContain(
      `href="/clients/${DOCS_APP_ID}" aria-current="page"`
    );
    for (const tab of [
      'access',
      'agent',
      'credentials',
      'sessions',
      'roles',
      'danger',
    ]) {
      expect(html, tab).toContain(`href="/clients/${DOCS_APP_ID}?tab=${tab}"`);
    }
    // Every field links its explanation in the docs.
    expect(html).toContain(
      'https://docs.qauth.dev/operate/clients/#token-lifetimes'
    );
    expect(html).toContain(
      escaped(en.t('admin.clients.summary.access-lifetime'))
    );
  });

  it('shows the environment the realm’s ceiling makes stricter', async () => {
    const { page } = await signedIn();
    // The report agent declares development; the operator realm allows nothing laxer than production.
    const html = await page(`/clients/${REPORT_AGENT_ID}`);
    expect(html).toContain('data-effective-environment="production"');
    // On Acme, whose ceiling is development, a staging client runs as staging.
    const acme = await page(
      `/clients/${ACME_PORTAL_ID}?realm=${TENANT_REALM_ID}`
    );
    expect(acme).toContain('data-effective-environment="staging"');
  });

  it('offers the device grant, which discovery lists, and not ID-JAG', async () => {
    const { page } = await signedIn();
    const html = await page(`/clients/${DOCS_APP_ID}?tab=access`);
    expect(html).toContain(en.t('admin.clients.grant.device'));
    expect(html).not.toContain(escaped(en.t('admin.clients.grant.id-jag')));
  });

  it('offers an agent type the realm’s agent types, by name, and shows its rights (#1741)', async () => {
    const { page } = await signedIn();
    const html = await page(`/clients/${REPORT_AGENT_ID}?tab=agent`);
    expect(html).toContain('<title>Agent · Client · Admin console</title>');
    for (const named of [
      'Code reviewer (code-reviewer)',
      'Report agent (report-agent)',
      en.t('admin.clients.spawn.gone', { clientId: 'old-tester' }),
      'https://git.example.com/acme/widgets',
    ])
      expect(html, named).toContain(escaped(named));
    // Another realm's agent types are not offered, nor a client that is none.
    expect(html).not.toContain('acme-agent');
    expect(html).not.toContain('nightly-export');
  });

  it('is read-only for a client registered from its metadata document, which it links', async () => {
    const { page } = await signedIn();
    for (const tab of ['', '?tab=access', '?tab=agent', '?tab=credentials']) {
      const html = await page(`/clients/${CIMD_CLIENT_UUID}${tab}`);
      expect(html, tab).toContain('data-cimd=""');
      expect(html, tab).toContain(`href="${CIMD_CLIENT_ID}"`);
      expect(html, tab).toMatch(
        /<button(?=[^>]*type="submit")(?=[^>]*disabled="")/
      );
    }
    const danger = await page(`/clients/${CIMD_CLIENT_UUID}?tab=danger`);
    expect(danger).toContain(escaped(en.t('admin.clients.delete.cimd')));
    expect(danger).not.toContain(
      `>${escaped(en.t('admin.clients.delete.open'))}</button>`
    );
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
    expect(developers).toContain(
      escaped(en.t('admin.clients.roles.not-managed'))
    );
  });

  it('says a client the realm does not hold, or another realm’s, is not found', async () => {
    const { page } = await signedIn();
    for (const id of [
      'c1000000-0000-4000-8000-0000000000ff',
      ACME_PORTAL_ID,
      'not-a-uuid',
    ]) {
      expect(await page(`/clients/${id}`), id).toContain(
        en.t('admin.clients.not-found.heading')
      );
    }
  });
});

describe('the client operations of the step-up function', () => {
  const docsPath = { realmId: OPERATOR_REALM_ID, clientId: DOCS_APP_ID };

  it('previews a change, then runs it once approved, naming the version the page read', async () => {
    const { page, post, runApproved } = await signedIn();
    const etag = versionOf(await page(`/clients/${DOCS_APP_ID}`), DOCS_APP_ID);
    const body = {
      redirectUris: [
        'https://docs.example.com/callback',
        'https://docs.example.com/other',
      ],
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
      changes: [
        { path: 'redirectUris', direction: 'loosening', class: 'security' },
      ],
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
      request: {
        path: docsPath,
        headers: { 'if-match': etag },
        body: { redirectUris: [] },
      },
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
    expect((added['data'] as Record<string, unknown>)['clientSecret']).toMatch(
      /^qcs_/
    );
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
      request: {
        path: {
          ...docsPath,
          sessionId: 'e1000000-0000-4000-8000-000000000001',
        },
      },
    });
    expect(session).toMatchObject({ kind: 'done', status: 204 });
    const family = await post({
      action: 'start',
      operation: 'clients.refreshFamilies.delete',
      request: {
        path: { ...docsPath, familyId: 'e1000000-0000-4000-8000-000000000011' },
      },
    });
    expect(family).toMatchObject({ kind: 'done', status: 204 });
    expect(realm.approvals()).toHaveLength(asked);
    // One no longer live is not found.
    const gone = await post({
      action: 'start',
      operation: 'clients.refreshFamilies.delete',
      request: {
        path: { ...docsPath, familyId: 'e1000000-0000-4000-8000-000000000011' },
      },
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
    expect(done).toMatchObject({
      kind: 'done',
      status: 201,
      data: { name: 'Ledger' },
    });
    expect(realm.createdClients()).toHaveLength(1);
  });
});

describe('a client’s own sign-in policy (#1511)', () => {
  const docsPath = { realmId: OPERATOR_REALM_ID, clientId: DOCS_APP_ID };

  it('shows each setting with the realm’s value beside it, and no note of what is missing', async () => {
    const { page } = await signedIn();
    const html = await page(`/clients/${DOCS_APP_ID}`);
    expect(html).toContain(escaped(en.t('admin.clients.sign-in.heading')));
    for (const setting of [
      'signInPolicy.methods',
      'signInPolicy.mfa',
      'signInPolicy.passkeyFirst',
      'signInPolicy.stepUp.freshSignInSeconds',
    ]) {
      expect(html, setting).toContain(`data-setting="${setting}"`);
    }
    expect(html).toContain(
      'https://docs.qauth.dev/operate/clients/#a-clients-own-sign-in-policy'
    );
    expect(html).toContain(
      escaped(en.t('admin.clients.sign-in.realm-value', { value: 'Off' }))
    );
    expect(html).not.toContain('data-not-yet');
    expect(await page(`/clients/${DOCS_APP_ID}?tab=roles`)).not.toContain(
      'data-not-yet'
    );
  });

  it('asks for more at once, a write, and for less only once approved', async () => {
    const { page, post, runApproved, realm } = await signedIn();
    const asked = realm.approvals().length;
    const etag = versionOf(await page(`/clients/${DOCS_APP_ID}`), DOCS_APP_ID);
    const stricter = { signInPolicy: { stepUp: { freshSignInSeconds: 60 } } };
    const preview = await post({
      action: 'preview',
      operation: 'clients.update',
      request: { path: docsPath, body: stricter },
    });
    expect(preview['preview']).toMatchObject({
      class: 'write',
      approvalRequired: false,
      changes: [
        { path: 'signInPolicy', direction: 'tightening', class: 'write' },
      ],
    });
    const saved = await post({
      action: 'start',
      operation: 'clients.update',
      request: {
        path: docsPath,
        headers: { 'if-match': etag },
        body: stricter,
      },
    });
    expect(saved).toMatchObject({ kind: 'done', status: 200 });
    expect(realm.approvals()).toHaveLength(asked);

    const moved = versionOf(await page(`/clients/${DOCS_APP_ID}`), DOCS_APP_ID);
    const done = await runApproved('clients.update', {
      path: docsPath,
      headers: { 'if-match': moved },
      body: { signInPolicy: { mfa: null } },
    });
    expect(done).toMatchObject({
      kind: 'done',
      data: { signInPolicy: { mfa: null, stepUp: { freshSignInSeconds: 60 } } },
    });
  });

  it('is refused when it is looser than the realm’s, naming the member', async () => {
    const { post } = await signedIn();
    const refused = await post({
      action: 'preview',
      operation: 'clients.update',
      request: {
        path: docsPath,
        body: { signInPolicy: { stepUp: { freshSignInSeconds: 900 } } },
      },
    });
    expect(refused).toMatchObject({
      kind: 'refused',
      status: 422,
      issues: [{ pointer: '/signInPolicy/stepUp/freshSignInSeconds' }],
    });
  });
});

/** A PNG of one pixel by one: the smallest logo the admin API takes. */
const ONE_PIXEL_PNG =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';

describe('a client’s logo (#1511)', () => {
  async function logoSession() {
    const setup = await signedIn();
    const csrf = csrfValue(
      TEST_SESSION_SECRET,
      setup.browser.cookies.get(SESSION_COOKIE) ?? ''
    );
    const logo = async (
      body: Record<string, unknown>,
      from = CONSOLE_ORIGIN
    ) => {
      const response = await setup.browser.fetch(CLIENT_LOGO_ACTION_PATH, {
        method: 'POST',
        headers: { origin: from, 'content-type': 'application/json' },
        body: JSON.stringify({
          csrf,
          realmId: OPERATOR_REALM_ID,
          clientId: DOCS_APP_ID,
          ...body,
        }),
      });
      return {
        status: response.status,
        body: (await response.json()) as Record<string, unknown>,
      };
    };
    const picture = (path: string, site: string | null = 'same-origin') =>
      setup.browser.fetch(path, {
        headers: site === null ? {} : { 'sec-fetch-site': site },
      });
    return { ...setup, logo, picture };
  }

  it('says there is none, where it shows, and offers an upload', async () => {
    const { page } = await logoSession();
    const html = await page(`/clients/${DOCS_APP_ID}`);
    expect(html).toContain(`data-client-logo="${DOCS_APP_ID}"`);
    expect(html).toContain(escaped(en.t('admin.clients.logo.body')));
    expect(html).toContain(escaped(en.t('admin.brand.logo.none')));
    // A metadata document's client holds none: whoever hosts the document describes it.
    expect(await page(`/clients/${CIMD_CLIENT_UUID}`)).not.toContain(
      'data-client-logo'
    );
  });

  it('is uploaded at once, shown from the console’s own origin, and removed', async () => {
    const { logo, page, picture, realm } = await logoSession();
    const asked = realm.approvals().length;
    const stored = await logo({
      action: 'put',
      ifMatch: '"none"',
      image: ONE_PIXEL_PNG,
    });
    expect(stored.body).toMatchObject({
      kind: 'done',
      logo: { width: 1, height: 1 },
    });
    expect(stored.body['logo']).not.toHaveProperty('image');
    expect(realm.approvals()).toHaveLength(asked);
    const { sha256 } = stored.body['logo'] as { sha256: string };
    const href = clientLogoImageHref(DOCS_APP_ID, sha256);
    const html = await page(`/clients/${DOCS_APP_ID}`);
    expect(html).toContain(`src="${escaped(href)}"`);
    expect(html).toContain('alt="Logo of Documentation"');
    // The page loads what the logo is, never its bytes.
    expect(html).not.toContain(ONE_PIXEL_PNG);

    const shown = await picture(href);
    expect(shown.status).toBe(200);
    expect(shown.headers.get('content-type')).toBe('image/png');
    expect(shown.headers.get('cache-control')).toBe('private, no-store');
    expect(shown.headers.get('x-content-type-options')).toBe('nosniff');
    for (const site of ['cross-site', 'same-site', null]) {
      expect((await picture(href, site)).status, String(site)).toBe(403);
    }

    // Another logo is stored now: an upload that names none is refused, never overwritten.
    const stale = await logo({
      action: 'put',
      ifMatch: '"none"',
      image: ONE_PIXEL_PNG,
    });
    expect(stale.body).toMatchObject({ kind: 'refused', status: 412 });
    expect((await logo({ action: 'delete' })).body).toEqual({
      kind: 'done',
      logo: null,
    });
    expect((await picture(href)).status).toBe(404);
  });

  it('is answered to nobody signed out', async () => {
    const { app } = await logoSession();
    const response = await app.fetch(
      clientLogoImageHref(DOCS_APP_ID, 'a'.repeat(64)),
      {
        headers: { 'sec-fetch-site': 'same-origin' },
      }
    );
    expect(response.status).toBe(401);
  });

  it('is refused when it is no PNG, on a document’s client, and from another origin', async () => {
    const { logo } = await logoSession();
    const notPng = Buffer.from(
      '<svg xmlns="http://www.w3.org/2000/svg"/>'
    ).toString('base64');
    expect(
      (await logo({ action: 'put', ifMatch: '"none"', image: notPng })).body
    ).toMatchObject({
      kind: 'refused',
      status: 422,
      refusal: 'The logo is not a PNG; only image/png is taken.',
    });
    expect(
      (
        await logo({
          clientId: CIMD_CLIENT_UUID,
          action: 'put',
          ifMatch: '"none"',
          image: ONE_PIXEL_PNG,
        })
      ).body
    ).toMatchObject({ kind: 'refused', status: 409 });
    expect(
      (await logo({ action: 'delete' }, 'https://evil.example')).status
    ).toBe(403);
    expect((await logo({ action: 'delete', csrf: 'nope' })).status).toBe(403);
    for (const body of [
      { action: 'put', ifMatch: '*', image: ONE_PIXEL_PNG },
      { action: 'put', ifMatch: '"none"', image: 'not base64!' },
      { action: 'delete', clientId: 'docs-app' },
      { action: 'read' },
    ]) {
      expect((await logo(body)).status, JSON.stringify(body)).toBe(400);
    }
  });
});

describe('a client’s service-account roles (#1511)', () => {
  const nightlyPath = {
    realmId: OPERATOR_REALM_ID,
    clientId: NIGHTLY_EXPORT_ID,
  };

  it('lists what the client holds as itself, and offers the realm’s other roles', async () => {
    const { page } = await signedIn();
    const html = await page(`/clients/${NIGHTLY_EXPORT_ID}?tab=roles`);
    expect(html).toContain(`data-service-role="${SUPPORT_ROLE_ID}"`);
    expect(html).toContain(`data-service-role="${BILLING_ROLE_ID}"`);
    expect(html).toContain(`<option value="${EDITOR_ROLE_ID}"`);
    expect(html).not.toContain(`<option value="${SUPPORT_ROLE_ID}"`);
  });

  it('offers none to a client that obtains no token as itself, and says why', async () => {
    const { page } = await signedIn();
    const web = await page(`/clients/${DOCS_APP_ID}?tab=roles`);
    expect(web).toContain(
      escaped(en.t('admin.clients.service-roles.no-grant'))
    );
    const document = await page(`/clients/${CIMD_CLIENT_UUID}?tab=roles`);
    expect(document).toContain(
      escaped(en.t('admin.clients.service-roles.cimd'))
    );
    for (const html of [web, document])
      expect(html).not.toContain('<option value="f1');
  });

  it('assigns one and takes one away only once approved', async () => {
    const { page, runApproved } = await signedIn();
    const request = (roleId: string) => ({
      path: { ...nightlyPath, roleId },
      headers: { 'if-match': '*' },
    });
    expect(
      await runApproved(
        'clients.serviceAccountRoles.assign',
        request(EDITOR_ROLE_ID)
      )
    ).toMatchObject({ kind: 'done', data: { held: true, changed: true } });
    expect(
      await runApproved(
        'clients.serviceAccountRoles.remove',
        request(SUPPORT_ROLE_ID)
      )
    ).toMatchObject({ kind: 'done', data: { held: false, changed: true } });
    const html = await page(
      `/clients/${NIGHTLY_EXPORT_ID}?tab=roles&done=service-role-removed`
    );
    expect(html).toContain(`data-service-role="${EDITOR_ROLE_ID}"`);
    expect(html).not.toContain(`data-service-role="${SUPPORT_ROLE_ID}"`);
    expect(html).toContain(
      escaped(en.t('admin.clients.done.service-role-removed'))
    );
  });

  it('refuses one for a client without the client credentials flow before any approval', async () => {
    const { post } = await signedIn();
    const refused = await post({
      action: 'start',
      operation: 'clients.serviceAccountRoles.assign',
      request: {
        path: {
          realmId: OPERATOR_REALM_ID,
          clientId: DOCS_APP_ID,
          roleId: EDITOR_ROLE_ID,
        },
        headers: { 'if-match': '*' },
      },
    });
    expect(refused).toMatchObject({ kind: 'refused', status: 409 });
  });
});
