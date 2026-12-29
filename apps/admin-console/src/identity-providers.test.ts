import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  MAX_PROVIDER_TEST_BODY_BYTES,
  PROVIDER_TEST_ACTION_PATH,
} from './server/identity-provider-path';
import {
  EMPTY_REALM_ID,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  ACME_PROVIDER,
  CAMPUS_PROVIDER,
  PARTNERS_PROVIDER,
  UPSTREAM_MAPPER_ID,
  WORKFORCE_PROVIDER,
} from './testing/fake-upstream-providers';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE IDENTITY PROVIDER SCREENS (#714), signed in to the fake operator realm:
 * the list with its order and the installed plugins, the page that adds a
 * provider, a provider's page with its settings and its mappers, the admin
 * operations they run through the console's step-up function, and the test's
 * action. Every change is a security operation that runs only once its
 * approval is approved, and no page shows a client secret.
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
      body: JSON.stringify({ csrf, returnTo: '/identity-providers', ...body }),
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
  /** A client secret sealed for `operation`, as the form seals it before its review. */
  const seal = async (operation: string, provider?: string) => {
    const answer = await post({
      action: 'start',
      operation: 'secrets.seal',
      request: {
        path: { realmId: OPERATOR_REALM_ID },
        body: {
          operation,
          member: '/clientSecret',
          ...(provider === undefined ? {} : { params: { provider } }),
          value: 'the client secret',
        },
      },
    });
    expect(answer['kind'], JSON.stringify(answer)).toBe('done');
    return (answer['data'] as { sealed: string }).sealed;
  };
  /** The test's action, from the console's own page unless `headers` say otherwise. */
  const test = async (
    body: Record<string, unknown>,
    headers: Record<string, string> = {}
  ) =>
    setup.browser.fetch(PROVIDER_TEST_ACTION_PATH, {
      method: 'POST',
      headers: {
        origin: CONSOLE_ORIGIN,
        'content-type': 'application/json',
        ...headers,
      },
      body: JSON.stringify({ csrf, realmId: OPERATOR_REALM_ID, ...body }),
    });
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** The ETag the list's page names in a new order. */
  const orderEtag = async () => {
    const etag = /etag:"(\\"[0-9a-f]{32}\\")"/.exec(
      await page('/identity-providers')
    )?.[1];
    expect(etag).toBeDefined();
    return JSON.parse(`"${etag ?? ''}"`) as string;
  };
  return {
    ...setup,
    csrf,
    post,
    runApproved,
    refusedAtOnce,
    seal,
    test,
    page,
    orderEtag,
  };
}

const at = (
  provider: string,
  etag?: string,
  body?: Record<string, unknown>
) => ({
  path: { realmId: OPERATOR_REALM_ID, provider },
  ...(etag === undefined ? {} : { headers: { 'if-match': etag } }),
  ...(body === undefined ? {} : { body }),
});

describe('the list of identity providers', () => {
  it('lists the providers in the order of the sign-in page, each with where it stands', async () => {
    const { page } = await signedIn();
    const html = await page('/identity-providers');
    const places = [WORKFORCE_PROVIDER, CAMPUS_PROVIDER, PARTNERS_PROVIDER].map(
      (type) => html.indexOf(`data-provider="${type}"`)
    );
    expect(places.every((place) => place > 0)).toBe(true);
    expect([...places].sort((a, b) => a - b)).toEqual(places);
    expect(html).toContain(`href="/identity-providers/${WORKFORCE_PROVIDER}"`);
    expect(html).toContain(en.t('admin.providers.state.on'));
    // On and hidden, and with no client secret: nobody signs in through it.
    expect(html).toContain(en.t('admin.providers.state.unready'));
    expect(html).toContain(en.t('admin.providers.kind.plugin'));
    expect(html).toContain(
      escaped(
        en.t('admin.providers.order.up-label', { provider: 'Partner network' })
      )
    );
    expect(html).toContain('href="/identity-providers/new"');
    // The section is in the navigation, as the page the admin is on.
    expect(html).toMatch(
      /<a[^>]*href="\/identity-providers"[^>]*aria-current="page"/
    );
  });

  it('lists the installed plugins, with where each stands in the realm', async () => {
    const { page } = await signedIn();
    const html = await page('/identity-providers');
    expect(html).toContain('data-plugin="example-campus"');
    expect(html).toContain(en.t('admin.providers.plugins.on'));
    expect(html).toContain('data-plugin="example-directory"');
    expect(html).toContain(
      escaped(en.t('admin.providers.plugins.not-configured'))
    );
  });

  it('says what to do next in a realm with no provider, with the SDK code', async () => {
    const { page } = await signedIn();
    const html = await page(`/identity-providers?realm=${EMPTY_REALM_ID}`);
    expect(html).toContain(
      escaped(en.t('admin.empty-state.providers.heading'))
    );
    expect(html).toContain('upstreamProviders.create');
    expect(html).not.toContain('data-provider=');
  });

  it('stores a new order only once approved, against the order its page read', async () => {
    const { runApproved, refusedAtOnce, orderEtag, page } = await signedIn();
    const etag = await orderEtag();
    const request = (
      headers: Record<string, string>,
      providers: readonly string[]
    ) => ({
      path: { realmId: OPERATOR_REALM_ID },
      headers,
      body: { providers },
    });
    const order = [PARTNERS_PROVIDER, WORKFORCE_PROVIDER, CAMPUS_PROVIDER];
    expect(
      await refusedAtOnce('upstreamProviders.reorder', request({}, order))
    ).toMatchObject({
      status: 428,
    });
    expect(
      await refusedAtOnce(
        'upstreamProviders.reorder',
        request({ 'if-match': etag }, [PARTNERS_PROVIDER])
      )
    ).toMatchObject({ status: 422 });
    expect(
      await runApproved(
        'upstreamProviders.reorder',
        request({ 'if-match': etag }, order)
      )
    ).toMatchObject({ kind: 'done', status: 200 });
    const html = await page('/identity-providers?done=reordered');
    expect(html).toContain(en.t('admin.providers.done.reordered'));
    expect(html.indexOf(`data-provider="${PARTNERS_PROVIDER}"`)).toBeLessThan(
      html.indexOf(`data-provider="${WORKFORCE_PROVIDER}"`)
    );
    expect(
      await refusedAtOnce(
        'upstreamProviders.reorder',
        request({ 'if-match': etag }, order)
      )
    ).toMatchObject({ status: 412 });
  });
});

describe('the page that adds a provider', () => {
  const body = (sealed: string | null, alias = 'northwind') => ({
    alias,
    displayName: 'Northwind',
    oidc: { issuer: 'https://login.northwind.example', client_id: 'qauth' },
    ...(sealed === null ? {} : { clientSecret: { sealed } }),
  });
  const create = (sealed: string | null, alias?: string) => ({
    path: { realmId: OPERATOR_REALM_ID },
    body: body(sealed, alias),
  });

  it('shows the form, and where the redirect URI will show', async () => {
    const { page } = await signedIn();
    const html = await page('/identity-providers/new');
    expect(html).toContain('data-provider-form');
    expect(html).toContain(en.t('admin.providers.field.alias'));
    expect(html).toContain('type="password"');
    expect(html).toContain(en.t('admin.providers.redirect-uri.waiting'));
  });

  it('adds one only once approved, with the client secret sealed for this operation', async () => {
    const { runApproved, refusedAtOnce, seal, page, post } = await signedIn();
    expect(
      await refusedAtOnce('upstreamProviders.create', create(null))
    ).toMatchObject({
      status: 422,
    });
    // Sealed for another provider's change, it opens nowhere else.
    const other = await seal('upstreamProviders.update', WORKFORCE_PROVIDER);
    expect(
      await refusedAtOnce('upstreamProviders.create', create(other))
    ).toMatchObject({
      status: 422,
      code: 'invalid_sealed_value',
    });
    const sealed = await seal('upstreamProviders.create');
    expect(
      await post({
        action: 'start',
        operation: 'upstreamProviders.create',
        request: create(sealed),
      })
    ).toMatchObject({
      kind: 'approval',
      approval: {
        title:
          'Add an identity provider: people can sign in to the realm through it',
      },
    });
    expect(
      await runApproved('upstreamProviders.create', create(sealed))
    ).toMatchObject({
      kind: 'done',
      status: 201,
      data: { provider: 'oidc_northwind', oidc: { clientSecretSet: true } },
    });
    const html = await page('/identity-providers/oidc_northwind?done=created');
    expect(html).toContain(en.t('admin.providers.done.created'));
    expect(html).toContain('/upstream/oidc_northwind/callback');
    expect(html).not.toContain('the client secret');
    expect(
      await runApproved('upstreamProviders.create', create(sealed))
    ).toMatchObject({
      kind: 'refused',
      status: 409,
    });
  });

  it('takes an uploaded icon of the largest size through the step-up function', async () => {
    const { runApproved, page } = await signedIn();
    const image = Buffer.alloc(64 * 1024);
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(image);
    expect(
      await runApproved(
        'upstreamProviders.update',
        at(CAMPUS_PROVIDER, '"1"', {
          icon: { image: image.toString('base64') },
        })
      )
    ).toMatchObject({
      kind: 'done',
      status: 200,
      data: { icon: { kind: 'uploaded' } },
    });
    const html = await page(`/identity-providers/${CAMPUS_PROVIDER}`);
    expect(html).toContain(en.t('admin.providers.icon.uploaded'));
    expect(html).toMatch(
      /href="https:[^"]*\/upstream\/campus\/icon\/[0-9a-f]{64}"/
    );
  });
});

describe('a provider’s page', () => {
  it('shows its facts, the redirect URI to register and its linked accounts', async () => {
    const { page } = await signedIn();
    const html = await page(`/identity-providers/${WORKFORCE_PROVIDER}`);
    expect(html).toContain('Example Workforce');
    expect(html).toContain(`/upstream/${WORKFORCE_PROVIDER}/callback`);
    expect(html).toContain(en.t('admin.providers.linked', { count: 2 }));
    expect(html).toContain(escaped(en.t('admin.providers.secret-help.keep')));
    expect(html).toContain('data-provider-test');
    expect(html).toContain(en.t('admin.providers.disable.open'));
    // The Mappers tab is another page: this one shows none.
    expect(html).toContain(
      `href="/identity-providers/${WORKFORCE_PROVIDER}?tab=mappers"`
    );
    expect(html).not.toContain('data-provider-mappers');
  });

  it('says a provider with no client secret signs nobody in', async () => {
    const { page } = await signedIn();
    expect(await page(`/identity-providers/${PARTNERS_PROVIDER}`)).toContain(
      escaped(en.t('admin.providers.secret-missing'))
    );
  });

  it('shows a plugin’s display settings alone, with no test', async () => {
    const { page } = await signedIn();
    const html = await page(`/identity-providers/${CAMPUS_PROVIDER}`);
    expect(html).toContain('data-provider-form');
    expect(html).toContain('data-plugin-config');
    expect(html).not.toContain('type="password"');
    expect(html).not.toContain('data-provider-test');
  });

  it('says it when the realm holds no such provider, another realm’s among them', async () => {
    const { page } = await signedIn();
    for (const path of [
      'oidc_nobody',
      ACME_PROVIDER,
      'Not%20a%20type',
      'order',
    ]) {
      expect(await page(`/identity-providers/${path}`), path).toContain(
        en.t('admin.providers.not-found.heading')
      );
    }
  });

  it('changes it only once approved, naming the version its page read', async () => {
    const { runApproved, refusedAtOnce, page } = await signedIn();
    const patch = { displayName: 'Workforce', hidden: true };
    expect(
      await refusedAtOnce(
        'upstreamProviders.update',
        at(WORKFORCE_PROVIDER, undefined, patch)
      )
    ).toMatchObject({ status: 428 });
    expect(
      await refusedAtOnce(
        'upstreamProviders.update',
        at(WORKFORCE_PROVIDER, '"1"', patch)
      )
    ).toMatchObject({ status: 412 });
    expect(
      await runApproved(
        'upstreamProviders.update',
        at(WORKFORCE_PROVIDER, '"3"', patch)
      )
    ).toMatchObject({ kind: 'done', status: 200, data: { version: 4 } });
    const html = await page(
      `/identity-providers/${WORKFORCE_PROVIDER}?done=updated`
    );
    expect(html).toContain(en.t('admin.providers.done.updated'));
    expect(html).toContain(en.t('admin.providers.state.hidden'));
  });

  it('ends the links of a provider that becomes another one, only when the change says so', async () => {
    const { runApproved, refusedAtOnce, seal, page } = await signedIn();
    const oidc = { issuer: 'https://other.example' };
    const sealed = await seal('upstreamProviders.update', WORKFORCE_PROVIDER);
    // The stored secret never goes to the new issuer.
    expect(
      await refusedAtOnce(
        'upstreamProviders.update',
        at(WORKFORCE_PROVIDER, '"3"', { oidc, unlinkCredentials: true })
      )
    ).toMatchObject({ status: 422 });
    expect(
      await refusedAtOnce(
        'upstreamProviders.update',
        at(WORKFORCE_PROVIDER, '"3"', { oidc, clientSecret: { sealed } })
      )
    ).toMatchObject({ status: 422 });
    expect(
      await runApproved(
        'upstreamProviders.update',
        at(WORKFORCE_PROVIDER, '"3"', {
          oidc,
          clientSecret: { sealed },
          unlinkCredentials: true,
        })
      )
    ).toMatchObject({ kind: 'done', data: { linkedCredentials: 0 } });
    expect(await page(`/identity-providers/${WORKFORCE_PROVIDER}`)).toContain(
      en.t('admin.providers.linked', { count: 0 })
    );
  });

  it('turns it off and deletes it only once approved', async () => {
    const { runApproved, page } = await signedIn();
    expect(
      await runApproved(
        'upstreamProviders.disable',
        at(WORKFORCE_PROVIDER, '"3"')
      )
    ).toMatchObject({ kind: 'done', data: { enabled: false } });
    const off = await page(
      `/identity-providers/${WORKFORCE_PROVIDER}?done=disabled`
    );
    expect(off).toContain(en.t('admin.providers.done.disabled'));
    expect(off).toContain(en.t('admin.providers.enable.open'));
    expect(
      await runApproved(
        'upstreamProviders.delete',
        at(WORKFORCE_PROVIDER, '"4"')
      )
    ).toMatchObject({ kind: 'done', status: 204 });
    const html = await page('/identity-providers?done=deleted');
    expect(html).toContain(escaped(en.t('admin.providers.done.deleted')));
    expect(html).not.toContain(`data-provider="${WORKFORCE_PROVIDER}"`);
  });
});

describe('the Mappers tab of a provider’s page', () => {
  const tab = `/identity-providers/${ACME_PROVIDER}?realm=${TENANT_REALM_ID}&tab=mappers`;

  it('lists the provider’s mappers and the default ones', async () => {
    const { page } = await signedIn();
    const html = await page(tab);
    expect(html).toContain(`data-mapper="${UPSTREAM_MAPPER_ID}"`);
    expect(html).toContain('org.department');
    expect(html).toContain(en.t('admin.mappers.create.open'));
    expect(html).toContain('data-default-mappers');
    expect(html).toContain(
      en.t('admin.providers.mappers.defaults.entry', {
        claim: 'name',
        attribute: 'name',
      })
    );
    // The form and the test are the Settings tab's.
    expect(html).not.toContain('data-provider-form');
    expect(
      await page(`/identity-providers/${WORKFORCE_PROVIDER}?tab=mappers`)
    ).toContain(en.t('admin.providers.mappers.none'));
  });

  it('adds, changes and deletes a mapper only once approved', async () => {
    const { runApproved, refusedAtOnce, page } = await signedIn();
    const path = { realmId: TENANT_REALM_ID, provider: ACME_PROVIDER };
    const pronouns = {
      name: 'Pronouns',
      definition: { claim: ['pronouns'], attribute: 'pronouns' },
    };
    for (const attribute of ['email', 'groups', 'emailVerified']) {
      expect(
        await refusedAtOnce('upstreamProviders.mappers.create', {
          path,
          body: { name: 'No', definition: { claim: ['x'], attribute } },
        }),
        attribute
      ).toMatchObject({ kind: 'refused', status: 400 });
    }
    expect(
      await refusedAtOnce('upstreamProviders.mappers.create', {
        path,
        body: {
          name: 'No',
          definition: { claim: ['x'], attribute: 'nickname' },
        },
      })
    ).toMatchObject({ kind: 'refused', status: 422 });
    const created = await runApproved('upstreamProviders.mappers.create', {
      path,
      body: pronouns,
    });
    expect(created).toMatchObject({
      kind: 'done',
      status: 201,
      data: { name: 'Pronouns' },
    });
    expect(await page(`${tab}&done=mapper-created`)).toContain(
      en.t('admin.mappers.done.created')
    );
    const mapper = { ...path, mapperId: UPSTREAM_MAPPER_ID };
    expect(
      await refusedAtOnce('upstreamProviders.mappers.update', {
        path: mapper,
        headers: { 'if-match': '"9"' },
        body: { name: 'Team' },
      })
    ).toMatchObject({ status: 412 });
    expect(
      await runApproved('upstreamProviders.mappers.update', {
        path: mapper,
        headers: { 'if-match': '"1"' },
        body: { name: 'Team' },
      })
    ).toMatchObject({ kind: 'done', data: { name: 'Team', version: 2 } });
    expect(
      await runApproved('upstreamProviders.mappers.delete', {
        path: mapper,
        headers: { 'if-match': '"2"' },
      })
    ).toMatchObject({ kind: 'done', status: 204 });
    expect(await page(tab)).not.toContain(UPSTREAM_MAPPER_ID);
  });
});

describe('the test of a provider', () => {
  it('answers the endpoints a sign-in uses, and asks for no approval', async () => {
    const { test, realm } = await signedIn();
    const answer = await test({ provider: WORKFORCE_PROVIDER });
    expect(answer.status).toBe(200);
    expect(await answer.json()).toMatchObject({
      kind: 'tested',
      test: {
        ok: true,
        endpoints: {
          source: 'discovery',
          token: 'https://login.workforce.example/token',
        },
      },
    });
    expect(realm.approvals()).toHaveLength(0);
  });

  it('says what the admin API refused', async () => {
    const { test } = await signedIn();
    expect(
      await (await test({ provider: 'oidc_nobody' })).json()
    ).toMatchObject({
      kind: 'refused',
      status: 404,
    });
    expect(
      await (await test({ provider: CAMPUS_PROVIDER })).json()
    ).toMatchObject({
      kind: 'refused',
      status: 422,
    });
  });

  it('takes a provider of a realm alone, from the console’s own pages, with the check value', async () => {
    const { test } = await signedIn();
    const provider = WORKFORCE_PROVIDER;
    expect((await test({ provider: 'https://attacker.example' })).status).toBe(
      400
    );
    expect((await test({ provider, realmId: 'x' })).status).toBe(400);
    expect((await test({ provider, csrf: 'forged' })).status).toBe(403);
    expect(
      (await test({ provider }, { origin: 'https://attacker.example' })).status
    ).toBe(403);
    expect(
      (
        await test({
          provider,
          padding: 'x'.repeat(MAX_PROVIDER_TEST_BODY_BYTES),
        })
      ).status
    ).toBe(413);
  });
});
