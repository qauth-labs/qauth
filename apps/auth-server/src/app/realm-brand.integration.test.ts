import {
  ACCOUNT_API_AUDIENCE,
  ACCOUNT_API_PREFIX,
} from '@qauth-labs/shared-account-contract';
import {
  INTERACTION_API_PREFIX,
  INTERACTION_OPENAPI,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import {
  componentValidator,
  describeErrors,
} from '@qauth-labs/shared-interaction-contract/src/testing/schema-validator';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  provisionRealmKeys,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { rgbaPng } from '../testing/png-fixtures';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE REALM'S BRAND AND ITS OWN TEXTS ON THE PAGES PEOPLE SEE (#1599, ADR-019
 * Decisions 5 and 7, ADR-020 forks C and F), against a real Postgres and Redis:
 *
 * - two realms on one server, one with a brand and one without: each step read
 *   carries its own realm's brand, the second the defaults, and what an admin
 *   saves is on the next read;
 * - the logo route serves a realm's logo on that realm's origin alone, and
 *   answers 404 for a realm with none;
 * - the realm's texts are on the step reads of its sign-in pages, never on a
 *   consent, and on the account API for its account console.
 *
 * An interaction starts through a test route, as the authorization endpoint
 * starts one. What the pages draw of these reads is checked in Chromium
 * (`apps/ui-checks/e2e/csp.e2e.ts`).
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const PLAIN = { name: 'plain', host: 'plain.example.com' };
const HEADING = 'ceremony.sign-in.identifier.heading';

const BRAND_POLICIES = {
  colors: { light: { primary: '#0f766e', background: '#ffffff' }, dark: null },
  font: 'inter',
  darkMode: false,
  links: { terms: 'https://example.com/terms', privacy: null, help: null },
  strings: {
    en: { name: 'Example Clinic', title: 'Sign in to Example Clinic' },
  },
} as const;

/** The step read of a realm that set nothing. */
const DEFAULT_BRAND = { font: 'system', darkMode: 'enabled' };

const OVERRIDES = {
  en: {
    [HEADING]: 'Welcome back',
    'ui.dialog.close': 'Close this',
    'account.overview.heading': 'Everything about you',
  },
};

interface StepReadBody {
  readonly step: string;
  readonly brand: {
    readonly logo?: { readonly light: { readonly url: string } };
  };
  readonly textOverrides?: unknown;
}

describe('the realm’s brand and texts (#1599, real containers)', () => {
  const validate =
    componentValidator(INTERACTION_OPENAPI).schema('Interaction');
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let branded = { id: '', issuer: '', host: '' };

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}), routes: startRoute }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    branded = {
      id: realm.id,
      issuer: realm.issuer,
      host: new URL(realm.issuer).host,
    };
    await app().repositories.realms.createWithPrimaryHost(
      { name: PLAIN.name, issuer: `https://${PLAIN.host}`, enabled: true },
      PLAIN.host
    );
    await provisionRealmKeys(app(), PLAIN.name);
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** Start an interaction of the request's realm at the identifier step, or at a consent. */
  function startRoute(server: FastifyInstance): void {
    server.post<{ Params: { step: string } }>(
      '/test/interactions/:step',
      { config: { surface: 'browser' } },
      async (request, reply) => {
        // Imported here, after the boot reset the module registry, so this is
        // the instance the app loaded.
        const { startInteraction } = await import('./helpers/interaction');
        const consent = request.params.step === 'consent';
        return startInteraction(request, reply, {
          request: {
            response_type: 'code' as const,
            client_id: 'realm-brand-client',
            redirect_uri: 'https://client.example.com/callback',
            code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
            code_challenge_method: 'S256' as const,
            state: 'af0ifjsldkj',
            scope: 'openid',
            resource: undefined,
          },
          step: consent
            ? {
                name: stepUrn('consent'),
                params: {
                  scopes: [
                    {
                      scope: 'openid',
                      text: 'Verify your identity',
                      sensitive: false,
                      dangerous: false,
                    },
                  ],
                  resources: [],
                  remember_default: true,
                },
                alternatives: [],
              }
            : { name: stepUrn('identifier'), params: {}, alternatives: [] },
          ...(consent
            ? {
                client: {
                  kind: 'unverified' as const,
                  redirect: {
                    target: 'host' as const,
                    host: 'client.example.com',
                  },
                  declaredName: 'Notes',
                  newClient: false,
                },
              }
            : {}),
        });
      }
    );
  }

  /** The step read of a new interaction at `step` on `host`, which holds to the contract. */
  async function stepReadOn(
    host: string,
    step = 'identifier'
  ): Promise<StepReadBody> {
    const started = await app().inject({
      method: 'POST',
      url: `/test/interactions/${step}`,
      headers: { host },
    });
    expect(started.statusCode, started.body).toBe(200);
    const read = await app().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${started.json<{ id: string }>().id}`,
      headers: { host },
    });
    expect(read.statusCode, read.body).toBe(200);
    expect(validate(read.json()), describeErrors(validate)).toBe(true);
    return read.json<StepReadBody>();
  }

  /** Save `patch` as the realm's policies, at the version they have now. */
  async function savePolicies(realmId: string, patch: unknown): Promise<void> {
    const current = await app().policyStore.get(realmId);
    if (current === undefined)
      throw new Error(`no policies for realm ${realmId}`);
    await app().policyStore.update(
      realmId,
      patch as Parameters<FastifyInstance['policyStore']['update']>[1],
      { expectedVersion: current.version }
    );
  }

  /** A caller of the admin API's logo operations: an editor of the branded realm. */
  async function logoEditor() {
    const admin = booted?.admin;
    if (admin === undefined) throw new Error('admin listener not booted');
    const operator = { id: branded.id, issuer: branded.issuer };
    const userId = (
      await app().repositories.users.create(
        { realmId: operator.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'editor' },
      targetRealmId: operator.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), operator, {
      sub: userId,
      clientId: 'admin-console',
      aud: API_FAMILY_AUDIENCES.admin,
      scope: ADMIN_SCOPE_LIST.join(' '),
    });
    return async (
      method: 'PUT' | 'DELETE',
      scheme: 'light' | 'dark',
      image?: Buffer,
      ifMatch = '"none"'
    ): Promise<LightMyRequestResponse> => {
      const url = `/admin/v1-rc.0/realms/${operator.id}/brand/logos/${scheme}`;
      const response = await admin.inject({
        method,
        url,
        headers: {
          ...(await adminCallHeaders(token, method, url)),
          'if-match': ifMatch,
        },
        ...(image === undefined
          ? {}
          : { payload: { image: image.toString('base64') } }),
      });
      expect(response.statusCode, response.body).toBe(
        method === 'PUT' ? 200 : 204
      );
      return response;
    };
  }

  /** What a browser gets at `path` of `host`. */
  const served = (path: string, host: string) =>
    app().inject({ method: 'GET', url: path, headers: { host } });

  // Acceptance criterion: two realms on one server, one with a brand and one without.
  it('puts each realm’s own brand in its step reads, and the defaults for the realm that set none', async () => {
    const send = await logoEditor();
    const light = (await send('PUT', 'light', rgbaPng(120, 40))).json<{
      sha256: string;
    }>();
    const dark = (await send('PUT', 'dark', rgbaPng(60, 20))).json<{
      sha256: string;
    }>();
    await savePolicies(branded.id, { brand: BRAND_POLICIES });

    expect((await stepReadOn(branded.host)).brand).toEqual({
      logo: {
        light: {
          url: `/interaction/v1-rc.0/brand/logo/${light.sha256}`,
          width: 120,
          height: 40,
        },
        dark: {
          url: `/interaction/v1-rc.0/brand/logo/${dark.sha256}`,
          width: 60,
          height: 20,
        },
      },
      colors: { light: BRAND_POLICIES.colors.light },
      font: 'inter',
      links: { terms: 'https://example.com/terms' },
      strings: BRAND_POLICIES.strings,
      darkMode: 'disabled',
    });
    expect((await stepReadOn(PLAIN.host)).brand).toEqual(DEFAULT_BRAND);

    // What the admin saves next is on the next read.
    await savePolicies(branded.id, { brand: { darkMode: true } });
    expect((await stepReadOn(branded.host)).brand).toMatchObject({
      darkMode: 'enabled',
    });
  });

  // Acceptance criterion: the logo on that realm's origin only, and 404 for a realm with none.
  it('serves the logo the step read names on the realm’s own origin alone, and a changed logo at once', async () => {
    const send = await logoEditor();
    const first = await send('PUT', 'light', rgbaPng(120, 40));
    const firstPath =
      (await stepReadOn(branded.host)).brand.logo?.light.url ?? '';
    const picture = await served(firstPath, branded.host);
    expect(picture.statusCode, picture.body).toBe(200);
    const { rows } = await app().dbPool.query<{ image: Buffer }>(
      "SELECT image FROM realm_brand_logos WHERE realm_id = $1 AND scheme = 'light'",
      [branded.id]
    );
    expect(picture.rawPayload.equals(defined(rows[0]).image)).toBe(true);
    expect(picture.headers).toMatchObject({
      'content-type': 'image/png',
      'cache-control': 'public, max-age=31536000, immutable',
      'x-content-type-options': 'nosniff',
      'content-security-policy':
        "default-src 'none'; frame-ancestors 'none'; sandbox",
    });
    expect(picture.headers['set-cookie']).toBeUndefined();

    // The other realm has no logo, and does not serve this one.
    const elsewhere = await served(firstPath, PLAIN.host);
    expect(elsewhere.statusCode, elsewhere.body).toBe(404);
    expect(elsewhere.headers['cache-control'] ?? '').not.toMatch(
      /public|immutable/
    );

    // A changed logo has a new address, which the next read names; the old one is gone.
    await send('PUT', 'light', rgbaPng(90, 30), String(first.headers['etag']));
    const secondPath =
      (await stepReadOn(branded.host)).brand.logo?.light.url ?? '';
    expect(secondPath).not.toBe(firstPath);
    expect((await served(secondPath, branded.host)).statusCode).toBe(200);
    expect((await served(firstPath, branded.host)).statusCode).toBe(404);

    await send('DELETE', 'light');
    expect((await stepReadOn(branded.host)).brand).toEqual(DEFAULT_BRAND);
    expect((await served(secondPath, branded.host)).statusCode).toBe(404);
  });

  // Acceptance criterion: an override never changes the consent (nor the sign-out or the
  // approval, which `helpers/realm-brand.test.ts` holds beside it).
  it('puts the realm’s texts in its sign-in pages’ reads, never in a consent’s', async () => {
    await savePolicies(branded.id, { localization: { overrides: OVERRIDES } });

    expect((await stepReadOn(branded.host)).textOverrides).toEqual({
      en: { [HEADING]: 'Welcome back', 'ui.dialog.close': 'Close this' },
    });
    expect(await stepReadOn(branded.host, 'consent')).not.toHaveProperty(
      'textOverrides'
    );
    expect(await stepReadOn(PLAIN.host)).not.toHaveProperty('textOverrides');
  });

  it('gives the account console its own realm’s texts, with the person’s token alone', async () => {
    await savePolicies(branded.id, { localization: { overrides: OVERRIDES } });
    const userId = await registerPasswordAccount(
      app(),
      'realm-brand@example.com'
    );
    const read = (host: string, bearer?: string) =>
      app().inject({
        method: 'GET',
        url: `${ACCOUNT_API_PREFIX}/text-overrides`,
        headers: {
          host,
          ...(bearer === undefined
            ? {}
            : { authorization: `Bearer ${bearer}` }),
        },
      });
    const token = await signTestAccessToken(
      app(),
      { id: branded.id },
      {
        sub: userId,
        clientId: 'account-console',
        aud: ACCOUNT_API_AUDIENCE,
        scope: 'qauth:account:read',
      }
    );

    const texts = await read(branded.host, token);
    expect(texts.statusCode, texts.body).toBe(200);
    expect(texts.json()).toEqual({
      overrides: {
        en: {
          'ui.dialog.close': 'Close this',
          'account.overview.heading': 'Everything about you',
        },
      },
    });
    expect((await read(branded.host)).statusCode).toBe(401);
    // Another realm's origin takes no token of this one.
    expect((await read(PLAIN.host, token)).statusCode).toBe(401);
  });
});
