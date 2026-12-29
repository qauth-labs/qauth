import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  developerPortalToken,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  interactionIdOf,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE PASSWORD ROUTES ARE GONE (ADR-017 Decision 12, issue #711), end to end
 * against real Postgres and Redis: each one answers the 404 of a path the
 * server never had, to a request that would have been served before, and a
 * Bearer token at `/oauth/authorize` stands for nobody.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const CLIENT_ID = 'removed-routes-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const OWNER = 'owner@example.test';
const OTHER = 'other@example.test';

/** Each removed route, with a body it used to take. */
const REMOVED_ROUTES = [
  {
    method: 'POST',
    url: '/auth/login',
    payload: { email: OWNER, password: E2E_PASSWORD },
  },
  { method: 'POST', url: '/auth/logout', payload: undefined },
  {
    method: 'POST',
    url: '/auth/register',
    payload: { email: 'new@example.test', password: E2E_PASSWORD },
  },
  {
    method: 'POST',
    url: '/auth/verify',
    payload: { token: 'a'.repeat(64), password: E2E_PASSWORD },
  },
  // The link a mail of an earlier release carries, and the form its page sent.
  {
    method: 'GET',
    url: `/auth/verify?token=${'a'.repeat(64)}`,
    payload: undefined,
  },
  {
    method: 'POST',
    url: '/auth/verify/form',
    payload: { token: 'a'.repeat(64), password: E2E_PASSWORD },
  },
  {
    method: 'POST',
    url: '/auth/resend-verification',
    payload: { email: OWNER },
  },
] as const;

describe('the removed password routes (#711, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
  });

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /** A client with a stored consent of each user, so no consent step stands before the code. */
  async function seedClient(
    app: FastifyInstance,
    userIds: readonly string[]
  ): Promise<void> {
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    const client = await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Removed routes app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
    });
    for (const userId of userIds) {
      await app.repositories.oauthConsents.upsertGrant(
        realm.id,
        userId,
        client.id,
        ['openid']
      );
    }
  }

  /** `GET /oauth/authorize` of the client, with `headers`. */
  function authorize(app: FastifyInstance, headers: Record<string, string>) {
    return app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: 'openid',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        state: 'removed-state',
      }).toString()}`,
      headers,
    });
  }

  /** Who the stored authorization codes are for. */
  async function codeOwners(app: FastifyInstance): Promise<string[]> {
    const { rows } = await app.dbPool.query<{ user_id: string }>(
      `SELECT user_id FROM authorization_codes`
    );
    return rows.map((row) => row.user_id);
  }

  it.each(REMOVED_ROUTES)(
    '$method $url answers 404',
    async ({ method, url, payload }) => {
      const app = server();
      const userId = await registerPasswordAccount(app, OWNER);
      const token = await developerPortalToken(app, userId);

      const response = await app.inject({
        method,
        url,
        headers: { authorization: `Bearer ${token}` },
        ...(payload === undefined ? {} : { payload }),
      });

      expect(response.statusCode, response.body).toBe(404);
      expect(response.json<{ code: string }>().code).toBe('not_found');
      // Nothing was created, signed in or signed out on the way.
      const { rows } = await app.dbPool.query(`SELECT id FROM users`);
      expect(rows).toEqual([{ id: userId }]);
      expect(response.headers['set-cookie']).toBeUndefined();
    }
  );

  it('issues no code to a Bearer token alone: the person signs in', async () => {
    const app = server();
    const userId = await registerPasswordAccount(app, OWNER);
    await seedClient(app, [userId]);

    const response = await authorize(app, {
      authorization: `Bearer ${await developerPortalToken(app, userId)}`,
    });

    expect(response.statusCode, response.body).toBe(302);
    const { step } = await readInteractionStep(
      app,
      interactionIdOf(response, 'the authorization request')
    );
    expect(step).toBe(stepUrn('identifier'));
    expect(await codeOwners(app)).toEqual([]);
  });

  it('does not let a Bearer token replace the session of the browser', async () => {
    const app = server();
    const ownerId = await registerPasswordAccount(app, OWNER);
    const otherId = await registerPasswordAccount(app, OTHER);
    await seedClient(app, [ownerId, otherId]);
    const jar = await signInWithPassword(app, OWNER);

    const response = await authorize(app, {
      cookie: jar.header() as string,
      authorization: `Bearer ${await developerPortalToken(app, otherId)}`,
    });

    expect(response.statusCode, response.body).toBe(302);
    const location = new URL(response.headers['location'] as string);
    expect(location.searchParams.get('code')).not.toBeNull();
    expect(await codeOwners(app)).toEqual([ownerId]);
  });
});
