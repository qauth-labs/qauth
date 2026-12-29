import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import path from 'node:path';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { NOT_VALID_BEFORE_MARGIN_MS } from './helpers/client-validity';

/**
 * WHAT A CLIENT HELD BEFORE ITS SUSPENSION STAYS REFUSED AFTER THE
 * SUSPENSION LIFTS (#1111), end to end against real Postgres and Redis.
 *
 * A suspension by the tool or the admin API revokes the client's refresh
 * tokens and spends its codes (#893), but its access tokens worked until they
 * expired, and a suspension and a lift by hand brought everything back.
 * Suspending a client now records `oauth_clients.not_valid_before` (the
 * triggers of migration 0085), however it is suspended, and every refresh
 * token, code and access token issued to the client before it is refused for
 * good. What the client is issued after the lift works, and the account's
 * browser session, which is no client's, is not ended.
 *
 * Disabling a realm stays a pause: enabling it again brings back every
 * session and token the realm held, and no time is recorded for it.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const CLIENT_ID = 'cut-off-native-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email'];
const EMAIL = 'cut-off-owner@example.test';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const RESOURCE_SERVER_ID = 'cut-off-resource-server';
const RESOURCE_SERVER_SECRET =
  'cut-off-resource-server-secret-of-sufficient-length';
const DB_LIB = path.resolve(process.cwd(), 'libs/infra/db');
const TSX_CLI = createRequire(path.join(DB_LIB, 'package.json')).resolve(
  'tsx/cli'
);
const REFUSAL = 'issued_before_client_suspension';

/** What a signed-in browser and its client hold. */
interface Held {
  readonly cookie: string;
  readonly accessToken: string;
  readonly refreshToken: string;
}

describe('a lifted client suspension brings back nothing it held; a realm enabled again brings back all (#1111, real containers)', () => {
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

  /** The booted auth server; only called from a test that was not skipped. */
  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /**
   * A verified account, a public client it has already granted its scopes
   * (so `/oauth/authorize` answers with a code at once), and a confidential
   * resource server that introspects the client's tokens.
   */
  async function seed(app: FastifyInstance): Promise<void> {
    const userId = await registerPasswordAccount(app, EMAIL);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    const client = await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Cut-off native app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
    });
    await app.repositories.oauthConsents.upsertGrant(
      realm.id,
      userId,
      client.id,
      SCOPES
    );
    await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: RESOURCE_SERVER_ID,
      clientSecretHash: await app.passwordHasher.hashPassword(
        RESOURCE_SERVER_SECRET
      ),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Cut-off resource server',
      redirectUris: [],
      grantTypes: ['client_credentials'],
      audience: [CLIENT_ID],
      enabled: true,
    });
  }

  /** `GET /oauth/authorize` with `cookie`: the code it gives, and its PKCE verifier. */
  async function obtainCode(
    app: FastifyInstance,
    cookie: string
  ): Promise<{ code: string; verifier: string }> {
    const pkce = pkcePair();
    const response = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'cut-off-state',
      }).toString()}`,
      headers: { cookie },
    });
    expect(response.statusCode).toBe(302);
    const code = new URL(
      response.headers['location'] as string
    ).searchParams.get('code');
    if (code === null)
      throw new Error(`no code in ${response.headers['location']}`);
    return { code, verifier: pkce.verifier };
  }

  /** A form-encoded `POST /oauth/token`. */
  function tokenRequest(
    app: FastifyInstance,
    form: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams(form).toString(),
    });
  }

  /** Redeem `code` as the public client. */
  function redeem(
    app: FastifyInstance,
    pending: { code: string; verifier: string }
  ): Promise<LightMyRequestResponse> {
    return tokenRequest(app, {
      grant_type: 'authorization_code',
      code: pending.code,
      client_id: CLIENT_ID,
      code_verifier: pending.verifier,
      redirect_uri: REDIRECT_URI,
    });
  }

  /** Use `refreshToken` as the public client. */
  function refresh(
    app: FastifyInstance,
    refreshToken: string
  ): Promise<LightMyRequestResponse> {
    return tokenRequest(app, {
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: CLIENT_ID,
    });
  }

  /** Run the code flow with `cookie`: what the client holds. */
  async function obtainTokens(
    app: FastifyInstance,
    cookie: string
  ): Promise<Held> {
    const tokens = await redeem(app, await obtainCode(app, cookie));
    expect(tokens.statusCode, tokens.body).toBe(200);
    const body = tokens.json() as {
      access_token: string;
      refresh_token: string;
    };
    return {
      cookie,
      accessToken: body.access_token,
      refreshToken: body.refresh_token,
    };
  }

  /** Sign in on the hosted page, then run the code flow. */
  async function signInAndObtainTokens(app: FastifyInstance): Promise<Held> {
    const jar = await signInWithPassword(app, EMAIL);
    return obtainTokens(app, jar.header() as string);
  }

  /** Suspend the client or lift its suspension as an operator does by hand. */
  async function setSuspendedByHand(
    app: FastifyInstance,
    suspended: boolean
  ): Promise<void> {
    await app.dbPool.query(
      'UPDATE oauth_clients SET suspended = $1 WHERE client_id = $2',
      [suspended, CLIENT_ID]
    );
  }

  /** Run the `db:suspend-oauth-client` operator tool as an operator does: its exit code. */
  async function runSuspensionTool(lift: boolean): Promise<number | null> {
    if (!infra) throw new Error('infrastructure not started');
    const child = spawn(
      process.execPath,
      [
        TSX_CLI,
        'src/scripts/suspend-oauth-client.ts',
        `--realm=${E2E_REALM_NAME}`,
        `--client-id=${CLIENT_ID}`,
        ...(lift ? ['--lift'] : []),
      ],
      {
        cwd: DB_LIB,
        env: {
          PATH: process.env['PATH'] ?? '',
          DATABASE_URL: infra.postgres.connectionString,
        },
        stdio: 'ignore',
      }
    );
    return new Promise<number | null>((resolve, reject) => {
      child.on('error', reject);
      child.on('close', resolve);
    });
  }

  async function notValidBefore(app: FastifyInstance): Promise<number | null> {
    const { rows } = await app.dbPool.query<{
      not_valid_before: string | null;
    }>('SELECT not_valid_before FROM oauth_clients WHERE client_id = $1', [
      CLIENT_ID,
    ]);
    const value = rows[0]?.not_valid_before;
    return value === null || value === undefined ? null : Number(value);
  }

  /**
   * Wait out the check's margin, so a credential issued before this call
   * counts as issued before a suspension after it only because it was, not
   * because it falls within the margin.
   */
  async function waitPastMargin(): Promise<void> {
    await new Promise((resolve) =>
      setTimeout(resolve, NOT_VALID_BEFORE_MARGIN_MS + 100)
    );
  }

  /**
   * Wait until a credential issued now counts as issued after the
   * suspension: past `not_valid_before`, the margin, and the second an access
   * token's `iat` drops.
   */
  async function waitPastSuspension(app: FastifyInstance): Promise<void> {
    const suspendedAt = await notValidBefore(app);
    if (suspendedAt === null) throw new Error('the client was never suspended');
    const wait =
      suspendedAt + NOT_VALID_BEFORE_MARGIN_MS + 1000 + 50 - Date.now();
    if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
  }

  /** Disable or enable the realm by hand, the only way there is, and drop the resolver's cache of it. */
  async function setRealmEnabled(
    app: FastifyInstance,
    enabled: boolean
  ): Promise<void> {
    await app.dbPool.query('UPDATE realms SET enabled = $1 WHERE name = $2', [
      enabled,
      E2E_REALM_NAME,
    ]);
    app.realmHostCache.clear();
  }

  /** `POST /oauth/introspect` by the resource server: the `active` member. */
  async function introspect(
    app: FastifyInstance,
    accessToken: string
  ): Promise<unknown> {
    const response = await app.inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: FORM,
      payload: new URLSearchParams({
        token: accessToken,
        client_id: RESOURCE_SERVER_ID,
        client_secret: RESOURCE_SERVER_SECRET,
      }).toString(),
    });
    expect(response.statusCode).toBe(200);
    return (response.json() as { active: unknown }).active;
  }

  /** `GET /oauth/userinfo` with `accessToken`: the status. */
  async function userinfoStatus(
    app: FastifyInstance,
    accessToken: string
  ): Promise<number> {
    const response = await app.inject({
      method: 'GET',
      url: '/oauth/userinfo',
      headers: { authorization: `Bearer ${accessToken}` },
    });
    return response.statusCode;
  }

  /** The `reason` of every event of `type`, in the order they were recorded. */
  async function reasonsOf(
    app: FastifyInstance,
    type: string
  ): Promise<unknown[]> {
    const { rows } = await app.dbPool.query<{ data: Record<string, unknown> }>(
      'SELECT data FROM events WHERE type = $1 ORDER BY seq',
      [type]
    );
    return rows.map((row) => row.data['reason']);
  }

  it('ends the access tokens of a client that is deleted, suspended before or not', async () => {
    const app = server();
    for (const suspended of [true, false]) {
      await resetE2eState(app);
      await seed(app);
      const held = await signInAndObtainTokens(app);
      expect(await introspect(app, held.accessToken)).toBe(true);
      expect(await userinfoStatus(app, held.accessToken)).toBe(200);

      if (suspended) await setSuspendedByHand(app, true);
      await app.dbPool.query('DELETE FROM oauth_clients WHERE client_id = $1', [
        CLIENT_ID,
      ]);
      expect(
        await introspect(app, held.accessToken),
        `suspended: ${suspended}`
      ).toBe(false);
      expect(await userinfoStatus(app, held.accessToken)).toBe(401);
    }
  });

  it('refuses the refresh token, the code and the access token held before a suspension by hand, once lifted by hand', async () => {
    const app = server();
    await seed(app);
    const held = await signInAndObtainTokens(app);
    const pending = await obtainCode(app, held.cookie);
    expect(await introspect(app, held.accessToken)).toBe(true);
    await waitPastMargin();

    // Suspended and lifted by hand, with nothing used in between: neither
    // UPDATE revokes anything.
    await setSuspendedByHand(app, true);
    await setSuspendedByHand(app, false);
    expect(await notValidBefore(app)).not.toBeNull();

    const refreshed = await refresh(app, held.refreshToken);
    expect(refreshed.statusCode).toBe(400);
    expect(refreshed.json()).toMatchObject({ error: 'invalid_grant' });
    const { rows: tokens } = await app.dbPool.query<{
      revoked_reason: string | null;
    }>(
      `SELECT revoked_reason FROM refresh_tokens
        WHERE oauth_client_id = (SELECT id FROM oauth_clients WHERE client_id = $1)`,
      [CLIENT_ID]
    );
    expect(tokens).toEqual([{ revoked_reason: REFUSAL }]);

    const redeemed = await redeem(app, pending);
    expect(redeemed.statusCode).toBe(400);
    expect(redeemed.json()).toMatchObject({ error: 'invalid_grant' });
    expect(
      await reasonsOf(app, 'urn:qauth:event:token.request_failed:v1-rc.0')
    ).toEqual([REFUSAL, REFUSAL]);

    expect(await introspect(app, held.accessToken)).toBe(false);
    expect(
      await reasonsOf(app, 'urn:qauth:event:token.introspection_failed:v1-rc.0')
    ).toEqual([REFUSAL]);
    expect(await userinfoStatus(app, held.accessToken)).toBe(401);
    // The refusal is for good: the token stays refused, as a revoked one.
    expect((await refresh(app, held.refreshToken)).statusCode).toBe(400);
  }, 60_000);

  it('accepts what the client is issued after the lift, from the browser session it did not end', async () => {
    const app = server();
    await seed(app);
    const old = await signInAndObtainTokens(app);
    await waitPastMargin();
    await setSuspendedByHand(app, true);
    await setSuspendedByHand(app, false);
    await waitPastSuspension(app);

    // The browser session is the account's: the client's suspension did not
    // end it, and it obtains a code at once.
    const fresh = await obtainTokens(app, old.cookie);

    expect((await refresh(app, fresh.refreshToken)).statusCode).toBe(200);
    expect(await introspect(app, fresh.accessToken)).toBe(true);
    expect(await userinfoStatus(app, fresh.accessToken)).toBe(200);
    // What was held before stays refused beside it.
    expect((await refresh(app, old.refreshToken)).statusCode).toBe(400);
    expect(await introspect(app, old.accessToken)).toBe(false);
  }, 60_000);

  it('refuses an access token issued before a suspension by the tool, once the tool lifts it', async () => {
    const app = server();
    await seed(app);
    const held = await signInAndObtainTokens(app);
    expect(await introspect(app, held.accessToken)).toBe(true);
    await waitPastMargin();

    expect(await runSuspensionTool(false)).toBe(0);
    // While the suspension lasts, the access token is already refused.
    expect(await introspect(app, held.accessToken)).toBe(false);
    expect(await runSuspensionTool(true)).toBe(0);

    expect(await introspect(app, held.accessToken)).toBe(false);
    expect(await userinfoStatus(app, held.accessToken)).toBe(401);
    expect((await refresh(app, held.refreshToken)).statusCode).toBe(400);
  }, 60_000);

  it('refuses a code issued while the suspending transaction was still open', async () => {
    const app = server();
    await seed(app);
    const jar = await signInWithPassword(app, EMAIL);
    const cookie = jar.header() as string;
    const operator = await app.dbPool.connect();
    let pending: { code: string; verifier: string } | undefined;
    try {
      await operator.query('BEGIN');
      await operator.query(
        'UPDATE oauth_clients SET suspended = true WHERE client_id = $1',
        [CLIENT_ID]
      );
      // Until the commit every other transaction reads the client as not
      // suspended: authorize issues it a code, past the margin of the time
      // the row changed.
      await waitPastMargin();
      pending = await obtainCode(app, cookie);
      await operator.query('COMMIT');
    } catch (error) {
      // Released with its transaction open, the client would keep the row
      // lock in the pool and stall the tests after this one.
      await operator.query('ROLLBACK');
      throw error;
    } finally {
      operator.release();
    }
    if (pending === undefined) throw new Error('authorize issued no code');
    await setSuspendedByHand(app, false);

    const redeemed = await redeem(app, pending);
    expect(redeemed.statusCode).toBe(400);
    expect(redeemed.json()).toMatchObject({ error: 'invalid_grant' });
    expect(
      await reasonsOf(app, 'urn:qauth:event:token.request_failed:v1-rc.0')
    ).toEqual([REFUSAL]);
  }, 60_000);

  it('brings back what a realm held when it is enabled again: disabling a realm is a pause', async () => {
    const app = server();
    await seed(app);
    const held = await signInAndObtainTokens(app);
    await waitPastMargin();

    await setRealmEnabled(app, false);
    try {
      // While it is off, no request reaches the realm.
      expect((await refresh(app, held.refreshToken)).statusCode).toBe(421);
    } finally {
      await setRealmEnabled(app, true);
    }

    // A realm records no time: it has no such column.
    const { rows } = await app.dbPool.query(
      `SELECT 1 FROM information_schema.columns
        WHERE table_name = 'realms' AND column_name = 'not_valid_before'`
    );
    expect(rows).toEqual([]);
    expect(await introspect(app, held.accessToken)).toBe(true);
    expect(await userinfoStatus(app, held.accessToken)).toBe(200);
    expect((await refresh(app, held.refreshToken)).statusCode).toBe(200);
    // The browser session is back too: it obtains a code at once.
    await obtainCode(app, held.cookie);
  }, 60_000);

  it('records nothing when the owner switches the client off and on: that is a pause', async () => {
    const app = server();
    await seed(app);
    const held = await signInAndObtainTokens(app);
    await waitPastMargin();

    await app.dbPool.query(
      'UPDATE oauth_clients SET enabled = false WHERE client_id = $1',
      [CLIENT_ID]
    );
    await app.dbPool.query(
      'UPDATE oauth_clients SET enabled = true WHERE client_id = $1',
      [CLIENT_ID]
    );

    expect(await notValidBefore(app)).toBeNull();
    expect((await refresh(app, held.refreshToken)).statusCode).toBe(200);
    expect(await introspect(app, held.accessToken)).toBe(true);
  }, 60_000);
});
