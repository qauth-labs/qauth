import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  developerPortalToken,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { plantTree } from '../testing/planted-trees';

/**
 * WHAT AN OWNER'S CHANGE OF A CLIENT MAY DO, on the deprecated
 * `/api/clients` and the developer API alike, against a real Postgres and
 * Redis:
 *
 * - a client that leaves its secret and returns to one has none of its old
 *   secrets;
 * - `client_credentials` is not added to a client that holds more than its
 *   owner could give it;
 * - a change decides on the client as it is when it is written;
 * - a deletion ends the client's nodes in Authority Trees with it;
 * - a client holds a bounded number of static API keys.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const REDIRECT_URI = 'https://app.example.com/cb';
/** A scope no developer may ask for: the realm's allowlist does not hold it. */
const OPERATOR_SCOPE = 'reports:read';

type Route = 'the deprecated route' | 'the developer API';
const ROUTES: readonly Route[] = ['the deprecated route', 'the developer API'];

describe("an owner's changes of a client (real containers)", () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let accounts = 0;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      REGISTER_CLIENT_RATE_LIMIT: '10000',
    });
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
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** The portal's token for a new verified account. */
  async function developer(): Promise<string> {
    const email = `owner-${++accounts}-${Date.now()}@example.com`;
    return developerPortalToken(
      app(),
      await registerPasswordAccount(app(), email)
    );
  }

  function call(
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE',
    url: string,
    token: string,
    options: {
      payload?: string | object;
      headers?: Record<string, string>;
    } = {}
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method,
      url,
      headers: { authorization: `Bearer ${token}`, ...options.headers },
      ...(options.payload === undefined ? {} : { payload: options.payload }),
    });
  }

  interface Created {
    readonly id: string;
    readonly clientId: string;
    readonly clientSecret: string;
  }

  /** A confidential client its owner creates. */
  async function confidentialClient(token: string): Promise<Created> {
    const response = await call('POST', '/api/clients', token, {
      payload: {
        name: 'Reports',
        redirectUris: [REDIRECT_URI],
        scopes: ['openid'],
        tokenEndpointAuthMethod: 'client_secret_post',
      },
    });
    expect(response.statusCode, response.body).toBe(201);
    return response.json<Created>();
  }

  interface Change {
    readonly scopes?: readonly string[];
    readonly grantTypes?: readonly string[];
    readonly method?: string;
  }

  /** The owner's change of `client` through `route`. */
  async function change(
    route: Route,
    token: string,
    client: Created,
    { scopes, grantTypes, method }: Change
  ): Promise<LightMyRequestResponse> {
    if (route === 'the deprecated route') {
      return call('PATCH', `/api/clients/${client.id}`, token, {
        payload: { scopes, grantTypes, tokenEndpointAuthMethod: method },
      });
    }
    const url = `/developer/v1-rc.1/clients/${client.id}`;
    const read = await call('GET', url, token);
    return call('PATCH', url, token, {
      payload: JSON.stringify({
        scopes,
        grant_types: grantTypes,
        token_endpoint_auth_method: method,
      }),
      headers: {
        'content-type': 'application/merge-patch+json',
        'if-match': String(read.headers['etag']),
      },
    });
  }

  function tokenAsItself(
    client: Created,
    scope: string
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: client.clientSecret,
        scope,
      }).toString(),
    });
  }

  /** An operator's write of the client's row. */
  async function asOperator(
    client: Created,
    columns: { scopes?: string[]; audience?: string[] }
  ) {
    for (const [column, value] of Object.entries(columns)) {
      await app().dbPool.query(
        `UPDATE oauth_clients SET ${column} = $1::jsonb WHERE id = $2`,
        [JSON.stringify(value), client.id]
      );
    }
  }

  const MACHINE_GRANTS = [
    'authorization_code',
    'refresh_token',
    'client_credentials',
  ];

  it.each(ROUTES)(
    '%s: an old secret is not accepted after a return to a secret method',
    async (route) => {
      const token = await developer();
      const client = await confidentialClient(token);
      expect(
        (await change(route, token, client, { grantTypes: MACHINE_GRANTS }))
          .statusCode
      ).toBe(200);
      expect((await tokenAsItself(client, 'openid')).statusCode).toBe(200);

      for (const method of ['private_key_jwt', 'client_secret_post']) {
        const changed = await change(route, token, client, { method });
        if (method === 'private_key_jwt' && changed.statusCode === 400) {
          // An owner names no key set here: `none` is the other way off a secret.
          const grants = ['authorization_code', 'refresh_token'];
          const off = await change(route, token, client, {
            method: 'none',
            grantTypes: grants,
          });
          expect(off.statusCode, off.body).toBe(200);
        } else {
          expect(changed.statusCode, changed.body).toBe(200);
        }
      }
      await change(route, token, client, { grantTypes: MACHINE_GRANTS });

      const answer = await tokenAsItself(client, 'openid');
      expect(answer.statusCode, answer.body).toBe(401);
      expect(answer.json()).toMatchObject({ error: 'invalid_client' });
    }
  );

  it.each(ROUTES)(
    '%s: a client the owner deletes takes its nodes out of every Authority Tree, and stays when they cannot be ended (#1725)',
    async (route) => {
      const token = await developer();
      const client = await confidentialClient(token);
      const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
      const realmId = String(realm?.id);
      const own = await plantTree(app(), realmId, {
        root: { client: client.clientId },
        child: { client: 'another', under: 'root' },
      });
      const other = await plantTree(app(), realmId, {
        root: { client: 'another' },
        child: { client: client.clientId, under: 'root' },
        below: { client: 'another', under: 'child' },
        beside: { client: 'another', under: 'root' },
      });
      const remove = () =>
        call(
          'DELETE',
          route === 'the deprecated route'
            ? `/api/clients/${client.id}`
            : `/developer/v1-rc.1/clients/${client.id}`,
          token
        );

      await app().dbPool.query(
        `CREATE FUNCTION walk_fails() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'the walk fails'; END; $$;
         CREATE TRIGGER walk_fails BEFORE UPDATE ON agent_token_ledger
           FOR EACH ROW EXECUTE FUNCTION walk_fails();`
      );
      try {
        expect((await remove()).statusCode).toBe(500);
      } finally {
        await app().dbPool.query('DROP FUNCTION walk_fails() CASCADE');
      }
      expect(
        (await call('GET', `/developer/v1-rc.1/clients/${client.id}`, token))
          .statusCode
      ).toBe(200);
      expect(await own.left()).toHaveLength(2);

      const removed = await remove();
      expect(removed.statusCode, removed.body).toBeLessThan(300);
      expect(await own.left()).toEqual([]);
      expect(await other.left()).toEqual(['root', 'beside']);
      for (const tree of [own, other])
        expect(await tree.reasons()).toEqual(['client_deleted']);
    }
  );

  describe.each(ROUTES)(
    'client_credentials added by the owner, %s',
    (route) => {
      it.each([
        [
          'a scope',
          { scopes: ['openid', OPERATOR_SCOPE] },
          `openid ${OPERATOR_SCOPE}`,
        ],
        [
          'an audience',
          { audience: ['https://reports.example.com'] },
          'openid',
        ],
      ])(
        'is refused on a client an operator gave %s',
        async (_what, columns, scope) => {
          const token = await developer();
          const client = await confidentialClient(token);
          await asOperator(client, columns);

          const refused = await change(route, token, client, {
            grantTypes: MACHINE_GRANTS,
          });
          expect(refused.statusCode, refused.body).toBeGreaterThanOrEqual(400);
          expect(refused.statusCode).toBeLessThan(500);

          const answer = await tokenAsItself(client, scope);
          expect(answer.statusCode, answer.body).toBe(400);
        }
      );

      it('is taken with a change that gives the scope up, or a list an operator set', async () => {
        const token = await developer();
        const client = await confidentialClient(token);
        await asOperator(client, { scopes: ['openid', OPERATOR_SCOPE] });
        const dropped = await change(route, token, client, {
          scopes: ['openid'],
          grantTypes: MACHINE_GRANTS,
        });
        expect(dropped.statusCode, dropped.body).toBe(200);

        const listed = await confidentialClient(token);
        await asOperator(listed, { scopes: ['openid', OPERATOR_SCOPE] });
        await app().dbPool.query(
          `UPDATE oauth_clients SET client_credentials_scopes = '["openid"]'::jsonb WHERE id = $1`,
          [listed.id]
        );
        const added = await change(route, token, listed, {
          grantTypes: MACHINE_GRANTS,
        });
        expect(added.statusCode, added.body).toBe(200);
        expect(
          (await tokenAsItself(listed, OPERATOR_SCOPE)).json()
        ).toMatchObject({
          error: 'invalid_scope',
        });
      });

      it('keeps the grant, and the other settings, of a client that has it already', async () => {
        const token = await developer();
        const client = await confidentialClient(token);
        await change(route, token, client, { grantTypes: MACHINE_GRANTS });
        await asOperator(client, { scopes: ['openid', OPERATOR_SCOPE] });

        const kept = await change(route, token, client, {
          grantTypes: MACHINE_GRANTS,
        });
        expect(kept.statusCode, kept.body).toBe(200);
      });
    }
  );

  it('a scope an operator takes away while the owner sends it back stays away', async () => {
    const token = await developer();
    const client = await confidentialClient(token);
    await asOperator(client, { scopes: ['openid', OPERATOR_SCOPE] });

    const operator = await app().dbPool.connect();
    let pending: Promise<LightMyRequestResponse>;
    try {
      await operator.query('BEGIN');
      await operator.query(
        `UPDATE oauth_clients SET scopes = '["openid"]'::jsonb WHERE id = $1`,
        [client.id]
      );
      pending = call('PATCH', `/api/clients/${client.id}`, token, {
        payload: { scopes: ['openid', OPERATOR_SCOPE] },
      });
      // The owner's change waits for the operator's, wherever it reads.
      await vi.waitFor(
        async () => {
          const { rows } = await operator.query<{ waiting: number }>(
            `SELECT count(*)::int AS waiting FROM pg_stat_activity
              WHERE datname = current_database() AND wait_event_type = 'Lock'`
          );
          expect(rows[0]?.waiting).toBeGreaterThan(0);
        },
        { timeout: 10_000 }
      );
      await operator.query('COMMIT');
    } finally {
      operator.release();
    }

    const answer = await pending;
    expect(answer.statusCode, answer.body).toBe(400);
    const { rows } = await app().dbPool.query<{ scopes: string[] }>(
      'SELECT scopes FROM oauth_clients WHERE id = $1',
      [client.id]
    );
    expect(rows[0]?.scopes).toEqual(['openid']);
  });

  it('a client holds a bounded number of static API keys, and the deprecated list is bounded', async () => {
    const token = await developer();
    const client = await confidentialClient(token);
    await app().dbPool.query(
      `UPDATE oauth_clients SET environment = 'development' WHERE id = $1`,
      [client.id]
    );
    await app().dbPool.query(
      `UPDATE realms SET max_environment_laxity = 'development' WHERE name = $1`,
      [E2E_REALM_NAME]
    );
    const url = `/api/clients/${client.id}/api-keys`;
    const mint = () => call('POST', url, token, { payload: { name: 'key' } });
    const first = await mint();
    expect(first.statusCode, first.body).toBe(201);

    // 99 more keys that work, older than 1,000 revoked ones.
    await app().dbPool.query(
      `INSERT INTO api_keys (realm_id, client_id, developer_id, name, key_hash, prefix, last4, created_at, revoked_at)
       SELECT realm_id, client_id, developer_id, name, key_hash, 'filler_' || n, last4,
              created_at - 1000000 + n, CASE WHEN n > 99 THEN created_at END
         FROM api_keys, generate_series(1, 1099) AS n`
    );

    const over = await mint();
    expect(over.statusCode, over.body).toBe(403);
    const { apiKeys } = (await call('GET', url, token)).json<{
      apiKeys: { id: string; revokedAt: number | null }[];
    }>();
    expect(apiKeys.length).toBeLessThanOrEqual(500);
    expect(apiKeys.filter((key) => key.revokedAt === null)).toHaveLength(100);

    const revoked = await call(
      'DELETE',
      `${url}/${String(apiKeys[0]?.id)}`,
      token
    );
    expect(revoked.statusCode, revoked.body).toBe(200);
    const working = apiKeys.find((key) => key.revokedAt === null);
    await call('DELETE', `${url}/${String(working?.id)}`, token);
    expect((await mint()).statusCode).toBe(201);
  }, 60_000);
});
