/**
 * Real-Postgres integration tests for each realm's token mappers
 * (`token_mappers`, migration 0117, issue #703).
 *
 * The rules under test live in the DDL and the repository: a mapper is
 * checked before it is stored (a reserved claim, and an audience mapper for
 * a resource the realm has not registered and approved, are refused); it is
 * attached to a client or a scope of its own realm; its name is unique there;
 * the mappers of a token are the client's and its granted scopes'; writes are
 * guarded by the row's version; and the cascade with the client and the
 * scope.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { MAX_TOKEN_MAPPERS_PER_ATTACHMENT } from '@qauth-labs/shared-claim-mappers';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import { realms } from '../schema';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createOAuthClientsRepository } from './oauth-clients.repository';
import { createProtectedResourcesRepository } from './protected-resources.repository';
import { createRealmScopesRepository } from './realm-scopes.repository';
import {
  createTokenMappersRepository,
  type TokenMappersRepository,
} from './token-mappers.repository';

const RESOURCE = 'https://api.example.com/orders';
const ROLES = {
  type: 'role',
  claim: ['roles'],
  tokens: ['access_token', 'id_token'],
};
const GROUPS = { type: 'group', claim: ['groups'], tokens: ['userinfo'] };

describe('token mappers (real Postgres, #703)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repo: TokenMappersRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repo = createTokenMappersRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
  });

  function database(): IntegrationDb['database'] {
    if (!ctx) throw new Error('no ctx');
    return ctx.database;
  }

  async function realm(name: string): Promise<string> {
    const [row] = await database()
      .db.insert(realms)
      .values({ name: `${name}-${Math.random().toString(36).slice(2)}` })
      .returning({ id: realms.id });
    assert.isDefined(row);
    return row.id;
  }

  async function client(
    realmId: string,
    clientId = 'orders-app'
  ): Promise<string> {
    const created = await createOAuthClientsRepository(database().db).create({
      realmId,
      clientId,
      clientSecretHash: 'secret-hash',
      name: 'Orders',
      redirectUris: ['https://app.example.com/cb'],
      scopes: ['openid', 'orders'],
      grantTypes: ['authorization_code', 'refresh_token'],
    });
    return created.id;
  }

  async function scope(realmId: string, value: string): Promise<string> {
    const created = await createRealmScopesRepository(database().db).create(
      realmId,
      value,
      {
        text: { en: value },
        sensitive: false,
        anyClient: true,
        clientIds: [],
      }
    );
    if (created === undefined) throw new Error('scope not created');
    return created.id;
  }

  it('stores a checked mapper on a client, in its canonical form, and finds it in its realm only', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const orders = await client(alpha);

    const created = await repo.create(
      alpha,
      { oauthClientId: orders },
      {
        name: 'Roles',
        definition: {
          tokens: ['id_token', 'access_token'],
          claim: ['roles'],
          type: 'role',
        },
      }
    );
    if (!created.ok) throw new Error(JSON.stringify(created));
    expect(created.mapper).toMatchObject({
      realmId: alpha,
      oauthClientId: orders,
      realmScopeId: null,
      name: 'Roles',
      definition: ROLES,
      version: 1,
    });
    expect(await repo.findById(alpha, created.mapper.id)).toMatchObject({
      id: created.mapper.id,
    });
    expect(await repo.findById(beta, created.mapper.id)).toBeUndefined();
    expect(
      await repo.listByAttachment(alpha, { oauthClientId: orders })
    ).toHaveLength(1);
    expect(
      await repo.listByAttachment(beta, { oauthClientId: orders })
    ).toEqual([]);
  });

  it('refuses a mapper that writes a reserved claim, and stores nothing', async () => {
    const alpha = await realm('alpha');
    const orders = await client(alpha);
    const result = await repo.create(
      alpha,
      { oauthClientId: orders },
      {
        name: 'Subject',
        definition: {
          type: 'constant',
          claim: ['sub'],
          tokens: ['access_token'],
          value: 'x',
        },
      }
    );
    expect(result).toMatchObject({
      ok: false,
      reason: 'invalid',
      problems: [{ path: ['definition', 'claim', 0], code: 'reserved_claim' }],
    });
    expect(
      await repo.listByAttachment(alpha, { oauthClientId: orders })
    ).toEqual([]);
  });

  it('adds an audience mapper only for a resource the realm registered and approved', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const orders = await client(alpha);
    const audience = {
      name: 'Orders API',
      definition: { type: 'audience', resource: RESOURCE },
    };
    expect(
      await repo.create(alpha, { oauthClientId: orders }, audience)
    ).toMatchObject({
      ok: false,
      reason: 'invalid',
      problems: [{ code: 'unregistered_resource' }],
    });
    const resources = createProtectedResourcesRepository(database().db);
    // Registered in another realm, or pending in this one: still refused.
    await resources.create(beta, RESOURCE, {
      scopes: [],
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: null,
    });
    const pending = await resources.create(alpha, RESOURCE, {
      scopes: [],
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: null,
      status: 'pending',
    });
    expect(
      await repo.create(alpha, { oauthClientId: orders }, audience)
    ).toMatchObject({
      ok: false,
      reason: 'invalid',
    });
    expect(await repo.registeredResources(alpha)).toEqual(new Set());
    if (pending === undefined) throw new Error('not registered');
    await resources.update(
      alpha,
      pending.id,
      {
        scopes: [],
        anyClient: true,
        clientIds: [],
        accessTokenSigningAlg: null,
        status: 'approved',
      },
      pending.version
    );
    expect(await repo.registeredResources(alpha)).toEqual(new Set([RESOURCE]));
    expect(
      await repo.create(alpha, { oauthClientId: orders }, audience)
    ).toMatchObject({
      ok: true,
    });
  });

  it('attaches a mapper only to a client or a scope of its own realm', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const betaClient = await client(beta);
    const betaScope = await scope(beta, 'orders');
    const settings = { name: 'Roles', definition: ROLES };
    expect(
      await repo.create(alpha, { oauthClientId: betaClient }, settings)
    ).toMatchObject({
      ok: false,
      reason: 'not_found',
    });
    expect(
      await repo.create(alpha, { realmScopeId: betaScope }, settings)
    ).toMatchObject({
      ok: false,
      reason: 'not_found',
    });
    expect(
      await repo.create(alpha, { oauthClientId: 'not-a-uuid' }, settings)
    ).toMatchObject({
      ok: false,
      reason: 'not_found',
    });
  });

  it('names a mapper once per client or scope, and holds at most the limit', async () => {
    const alpha = await realm('alpha');
    const orders = await client(alpha);
    const other = await client(alpha, 'other-app');
    const settings = { name: 'Roles', definition: ROLES };
    expect(
      await repo.create(alpha, { oauthClientId: orders }, settings)
    ).toMatchObject({
      ok: true,
    });
    expect(
      await repo.create(alpha, { oauthClientId: orders }, settings)
    ).toMatchObject({
      ok: false,
      reason: 'name_taken',
    });
    expect(
      await repo.create(alpha, { oauthClientId: other }, settings)
    ).toMatchObject({
      ok: true,
    });
    for (let index = 1; index < MAX_TOKEN_MAPPERS_PER_ATTACHMENT; index += 1) {
      const result = await repo.create(
        alpha,
        { oauthClientId: orders },
        { ...settings, name: `Roles ${index}` }
      );
      expect(result.ok).toBe(true);
    }
    expect(
      await repo.create(
        alpha,
        { oauthClientId: orders },
        { ...settings, name: 'One too many' }
      )
    ).toMatchObject({ ok: false, reason: 'limit_reached' });
  });

  it('pages the mappers of one client or scope, in the order they apply, in its realm only (#704)', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const orders = await client(alpha);
    const files = await scope(alpha, 'files:read');
    const names = ['Roles', 'Groups', 'Tier'];
    for (const name of names) {
      const made = await repo.create(
        alpha,
        { oauthClientId: orders },
        { name, definition: ROLES }
      );
      expect(made.ok, name).toBe(true);
    }
    expect(
      (
        await repo.create(
          alpha,
          { realmScopeId: files },
          { name: 'Groups', definition: GROUPS }
        )
      ).ok
    ).toBe(true);

    const first = await repo.pageByAttachment(
      alpha,
      { oauthClientId: orders },
      { limit: 2 }
    );
    expect(first.map((row) => row.name)).toEqual(['Roles', 'Groups']);
    const last = first.at(-1);
    if (last === undefined) throw new Error('no row');
    const next = await repo.pageByAttachment(
      alpha,
      { oauthClientId: orders },
      { limit: 2, after: { at: last.createdAt, id: last.id } }
    );
    expect(next.map((row) => row.name)).toEqual(['Tier']);
    expect(
      (
        await repo.pageByAttachment(
          alpha,
          { realmScopeId: files },
          { limit: 10 }
        )
      ).map((row) => row.name)
    ).toEqual(['Groups']);
    expect(
      await repo.pageByAttachment(
        beta,
        { oauthClientId: orders },
        { limit: 10 }
      )
    ).toEqual([]);
    expect(
      await repo.pageByAttachment(
        alpha,
        { oauthClientId: orders },
        { limit: 10, after: { at: 0, id: 'not-a-uuid' } }
      )
    ).toEqual([]);
  });

  it("lists every mapper of a realm, its clients' and its scopes', and none of another (#704)", async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const orders = await client(alpha);
    const files = await scope(alpha, 'files:read');
    const other = await client(beta);
    for (const [realmId, attachment, name] of [
      [alpha, { oauthClientId: orders }, 'Roles'],
      [alpha, { realmScopeId: files }, 'Groups'],
      [beta, { oauthClientId: other }, 'Roles'],
    ] as const) {
      expect(
        (await repo.create(realmId, attachment, { name, definition: ROLES })).ok
      ).toBe(true);
    }
    const rows = await repo.listByRealm(alpha);
    expect(
      rows.map((row) => [row.name, row.oauthClientId, row.realmScopeId])
    ).toEqual(
      expect.arrayContaining([
        ['Roles', orders, null],
        ['Groups', null, files],
      ])
    );
    expect(rows).toHaveLength(2);
    expect(rows.map((row) => row.id)).toEqual(rows.map((row) => row.id).sort());
    expect(await repo.listByRealm('not-a-uuid')).toEqual([]);
  });

  it("lists a token's mappers: the client's, then its granted scopes', and no other", async () => {
    const alpha = await realm('alpha');
    const orders = await client(alpha);
    const other = await client(alpha, 'other-app');
    const ordersScope = await scope(alpha, 'orders');
    const billingScope = await scope(alpha, 'billing');
    const scoped = await repo.create(
      alpha,
      { realmScopeId: ordersScope },
      { name: 'Groups', definition: GROUPS }
    );
    const own = await repo.create(
      alpha,
      { oauthClientId: orders },
      { name: 'Roles', definition: ROLES }
    );
    await repo.create(
      alpha,
      { oauthClientId: other },
      { name: 'Roles', definition: ROLES }
    );
    await repo.create(
      alpha,
      { realmScopeId: billingScope },
      { name: 'Groups', definition: GROUPS }
    );
    if (!scoped.ok || !own.ok) throw new Error('not created');

    const ids = async (scopes: string[]) =>
      (await repo.listForToken(alpha, { oauthClientId: orders, scopes })).map(
        (row) => row.id
      );
    expect(await ids(['openid', 'orders'])).toEqual([
      own.mapper.id,
      scoped.mapper.id,
    ]);
    // The scope not granted: its mapper does not apply.
    expect(await ids(['openid'])).toEqual([own.mapper.id]);
    // Another realm's catalog is never read.
    const beta = await realm('beta');
    expect(
      await repo.listForToken(beta, {
        oauthClientId: orders,
        scopes: ['orders'],
      })
    ).toEqual([]);
  });

  it('updates and deletes only at the version the caller read, checking the mapper again', async () => {
    const alpha = await realm('alpha');
    const orders = await client(alpha);
    const created = await repo.create(
      alpha,
      { oauthClientId: orders },
      { name: 'Roles', definition: ROLES }
    );
    await repo.create(
      alpha,
      { oauthClientId: orders },
      { name: 'Groups', definition: GROUPS }
    );
    if (!created.ok) throw new Error('not created');
    const { id, version } = created.mapper;

    expect(
      await repo.update(
        alpha,
        id,
        { name: 'Roles', definition: { ...ROLES, claim: ['email'] } },
        version
      )
    ).toMatchObject({ ok: false, reason: 'invalid' });
    expect(
      await repo.update(
        alpha,
        id,
        { name: 'Groups', definition: ROLES },
        version
      )
    ).toMatchObject({
      ok: false,
      reason: 'name_taken',
    });
    const updated = await repo.update(
      alpha,
      id,
      { name: 'Realm roles', definition: ROLES },
      version
    );
    expect(updated).toMatchObject({
      ok: true,
      mapper: { name: 'Realm roles', version: 2 },
    });
    expect(
      await repo.update(
        alpha,
        id,
        { name: 'Stale', definition: ROLES },
        version
      )
    ).toMatchObject({
      ok: false,
      reason: 'not_found',
    });
    expect(await repo.delete(alpha, id, version)).toBe(false);
    expect(await repo.delete(alpha, id, 2)).toBe(true);
  });

  it('goes with its client and with its scope', async () => {
    const alpha = await realm('alpha');
    const orders = await client(alpha);
    const ordersScope = await scope(alpha, 'orders');
    await repo.create(
      alpha,
      { oauthClientId: orders },
      { name: 'Roles', definition: ROLES }
    );
    await repo.create(
      alpha,
      { realmScopeId: ordersScope },
      { name: 'Groups', definition: GROUPS }
    );
    await createOAuthClientsRepository(database().db).delete(alpha, orders);
    expect(
      await repo.listByAttachment(alpha, { oauthClientId: orders })
    ).toEqual([]);
    const scopes = createRealmScopesRepository(database().db);
    const row = await scopes.findById(alpha, ordersScope);
    if (row === undefined) throw new Error('scope gone');
    await scopes.delete(alpha, ordersScope, row.version);
    expect(
      await repo.listByAttachment(alpha, { realmScopeId: ordersScope })
    ).toEqual([]);
  });
});
