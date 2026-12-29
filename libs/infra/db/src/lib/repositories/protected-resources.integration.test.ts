/**
 * Real-Postgres integration tests for the protected resources of each realm
 * (`protected_resources`, migration 0081, issue #1087).
 *
 * The rules under test live in the DDL and the repository: one row per realm
 * and resource indicator, a client list only when the resource is not open
 * to every client, writes guarded by the row's version, every read scoped to
 * its realm, and the cascade with the realm.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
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

import { realms, users } from '../schema';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createProtectedResourcesRepository,
  type ProtectedResourceSettings,
  type ProtectedResourcesRepository,
} from './protected-resources.repository';

const RESOURCE = 'https://mcp.example.com/mcp';

const SETTINGS: ProtectedResourceSettings = {
  scopes: [
    {
      scope: 'files:read',
      text: { en: 'Read your files', tr: 'Dosyalarınızı okuma' },
      sensitive: false,
    },
    {
      scope: 'files:write',
      text: { en: 'Change your files' },
      sensitive: true,
    },
  ],
  anyClient: true,
  clientIds: [],
  accessTokenSigningAlg: null,
};

describe('protected resources (real Postgres, #1087)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repo: ProtectedResourcesRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repo = createProtectedResourcesRepository(ctx.database.db);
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

  it('registers a resource once per realm, and keeps it apart per realm', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const created = await repo.create(alpha, RESOURCE, SETTINGS);
    expect(created).toMatchObject({
      realmId: alpha,
      resource: RESOURCE,
      anyClient: true,
      clientIds: [],
      version: 1,
      scopes: SETTINGS.scopes,
    });
    if (created === undefined) throw new Error('not created');

    // The same indicator again in the realm: nothing written.
    expect(await repo.create(alpha, RESOURCE, SETTINGS)).toBeUndefined();
    // Another realm registers its own.
    expect(await repo.create(beta, RESOURCE, SETTINGS)).toMatchObject({
      realmId: beta,
    });

    expect(await repo.findById(alpha, created.id)).toMatchObject({
      id: created.id,
    });
    expect(await repo.findById(beta, created.id)).toBeUndefined();
    expect(await repo.findByResource(alpha, RESOURCE)).toMatchObject({
      id: created.id,
    });
    expect((await repo.listByRealm(alpha)).map((row) => row.id)).toEqual([
      created.id,
    ]);
    expect(await repo.listByRealm('not-a-uuid')).toEqual([]);
  });

  it('reads the resources a request names, or that define a scope it asks for, and no other', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const scoped = (scope: string) => ({
      ...SETTINGS,
      scopes: [{ scope, text: { en: scope }, sensitive: false }],
    });
    await repo.create(alpha, 'https://a.example', scoped('a:read'));
    await repo.create(alpha, 'https://b.example', scoped('b:read'));
    await repo.create(alpha, 'https://c.example', scoped('c:read'));
    await repo.create(beta, 'https://a.example', scoped('a:read'));

    const names = async (lookup: { resources: string[]; scopes: string[] }) =>
      (await repo.listForRequest(alpha, lookup))
        .map((row) => row.resource)
        .sort();
    expect(
      await names({
        resources: ['https://a.example'],
        scopes: ['b:read', 'none'],
      })
    ).toEqual(['https://a.example', 'https://b.example']);
    expect(
      await names({ resources: ['https://a.exampl'], scopes: [] })
    ).toEqual([]);
    expect(await names({ resources: [], scopes: ['c:read'] })).toEqual([
      'https://c.example',
    ]);
    expect(await names({ resources: [], scopes: [] })).toEqual([]);
    // What no row can hold matches none, and is no error.
    expect(
      await names({
        resources: ['https://a.example\u0000'],
        scopes: ['a\u0000'],
      })
    ).toEqual([]);
    expect(
      await repo.listForRequest('not-a-uuid', { resources: [], scopes: ['x'] })
    ).toEqual([]);
    expect(
      (
        await repo.listForRequest(alpha, { resources: [], scopes: ['c:read'] })
      )[0]
    ).toEqual(await repo.findByResource(alpha, 'https://c.example'));
  });

  it("vouches for an operator's registration, not for a developer's until an admin's write does, and keeps it", async () => {
    const alpha = await realm('alpha');
    const [owner, other] = await database()
      .db.insert(users)
      .values([{ realmId: alpha }, { realmId: alpha }])
      .returning({ id: users.id });
    assert.isDefined(owner);
    assert.isDefined(other);
    expect(
      await repo.create(alpha, 'https://op.example', SETTINGS)
    ).toMatchObject({
      vouched: true,
    });
    const developed = await repo.create(alpha, RESOURCE, {
      ...SETTINGS,
      name: 'Notes',
      status: 'pending',
      ownerUserId: owner.id,
    });
    assert.isDefined(developed);
    expect(developed.vouched).toBe(false);
    expect(await repo.countPending(alpha)).toBe(1);

    const settings = { ...SETTINGS, name: 'Notes' };
    // A write that says nothing of it, as a developer's, leaves it as it is.
    const changed = await repo.update(
      alpha,
      developed.id,
      { ...settings, status: 'approved' },
      1
    );
    expect(changed?.vouched).toBe(false);
    const approved = await repo.update(
      alpha,
      developed.id,
      { ...settings, status: 'approved', vouched: true },
      2
    );
    expect(approved?.vouched).toBe(true);
    const again = await repo.update(
      alpha,
      developed.id,
      { ...settings, status: 'pending' },
      3
    );
    expect(again?.vouched).toBe(true);

    expect(
      await repo.scopesDefinedByOthers(alpha, owner.id, [
        'files:read',
        'files:write',
        'none',
      ])
    ).toEqual(expect.arrayContaining(['files:read', 'files:write']));
    expect(await repo.scopesDefinedByOthers(alpha, owner.id, ['none'])).toEqual(
      []
    );
    await database().pool.query(
      'DELETE FROM protected_resources WHERE owner_user_id IS NULL'
    );
    expect(
      await repo.scopesDefinedByOthers(alpha, owner.id, ['files:read'])
    ).toEqual([]);
    expect(
      await repo.scopesDefinedByOthers(alpha, other.id, ['files:read'])
    ).toEqual(['files:read']);
  });

  it('updates and deletes only at the version the caller read', async () => {
    const alpha = await realm('alpha');
    const created = await repo.create(alpha, RESOURCE, SETTINGS);
    if (created === undefined) throw new Error('not created');

    const listed = {
      ...SETTINGS,
      anyClient: false,
      clientIds: ['app', 'https://agent.example/client.json'],
    };
    expect(await repo.update(alpha, created.id, listed, 2)).toBeUndefined();
    const updated = await repo.update(alpha, created.id, listed, 1);
    expect(updated).toMatchObject({
      version: 2,
      anyClient: false,
      clientIds: ['app', 'https://agent.example/client.json'],
    });

    expect(await repo.delete(alpha, created.id, 1)).toBe(false);
    expect(await repo.delete(alpha, created.id, 2)).toBe(true);
    expect(await repo.findById(alpha, created.id)).toBeUndefined();
  });

  it('stores no client list beside any_client, and refuses one written by hand', async () => {
    const alpha = await realm('alpha');
    const created = await repo.create(alpha, RESOURCE, {
      ...SETTINGS,
      clientIds: ['app'],
    });
    expect(created?.clientIds).toEqual([]);

    await expect(
      database().pool.query(
        `INSERT INTO protected_resources (realm_id, resource, any_client, client_ids)
         VALUES ($1, 'https://other.example', true, '["app"]'::jsonb)`,
        [alpha]
      )
    ).rejects.toMatchObject({
      constraint: 'protected_resources_any_client_lists_none',
    });
    await expect(
      database().pool.query(
        `INSERT INTO protected_resources (realm_id, resource) VALUES ($1, 'https://other.example#x')`,
        [alpha]
      )
    ).rejects.toMatchObject({
      constraint: 'protected_resources_resource_form',
    });
  });

  it("stores the access-token algorithm, NULL for the realm's own, and refuses another (#1177)", async () => {
    const alpha = await realm('alpha');
    const created = await repo.create(alpha, RESOURCE, SETTINGS);
    expect(created?.accessTokenSigningAlg).toBeNull();
    if (created === undefined) throw new Error('not created');

    const rsa = await repo.update(
      alpha,
      created.id,
      { ...SETTINGS, accessTokenSigningAlg: 'RS256' },
      1
    );
    expect(rsa).toMatchObject({ version: 2, accessTokenSigningAlg: 'RS256' });
    expect((await repo.listByRealm(alpha))[0]?.accessTokenSigningAlg).toBe(
      'RS256'
    );
    expect(
      await repo.update(
        alpha,
        created.id,
        { ...SETTINGS, accessTokenSigningAlg: null },
        2
      )
    ).toMatchObject({ version: 3, accessTokenSigningAlg: null });

    // A row written before the column, or by hand without it: the realm's own.
    await database().pool.query(
      `INSERT INTO protected_resources (realm_id, resource) VALUES ($1, 'https://other.example')`,
      [alpha]
    );
    expect(
      (await repo.findByResource(alpha, 'https://other.example'))
        ?.accessTokenSigningAlg
    ).toBeNull();
    for (const algorithm of ['EdDSA', 'ES384', 'rs256', '']) {
      await expect(
        database().pool.query(
          `UPDATE protected_resources SET access_token_signing_alg = $2 WHERE realm_id = $1`,
          [alpha, algorithm]
        )
      ).rejects.toMatchObject({
        constraint: 'protected_resources_access_token_signing_alg',
      });
    }
  });

  /** A user of the realm, the developer who registers a resource (#605). */
  async function developer(realmId: string): Promise<string> {
    const [row] = await database()
      .db.insert(users)
      .values({ realmId })
      .returning({ id: users.id });
    assert.isDefined(row);
    return row.id;
  }

  it('registers an operator resource approved, with no name and no owner (#605)', async () => {
    const alpha = await realm('alpha');
    expect(await repo.create(alpha, RESOURCE, SETTINGS)).toMatchObject({
      name: null,
      ownerUserId: null,
      status: 'approved',
    });
  });

  it("keeps a developer's resources to the developer, and the status as written (#605)", async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const ann = await developer(alpha);
    const bob = await developer(alpha);
    const operators = await repo.create(
      alpha,
      'https://ops.example/mcp',
      SETTINGS
    );
    const anns = await repo.create(alpha, RESOURCE, {
      ...SETTINGS,
      name: 'Ann’s files',
      status: 'pending',
      ownerUserId: ann,
    });
    if (anns === undefined || operators === undefined)
      throw new Error('not created');
    expect(anns).toMatchObject({
      name: 'Ann’s files',
      ownerUserId: ann,
      status: 'pending',
    });

    // The owner's list and reads: never another developer's, never an operator's.
    const page = { limit: 10 };
    expect(
      (await repo.pageByOwner(alpha, ann, page)).map((row) => row.id)
    ).toEqual([anns.id]);
    expect(await repo.pageByOwner(alpha, bob, page)).toEqual([]);
    expect(await repo.pageByOwner(beta, ann, page)).toEqual([]);
    expect(await repo.countByOwner(alpha, ann)).toBe(1);
    expect(await repo.countByOwner(alpha, bob)).toBe(0);
    expect(await repo.findOwned(alpha, ann, anns.id)).toMatchObject({
      id: anns.id,
    });
    expect(await repo.findOwned(alpha, bob, anns.id)).toBeUndefined();
    expect(await repo.findOwned(alpha, ann, operators.id)).toBeUndefined();
    expect(await repo.findOwned(beta, ann, anns.id)).toBeUndefined();
    expect(await repo.findOwned(alpha, 'not-a-uuid', anns.id)).toBeUndefined();

    // A change that names no status or name keeps them; one that does writes them.
    const kept = await repo.update(alpha, anns.id, SETTINGS, 1);
    expect(kept).toMatchObject({
      name: 'Ann’s files',
      status: 'pending',
      version: 2,
    });
    const approved = await repo.update(
      alpha,
      anns.id,
      { ...SETTINGS, status: 'approved' },
      2
    );
    expect(approved).toMatchObject({
      status: 'approved',
      ownerUserId: ann,
      version: 3,
    });
    const unnamed = await repo.update(
      alpha,
      anns.id,
      { ...SETTINGS, name: null },
      3
    );
    expect(unnamed).toMatchObject({ name: null, status: 'approved' });

    // A locked read inside a transaction sees the same row.
    await database().db.transaction(async (tx) => {
      expect(
        await repo.findOwned(alpha, ann, anns.id, tx, { forUpdate: true })
      ).toMatchObject({
        id: anns.id,
      });
    });
  });

  it('refuses a status or a name the column does not take (#605)', async () => {
    const alpha = await realm('alpha');
    await repo.create(alpha, RESOURCE, SETTINGS);
    await expect(
      database().pool.query(
        `UPDATE protected_resources SET status = 'live' WHERE realm_id = $1`,
        [alpha]
      )
    ).rejects.toMatchObject({ constraint: 'protected_resources_status' });
    await expect(
      database().pool.query(
        `UPDATE protected_resources SET name = '' WHERE realm_id = $1`,
        [alpha]
      )
    ).rejects.toMatchObject({ constraint: 'protected_resources_name_form' });
  });

  it("leaves a deleted developer's resource to the operator (#605)", async () => {
    const alpha = await realm('alpha');
    const ann = await developer(alpha);
    const anns = await repo.create(alpha, RESOURCE, {
      ...SETTINGS,
      ownerUserId: ann,
    });
    if (anns === undefined) throw new Error('not created');
    await database().pool.query('DELETE FROM users WHERE id = $1', [ann]);
    expect(await repo.findById(alpha, anns.id)).toMatchObject({
      ownerUserId: null,
    });
  });

  it('goes with its realm', async () => {
    const alpha = await realm('alpha');
    await repo.create(alpha, RESOURCE, SETTINGS);
    await database().pool.query('DELETE FROM realms WHERE id = $1', [alpha]);
    expect(await repo.listByRealm(alpha)).toEqual([]);
  });
});
