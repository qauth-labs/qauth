/**
 * Real-Postgres integration tests for each realm's scope catalog
 * (`realm_scopes`, migration 0114, issue #702).
 *
 * The rules under test live in the DDL and the repository: every realm is
 * seeded with the system scopes as it is created; one row per realm and
 * scope; a system scope keeps its meaning (never sensitive, open to every
 * client) and is never removed; no `qauth:` scope; a client list only when the
 * scope is not open to every client; writes guarded by the row's version;
 * every read scoped to its realm; and the cascade with the realm.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { SYSTEM_SCOPES } from '@qauth-labs/shared-validation';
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
import {
  createRealmScopesRepository,
  type RealmScopeSettings,
  type RealmScopesRepository,
} from './realm-scopes.repository';

const SETTINGS: RealmScopeSettings = {
  text: { en: 'Read your notes', tr: 'Notlarınızı okusun' },
  sensitive: false,
  anyClient: false,
  clientIds: ['notes-app', 'https://agent.example/client.json'],
};

describe('the scope catalog (real Postgres, #702)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repo: RealmScopesRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repo = createRealmScopesRepository(ctx.database.db);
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

  it('seeds every new realm with the system scopes, at the text QAuth ships', async () => {
    const alpha = await realm('alpha');
    const rows = await repo.listByRealm(alpha);
    expect(
      rows
        .map(
          ({
            scope,
            text,
            sensitive,
            anyClient,
            clientIds,
            system,
            version,
          }) => ({
            scope,
            text,
            sensitive,
            anyClient,
            clientIds,
            system,
            version,
          })
        )
        .sort((a, b) => (a.scope < b.scope ? -1 : 1))
    ).toEqual(
      SYSTEM_SCOPES.map((entry) => ({
        scope: entry.scope,
        text: entry.text,
        sensitive: false,
        anyClient: true,
        clientIds: [],
        system: true,
        version: 1,
      })).sort((a, b) => (a.scope < b.scope ? -1 : 1))
    );
  });

  it('adds a scope once per realm, and keeps it apart per realm', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const created = await repo.create(alpha, 'notes:read', SETTINGS);
    expect(created).toMatchObject({
      realmId: alpha,
      scope: 'notes:read',
      text: SETTINGS.text,
      anyClient: false,
      clientIds: SETTINGS.clientIds,
      system: false,
      version: 1,
    });
    if (created === undefined) throw new Error('not created');

    // The same scope again in the realm: nothing written. A system scope is
    // never added as another scope: the table refuses it.
    expect(await repo.create(alpha, 'notes:read', SETTINGS)).toBeUndefined();
    await expect(repo.create(alpha, 'openid', SETTINGS)).rejects.toThrow();
    // Another realm holds its own.
    expect(await repo.create(beta, 'notes:read', SETTINGS)).toMatchObject({
      realmId: beta,
    });

    expect(await repo.findById(alpha, created.id)).toMatchObject({
      id: created.id,
    });
    expect(await repo.findById(beta, created.id)).toBeUndefined();
    expect(await repo.findByScope(alpha, 'notes:read')).toMatchObject({
      id: created.id,
    });
    expect((await repo.listByRealm(alpha)).map((row) => row.scope)).toContain(
      'notes:read'
    );
    expect(await repo.listByRealm('not-a-uuid')).toEqual([]);
  });

  it('updates and deletes only at the version the caller read', async () => {
    const alpha = await realm('alpha');
    const created = await repo.create(alpha, 'notes:read', SETTINGS);
    if (created === undefined) throw new Error('not created');

    const open = { ...SETTINGS, sensitive: true, anyClient: true };
    expect(await repo.update(alpha, created.id, open, 2)).toBeUndefined();
    expect(await repo.update(alpha, created.id, open, 1)).toMatchObject({
      version: 2,
      sensitive: true,
      anyClient: true,
      // A list beside any_client is never stored.
      clientIds: [],
    });

    expect(await repo.delete(alpha, created.id, 1)).toBe(false);
    expect(await repo.delete(alpha, created.id, 2)).toBe(true);
    expect(await repo.findById(alpha, created.id)).toBeUndefined();
  });

  it('never removes a system scope, and writes only its text', async () => {
    const alpha = await realm('alpha');
    const openid = await repo.findByScope(alpha, 'openid');
    if (openid === undefined) throw new Error('not seeded');

    expect(await repo.delete(alpha, openid.id, openid.version)).toBe(false);
    const changed = await repo.update(
      alpha,
      openid.id,
      {
        text: { en: 'Prove who you are' },
        sensitive: true,
        anyClient: false,
        clientIds: ['x'],
      },
      openid.version
    );
    expect(changed).toMatchObject({
      text: { en: 'Prove who you are' },
      sensitive: false,
      anyClient: true,
      clientIds: [],
      system: true,
      version: 2,
    });

    // By hand, the table refuses it too.
    await expect(
      database().pool.query(
        `UPDATE realm_scopes SET sensitive = true WHERE realm_id = $1 AND scope = 'openid'`,
        [alpha]
      )
    ).rejects.toMatchObject({ constraint: 'realm_scopes_system_meaning' });
    await expect(
      database().pool.query(
        `UPDATE realm_scopes SET system = false WHERE realm_id = $1 AND scope = 'openid'`,
        [alpha]
      )
    ).rejects.toMatchObject({ constraint: 'realm_scopes_system_names' });
  });

  it('refuses a qauth: scope, a text without English and a list beside any_client', async () => {
    const alpha = await realm('alpha');
    const insert = (
      scope: string,
      text: string,
      anyClient: boolean,
      clientIds: string
    ) =>
      database().pool.query(
        `INSERT INTO realm_scopes (realm_id, scope, text, any_client, client_ids)
         VALUES ($1, $2, $3::jsonb, $4, $5::jsonb)`,
        [alpha, scope, text, anyClient, clientIds]
      );
    await expect(
      insert('qauth:admin:read', '{"en":"x"}', true, '[]')
    ).rejects.toMatchObject({
      constraint: 'realm_scopes_scope_not_qauth',
    });
    await expect(
      insert('QAuth:thing', '{"en":"x"}', true, '[]')
    ).rejects.toMatchObject({
      constraint: 'realm_scopes_scope_not_qauth',
    });
    await expect(
      insert('notes:read', '{"de":"x"}', true, '[]')
    ).rejects.toMatchObject({
      constraint: 'realm_scopes_text_english',
    });
    await expect(
      insert('notes:read', '{"en":"x"}', true, '["app"]')
    ).rejects.toMatchObject({
      constraint: 'realm_scopes_any_client_lists_none',
    });
  });

  it('goes with its realm', async () => {
    const alpha = await realm('alpha');
    await repo.create(alpha, 'notes:read', SETTINGS);
    await database().pool.query('DELETE FROM realms WHERE id = $1', [alpha]);
    expect(await repo.listByRealm(alpha)).toEqual([]);
  });
});
