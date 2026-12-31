/**
 * Real-Postgres integration tests for each realm's AuthMethod plugin state
 * (`realm_auth_method_plugins`, migration 0050, issue #600).
 *
 * The rules under test live in the DDL and in the conditional writes: one row
 * per realm and plugin, the CHECKs on the stored forms (a secret that is not
 * a data-at-rest ciphertext is refused, so none is stored in the clear), the
 * cascade with the realm, a write that names a version the row is not at
 * writing nothing, and the package and type each write records (#949).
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

import { realms } from '../schema';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createRealmAuthMethodPluginsRepository,
  type RealmAuthMethodPluginsRepository,
} from './realm-auth-method-plugins.repository';

/** A ciphertext in the signer's form, `v1.<kid>.<iv>.<ciphertext>`. */
const CIPHERTEXT = 'v1.kid-1.aXY.Y2lwaGVydGV4dA';

/** The plugin the tests write the state for (#949). */
const BINDING = {
  package: '@example/qauth-plugin-corp-sso',
  type: 'corp_sso',
} as const;

describe('realm AuthMethod plugin state (real Postgres, #600)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repo: RealmAuthMethodPluginsRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repo = createRealmAuthMethodPluginsRepository(ctx.database.db);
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

  it("answers the type's verified switch, whether or not the plugin is on, and undefined without a state", async () => {
    const realmId = await realm('switch');
    expect(await repo.findVerifiedSwitch(realmId, 'corp_sso')).toBeUndefined();

    const state = { enabled: false, config: {}, secrets: {}, binding: BINDING };
    const created = await repo.save(realmId, 'corp', state, null);
    assert.isDefined(created);
    expect(await repo.findVerifiedSwitch(realmId, 'corp_sso')).toBe(true);
    expect(await repo.findVerifiedSwitch(realmId, 'other')).toBeUndefined();
    expect(
      await repo.findVerifiedSwitch(await realm('other'), 'corp_sso')
    ).toBeUndefined();
    expect(
      await repo.findVerifiedSwitch('not-a-uuid', 'corp_sso')
    ).toBeUndefined();

    // Off in one state of the type is off.
    await repo.save(realmId, 'corp-second', state, null);
    await repo.updateDisplay(
      realmId,
      'corp',
      { marksVerified: false },
      created.version
    );
    expect(await repo.findVerifiedSwitch(realmId, 'corp_sso')).toBe(false);
  });

  it("vouches for a type's accounts only while each state of the type is on with its verified switch on (#1656)", async () => {
    const realmId = await realm('vouch');
    const vouches = () => repo.vouchesForAccounts(realmId, 'corp_sso');
    const state = { config: {}, secrets: {}, binding: BINDING };
    expect(await vouches()).toBe(false);

    await repo.save(realmId, 'corp', { ...state, enabled: true }, null);
    expect(await vouches()).toBe(true);
    expect(await repo.vouchesForAccounts(realmId, 'other')).toBe(false);
    expect(
      await repo.vouchesForAccounts(await realm('other'), 'corp_sso')
    ).toBe(false);
    expect(await repo.vouchesForAccounts('not-a-uuid', 'corp_sso')).toBe(false);

    await repo.updateDisplay(realmId, 'corp', { marksVerified: false }, 1);
    expect(await vouches()).toBe(false);
    await repo.updateDisplay(realmId, 'corp', { marksVerified: true }, 2);
    expect(await vouches()).toBe(true);
    await repo.save(realmId, 'corp', { ...state, enabled: false }, 3);
    expect(await vouches()).toBe(false);

    // A second state of the type, on, does not stand in for the one turned off.
    await repo.save(realmId, 'corp-second', { ...state, enabled: true }, null);
    expect(await vouches()).toBe(false);
    await repo.save(realmId, 'corp', { ...state, enabled: true }, 4);
    expect(await vouches()).toBe(true);

    // A state that names no type (#949) is no type's.
    const legacy = await realm('legacy');
    await repo.save(
      legacy,
      'corp_sso',
      { ...state, enabled: true, binding: null },
      null
    );
    expect(await repo.vouchesForAccounts(legacy, 'corp_sso')).toBe(false);
  });

  it('creates a row at version 1, then writes only over the version it names', async () => {
    const realmId = await realm('alpha');
    expect(await repo.find(realmId, 'corp')).toBeUndefined();

    const created = await repo.save(
      realmId,
      'corp',
      {
        enabled: false,
        config: { clientId: 'qauth' },
        secrets: { clientSecret: CIPHERTEXT },
        binding: BINDING,
      },
      null
    );
    expect(created).toMatchObject({
      realmId,
      pluginId: 'corp',
      enabled: false,
      config: { clientId: 'qauth' },
      secrets: { clientSecret: CIPHERTEXT },
      pluginPackage: BINDING.package,
      pluginType: BINDING.type,
      version: 1,
    });

    // A second create finds the row and writes nothing.
    expect(
      await repo.save(
        realmId,
        'corp',
        { enabled: true, config: {}, secrets: {}, binding: BINDING },
        null
      )
    ).toBeUndefined();
    // A write over another version writes nothing either.
    expect(
      await repo.save(
        realmId,
        'corp',
        { enabled: true, config: {}, secrets: {}, binding: BINDING },
        2
      )
    ).toBeUndefined();
    expect((await repo.find(realmId, 'corp'))?.enabled).toBe(false);

    const enabled = await repo.save(
      realmId,
      'corp',
      {
        enabled: true,
        config: { clientId: 'qauth' },
        secrets: { clientSecret: CIPHERTEXT },
        binding: BINDING,
      },
      1
    );
    expect(enabled).toMatchObject({ enabled: true, version: 2 });
    expect(await repo.listByRealm(realmId)).toEqual([enabled]);
  });

  // #949: the row records the plugin each write names, and a write that
  // names none leaves the row with neither, as a row written before the
  // columns existed reads.
  it('records the package and the type each write names, or neither', async () => {
    const realmId = await realm('alpha');
    await repo.save(
      realmId,
      'corp',
      { enabled: true, config: {}, secrets: {}, binding: BINDING },
      null
    );

    const other = { package: '@example/another-corp-sso', type: 'corp_sso_v2' };
    const rebound = await repo.save(
      realmId,
      'corp',
      { enabled: false, config: {}, secrets: {}, binding: other },
      1
    );
    expect(rebound).toMatchObject({
      pluginPackage: other.package,
      pluginType: other.type,
    });

    const cleared = await repo.save(
      realmId,
      'corp',
      { enabled: false, config: {}, secrets: {}, binding: null },
      2
    );
    expect(cleared).toMatchObject({
      pluginPackage: null,
      pluginType: null,
      version: 3,
    });

    // A release before #949 names neither column: both stay NULL.
    const legacy = await realm('beta');
    await database().pool.query(
      `INSERT INTO realm_auth_method_plugins (realm_id, plugin_id, enabled) VALUES ($1, 'corp', true)`,
      [legacy]
    );
    expect(await repo.find(legacy, 'corp')).toMatchObject({
      enabled: true,
      pluginPackage: null,
      pluginType: null,
    });
  });

  it.each([
    [
      'a package without a type',
      `'@example/corp'`,
      'NULL',
      'realm_auth_method_plugins_binding_pair',
    ],
    [
      'a type without a package',
      'NULL',
      `'corp_sso'`,
      'realm_auth_method_plugins_binding_pair',
    ],
    [
      'an empty package',
      `''`,
      `'corp_sso'`,
      'realm_auth_method_plugins_plugin_package_form',
    ],
    [
      'a type outside the contract rule',
      `'@example/corp'`,
      `'Corp-SSO'`,
      'realm_auth_method_plugins_plugin_type_form',
    ],
  ])(
    'refuses a binding with %s',
    async (_case, pluginPackage, pluginType, constraint) => {
      const realmId = await realm('alpha');
      await expect(
        database().pool.query(
          `INSERT INTO realm_auth_method_plugins (realm_id, plugin_id, plugin_package, plugin_type) VALUES ($1, 'corp', ${pluginPackage}, ${pluginType})`,
          [realmId]
        )
      ).rejects.toMatchObject({ code: '23514', constraint });
    }
  );

  it("keeps each realm's state apart", async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    await repo.save(
      alpha,
      'corp',
      { enabled: true, config: {}, secrets: {}, binding: BINDING },
      null
    );

    expect(await repo.find(beta, 'corp')).toBeUndefined();
    expect(await repo.listByRealm(beta)).toEqual([]);
    expect(
      await repo.save(
        beta,
        'corp',
        { enabled: true, config: {}, secrets: {}, binding: BINDING },
        1
      )
    ).toBeUndefined();
  });

  it.each([
    ['a plaintext secret', { clientSecret: 'hunter2' }],
    ['a secret that is not a string', { clientSecret: 42 }],
    ['a ciphertext with a part missing', { clientSecret: 'v1.kid.iv' }],
    ['a ciphertext of another format', { clientSecret: 'v2.kid.iv.ct' }],
  ])(
    'refuses %s, so no secret is stored in the clear',
    async (_case, secrets) => {
      const realmId = await realm('alpha');
      await expect(
        database().pool.query(
          `INSERT INTO realm_auth_method_plugins (realm_id, plugin_id, secrets) VALUES ($1, 'corp', $2)`,
          [realmId, JSON.stringify(secrets)]
        )
      ).rejects.toMatchObject({
        code: '23514',
        constraint: 'realm_auth_method_plugins_secrets_ciphertext',
      });
    }
  );

  it.each([
    ['an array', `'["v1.kid-1.aXY.Y2lwaGVydGV4dA"]'`],
    ['a string', `'"v1.kid-1.aXY.Y2lwaGVydGV4dA"'`],
    ['a number', `'42'`],
    ['null', `'null'`],
  ])(
    'refuses secrets that are %s by the object CHECK, never with a jsonpath error',
    async (_case, secrets) => {
      const realmId = await realm('alpha');
      await expect(
        database().pool.query(
          `INSERT INTO realm_auth_method_plugins (realm_id, plugin_id, secrets) VALUES ($1, 'corp', ${secrets}::jsonb)`,
          [realmId]
        )
      ).rejects.toMatchObject({
        code: '23514',
        constraint: 'realm_auth_method_plugins_secrets_object',
      });
    }
  );

  it.each([
    [
      'a plugin id outside the contract rule',
      `'Corp SSO'`,
      `'{}'`,
      'realm_auth_method_plugins_plugin_id_form',
    ],
    [
      'a config that is not an object',
      `'corp'`,
      `'[]'`,
      'realm_auth_method_plugins_config_object',
    ],
  ])('refuses %s', async (_case, pluginId, config, constraint) => {
    const realmId = await realm('alpha');
    await expect(
      database().pool.query(
        `INSERT INTO realm_auth_method_plugins (realm_id, plugin_id, config) VALUES ($1, ${pluginId}, ${config}::jsonb)`,
        [realmId]
      )
    ).rejects.toMatchObject({ code: '23514', constraint });
  });

  it('stores the assertion client a write names, keeps it when a write names none, and lists only enabled states of the type (#1073)', async () => {
    const realmId = await realm('alpha');
    const other = await realm('beta');
    const client = {
      clientId: 'com.example.services',
      assertionIssuer: 'TEAM123456',
      algorithm: 'ES256',
    };
    const created = await repo.save(
      realmId,
      'corp',
      {
        enabled: false,
        config: {},
        secrets: {},
        binding: BINDING,
        assertionClient: client,
      },
      null
    );
    expect(created).toMatchObject({
      assertionClientId: 'com.example.services',
      assertionIssuer: 'TEAM123456',
      assertionAlgorithm: 'ES256',
    });
    // Off: the signer signs nothing for it.
    expect(await repo.listAssertionClients(realmId, BINDING.type)).toEqual([]);

    const enabled = await repo.save(
      realmId,
      'corp',
      { enabled: true, config: {}, secrets: {}, binding: BINDING },
      1
    );
    // A write that names no assertion client keeps the row's.
    expect(enabled?.assertionClientId).toBe('com.example.services');
    expect(await repo.listAssertionClients(realmId, BINDING.type)).toEqual([
      client,
    ]);
    expect(await repo.listAssertionClients(realmId, 'another_type')).toEqual(
      []
    );
    expect(await repo.listAssertionClients(other, BINDING.type)).toEqual([]);

    // Without an assertion issuer, and cleared.
    await repo.save(
      realmId,
      'corp',
      {
        enabled: true,
        config: {},
        secrets: {},
        binding: BINDING,
        assertionClient: { clientId: 'client', algorithm: 'RS256' },
      },
      2
    );
    expect(await repo.listAssertionClients(realmId, BINDING.type)).toEqual([
      { clientId: 'client', algorithm: 'RS256' },
    ]);
    await repo.save(
      realmId,
      'corp',
      {
        enabled: true,
        config: {},
        secrets: {},
        binding: BINDING,
        assertionClient: null,
      },
      3
    );
    expect(await repo.listAssertionClients(realmId, BINDING.type)).toEqual([]);
  });

  it('refuses an assertion client of the wrong form (#1073)', async () => {
    const realmId = await realm('alpha');
    await repo.save(
      realmId,
      'corp',
      { enabled: true, config: {}, secrets: {}, binding: BINDING },
      null
    );
    for (const sql of [
      "UPDATE realm_auth_method_plugins SET assertion_client_id = 'client' WHERE realm_id = $1",
      "UPDATE realm_auth_method_plugins SET assertion_issuer = 'TEAM' WHERE realm_id = $1",
      "UPDATE realm_auth_method_plugins SET assertion_client_id = '', assertion_algorithm = 'ES256' WHERE realm_id = $1",
      "UPDATE realm_auth_method_plugins SET assertion_client_id = 'c', assertion_algorithm = 'ES256', assertion_issuer = '' WHERE realm_id = $1",
      "UPDATE realm_auth_method_plugins SET assertion_client_id = 'c', assertion_algorithm = 'HS256' WHERE realm_id = $1",
    ]) {
      await expect(
        database().pool.query(sql, [realmId]),
        sql
      ).rejects.toMatchObject({
        code: '23514',
      });
    }
  });

  it('deletes the rows of a deleted realm', async () => {
    const realmId = await realm('alpha');
    await repo.save(
      realmId,
      'corp',
      { enabled: true, config: {}, secrets: {}, binding: BINDING },
      null
    );
    await database().pool.query('DELETE FROM realms WHERE id = $1', [realmId]);
    const { rows } = await database().pool.query(
      'SELECT count(*)::int AS count FROM realm_auth_method_plugins WHERE realm_id = $1',
      [realmId]
    );
    expect(rows[0]).toEqual({ count: 0 });
  });
});
