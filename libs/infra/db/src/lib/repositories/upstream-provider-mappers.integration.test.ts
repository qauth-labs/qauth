/**
 * Real-Postgres integration tests for the claim mappers of each realm's
 * upstream identity providers (`upstream_provider_mappers`, migration 0121,
 * issue #713).
 *
 * The rules under test live in the DDL and the repository: a mapper is
 * checked before it is stored (an attribute outside the realm's profile
 * schema, an identifier, a role, a group and a verified flag are refused); it
 * is attached to one provider of its own realm, a generic one or a plugin,
 * and found only through it; its name is unique there; writes are guarded by
 * the row's version; it goes with its provider, and with the plugin's state
 * when another package or type takes the plugin over.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { MAX_UPSTREAM_MAPPERS_PER_PROVIDER } from '@qauth-labs/shared-claim-mappers';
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
import { createRealmAuthMethodPluginsRepository } from './realm-auth-method-plugins.repository';
import { createRealmUpstreamProvidersRepository } from './realm-upstream-providers.repository';
import {
  createUpstreamProviderMappersRepository,
  type UpstreamProviderMappersRepository,
} from './upstream-provider-mappers.repository';

const CORP = { providerType: 'oidc_corp' } as const;
const PLUGIN = { pluginId: 'corp-sso' } as const;
const BINDING = {
  package: '@example/qauth-plugin-corp-sso',
  type: 'corp_sso',
} as const;
const FIELDS = new Set(['department', 'locale']);
const DEPARTMENT = {
  name: 'Department',
  definition: {
    claim: ['org', 'unit'],
    attribute: 'department',
    transform: 'trim',
  },
};

describe('upstream provider mappers (real Postgres, #713)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repo: UpstreamProviderMappersRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repo = createUpstreamProviderMappersRepository(ctx.database.db);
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

  /** A realm with the generic provider `oidc_corp` and a state of the plugin `corp-sso`. */
  async function realm(name: string): Promise<string> {
    const [row] = await database()
      .db.insert(realms)
      .values({ name: `${name}-${Math.random().toString(36).slice(2)}` })
      .returning({ id: realms.id });
    assert.isDefined(row);
    await createRealmUpstreamProvidersRepository(database().db).create({
      realmId: row.id,
      type: CORP.providerType,
      displayName: 'Corp',
      config: {},
    });
    await createRealmAuthMethodPluginsRepository(database().db).save(
      row.id,
      PLUGIN.pluginId,
      { enabled: true, config: {}, secrets: {}, binding: BINDING },
      null
    );
    return row.id;
  }

  const created = async (
    realmId: string,
    provider: typeof CORP | typeof PLUGIN,
    settings = DEPARTMENT
  ) => {
    const result = await repo.create(realmId, provider, settings, FIELDS);
    if (!result.ok) throw new Error(JSON.stringify(result));
    return result.mapper;
  };

  it('stores a checked mapper with its provider, and finds it only through it', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const mapper = await created(alpha, CORP);
    expect(mapper).toMatchObject({
      realmId: alpha,
      providerType: 'oidc_corp',
      pluginId: null,
      ...DEPARTMENT,
      version: 1,
    });
    const own = await created(alpha, PLUGIN);
    expect(own).toMatchObject({ providerType: null, pluginId: 'corp-sso' });

    expect(await repo.listByProvider(alpha, CORP)).toEqual([mapper]);
    expect(await repo.listByProvider(alpha, PLUGIN)).toEqual([own]);
    expect(await repo.findById(alpha, CORP, mapper.id)).toEqual(mapper);
    // Another provider's, another realm's, and an id of another form.
    expect(await repo.findById(alpha, PLUGIN, mapper.id)).toBeUndefined();
    expect(await repo.findById(beta, CORP, mapper.id)).toBeUndefined();
    expect(await repo.findById(alpha, CORP, 'not-a-uuid')).toBeUndefined();
    expect(await repo.listByProvider(beta, CORP)).toEqual([]);
  });

  it('refuses an attribute outside the profile schema and one no mapper writes, and stores nothing', async () => {
    const alpha = await realm('alpha');
    const refusal = async (attribute: string, fields: ReadonlySet<string>) =>
      repo.create(
        alpha,
        CORP,
        { name: 'Refused', definition: { claim: ['groups'], attribute } },
        fields
      );
    expect(await refusal('costCentre', FIELDS)).toMatchObject({
      ok: false,
      reason: 'invalid',
      problems: [
        { path: ['definition', 'attribute'], code: 'unknown_attribute' },
      ],
    });
    // Refused even where a schema held such a field.
    for (const attribute of [
      'sub',
      'email',
      'roles',
      'groups',
      'emailVerified',
    ]) {
      expect(
        await refusal(attribute, new Set([attribute])),
        attribute
      ).toMatchObject({
        ok: false,
        reason: 'invalid',
        problems: [
          { path: ['definition', 'attribute'], code: 'reserved_attribute' },
        ],
      });
    }
    expect(await repo.listByProvider(alpha, CORP)).toEqual([]);
  });

  it('attaches a mapper only to a provider its realm has', async () => {
    const alpha = await realm('alpha');
    for (const provider of [
      { providerType: 'oidc_other' },
      { pluginId: 'other' },
    ]) {
      expect(
        await repo.create(alpha, provider, DEPARTMENT, FIELDS)
      ).toMatchObject({
        ok: false,
        reason: 'not_found',
      });
    }
    expect(
      await repo.create('not-a-uuid', CORP, DEPARTMENT, FIELDS)
    ).toMatchObject({
      ok: false,
      reason: 'not_found',
    });
  });

  it('names a mapper once per provider, and holds at most the limit', async () => {
    const alpha = await realm('alpha');
    await created(alpha, CORP);
    await created(alpha, PLUGIN);
    expect(await repo.create(alpha, CORP, DEPARTMENT, FIELDS)).toMatchObject({
      ok: false,
      reason: 'name_taken',
    });
    for (let index = 1; index < MAX_UPSTREAM_MAPPERS_PER_PROVIDER; index += 1) {
      await created(alpha, CORP, {
        ...DEPARTMENT,
        name: `Department ${index}`,
      });
    }
    expect(
      await repo.create(
        alpha,
        CORP,
        { ...DEPARTMENT, name: 'One too many' },
        FIELDS
      )
    ).toMatchObject({ ok: false, reason: 'limit_reached' });

    // Paged in the order they apply.
    const all = await repo.listByProvider(alpha, CORP);
    const first = await repo.pageByProvider(alpha, CORP, { limit: 30 });
    const last = first.at(-1);
    if (last === undefined) throw new Error('no row');
    const rest = await repo.pageByProvider(alpha, CORP, {
      limit: 30,
      after: { at: last.createdAt, id: last.id },
    });
    expect([...first, ...rest]).toEqual(all);
  });

  it('writes only over the version it names, through the mapper’s own provider', async () => {
    const alpha = await realm('alpha');
    const mapper = await created(alpha, CORP);
    await created(alpha, CORP, { ...DEPARTMENT, name: 'Taken' });
    const change = {
      name: 'Language',
      definition: { claim: ['locale'], attribute: 'locale' },
    };
    const write = (
      provider: typeof CORP | typeof PLUGIN,
      version: number,
      settings = change
    ) => repo.update(alpha, provider, mapper.id, settings, FIELDS, version);
    expect(await write(CORP, 2)).toMatchObject({
      ok: false,
      reason: 'not_found',
    });
    expect(await write(PLUGIN, 1)).toMatchObject({
      ok: false,
      reason: 'not_found',
    });
    expect(await write(CORP, 1, { ...change, name: 'Taken' })).toMatchObject({
      ok: false,
      reason: 'name_taken',
    });
    expect(await write(CORP, 1)).toMatchObject({
      ok: true,
      mapper: { ...change, version: 2 },
    });

    expect(await repo.delete(alpha, CORP, mapper.id, 1)).toBe(false);
    expect(await repo.delete(alpha, PLUGIN, mapper.id, 2)).toBe(false);
    expect(await repo.delete(alpha, CORP, mapper.id, 2)).toBe(true);
    expect(await repo.findById(alpha, CORP, mapper.id)).toBeUndefined();
  });

  it('goes with its provider', async () => {
    const alpha = await realm('alpha');
    await created(alpha, CORP);
    const own = await created(alpha, PLUGIN);
    await createRealmUpstreamProvidersRepository(database().db).delete(
      alpha,
      CORP.providerType
    );
    expect(await repo.listByProvider(alpha, CORP)).toEqual([]);
    expect(await repo.listByProvider(alpha, PLUGIN)).toEqual([own]);
  });

  it('keeps a plugin’s mappers across its writes, and drops them when another package or type takes it over (#949)', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const plugins = createRealmAuthMethodPluginsRepository(database().db);
    const save = (
      binding: { package: string; type: string },
      version: number
    ) =>
      plugins.save(
        alpha,
        PLUGIN.pluginId,
        { enabled: true, config: {}, secrets: {}, binding },
        version
      );
    const own = await created(alpha, PLUGIN);
    const corp = await created(alpha, CORP);
    const elsewhere = await created(beta, PLUGIN);

    expect(await save(BINDING, 1)).toMatchObject({ version: 2 });
    expect(await repo.listByProvider(alpha, PLUGIN)).toEqual([own]);
    // A write over a version the row is not at writes and removes nothing.
    expect(
      await save({ ...BINDING, package: '@example/another' }, 1)
    ).toBeUndefined();
    expect(await repo.listByProvider(alpha, PLUGIN)).toEqual([own]);

    expect(
      await save({ ...BINDING, package: '@example/another' }, 2)
    ).toMatchObject({
      version: 3,
    });
    expect(await repo.listByProvider(alpha, PLUGIN)).toEqual([]);
    expect(await repo.listByProvider(alpha, CORP)).toEqual([corp]);
    expect(await repo.listByProvider(beta, PLUGIN)).toEqual([elsewhere]);

    await created(alpha, PLUGIN);
    await save({ package: '@example/another', type: 'corp_sso_v2' }, 3);
    expect(await repo.listByProvider(alpha, PLUGIN)).toEqual([]);
  });
});
