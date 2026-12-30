/**
 * Real-Postgres integration tests for the generic upstream OpenID Connect
 * providers of each realm (`realm_upstream_providers`, migration 0060, issue
 * #639).
 *
 * The rules under test live in the DDL: one provider per type in a realm, the
 * defaults of the listing and verification switches, the CHECKs on the type,
 * the display name and the config, and the cascade with the realm. The
 * repository's ordering and its writes ride on them.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { UniqueConstraintError } from '@qauth-labs/shared-errors';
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
  createRealmUpstreamProvidersRepository,
  type RealmUpstreamProvidersRepository,
} from './realm-upstream-providers.repository';
import { createUpstreamProviderIconsRepository } from './upstream-provider-icons.repository';
import { createUserAttributesRepository } from './user-attributes.repository';
import { createUserCredentialsRepository } from './user-credentials.repository';

/** A stored config; its client secret is a sealed value, never plaintext. */
const CONFIG = {
  issuer: 'https://idp.example.com',
  clientId: 'qauth',
  clientSecret: 'v1.k.iv.ct',
};

describe('realm upstream providers (real Postgres, #639)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repo: RealmUpstreamProvidersRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repo = createRealmUpstreamProvidersRepository(ctx.database.db);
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

  it('creates a provider with the defaults, finds it, and keeps it apart per realm', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    expect(await repo.find(alpha, 'oidc_corp')).toBeUndefined();

    const created = await repo.create({
      realmId: alpha,
      type: 'oidc_corp',
      displayName: 'Example Corp',
      config: CONFIG,
    });
    expect(created).toMatchObject({
      realmId: alpha,
      type: 'oidc_corp',
      displayName: 'Example Corp',
      displayOrder: 0,
      hidden: false,
      enabled: true,
      marksVerified: true,
      config: CONFIG,
    });
    expect(created.id).toMatch(/^[0-9a-f-]{36}$/);

    expect(await repo.find(alpha, 'oidc_corp')).toEqual(created);
    expect(await repo.find(beta, 'oidc_corp')).toBeUndefined();
    expect(await repo.listByRealm(beta)).toEqual([]);
    // The same type is free in another realm.
    await expect(
      repo.create({
        realmId: beta,
        type: 'oidc_corp',
        displayName: 'Example Corp',
        config: CONFIG,
      })
    ).resolves.toMatchObject({ realmId: beta });
  });

  it('lists a realm by display order, then type', async () => {
    const realmId = await realm('alpha');
    const base = { realmId, config: CONFIG };
    await repo.create({
      ...base,
      type: 'oidc_zeta',
      displayName: 'Zeta',
      displayOrder: 1,
    });
    await repo.create({
      ...base,
      type: 'oidc_beta',
      displayName: 'Beta',
      displayOrder: 1,
    });
    await repo.create({
      ...base,
      type: 'oidc_alpha',
      displayName: 'Alpha',
      displayOrder: 2,
    });
    await repo.create({
      ...base,
      type: 'oidc_gamma',
      displayName: 'Gamma',
      displayOrder: -1,
    });

    const rows = await repo.listByRealm(realmId);
    expect(rows.map((row) => row.type)).toEqual([
      'oidc_gamma',
      'oidc_beta',
      'oidc_zeta',
      'oidc_alpha',
    ]);
    // The summaries (#1507): the same rows and order, without the configs.
    const summaries = rows.map(
      ({
        type,
        displayName,
        displayOrder,
        hidden,
        enabled,
        marksVerified,
      }) => ({
        type,
        displayName,
        displayOrder,
        hidden,
        enabled,
        marksVerified,
      })
    );
    expect(await repo.listSummaries(realmId)).toEqual(summaries);
    expect(await repo.findSummary(realmId, 'oidc_beta')).toEqual(summaries[1]);
    expect(await repo.findSummary(realmId, 'oidc_other')).toBeUndefined();
  });

  it('refuses a second provider of a type in a realm with a UniqueConstraintError', async () => {
    const realmId = await realm('alpha');
    const data = {
      realmId,
      type: 'oidc_corp',
      displayName: 'Example Corp',
      config: CONFIG,
    };
    await repo.create(data);

    await expect(repo.create(data)).rejects.toBeInstanceOf(
      UniqueConstraintError
    );
  });

  it('changes the named fields, stamps updated_at and leaves the rest', async () => {
    const realmId = await realm('alpha');
    const created = await repo.create({
      realmId,
      type: 'oidc_corp',
      displayName: 'Example Corp',
      config: CONFIG,
    });
    // Make the stamp distinguishable from the creation time.
    await database().pool.query(
      'UPDATE realm_upstream_providers SET updated_at = 1, created_at = 1 WHERE id = $1',
      [created.id]
    );

    const updated = await repo.update(realmId, 'oidc_corp', {
      enabled: false,
      hidden: true,
      marksVerified: false,
      displayName: 'Example Corp Staff',
    });
    expect(updated).toMatchObject({
      id: created.id,
      enabled: false,
      hidden: true,
      marksVerified: false,
      displayName: 'Example Corp Staff',
      displayOrder: 0,
      config: CONFIG,
      createdAt: 1,
    });
    expect(updated?.updatedAt).toBeGreaterThan(1);

    expect(
      await repo.update(realmId, 'oidc_other', { enabled: false })
    ).toBeUndefined();
    expect(
      await repo.update(await realm('beta'), 'oidc_corp', { enabled: false })
    ).toBe(undefined);
    expect((await repo.find(realmId, 'oidc_corp'))?.enabled).toBe(false);
  });

  it("deletes one realm's provider and no other", async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    for (const realmId of [alpha, beta]) {
      await repo.create({
        realmId,
        type: 'oidc_corp',
        displayName: 'Example Corp',
        config: CONFIG,
      });
    }

    expect(await repo.delete(alpha, 'oidc_corp')).toBe(true);
    expect(await repo.delete(alpha, 'oidc_corp')).toBe(false);
    expect(await repo.find(alpha, 'oidc_corp')).toBeUndefined();
    expect(await repo.find(beta, 'oidc_corp')).toBeDefined();
  });

  it.each([
    ['no oidc_ prefix', 'corp'],
    ['an upper-case alias', 'oidc_Corp'],
    ['an alias that starts with an underscore', 'oidc__corp'],
    ['an ID-JAG type, an issuer URL', 'oidc_https://idp.example.com'],
    ['an empty alias', 'oidc_'],
    ['an alias of 59 characters', `oidc_${'a'.repeat(59)}`],
  ])('refuses %s as a type', async (_case, type) => {
    const realmId = await realm('alpha');
    await expect(
      repo.create({ realmId, type, displayName: 'Provider', config: CONFIG })
    ).rejects.toMatchObject({
      cause: {
        code: '23514',
        constraint: 'realm_upstream_providers_type_form',
      },
    });
  });

  it('accepts an alias of the longest length, 58 characters', async () => {
    const realmId = await realm('alpha');
    await expect(
      repo.create({
        realmId,
        type: `oidc_${'a'.repeat(58)}`,
        displayName: 'Provider',
        config: CONFIG,
      })
    ).resolves.toBeDefined();
  });

  it.each([
    ['an empty display name', ''],
    ['a display name of 65 characters', 'x'.repeat(65)],
  ])('refuses %s', async (_case, displayName) => {
    const realmId = await realm('alpha');
    await expect(
      repo.create({ realmId, type: 'oidc_corp', displayName, config: CONFIG })
    ).rejects.toMatchObject({
      cause: {
        code: '23514',
        constraint: 'realm_upstream_providers_display_name_length',
      },
    });
  });

  it.each([
    ['an array', `'[]'`],
    ['a string', `'"config"'`],
    ['a number', `'42'`],
    ['null', `'null'`],
  ])('refuses a config that is %s', async (_case, config) => {
    const realmId = await realm('alpha');
    await expect(
      database().pool.query(
        `INSERT INTO realm_upstream_providers (realm_id, type, display_name, config) VALUES ($1, 'oidc_corp', 'Example Corp', ${config}::jsonb)`,
        [realmId]
      )
    ).rejects.toMatchObject({
      code: '23514',
      constraint: 'realm_upstream_providers_config_object',
    });
  });

  it("finds the client a private_key_jwt provider's assertions are signed for, and none otherwise (#1073)", async () => {
    const realmId = await realm('alpha');
    const other = await realm('beta');
    await repo.create({
      realmId,
      type: 'oidc_signed',
      displayName: 'Signed',
      config: {
        ...CONFIG,
        clientId: 'signed-client',
        clientAuthentication: {
          method: 'private_key_jwt',
          signingAlgorithm: 'ES256',
        },
      },
    });
    await repo.create({
      realmId,
      type: 'oidc_secret',
      displayName: 'Secret',
      config: CONFIG,
    });

    expect(await repo.findAssertionClient(realmId, 'oidc_signed')).toEqual({
      clientId: 'signed-client',
      algorithm: 'ES256',
    });
    expect(
      await repo.findAssertionClient(realmId, 'oidc_secret')
    ).toBeUndefined();
    expect(
      await repo.findAssertionClient(realmId, 'oidc_missing')
    ).toBeUndefined();
    expect(
      await repo.findAssertionClient(other, 'oidc_signed')
    ).toBeUndefined();

    await repo.update(realmId, 'oidc_signed', { enabled: false });
    expect(
      await repo.findAssertionClient(realmId, 'oidc_signed')
    ).toBeUndefined();
  });

  it('raises the version with each write, and refuses a write of an older one (#714)', async () => {
    const realmId = await realm('alpha');
    const created = await repo.create({
      realmId,
      type: 'oidc_corp',
      displayName: 'Example Corp',
      config: CONFIG,
    });
    expect(created.version).toBe(1);

    const updated = await repo.update(
      realmId,
      'oidc_corp',
      { hidden: true },
      { expectedVersion: 1 }
    );
    expect(updated).toMatchObject({ hidden: true, version: 2 });
    expect(
      await repo.update(
        realmId,
        'oidc_corp',
        { hidden: false },
        { expectedVersion: 1 }
      )
    ).toBeUndefined();
    expect(
      await repo.delete(realmId, 'oidc_corp', { expectedVersion: 1 })
    ).toBe(false);
    expect(
      await repo.delete(realmId, 'oidc_corp', { expectedVersion: 2 })
    ).toBe(true);
  });

  it('keeps one uploaded icon per provider, and deletes it with the provider (#714)', async () => {
    const realmId = await realm('alpha');
    const provider = { providerType: 'oidc_corp' } as const;
    await repo.create({
      realmId,
      type: 'oidc_corp',
      displayName: 'Example Corp',
      config: CONFIG,
    });
    const icons = createUpstreamProviderIconsRepository(database().db);
    const iconOf = (text: string, letter: string) => ({
      width: 64,
      height: 32,
      image: Buffer.from(text),
      sha256: letter.repeat(64),
    });

    await database().db.transaction((tx) =>
      icons.put(realmId, provider, iconOf('one', 'a'), tx)
    );
    await database().db.transaction((tx) =>
      icons.put(realmId, provider, iconOf('two!', 'b'), tx)
    );

    expect(await icons.find(realmId, provider)).toEqual({
      width: 64,
      height: 32,
      size: 4,
      sha256: 'b'.repeat(64),
    });
    expect(
      await icons.findImage(realmId, provider, 'a'.repeat(64))
    ).toBeUndefined();
    expect(
      (await icons.findImage(realmId, provider, 'b'.repeat(64)))?.toString()
    ).toBe('two!');
    expect(await icons.find(await realm('beta'), provider)).toBeUndefined();

    expect(await repo.delete(realmId, 'oidc_corp')).toBe(true);
    expect(await icons.find(realmId, provider)).toBeUndefined();
  });

  it('refuses a built-in icon beside an uploaded one (#714)', async () => {
    const realmId = await realm('alpha');
    await expect(
      repo.create({
        realmId,
        type: 'oidc_corp',
        displayName: 'Example Corp',
        config: CONFIG,
        iconName: 'building',
        iconSha256: 'a'.repeat(64),
      })
    ).rejects.toMatchObject({
      cause: {
        code: '23514',
        constraint: 'realm_upstream_providers_icon_form',
      },
    });
  });

  it('ends every link to one provider of one realm, and no other credential (#714)', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const credentials = createUserCredentialsRepository(database().db);
    for (const realmId of [alpha, beta]) {
      for (const type of ['oidc_corp', 'oidc_other']) {
        await repo.create({ realmId, type, displayName: type, config: CONFIG });
      }
    }
    const linked = async (
      realmId: string,
      type: string,
      sub: string,
      kind = 'upstream'
    ) => {
      const [user] = await database()
        .db.insert(users)
        .values({ realmId })
        .returning();
      assert.isDefined(user);
      const credential = await credentials.create({
        userId: user.id,
        realmId,
        providerType: type,
        externalSub: sub,
        credentialData: {
          kind,
          iss: 'https://idp.example.com',
          verified: true,
        },
      });
      return { realmId, credentialId: credential.id, userId: user.id };
    };
    const first = await linked(alpha, 'oidc_corp', 'one');
    const second = await linked(alpha, 'oidc_corp', 'two');
    const kept = [
      await linked(alpha, 'oidc_other', 'one'),
      await linked(beta, 'oidc_corp', 'one'),
      // A credential of the type that is no upstream identity.
      await linked(alpha, 'oidc_corp', 'three', 'other'),
    ];
    expect(await repo.countLinks(alpha, 'oidc_other')).toBe(1);

    const ended = await database().db.transaction((tx) =>
      repo.endLinks(alpha, 'oidc_corp', tx)
    );

    expect(ended).toHaveLength(2);
    expect(ended).toEqual(
      expect.arrayContaining(
        [first, second].map(({ credentialId, userId }) => ({
          credentialId,
          userId,
        }))
      )
    );
    for (const { realmId, credentialId } of kept) {
      expect(await credentials.findById(realmId, credentialId)).toBeDefined();
    }
    // A type the realm has no provider of ends nothing.
    const left = await linked(alpha, 'oidc_gone', 'one');
    expect(
      await database().db.transaction((tx) =>
        repo.endLinks(alpha, 'oidc_gone', tx)
      )
    ).toEqual([]);
    expect(await credentials.findById(alpha, left.credentialId)).toBeDefined();
  });

  it('ends what rests on a provider alone with its links, once its verified switch is off (#714)', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    const attributes = createUserAttributesRepository(database().db);
    for (const realmId of [alpha, beta]) {
      for (const type of ['oidc_corp', 'oidc_other']) {
        await repo.create({ realmId, type, displayName: type, config: CONFIG });
      }
    }
    const holder = async (realmId: string, source: string, proved = false) => {
      const [user] = await database()
        .db.insert(users)
        .values({ realmId })
        .returning();
      assert.isDefined(user);
      await attributes.upsertMany(user.id, [
        {
          source,
          attrKey: 'email',
          attrValue: 'ada@example.com',
          verified: !proved,
        },
      ]);
      if (proved) {
        await attributes.setProved(user.id, source, 'email', {
          addressProved: true,
        });
      }
      return user.id;
    };
    const rests = await holder(alpha, 'oidc_corp');
    const kept = [
      await holder(alpha, 'oidc_corp', true),
      await holder(alpha, 'oidc_other'),
      await holder(alpha, 'self_reported'),
      await holder(beta, 'oidc_corp'),
    ];
    const verified = async (userId: string) =>
      (await attributes.findVerifiedByUserIdAndKey(userId, 'email')).length ===
      1;
    const end = () =>
      database().db.transaction((tx) => repo.endLinks(alpha, 'oidc_corp', tx));

    await end();
    expect(await verified(rests)).toBe(true);

    await repo.update(alpha, 'oidc_corp', { marksVerified: false });
    await end();
    expect(await verified(rests)).toBe(false);
    for (const userId of kept) expect(await verified(userId)).toBe(true);
  });

  it('marks the addresses proved by a code before migration 0135, and no other', async () => {
    const alpha = await realm('alpha');
    const attributes = createUserAttributesRepository(database().db);
    const holder = async (
      source: string,
      verified: boolean,
      provenance: Record<string, unknown> | null = null
    ) => {
      const [user] = await database()
        .db.insert(users)
        .values({ realmId: alpha })
        .returning();
      assert.isDefined(user);
      await attributes.upsertMany(user.id, [
        {
          source,
          attrKey: 'email',
          attrValue: 'ada@example.com',
          verified,
          provenance,
        },
      ]);
      return user.id;
    };
    const preset = { builtFrom: 'upstream-oidc-preset' };
    const vouched = await holder('oidc_corp', true);
    const proved = await holder('oidc_corp', false);
    const provedPreset = await holder('sdk_idp', false, preset);
    const own = await holder('self_reported', false);
    // Longer than the clock's step, as the answer to an emailed code is.
    await new Promise((resolve) => setTimeout(resolve, 5));
    await attributes.setVerified(proved, 'oidc_corp', 'email', true);
    await attributes.setVerified(provedPreset, 'sdk_idp', 'email', true);
    await attributes.setVerified(own, 'self_reported', 'email', true);

    const [backfill] = readFileSync(
      path.resolve(
        __dirname,
        '../../../drizzle/0135_upstream_address_proof.sql'
      ),
      'utf8'
    ).split('--> statement-breakpoint');
    assert.isDefined(backfill);
    await database().pool.query(backfill);

    const provenanceOf = async (userId: string) =>
      (await attributes.findVerifiedByUserIdAndKey(userId, 'email'))[0]
        ?.provenance;
    expect(await provenanceOf(vouched)).toBeNull();
    expect(await provenanceOf(proved)).toEqual({ addressProved: true });
    expect(await provenanceOf(provedPreset)).toEqual({
      ...preset,
      addressProved: true,
    });
    expect(await provenanceOf(own)).toBeNull();
  });

  it('makes a change of the trust wait for a sign-in that uses it (#714)', async () => {
    const realmId = await realm('alpha');
    const order: string[] = [];
    let release: () => void = () => undefined;
    const released = new Promise<void>((resolve) => {
      release = resolve;
    });
    let held: () => void = () => undefined;
    const holding = new Promise<void>((resolve) => {
      held = resolve;
    });
    const signIn = database().db.transaction(async (tx) => {
      await repo.lockTrust(realmId, 'oidc_corp', 'use', tx);
      held();
      await released;
      order.push('sign-in');
    });
    await holding;
    // Another sign-in shares the lock.
    await database().db.transaction((tx) =>
      repo.lockTrust(realmId, 'oidc_corp', 'use', tx)
    );
    const change = database().db.transaction(async (tx) => {
      await repo.lockTrust(realmId, 'oidc_corp', 'change', tx);
      order.push('change');
    });
    await new Promise((resolve) => setTimeout(resolve, 100));
    release();
    await Promise.all([signIn, change]);
    expect(order).toEqual(['sign-in', 'change']);
  });

  it('deletes the rows of a deleted realm', async () => {
    const realmId = await realm('alpha');
    await repo.create({
      realmId,
      type: 'oidc_corp',
      displayName: 'Example Corp',
      config: CONFIG,
    });
    await database().pool.query('DELETE FROM realms WHERE id = $1', [realmId]);
    const { rows } = await database().pool.query(
      'SELECT count(*)::int AS count FROM realm_upstream_providers WHERE realm_id = $1',
      [realmId]
    );
    expect(rows[0]).toEqual({ count: 0 });
  });
});
