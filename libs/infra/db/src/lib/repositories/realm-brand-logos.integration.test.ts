/**
 * Real-Postgres integration tests for the brand logos of each realm
 * (`realm_brand_logos`, migration 0112, issue #695).
 *
 * The rules under test live in the DDL: one logo per realm and scheme, the
 * CHECKs on the scheme, the media type, the dimensions, the stored size and
 * the digest, and the cascade with the realm. The repository's upsert, its
 * summaries and its delete ride on them.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { eq } from 'drizzle-orm';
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
import { BRAND_LOGO_MAX_STORED_BYTES } from '../schema/realm-brand-logos';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createRealmBrandLogosRepository,
  type NewRealmBrandLogo,
  type RealmBrandLogosRepository,
} from './realm-brand-logos.repository';

const SHA_A = 'a'.repeat(64);
const SHA_B = 'b'.repeat(64);

describe('realm brand logos (real Postgres, #695)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repo: RealmBrandLogosRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repo = createRealmBrandLogosRepository(ctx.database.db);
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

  const logo = (
    realmId: string,
    overrides: Partial<NewRealmBrandLogo> = {}
  ): NewRealmBrandLogo => ({
    realmId,
    scheme: 'light',
    mediaType: 'image/png',
    width: 64,
    height: 32,
    image: Buffer.from([1, 2, 3, 4]),
    sha256: SHA_A,
    ...overrides,
  });

  it('stores a logo, finds it with its bytes, and lists it without them, light first', async () => {
    const realmId = await realm('alpha');
    expect(await repo.find(realmId, 'light')).toBeUndefined();

    const stored = await repo.put(logo(realmId));
    expect(stored).toEqual({
      realmId,
      scheme: 'light',
      mediaType: 'image/png',
      width: 64,
      height: 32,
      size: 4,
      sha256: SHA_A,
      updatedAt: expect.any(Number),
    });
    await repo.put(
      logo(realmId, { scheme: 'dark', image: Buffer.from([9]), sha256: SHA_B })
    );

    const found = await repo.find(realmId, 'light');
    expect(found?.image.equals(Buffer.from([1, 2, 3, 4]))).toBe(true);
    const listed = await repo.listByRealm(realmId);
    expect(listed.map((entry) => [entry.scheme, entry.size])).toEqual([
      ['light', 4],
      ['dark', 1],
    ]);
    for (const entry of listed) expect(entry).not.toHaveProperty('image');
  });

  it('replaces the logo of a scheme, and keeps realms apart', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    await repo.put(logo(alpha));
    await repo.put(logo(beta));

    const replaced = await repo.put(
      logo(alpha, {
        width: 10,
        height: 10,
        image: Buffer.from([7, 7]),
        sha256: SHA_B,
      })
    );
    expect(replaced).toMatchObject({
      width: 10,
      height: 10,
      size: 2,
      sha256: SHA_B,
    });
    expect(await repo.listByRealm(alpha)).toHaveLength(1);
    expect((await repo.find(beta, 'light'))?.sha256).toBe(SHA_A);
  });

  it('finds an image by its digest in its own realm, until another replaces it', async () => {
    const alpha = await realm('alpha');
    const beta = await realm('beta');
    await repo.put(logo(alpha));
    await repo.put(
      logo(alpha, { scheme: 'dark', image: Buffer.from([9]), sha256: SHA_B })
    );

    expect(await repo.findImage(alpha, SHA_A)).toEqual(
      Buffer.from([1, 2, 3, 4])
    );
    expect(await repo.findImage(alpha, SHA_B)).toEqual(Buffer.from([9]));
    expect(await repo.findImage(beta, SHA_A)).toBeUndefined();

    await repo.put(logo(alpha, { image: Buffer.from([7]), sha256: SHA_B }));
    expect(await repo.findImage(alpha, SHA_A)).toBeUndefined();
  });

  it('stores on the condition it is given, and writes nothing when it does not hold', async () => {
    const realmId = await realm('alpha');

    await expect(
      repo.put(logo(realmId), { expectedSha256: SHA_B })
    ).resolves.toBeUndefined();
    expect(await repo.find(realmId, 'light')).toBeUndefined();
    await expect(
      repo.put(logo(realmId), { expectedSha256: null })
    ).resolves.toMatchObject({
      sha256: SHA_A,
    });
    await expect(
      repo.put(logo(realmId, { sha256: SHA_B }), { expectedSha256: null })
    ).resolves.toBeUndefined();
    await expect(
      repo.put(logo(realmId, { sha256: SHA_B }), { expectedSha256: SHA_B })
    ).resolves.toBeUndefined();
    await expect(
      repo.put(logo(realmId, { sha256: SHA_B, image: Buffer.from([5]) }), {
        expectedSha256: SHA_A,
      })
    ).resolves.toMatchObject({ sha256: SHA_B, size: 1 });
    expect((await repo.find(realmId, 'light'))?.sha256).toBe(SHA_B);
  });

  it('answers what a delete removed, and nothing the second time', async () => {
    const realmId = await realm('alpha');
    await repo.put(logo(realmId));

    await expect(repo.delete(realmId, 'light')).resolves.toMatchObject({
      size: 4,
      sha256: SHA_A,
    });
    await expect(repo.delete(realmId, 'light')).resolves.toBeUndefined();
    expect(await repo.listByRealm(realmId)).toEqual([]);
  });

  it('deletes a realm’s logos with the realm', async () => {
    const realmId = await realm('alpha');
    await repo.put(logo(realmId));

    await database().db.delete(realms).where(eq(realms.id, realmId));

    const { rows } = await database().pool.query(
      'SELECT count(*)::int AS n FROM realm_brand_logos WHERE realm_id = $1',
      [realmId]
    );
    expect(rows[0].n).toBe(0);
  });

  it.each([
    [
      'a scheme it does not know',
      { scheme: 'sepia' },
      'realm_brand_logos_scheme_known',
    ],
    [
      'a media type other than PNG',
      { mediaType: 'image/svg+xml' },
      'realm_brand_logos_media_type_known',
    ],
    ['a width of 0', { width: 0 }, 'realm_brand_logos_dimensions'],
    ['a height above 2048', { height: 2049 }, 'realm_brand_logos_dimensions'],
    [
      'an empty image',
      { image: Buffer.alloc(0) },
      'realm_brand_logos_image_size',
    ],
    [
      'an image above 1 MiB',
      { image: Buffer.alloc(BRAND_LOGO_MAX_STORED_BYTES + 1) },
      'realm_brand_logos_image_size',
    ],
    [
      'a digest that is not lower-case hex',
      { sha256: 'A'.repeat(64) },
      'realm_brand_logos_sha256_hex',
    ],
  ])('refuses %s', async (_case, overrides, constraint) => {
    const realmId = await realm('alpha');
    await expect(
      repo.put(logo(realmId, overrides as Partial<NewRealmBrandLogo>))
    ).rejects.toMatchObject({ cause: { code: '23514', constraint } });
  });

  it('takes an image of exactly 1 MiB, 2048 by 2048', async () => {
    const realmId = await realm('alpha');
    await expect(
      repo.put(
        logo(realmId, {
          width: 2048,
          height: 2048,
          image: Buffer.alloc(BRAND_LOGO_MAX_STORED_BYTES, 1),
        })
      )
    ).resolves.toMatchObject({ size: BRAND_LOGO_MAX_STORED_BYTES });
  });
});
