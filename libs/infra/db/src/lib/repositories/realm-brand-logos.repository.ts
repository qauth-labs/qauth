import { and, desc, eq, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import {
  type BrandLogoMediaType,
  type BrandLogoScheme,
  realmBrandLogos,
} from '../schema/realm-brand-logos';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';

/**
 * The brand logos of each realm (`realm_brand_logos`, #695): at most one per
 * colour scheme. The admin API stores the PNG it re-encoded from an upload;
 * the repository stores what it is given, and the table's CHECKs refuse a
 * scheme, a media type, dimensions, a size or a digest of the wrong form.
 *
 * A list answers each logo's metadata and never its bytes: only `find` and
 * `findImage` read the image.
 */

/** What a logo is, without its bytes. */
export interface RealmBrandLogoSummary {
  readonly realmId: string;
  readonly scheme: BrandLogoScheme;
  readonly mediaType: BrandLogoMediaType;
  readonly width: number;
  readonly height: number;
  /** The stored image's length in bytes. */
  readonly size: number;
  /** The lower-case hex SHA-256 of the stored image. */
  readonly sha256: string;
  /** When it was last stored, in epoch ms. */
  readonly updatedAt: number;
}

/** A logo with its bytes. */
export interface RealmBrandLogo extends RealmBrandLogoSummary {
  readonly image: Buffer;
}

/** What {@link RealmBrandLogosRepository.put} stores. */
export interface NewRealmBrandLogo {
  readonly realmId: string;
  readonly scheme: BrandLogoScheme;
  readonly mediaType: BrandLogoMediaType;
  readonly width: number;
  readonly height: number;
  readonly image: Buffer;
  readonly sha256: string;
}

/** The brand logo repository (#695). */
export interface RealmBrandLogosRepository {
  /** The realm's logos, `light` first, without their bytes. `[]` for an id that is not a UUID. */
  listByRealm(realmId: string, tx?: DbClient): Promise<RealmBrandLogoSummary[]>;
  /** The realm's logo of the scheme, with its bytes, or `undefined`. */
  find(
    realmId: string,
    scheme: BrandLogoScheme,
    tx?: DbClient
  ): Promise<RealmBrandLogo | undefined>;
  /**
   * The bytes of the realm's logo with that SHA-256, of either scheme, or
   * `undefined`: for a realm with none, and for a digest an upload replaced.
   */
  findImage(
    realmId: string,
    sha256: string,
    tx?: DbClient
  ): Promise<Buffer | undefined>;
  /**
   * Store the realm's logo of the scheme and stamp `updated_at`, on the
   * condition `expectedSha256` names:
   *
   * - left out: whatever the realm has, replacing it;
   * - `null`: only when the realm has no logo of the scheme;
   * - a digest: only when the realm's logo of the scheme has that SHA-256.
   *
   * One statement either way, so the condition and the write cannot be
   * split by another writer.
   *
   * @returns the stored logo, without its bytes, or `undefined` when the
   *   condition does not hold and nothing was written
   */
  put(
    logo: NewRealmBrandLogo,
    options?: { readonly expectedSha256?: string | null },
    tx?: DbClient
  ): Promise<RealmBrandLogoSummary | undefined>;
  /**
   * Delete the realm's logo of the scheme.
   *
   * @returns the deleted logo, without its bytes, or `undefined` when there was none
   */
  delete(
    realmId: string,
    scheme: BrandLogoScheme,
    tx?: DbClient
  ): Promise<RealmBrandLogoSummary | undefined>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse a realm id Postgres would refuse with an error (22P02) before it reaches it. */
const isRealmId = (realmId: string) =>
  typeof realmId === 'string' && UUID_PATTERN.test(realmId);

/** The columns of a summary: every column but the image, and the image's length. */
const SUMMARY = {
  realmId: realmBrandLogos.realmId,
  scheme: realmBrandLogos.scheme,
  mediaType: realmBrandLogos.mediaType,
  width: realmBrandLogos.width,
  height: realmBrandLogos.height,
  size: sql<number>`octet_length(${realmBrandLogos.image})`.mapWith(Number),
  sha256: realmBrandLogos.sha256,
  updatedAt: realmBrandLogos.updatedAt,
};

/**
 * Factory for the brand logo repository (#695).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createRealmBrandLogosRepository(
  defaultDb: DbClient
): RealmBrandLogosRepository {
  const inRealm = (realmId: string, scheme: BrandLogoScheme) =>
    and(
      eq(realmBrandLogos.realmId, realmId),
      eq(realmBrandLogos.scheme, scheme)
    );

  return {
    async listByRealm(realmId, tx) {
      if (!isRealmId(realmId)) return [];
      // `light` sorts after `dark`: descending puts it first.
      return (tx ?? defaultDb)
        .select(SUMMARY)
        .from(realmBrandLogos)
        .where(eq(realmBrandLogos.realmId, realmId))
        .orderBy(desc(realmBrandLogos.scheme));
    },

    async find(realmId, scheme, tx) {
      if (!isRealmId(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select({ ...SUMMARY, image: realmBrandLogos.image })
        .from(realmBrandLogos)
        .where(inRealm(realmId, scheme))
        .limit(1);
      return row;
    },

    async findImage(realmId, sha256, tx) {
      if (!isRealmId(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select({ image: realmBrandLogos.image })
        .from(realmBrandLogos)
        .where(
          and(
            eq(realmBrandLogos.realmId, realmId),
            eq(realmBrandLogos.sha256, sha256)
          )
        )
        .limit(1);
      return row?.image;
    },

    async put(logo, options = {}, tx) {
      const db = tx ?? defaultDb;
      const values = {
        realmId: logo.realmId,
        scheme: logo.scheme,
        mediaType: logo.mediaType,
        width: logo.width,
        height: logo.height,
        image: logo.image,
        sha256: logo.sha256,
      };
      const replacement = {
        mediaType: values.mediaType,
        width: values.width,
        height: values.height,
        image: values.image,
        sha256: values.sha256,
        updatedAt: EPOCH_MS_NOW,
      };
      const { expectedSha256 } = options;
      if (typeof expectedSha256 === 'string') {
        if (!isRealmId(logo.realmId)) return undefined;
        const [row] = await db
          .update(realmBrandLogos)
          .set(replacement)
          .where(
            and(
              inRealm(logo.realmId, logo.scheme),
              eq(realmBrandLogos.sha256, expectedSha256)
            )
          )
          .returning(SUMMARY);
        return row;
      }
      const insert = db.insert(realmBrandLogos).values(values);
      const target = [realmBrandLogos.realmId, realmBrandLogos.scheme];
      const [row] = await (
        expectedSha256 === null
          ? insert.onConflictDoNothing({ target })
          : insert.onConflictDoUpdate({ target, set: replacement })
      ).returning(SUMMARY);
      return row;
    },

    async delete(realmId, scheme, tx) {
      if (!isRealmId(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .delete(realmBrandLogos)
        .where(inRealm(realmId, scheme))
        .returning(SUMMARY);
      return row;
    },
  };
}
