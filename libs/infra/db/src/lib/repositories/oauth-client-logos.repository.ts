import { and, eq, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import { oauthClientLogos } from '../schema/oauth-client-logos';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';

/**
 * The logos of a realm's clients (`oauth_client_logos`, #1511): at most one
 * per client, a PNG the admin API re-encoded from an upload. The repository
 * stores what it is given; the table's CHECKs refuse dimensions, a size or a
 * digest of the wrong form, and its foreign key a client of another realm.
 *
 * `find` answers what a logo is and never its bytes: only `findImage` reads
 * the image.
 */

/** What a client's logo is, without its bytes. */
export interface OAuthClientLogoSummary {
  readonly width: number;
  readonly height: number;
  /** The stored PNG's length in bytes. */
  readonly size: number;
  /** The lower-case hex SHA-256 of the stored PNG. */
  readonly sha256: string;
  /** When it was last stored, in epoch ms. */
  readonly updatedAt: number;
}

/** What {@link OAuthClientLogosRepository.put} stores. */
export interface NewOAuthClientLogo {
  readonly width: number;
  readonly height: number;
  /** The re-encoded PNG. */
  readonly image: Buffer;
  readonly sha256: string;
}

/** The client logo repository (#1511). Every method takes the realm first. */
export interface OAuthClientLogosRepository {
  /** What the logo of the client `oauthClientId` (its row id) is, or `undefined`. */
  find(
    realmId: string,
    oauthClientId: string,
    tx?: DbClient
  ): Promise<OAuthClientLogoSummary | undefined>;
  /**
   * The PNG of the client's logo with that SHA-256, or `undefined`: for a
   * client with none, and for a digest an upload replaced.
   */
  findImage(
    realmId: string,
    oauthClientId: string,
    sha256: string,
    tx?: DbClient
  ): Promise<Buffer | undefined>;
  /**
   * Store the client's logo and stamp `updated_at`, on the condition
   * `expectedSha256` names:
   *
   * - left out: whatever the client has, replacing it;
   * - `null`: only when the client has none;
   * - a digest: only when the client's logo has that SHA-256.
   *
   * One statement either way, so the condition and the write cannot be split
   * by another writer.
   *
   * @returns what was stored, or `undefined` when the condition does not hold
   *   and nothing was written
   */
  put(
    realmId: string,
    oauthClientId: string,
    logo: NewOAuthClientLogo,
    options?: { readonly expectedSha256?: string | null },
    tx?: DbClient
  ): Promise<OAuthClientLogoSummary | undefined>;
  /** Delete the client's logo. Answers what it was, or `undefined` when there was none. */
  delete(
    realmId: string,
    oauthClientId: string,
    tx?: DbClient
  ): Promise<OAuthClientLogoSummary | undefined>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id Postgres would refuse with an error (22P02) before it reaches it. */
const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && UUID_PATTERN.test(value);

/** The columns of a summary: never the image, only its length. */
const SUMMARY = {
  width: oauthClientLogos.width,
  height: oauthClientLogos.height,
  size: sql<number>`octet_length(${oauthClientLogos.image})`.mapWith(Number),
  sha256: oauthClientLogos.sha256,
  updatedAt: oauthClientLogos.updatedAt,
};

/**
 * Factory for the client logo repository (#1511).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createOAuthClientLogosRepository(
  defaultDb: DbClient
): OAuthClientLogosRepository {
  const ofClient = (realmId: string, oauthClientId: string) =>
    and(
      eq(oauthClientLogos.realmId, realmId),
      eq(oauthClientLogos.oauthClientId, oauthClientId)
    );

  return {
    async find(realmId, oauthClientId, tx) {
      if (!isUuid(realmId) || !isUuid(oauthClientId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select(SUMMARY)
        .from(oauthClientLogos)
        .where(ofClient(realmId, oauthClientId))
        .limit(1);
      return row;
    },

    async findImage(realmId, oauthClientId, sha256, tx) {
      if (!isUuid(realmId) || !isUuid(oauthClientId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select({ image: oauthClientLogos.image })
        .from(oauthClientLogos)
        .where(
          and(
            ofClient(realmId, oauthClientId),
            eq(oauthClientLogos.sha256, sha256)
          )
        )
        .limit(1);
      return row?.image;
    },

    async put(realmId, oauthClientId, logo, options = {}, tx) {
      if (!isUuid(realmId) || !isUuid(oauthClientId)) return undefined;
      const db = tx ?? defaultDb;
      const content = {
        width: logo.width,
        height: logo.height,
        image: logo.image,
        sha256: logo.sha256,
      };
      const replacement = { ...content, updatedAt: EPOCH_MS_NOW };
      const { expectedSha256 } = options;
      if (typeof expectedSha256 === 'string') {
        const [row] = await db
          .update(oauthClientLogos)
          .set(replacement)
          .where(
            and(
              ofClient(realmId, oauthClientId),
              eq(oauthClientLogos.sha256, expectedSha256)
            )
          )
          .returning(SUMMARY);
        return row;
      }
      const insert = db
        .insert(oauthClientLogos)
        .values({ realmId, oauthClientId, ...content });
      const target = oauthClientLogos.oauthClientId;
      const [row] = await (
        expectedSha256 === null
          ? insert.onConflictDoNothing({ target })
          : insert.onConflictDoUpdate({
              target,
              set: replacement,
              setWhere: eq(oauthClientLogos.realmId, realmId),
            })
      ).returning(SUMMARY);
      return row;
    },

    async delete(realmId, oauthClientId, tx) {
      if (!isUuid(realmId) || !isUuid(oauthClientId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .delete(oauthClientLogos)
        .where(ofClient(realmId, oauthClientId))
        .returning(SUMMARY);
      return row;
    },
  };
}
