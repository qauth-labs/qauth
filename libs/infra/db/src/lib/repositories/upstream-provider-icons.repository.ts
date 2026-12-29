import { and, eq, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';
import { upstreamProviderIcons } from '../schema/upstream-provider-icons';
import type { UpstreamMapperProvider } from './upstream-provider-mappers.repository';

/**
 * The uploaded icons of each realm's upstream identity providers
 * (`upstream_provider_icons`, #714): at most one per provider, a PNG the
 * admin API re-encoded. The repository stores what it is given; the table's
 * CHECKs refuse dimensions, a size or a digest of the wrong form. The
 * provider's own row names the icon by its digest (`icon_sha256`): write both
 * in one transaction.
 */

/** The provider an icon belongs to, named as its mappers name it. */
export type UpstreamIconProvider = UpstreamMapperProvider;

/** What an icon is, without its bytes. */
export interface UpstreamProviderIconSummary {
  readonly width: number;
  readonly height: number;
  /** The stored PNG's length in bytes. */
  readonly size: number;
  /** The lower-case hex SHA-256 of the stored PNG. */
  readonly sha256: string;
}

/** What {@link UpstreamProviderIconsRepository.put} stores. */
export interface NewUpstreamProviderIcon {
  readonly width: number;
  readonly height: number;
  /** The re-encoded PNG. */
  readonly image: Buffer;
  readonly sha256: string;
}

/** The provider icon repository (#714). */
export interface UpstreamProviderIconsRepository {
  /**
   * The PNG of the provider's icon with that SHA-256, or `undefined`: for a
   * provider with no uploaded icon, and for a digest an upload replaced.
   */
  findImage(
    realmId: string,
    provider: UpstreamIconProvider,
    sha256: string,
    tx?: DbClient
  ): Promise<Buffer | undefined>;
  /** What the provider's icon is, without its bytes, or `undefined`. */
  find(
    realmId: string,
    provider: UpstreamIconProvider,
    tx?: DbClient
  ): Promise<UpstreamProviderIconSummary | undefined>;
  /** Store the provider's icon, in place of the one it had. */
  put(
    realmId: string,
    provider: UpstreamIconProvider,
    icon: NewUpstreamProviderIcon,
    tx: DbClient
  ): Promise<void>;
  /** Delete the provider's icon, if it has one. */
  delete(
    realmId: string,
    provider: UpstreamIconProvider,
    tx: DbClient
  ): Promise<void>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse a realm id Postgres would refuse with an error (22P02) before it reaches it. */
const isRealmId = (realmId: string) =>
  typeof realmId === 'string' && UUID_PATTERN.test(realmId);

/**
 * Factory for the provider icon repository (#714).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createUpstreamProviderIconsRepository(
  defaultDb: DbClient
): UpstreamProviderIconsRepository {
  const ofProvider = (realmId: string, provider: UpstreamIconProvider) =>
    and(
      eq(upstreamProviderIcons.realmId, realmId),
      provider.providerType === undefined
        ? eq(upstreamProviderIcons.pluginId, provider.pluginId)
        : eq(upstreamProviderIcons.providerType, provider.providerType)
    );

  return {
    async findImage(realmId, provider, sha256, tx) {
      if (!isRealmId(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select({ image: upstreamProviderIcons.image })
        .from(upstreamProviderIcons)
        .where(
          and(
            ofProvider(realmId, provider),
            eq(upstreamProviderIcons.sha256, sha256)
          )
        )
        .limit(1);
      return row?.image;
    },

    async find(realmId, provider, tx) {
      if (!isRealmId(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select({
          width: upstreamProviderIcons.width,
          height: upstreamProviderIcons.height,
          size: sql<number>`octet_length(${upstreamProviderIcons.image})`.mapWith(
            Number
          ),
          sha256: upstreamProviderIcons.sha256,
        })
        .from(upstreamProviderIcons)
        .where(ofProvider(realmId, provider))
        .limit(1);
      return row;
    },

    async put(realmId, provider, icon, tx) {
      const content = {
        width: icon.width,
        height: icon.height,
        image: icon.image,
        sha256: icon.sha256,
      };
      await tx
        .insert(upstreamProviderIcons)
        .values({
          realmId,
          providerType: provider.providerType ?? null,
          pluginId: provider.pluginId ?? null,
          ...content,
        })
        .onConflictDoUpdate({
          target: [
            upstreamProviderIcons.realmId,
            provider.providerType === undefined
              ? upstreamProviderIcons.pluginId
              : upstreamProviderIcons.providerType,
          ],
          set: { ...content, updatedAt: EPOCH_MS_NOW },
        });
    },

    async delete(realmId, provider, tx) {
      if (!isRealmId(realmId)) return;
      await tx
        .delete(upstreamProviderIcons)
        .where(ofProvider(realmId, provider));
    },
  };
}
