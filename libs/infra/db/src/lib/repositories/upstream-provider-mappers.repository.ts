import {
  checkUpstreamClaimMapper,
  MAX_UPSTREAM_MAPPERS_PER_PROVIDER,
  type UpstreamClaimMapper,
  type UpstreamClaimMapperProblem,
} from '@qauth-labs/shared-claim-mappers';
import { and, asc, count, eq, gt, ne, or, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import { realmAuthMethodPlugins } from '../schema/auth-method-plugins';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';
import { upstreamProviderMappers } from '../schema/upstream-provider-mappers';
import { realmUpstreamProviders } from '../schema/upstream-providers';

/**
 * The mappers of each upstream identity provider of a realm (ADR-020 fork E,
 * #713): `upstream_provider_mappers`. Each copies one claim the provider
 * sends into one attribute of the account, at each sign-in through it.
 *
 * Every write checks the mapper first, with `checkUpstreamClaimMapper` of
 * `@qauth-labs/shared-claim-mappers` against the fields of the realm's user
 * profile schema, which the caller reads in the same transaction: a mapper
 * to `sub`, `email`, a role, a group, a verified flag or an attribute the
 * schema does not hold is refused, and the canonical form of one that passed
 * is what is stored. The sign-in checks every row again before it applies it.
 *
 * A mapper is always named with its provider: one of another provider, or of
 * another realm, is not found.
 *
 * The admin operations `upstreamProviders.mappers.*` call the writes; the
 * upstream sign-in reads `listByProvider`.
 */

/** One mapper of an upstream provider. */
export interface UpstreamProviderMapperRecord {
  readonly id: string;
  readonly realmId: string;
  /** The type of the generic provider it is attached to; `null` for a plugin's. */
  readonly providerType: string | null;
  /** The id of the plugin it is attached to; `null` for a generic provider's. */
  readonly pluginId: string | null;
  readonly name: string;
  /**
   * The mapper as it is stored. Typed `unknown`: a row written by an earlier
   * release may fail today's check, so every reader checks it before it uses
   * it.
   */
  readonly definition: unknown;
  /** Raised by one with every write. */
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/**
 * The provider a mapper is attached to: a generic OpenID Connect provider of
 * the realm, by its type, or an AuthMethod plugin, by its id.
 */
export type UpstreamMapperProvider =
  | { readonly providerType: string; readonly pluginId?: undefined }
  | { readonly pluginId: string; readonly providerType?: undefined };

/** What a write sets. */
export interface UpstreamProviderMapperSettings {
  /** What an admin calls it: 1 to {@link MAX_UPSTREAM_MAPPER_NAME_LENGTH} characters of one line. */
  readonly name: string;
  /** The mapper, checked before it is stored. */
  readonly definition: unknown;
}

/** The longest name of a mapper. */
export const MAX_UPSTREAM_MAPPER_NAME_LENGTH = 100;

/** Why a write was refused. */
export type UpstreamProviderMapperWriteRefusal =
  /** The mapper, or its name, failed the check: the result holds the problems. */
  | 'invalid'
  /** The realm has no such provider, or the mapper is gone or at another version. */
  | 'not_found'
  /** Another mapper of the provider has the name. */
  | 'name_taken'
  /** The provider holds {@link MAX_UPSTREAM_MAPPERS_PER_PROVIDER} mappers. */
  | 'limit_reached';

/** One problem of a write: a member of the settings, and why. */
export interface UpstreamProviderMapperProblem {
  readonly path: readonly (string | number)[];
  readonly code: UpstreamClaimMapperProblem['code'] | 'invalid_name';
  readonly message: string;
}

/** What a write did: the stored row, or why it was refused. */
export type UpstreamProviderMapperWriteResult =
  | { readonly ok: true; readonly mapper: UpstreamProviderMapperRecord }
  | {
      readonly ok: false;
      readonly reason: UpstreamProviderMapperWriteRefusal;
      /** The problems the check found, when {@link reason} is `invalid`. */
      readonly problems: readonly UpstreamProviderMapperProblem[];
    };

/** The upstream provider mapper repository (#713). Every method takes the realm first. */
export interface UpstreamProviderMappersRepository {
  /**
   * The mappers of one provider of the realm, in the order the sign-in
   * applies them: by creation, then by id.
   */
  listByProvider(
    realmId: string,
    provider: UpstreamMapperProvider,
    tx?: DbClient
  ): Promise<UpstreamProviderMapperRecord[]>;
  /** One page of {@link listByProvider}: `limit` rows after the position `after` names. */
  pageByProvider(
    realmId: string,
    provider: UpstreamMapperProvider,
    page: {
      readonly limit: number;
      readonly after?: { readonly at: number; readonly id: string };
    },
    tx?: DbClient
  ): Promise<UpstreamProviderMapperRecord[]>;
  /** The mapper `id` of the provider, or `undefined`. */
  findById(
    realmId: string,
    provider: UpstreamMapperProvider,
    id: string,
    tx?: DbClient
  ): Promise<UpstreamProviderMapperRecord | undefined>;
  /**
   * Check the mapper against `profileFields`, the names of the realm's
   * profile fields, and attach it to the provider, at version 1.
   */
  create(
    realmId: string,
    provider: UpstreamMapperProvider,
    settings: UpstreamProviderMapperSettings,
    profileFields: ReadonlySet<string>,
    tx?: DbClient
  ): Promise<UpstreamProviderMapperWriteResult>;
  /**
   * Check the mapper and replace the name and the definition of the
   * provider's mapper `id` while it is at `expectedVersion`, raising its
   * version by one. Its provider never changes.
   */
  update(
    realmId: string,
    provider: UpstreamMapperProvider,
    id: string,
    settings: UpstreamProviderMapperSettings,
    profileFields: ReadonlySet<string>,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<UpstreamProviderMapperWriteResult>;
  /**
   * Remove the provider's mapper `id` while it is at `expectedVersion`.
   * Answers whether a row was removed.
   */
  delete(
    realmId: string,
    provider: UpstreamMapperProvider,
    id: string,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<boolean>;
}

/** Whether `error` is a unique violation, as drizzle wraps the driver's error. */
function isUniqueViolation(error: unknown): boolean {
  const cause = (error as { cause?: { code?: unknown } } | null)?.cause;
  const code = cause?.code ?? (error as { code?: unknown } | null)?.code;
  return code === '23505';
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id Postgres would refuse with an error (22P02) before it reaches it. */
const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && UUID_PATTERN.test(value);

const isVersion = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;

/** One line of text: no control character, no surrounding white space. */
const isMapperName = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length >= 1 &&
  value.length <= MAX_UPSTREAM_MAPPER_NAME_LENGTH &&
  value.trim() === value &&
  !Array.from(value).some((character) => {
    const code = character.codePointAt(0) ?? 0;
    return (
      code < 0x20 ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x2028 ||
      code === 0x2029
    );
  });

const NAME_PROBLEM: UpstreamProviderMapperProblem = {
  path: ['name'],
  code: 'invalid_name',
  message: `is a name: 1 to ${MAX_UPSTREAM_MAPPER_NAME_LENGTH} characters of one line, with no white space around it`,
};

const refused = (
  reason: UpstreamProviderMapperWriteRefusal,
  problems: readonly UpstreamProviderMapperProblem[] = []
): UpstreamProviderMapperWriteResult => ({ ok: false, reason, problems });

/** The canonical mapper of `settings`, or why it is refused. */
function checked(
  settings: UpstreamProviderMapperSettings,
  profileFields: ReadonlySet<string>
):
  | {
      readonly ok: true;
      readonly name: string;
      readonly mapper: UpstreamClaimMapper;
    }
  | { readonly ok: false; readonly result: UpstreamProviderMapperWriteResult } {
  const problems: UpstreamProviderMapperProblem[] = [];
  if (!isMapperName(settings.name)) problems.push(NAME_PROBLEM);
  const check = checkUpstreamClaimMapper(settings.definition, {
    profileFields,
  });
  if (!check.ok) {
    problems.push(
      ...check.problems.map((problem) => ({
        ...problem,
        path: ['definition', ...problem.path],
      }))
    );
  }
  if (!check.ok || problems.length > 0)
    return { ok: false, result: refused('invalid', problems) };
  return { ok: true, name: settings.name, mapper: check.mapper };
}

/**
 * Factory for the upstream provider mapper repository (#713).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createUpstreamProviderMappersRepository(
  defaultDb: DbClient
): UpstreamProviderMappersRepository {
  /** The rows of one provider of the realm. */
  const ofProvider = (realmId: string, provider: UpstreamMapperProvider) =>
    and(
      eq(upstreamProviderMappers.realmId, realmId),
      provider.providerType !== undefined
        ? eq(upstreamProviderMappers.providerType, provider.providerType)
        : eq(upstreamProviderMappers.pluginId, provider.pluginId)
    );

  /** Whether the realm has the provider: its row, or a state of the plugin. */
  async function providerExists(
    realmId: string,
    provider: UpstreamMapperProvider,
    db: DbClient
  ): Promise<boolean> {
    const rows =
      provider.providerType !== undefined
        ? await db
            .select({ realmId: realmUpstreamProviders.realmId })
            .from(realmUpstreamProviders)
            .where(
              and(
                eq(realmUpstreamProviders.realmId, realmId),
                eq(realmUpstreamProviders.type, provider.providerType)
              )
            )
            .limit(1)
        : await db
            .select({ realmId: realmAuthMethodPlugins.realmId })
            .from(realmAuthMethodPlugins)
            .where(
              and(
                eq(realmAuthMethodPlugins.realmId, realmId),
                eq(realmAuthMethodPlugins.pluginId, provider.pluginId)
              )
            )
            .limit(1);
    return rows.length > 0;
  }

  return {
    async listByProvider(realmId, provider, tx) {
      if (!isUuid(realmId)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(upstreamProviderMappers)
        .where(ofProvider(realmId, provider))
        .orderBy(
          asc(upstreamProviderMappers.createdAt),
          asc(upstreamProviderMappers.id)
        );
    },

    async pageByProvider(realmId, provider, page, tx) {
      if (!isUuid(realmId)) return [];
      const after = page.after;
      if (after !== undefined && !isUuid(after.id)) return [];
      if (!Number.isSafeInteger(page.limit) || page.limit < 1) return [];
      return (tx ?? defaultDb)
        .select()
        .from(upstreamProviderMappers)
        .where(
          and(
            ofProvider(realmId, provider),
            after === undefined
              ? undefined
              : or(
                  gt(upstreamProviderMappers.createdAt, after.at),
                  and(
                    eq(upstreamProviderMappers.createdAt, after.at),
                    gt(upstreamProviderMappers.id, after.id)
                  )
                )
          )
        )
        .orderBy(
          asc(upstreamProviderMappers.createdAt),
          asc(upstreamProviderMappers.id)
        )
        .limit(page.limit);
    },

    async findById(realmId, provider, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(upstreamProviderMappers)
        .where(
          and(ofProvider(realmId, provider), eq(upstreamProviderMappers.id, id))
        )
        .limit(1);
      return row;
    },

    async create(realmId, provider, settings, profileFields, tx) {
      const db = tx ?? defaultDb;
      if (!isUuid(realmId) || !(await providerExists(realmId, provider, db))) {
        return refused('not_found');
      }
      const check = checked(settings, profileFields);
      if (!check.ok) return check.result;
      const [held] = await db
        .select({ count: count() })
        .from(upstreamProviderMappers)
        .where(ofProvider(realmId, provider));
      if ((held?.count ?? 0) >= MAX_UPSTREAM_MAPPERS_PER_PROVIDER)
        return refused('limit_reached');
      const [row] = await db
        .insert(upstreamProviderMappers)
        .values({
          realmId,
          providerType: provider.providerType ?? null,
          pluginId: provider.pluginId ?? null,
          name: check.name,
          definition: { ...check.mapper },
        })
        .onConflictDoNothing()
        .returning();
      return row === undefined
        ? refused('name_taken')
        : { ok: true, mapper: row };
    },

    async update(
      realmId,
      provider,
      id,
      settings,
      profileFields,
      expectedVersion,
      tx
    ) {
      const db = tx ?? defaultDb;
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion)) {
        return refused('not_found');
      }
      const check = checked(settings, profileFields);
      if (!check.ok) return check.result;
      const [clash] = await db
        .select({ id: upstreamProviderMappers.id })
        .from(upstreamProviderMappers)
        .where(
          and(
            ofProvider(realmId, provider),
            ne(upstreamProviderMappers.id, id),
            eq(upstreamProviderMappers.name, check.name)
          )
        )
        .limit(1);
      if (clash !== undefined) return refused('name_taken');
      try {
        const [row] = await db
          .update(upstreamProviderMappers)
          .set({
            name: check.name,
            definition: { ...check.mapper },
            version: sql`${upstreamProviderMappers.version} + 1`,
            updatedAt: EPOCH_MS_NOW,
          })
          .where(
            and(
              ofProvider(realmId, provider),
              eq(upstreamProviderMappers.id, id),
              eq(upstreamProviderMappers.version, expectedVersion)
            )
          )
          .returning();
        return row === undefined
          ? refused('not_found')
          : { ok: true, mapper: row };
      } catch (error) {
        // A rename that raced another to the same name since the read above.
        if (isUniqueViolation(error)) return refused('name_taken');
        throw error;
      }
    },

    async delete(realmId, provider, id, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return false;
      const removed = await (tx ?? defaultDb)
        .delete(upstreamProviderMappers)
        .where(
          and(
            ofProvider(realmId, provider),
            eq(upstreamProviderMappers.id, id),
            eq(upstreamProviderMappers.version, expectedVersion)
          )
        )
        .returning({ id: upstreamProviderMappers.id });
      return removed.length > 0;
    },
  };
}
