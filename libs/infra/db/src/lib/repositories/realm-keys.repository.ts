import {
  extractConstraintName,
  isUniqueConstraintError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import {
  and,
  asc,
  count,
  desc,
  eq,
  gt,
  inArray,
  isNull,
  type SQL,
  sql,
} from 'drizzle-orm';

import type {
  NewRealmKeyInput,
  RealmKey,
  RealmKeyFilter,
  RealmKeyKekRefCount,
  RealmKeyRewrapCandidate,
  RealmKeysRepository,
  RealmKeyStatusChange,
  RealmKeyWrappedDekChange,
  RealmPublicKey,
  WrappedRealmKey,
} from '../../types';
import type { DbClient } from '../db';
import { realmKeyDenylist, realmKeys, realmPublicKeys } from '../schema/keys';
import { createRealmPublicKeysRepository } from './realm-public-keys.repository';
import { returnedRow } from './returned-row';

/**
 * Every `realm_keys` column except the wrapped material (`ciphertext`, `iv`,
 * `wrapped_dek`): the projection of every method but `getWrappedForSigner`.
 *
 * An allowlist, not "all columns minus three", so a column added later is
 * never selected by accident. A metadata column missing from it fails the
 * build instead, because the result would no longer be a {@link RealmKey}.
 */
const REALM_KEY_COLUMNS = {
  id: realmKeys.id,
  realmId: realmKeys.realmId,
  purpose: realmKeys.purpose,
  scopeId: realmKeys.scopeId,
  algorithm: realmKeys.algorithm,
  kid: realmKeys.kid,
  status: realmKeys.status,
  pairId: realmKeys.pairId,
  kekRef: realmKeys.kekRef,
  aadVersion: realmKeys.aadVersion,
  createdAt: realmKeys.createdAt,
  publishAt: realmKeys.publishAt,
  activateAt: realmKeys.activateAt,
  retireAt: realmKeys.retireAt,
  unpublishAt: realmKeys.unpublishAt,
  compromisedAt: realmKeys.compromisedAt,
} as const;

/**
 * The prefix of the advisory lock text of {@link RealmKeysRepository.lockRealm};
 * the realm id follows it. Postgres hashes the text to a `bigint`, and the
 * `qauth:` prefix keeps it apart from the realm provisioning lock and from keys
 * other software on the database might choose.
 */
const REALM_KEYS_LOCK_PREFIX = 'qauth:realm-keys:';

/**
 * Factory for the realm keys repository (ADR-019 Decision 9, issue #461).
 *
 * Storage only. Generating, wrapping and unwrapping keys belongs to the keys
 * library (#462, #463); the repository never sees plaintext key material.
 *
 * @param defaultDb - Database client to use for queries
 * @returns Repository implementing {@link RealmKeysRepository}
 */
export function createRealmKeysRepository(
  defaultDb: DbClient
): RealmKeysRepository {
  return {
    async create(input: NewRealmKeyInput, tx?: DbClient): Promise<RealmKey> {
      const invoker = tx ?? defaultDb;
      try {
        // A savepoint inside an outer transaction, so the two inserts stay
        // all-or-nothing even when the caller catches the error and goes on.
        return await invoker.transaction(async (innerTx) => {
          const created = returnedRow(
            await innerTx
              .insert(realmKeys)
              .values(input.key)
              .returning(REALM_KEY_COLUMNS),
            'realmKeys.create'
          );

          if (input.publicJwk !== undefined) {
            await innerTx.insert(realmPublicKeys).values({
              realmId: created.realmId,
              kid: created.kid,
              purpose: created.purpose,
              algorithm: created.algorithm,
              status: created.status,
              publicJwk: input.publicJwk,
              publishAt: input.key.publishAt,
              unpublishAt: created.unpublishAt,
            });
          }

          return created;
        });
      } catch (error) {
        if (isUniqueConstraintError(error)) {
          const constraint =
            extractConstraintName(error) || 'realm_keys_realm_id_kid_unique';
          throw new UniqueConstraintError(constraint, error);
        }
        throw error;
      }
    },

    async findByKid(
      realmId: string,
      kid: string,
      tx?: DbClient
    ): Promise<RealmKey | undefined> {
      const invoker = tx ?? defaultDb;
      const [key] = await invoker
        .select(REALM_KEY_COLUMNS)
        .from(realmKeys)
        .where(and(eq(realmKeys.realmId, realmId), eq(realmKeys.kid, kid)))
        .limit(1);
      return key;
    },

    async listByRealm(
      realmId: string,
      filter: RealmKeyFilter = {},
      tx?: DbClient
    ): Promise<RealmKey[]> {
      const invoker = tx ?? defaultDb;
      const conditions: SQL[] = [eq(realmKeys.realmId, realmId)];
      if (filter.purpose !== undefined) {
        conditions.push(eq(realmKeys.purpose, filter.purpose));
      }
      if (filter.scopeId === null) {
        conditions.push(isNull(realmKeys.scopeId));
      } else if (filter.scopeId !== undefined) {
        conditions.push(eq(realmKeys.scopeId, filter.scopeId));
      }
      if (filter.status !== undefined) {
        conditions.push(eq(realmKeys.status, filter.status));
      }
      return invoker
        .select(REALM_KEY_COLUMNS)
        .from(realmKeys)
        .where(and(...conditions))
        .orderBy(asc(realmKeys.createdAt), asc(realmKeys.id));
    },

    async listRealmIds(
      afterRealmId: string | null,
      limit: number,
      tx?: DbClient
    ): Promise<string[]> {
      const invoker = tx ?? defaultDb;
      const rows = await invoker
        .selectDistinct({ realmId: realmKeys.realmId })
        .from(realmKeys)
        .where(
          afterRealmId === null
            ? undefined
            : gt(realmKeys.realmId, afterRealmId)
        )
        .orderBy(asc(realmKeys.realmId))
        .limit(limit);
      return rows.map((row) => row.realmId);
    },

    async listKekCanaries(limit: number, tx?: DbClient): Promise<RealmKey[]> {
      const invoker = tx ?? defaultDb;
      return invoker
        .selectDistinctOn([realmKeys.kekRef], REALM_KEY_COLUMNS)
        .from(realmKeys)
        .where(inArray(realmKeys.status, ['active', 'next']))
        .orderBy(
          asc(realmKeys.kekRef),
          desc(realmKeys.createdAt),
          desc(realmKeys.id)
        )
        .limit(limit);
    },

    async listPublicByRealm(
      realmId: string,
      tx?: DbClient
    ): Promise<RealmPublicKey[]> {
      return createRealmPublicKeysRepository(defaultDb).listByRealm(
        realmId,
        tx
      );
    },

    async anotherRealmPublishes(
      realmId: string,
      identity: Readonly<Record<string, string>>,
      tx?: DbClient
    ): Promise<boolean> {
      const invoker = tx ?? defaultDb;
      const [found] = await invoker
        .select({ kid: realmPublicKeys.kid })
        .from(realmPublicKeys)
        .where(
          and(
            sql`${realmPublicKeys.realmId} <> ${realmId}`,
            sql`${realmPublicKeys.publicJwk} @> ${JSON.stringify(identity)}::jsonb`
          )
        )
        .limit(1);
      return found !== undefined;
    },

    async lockRealm(realmId: string, tx: DbClient): Promise<void> {
      await tx.execute(
        sql`select pg_advisory_xact_lock(hashtextextended(${REALM_KEYS_LOCK_PREFIX + realmId.toLowerCase()}, 0))`
      );
    },

    async getWrappedForSigner(
      realmId: string,
      kid: string,
      tx?: DbClient
    ): Promise<WrappedRealmKey | undefined> {
      const invoker = tx ?? defaultDb;
      const [key] = await invoker
        .select()
        .from(realmKeys)
        .where(and(eq(realmKeys.realmId, realmId), eq(realmKeys.kid, kid)))
        .limit(1);
      return key;
    },

    async updateStatus(
      realmId: string,
      kid: string,
      change: RealmKeyStatusChange,
      tx?: DbClient
    ): Promise<RealmKey | undefined> {
      const invoker = tx ?? defaultDb;
      // The status the step starts from: a key that a concurrent rotation
      // already moved matches nothing.
      const from = change.status === 'active' ? 'next' : 'active';
      const columns =
        change.status === 'active'
          ? { status: change.status, activateAt: change.activateAt }
          : {
              status: change.status,
              retireAt: change.retireAt,
              unpublishAt: change.unpublishAt,
            };
      return invoker.transaction(async (innerTx) => {
        const [updated] = await innerTx
          .update(realmKeys)
          .set(columns)
          .where(
            and(
              eq(realmKeys.realmId, realmId),
              eq(realmKeys.kid, kid),
              eq(realmKeys.status, from)
            )
          )
          .returning(REALM_KEY_COLUMNS);
        // The status already reached the public row through its foreign key;
        // its JWKS window is its own column.
        if (
          updated !== undefined &&
          change.status === 'retired' &&
          change.unpublishAt !== null
        ) {
          await innerTx
            .update(realmPublicKeys)
            .set({ unpublishAt: change.unpublishAt })
            .where(
              and(
                eq(realmPublicKeys.realmId, realmId),
                eq(realmPublicKeys.kid, kid)
              )
            )
            .returning({ kid: realmPublicKeys.kid });
        }
        return updated;
      });
    },

    async markCompromised(
      realmId: string,
      kid: string,
      compromisedAt: number,
      tx?: DbClient
    ): Promise<RealmKey | undefined> {
      const invoker = tx ?? defaultDb;
      const at = sql`${compromisedAt}::bigint`;
      return invoker.transaction(async (innerTx) => {
        // From any status but `compromised`: a key marked already matches
        // nothing, so two retirements that race cannot both write. Its
        // retention ends now, and so does its signing; a time already past
        // stays.
        const [updated] = await innerTx
          .update(realmKeys)
          .set({
            status: 'compromised',
            compromisedAt,
            retireAt: sql`least(coalesce(${realmKeys.retireAt}, ${at}), ${at})`,
            unpublishAt: sql`greatest(coalesce(${realmKeys.publishAt}, ${at}), ${at})`,
          })
          .where(
            and(
              eq(realmKeys.realmId, realmId),
              eq(realmKeys.kid, kid),
              sql`${realmKeys.status} <> 'compromised'`
            )
          )
          .returning(REALM_KEY_COLUMNS);
        if (updated === undefined) return undefined;
        // The status reached the public row through its foreign key; its
        // JWKS window ends now, and never before it opened.
        await innerTx
          .update(realmPublicKeys)
          .set({
            unpublishAt: sql`greatest(${realmPublicKeys.publishAt}, ${at})`,
          })
          .where(
            and(
              eq(realmPublicKeys.realmId, realmId),
              eq(realmPublicKeys.kid, kid)
            )
          );
        await innerTx
          .insert(realmKeyDenylist)
          .values({
            realmId,
            kid,
            purpose: updated.purpose,
            algorithm: updated.algorithm,
            deniedAt: compromisedAt,
          })
          .onConflictDoNothing();
        return updated;
      });
    },

    async countByKekRef(tx?: DbClient): Promise<RealmKeyKekRefCount[]> {
      const invoker = tx ?? defaultDb;
      return invoker
        .select({ kekRef: realmKeys.kekRef, rows: count() })
        .from(realmKeys)
        .groupBy(realmKeys.kekRef)
        .orderBy(asc(realmKeys.kekRef));
    },

    async listByKekRef(
      kekRef: string,
      afterId: string | null,
      limit: number,
      tx?: DbClient
    ): Promise<RealmKeyRewrapCandidate[]> {
      const invoker = tx ?? defaultDb;
      return invoker
        .select({
          id: realmKeys.id,
          realmId: realmKeys.realmId,
          kid: realmKeys.kid,
        })
        .from(realmKeys)
        .where(
          afterId === null
            ? eq(realmKeys.kekRef, kekRef)
            : and(eq(realmKeys.kekRef, kekRef), gt(realmKeys.id, afterId))
        )
        .orderBy(asc(realmKeys.id))
        .limit(limit);
    },

    async replaceWrappedDek(
      realmId: string,
      kid: string,
      change: RealmKeyWrappedDekChange,
      tx?: DbClient
    ): Promise<RealmKey | undefined> {
      const invoker = tx ?? defaultDb;
      const [updated] = await invoker
        .update(realmKeys)
        .set({ wrappedDek: change.wrappedDek, kekRef: change.kekRef })
        .where(
          and(
            eq(realmKeys.realmId, realmId),
            eq(realmKeys.kid, kid),
            eq(realmKeys.kekRef, change.fromKekRef),
            eq(realmKeys.wrappedDek, change.fromWrappedDek)
          )
        )
        .returning(REALM_KEY_COLUMNS);
      return updated;
    },

    async deleteByScope(
      realmId: string,
      purpose: string,
      scopeId: string,
      tx?: DbClient
    ): Promise<string[]> {
      const invoker = tx ?? defaultDb;
      const deleted = await invoker
        .delete(realmKeys)
        .where(
          and(
            eq(realmKeys.realmId, realmId),
            eq(realmKeys.purpose, purpose),
            eq(realmKeys.scopeId, scopeId)
          )
        )
        .returning({ kid: realmKeys.kid });
      return deleted.map(({ kid: deletedKid }) => deletedKid);
    },
  };
}
