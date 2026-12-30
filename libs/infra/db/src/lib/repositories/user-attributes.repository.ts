import { and, asc, eq, sql } from 'drizzle-orm';

import type {
  AccountAttributeRow,
  UpsertUserAttributeInput,
  UserAttributeRow,
  UserAttributesRepository,
} from '../../types';
import type { DbClient } from '../db';
import { users } from '../schema/core';
import { userAttributes } from '../schema/identity';

/** The textual form of a PostgreSQL `uuid`: an id of another shape names no account. */
const UUID_SHAPE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Factory for the `user_attributes` repository (ADR-002, #228).
 *
 * The runtime write path is an UPSERT on the `(user_id, source, attr_key)`
 * unique index, per the schema contract in `identity.ts` — one value per
 * attribute per source per user, refreshed in place.
 */
export function createUserAttributesRepository(
  defaultDb: DbClient
): UserAttributesRepository {
  return {
    /**
     * Every attribute of the realm's account, by key and then source (#1322):
     * the join on `users` keeps another realm's account out, as
     * `user_attributes` holds no realm of its own.
     */
    async listForAccount(
      realmId: string,
      userId: string,
      tx?: DbClient
    ): Promise<AccountAttributeRow[]> {
      if (!UUID_SHAPE.test(userId)) return [];
      return (tx ?? defaultDb)
        .select({
          key: userAttributes.attrKey,
          value: userAttributes.attrValue,
          source: userAttributes.source,
          verified: userAttributes.verified,
          expiresAt: userAttributes.expiresAt,
        })
        .from(userAttributes)
        .innerJoin(users, eq(users.id, userAttributes.userId))
        .where(
          and(eq(userAttributes.userId, userId), eq(users.realmId, realmId))
        )
        .orderBy(asc(userAttributes.attrKey), asc(userAttributes.source));
    },

    /**
     * Upsert one row per attribute for a user in a single multi-row statement
     * (`ON CONFLICT (user_id, source, attr_key) DO UPDATE`). Array-shaped to
     * match `CredentialProvider.extractAttributes()` output; `expiresAt` is
     * epoch-ms per the schema's bigint convention.
     *
     * Duplicate `(source, attrKey)` pairs in the input collapse LAST-WINS
     * before the statement is built: Postgres rejects one INSERT whose
     * ON CONFLICT DO UPDATE would touch the same row twice ("cannot affect
     * row a second time"), and a provider bug must not become a 500.
     */
    async upsertMany(
      userId: string,
      attrs: readonly UpsertUserAttributeInput[],
      tx?: DbClient
    ): Promise<UserAttributeRow[]> {
      if (attrs.length === 0) return [];
      const invoker = tx ?? defaultDb;
      const now = Date.now();

      const bySourceKey = new Map<string, UpsertUserAttributeInput>();
      for (const attr of attrs) {
        bySourceKey.set(`${attr.source}\u0000${attr.attrKey}`, attr);
      }

      const rows = [...bySourceKey.values()].map((attr) => ({
        userId,
        source: attr.source,
        attrKey: attr.attrKey,
        attrValue: attr.attrValue,
        verified: attr.verified,
        expiresAt: attr.expiresAt ?? null,
        provenance: attr.provenance ?? null,
        createdAt: now,
        updatedAt: now,
      }));

      return invoker
        .insert(userAttributes)
        .values(rows)
        .onConflictDoUpdate({
          target: [
            userAttributes.userId,
            userAttributes.source,
            userAttributes.attrKey,
          ],
          set: {
            attrValue: sql`excluded.attr_value`,
            verified: sql`excluded.verified`,
            expiresAt: sql`excluded.expires_at`,
            provenance: sql`excluded.provenance`,
            updatedAt: now,
          },
        })
        .returning();
    },

    /**
     * All VERIFIED rows for one `(user_id, attr_key)` — the claim-resolution
     * read (#229). Deliberately policy-free: no ORDER BY and no expiry
     * filter here; trust ordering and expiry exclusion live in the pure
     * `selectTrustedAttribute` selector (`@qauth-labs/server-federation`) so
     * the whole assertion policy is unit-testable in one place.
     */
    async findVerifiedByUserIdAndKey(
      userId: string,
      attrKey: string,
      tx?: DbClient
    ): Promise<UserAttributeRow[]> {
      const invoker = tx ?? defaultDb;
      return invoker
        .select()
        .from(userAttributes)
        .where(
          and(
            eq(userAttributes.userId, userId),
            eq(userAttributes.attrKey, attrKey),
            eq(userAttributes.verified, true)
          )
        );
    },

    /**
     * Every row one `source` holds for a user, verified or not. The wallet
     * sign-in path reads its own rows with this to re-check the ones the
     * presentation in front of it did not rewrite (ANT-2026-ULJIA4P4).
     */
    async findByUserIdAndSource(
      userId: string,
      source: string,
      tx?: DbClient
    ): Promise<UserAttributeRow[]> {
      const invoker = tx ?? defaultDb;
      return invoker
        .select()
        .from(userAttributes)
        .where(
          and(
            eq(userAttributes.userId, userId),
            eq(userAttributes.source, source)
          )
        );
    },

    /**
     * Targeted `verified` flip for one `(user_id, source, attr_key)` row
     * (email-verification completion). Returns the updated row, or undefined
     * when no such attribute exists — callers decide whether that is
     * log-worthy; it is never client-visible.
     */
    async setVerified(
      userId: string,
      source: string,
      attrKey: string,
      verified: boolean,
      tx?: DbClient
    ): Promise<UserAttributeRow | undefined> {
      const invoker = tx ?? defaultDb;
      const [row] = await invoker
        .update(userAttributes)
        .set({ verified, updatedAt: Date.now() })
        .where(
          and(
            eq(userAttributes.userId, userId),
            eq(userAttributes.source, source),
            eq(userAttributes.attrKey, attrKey)
          )
        )
        .returning();
      return row;
    },

    /**
     * Mark one row verified by a proof of its own, such as a code answered at
     * the address: `proof` joins the row's `provenance` in the same statement.
     * `undefined` when no such attribute exists.
     */
    async setProved(
      userId: string,
      source: string,
      attrKey: string,
      proof: Readonly<Record<string, unknown>>,
      tx?: DbClient
    ): Promise<UserAttributeRow | undefined> {
      const [row] = await (tx ?? defaultDb)
        .update(userAttributes)
        .set({
          verified: true,
          provenance: sql`coalesce(${userAttributes.provenance}, '{}'::jsonb) || ${JSON.stringify(proof)}::jsonb`,
          updatedAt: Date.now(),
        })
        .where(
          and(
            eq(userAttributes.userId, userId),
            eq(userAttributes.source, source),
            eq(userAttributes.attrKey, attrKey)
          )
        )
        .returning();
      return row;
    },

    /**
     * Write one profile value of a person's account of the realm (#697)
     * through `user_attributes_set_profile_value` (migration 0123): the value
     * under `source`, unverified, and the field's rows of the other profile
     * sources deleted; `null` deletes them all. An id of another shape names no
     * account.
     */
    async setProfileValue(
      realmId: string,
      userId: string,
      attrKey: string,
      source: 'self_reported' | 'admin_reported',
      value: string | null,
      tx: DbClient
    ): Promise<boolean> {
      if (!UUID_SHAPE.test(userId)) return false;
      const { rows } = await tx.execute<{ account_id: string }>(
        sql`select "account_id" from "user_attributes_set_profile_value"(${realmId}::uuid, ${userId}::uuid, ${attrKey}::text, ${source}::text, ${value}::text, ${Date.now()}::bigint)`
      );
      return rows.length > 0;
    },
  };
}
