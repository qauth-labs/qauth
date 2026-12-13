import { sql } from 'drizzle-orm';
import { bigint, check, foreignKey, pgTable, unique, uuid, varchar } from 'drizzle-orm/pg-core';

import { realms, users } from './core';
import { bytea } from './sql-helpers';

/**
 * Invitations of accounts an admin created (ADR-020 §3, issue #1322).
 *
 * `users.create` of the admin API creates an account with no password and no
 * credential. When the admin gives a contact address, it also creates one row
 * here: the address, and the SHA-256 of a one-time set-up token that only the
 * mail sent to that address carries, inside a set-up link built from the
 * realm row. The person sets the account up through that link; the hosted
 * step that redeems it is not built yet.
 *
 * - `address` is the account's contact address while it holds no credential:
 *   the only address a set-up link goes to. It is stored as the admin typed
 *   it, normalized (lower case, trimmed). No account is matched, merged or
 *   looked up by it: two accounts may hold the same address, and a sign-in or
 *   a registration never reads it.
 * - `token_hash` is SHA-256 over the token's 32 random bytes. The token
 *   itself is never stored, logged or recorded: only whoever holds the mail
 *   holds it (ADR-019 Decision 7).
 * - A token works once: `used_at` is set when it is redeemed, and the trigger
 *   `user_invitations_use_once` refuses every other change, so no writer can
 *   make a used token usable again, move its expiry, its address or its
 *   account. It also refuses a redemption once the database's own clock has
 *   passed `expires_at`.
 * - One invitation per account. The composite foreign key keeps the account
 *   in the row's realm (`users_id_realm_id_unique`); deleting the account or
 *   the realm removes the row.
 *
 * Who writes it: the admin role creates a row only through
 * `users_invite` (migration 0098), with the account it invites. No role holds
 * `INSERT`, `UPDATE` or `DELETE` on the table.
 */
export const userInvitations = pgTable(
  'user_invitations',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    /** The realm the account lives in, whose issuer the set-up link starts at. */
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The invited account. */
    userId: uuid('user_id').notNull(),
    /** The contact address the set-up link goes to, normalized. */
    address: varchar('address', { length: 320 }).notNull(),
    /** SHA-256 over the token's 32 bytes. */
    tokenHash: bytea('token_hash').notNull(),
    /** Epoch ms, set by the writer from the clock it computes the expiry with. */
    createdAt: bigint('created_at', { mode: 'number' }).notNull(),
    /** Epoch ms: the set-up link is refused from this moment on. */
    expiresAt: bigint('expires_at', { mode: 'number' }).notNull(),
    /** Epoch ms of the redemption; NULL while the token is unused. */
    usedAt: bigint('used_at', { mode: 'number' }),
  },
  (t) => [
    unique('user_invitations_token_hash_unique').on(t.tokenHash),
    unique('user_invitations_user_id_unique').on(t.userId),
    // The account belongs to the row's realm (`users_id_realm_id_unique`).
    foreignKey({
      columns: [t.userId, t.realmId],
      foreignColumns: [users.id, users.realmId],
      name: 'user_invitations_user_realm_fk',
    }).onDelete('cascade'),
    check('user_invitations_token_hash_sha256', sql`octet_length(${t.tokenHash}) = 32`),
    check('user_invitations_expires_after_created', sql`${t.expiresAt} > ${t.createdAt}`),
    check(
      'user_invitations_used_after_created',
      sql`${t.usedAt} IS NULL OR ${t.usedAt} >= ${t.createdAt}`
    ),
    // `normalizeEmail` of shared-validation: lower case, no surrounding space.
    check(
      'user_invitations_address_normalized',
      sql`${t.address} = lower(btrim(${t.address})) AND length(${t.address}) > 0`
    ),
  ]
);
