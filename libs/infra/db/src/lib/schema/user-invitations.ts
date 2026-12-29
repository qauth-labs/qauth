import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  pgTable,
  unique,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms, users } from './core';
import { bytea } from './sql-helpers';

/**
 * The one-time set-up or reset link of an account (ADR-020 §3, ADR-019
 * Decision 7; issues #1322 and #1323): an admin's invitation, and the links
 * an admin sends or copies later.
 *
 * `users.create` of the admin API creates an account with no password and no
 * credential. When the admin gives a contact address, it also creates one row
 * here: the address, and the SHA-256 of a one-time set-up token that only the
 * mail sent to that address carries, inside a set-up link built from the
 * realm row. Later, `users.links.send` mails a new link to the account's
 * contact address and `users.links.copy` returns one, once, to the admin who
 * asked (#1323); each replaces the row, so an account holds one live link at
 * most. The person sets up an account that holds no password through that
 * link, at the Interaction API's `account_setup` step (#1388), or chooses a
 * new password for an account that holds one (a reset); either redeems it
 * once.
 *
 * - `address` is the contact address of an account that holds no password:
 *   the only address a set-up link of such an account goes to. It is stored
 *   as the admin typed it, normalized (lower case, trimmed). `NULL` for an
 *   account with no such address: one that holds a password, whose contact
 *   address is its password's, or one created with no address, which only a
 *   copied link reaches. No account is matched, merged or looked up by it:
 *   two accounts may hold the same address, and a sign-in or a registration
 *   never reads it.
 * - `delivery` says how the live token went out: `mail`, to the contact
 *   address, or `copy`, returned once to the admin who asked, and to no
 *   address.
 * - `token_hash` is SHA-256 over the token's 32 random bytes. The token
 *   itself is never stored, logged or recorded: only whoever holds the mail
 *   holds it (ADR-019 Decision 7).
 * - An unused token stops when the account's password is replaced another way,
 *   and when the account is disabled (migration 0133).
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
 * `users_invite` (migration 0098), with the account it invites, and replaces
 * it only through `users_issue_setup_link` and removes it only through
 * `users_change_password_identifier` (migration 0100, #1323). The web role
 * reads whether a token may still be redeemed and redeems it only through
 * `user_invitations_find_redeemable`, `user_invitations_redeem` and
 * `user_invitations_redeem_reset` (migration 0101, #1388). No role holds `INSERT`, `UPDATE` or `DELETE` on
 * the table.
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
    /** The contact address of an account with no password, normalized; `NULL` for none. */
    address: varchar('address', { length: 320 }),
    /** How the live token went out: `mail` or `copy` (#1323). */
    delivery: varchar('delivery', { length: 8 }).notNull().default('mail'),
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
    check(
      'user_invitations_token_hash_sha256',
      sql`octet_length(${t.tokenHash}) = 32`
    ),
    check(
      'user_invitations_expires_after_created',
      sql`${t.expiresAt} > ${t.createdAt}`
    ),
    check(
      'user_invitations_used_after_created',
      sql`${t.usedAt} IS NULL OR ${t.usedAt} >= ${t.createdAt}`
    ),
    check(
      'user_invitations_delivery_known',
      sql`${t.delivery} IN ('mail', 'copy')`
    ),
    // `normalizeEmail` of shared-validation: lower case, no surrounding space.
    // A NULL address passes: an account with no contact address of its own.
    check(
      'user_invitations_address_normalized',
      sql`${t.address} = lower(btrim(${t.address})) AND length(${t.address}) > 0`
    ),
  ]
);
