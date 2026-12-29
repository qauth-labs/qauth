import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  index,
  pgTable,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms, users } from './core';
import { EPOCH_MS_NOW } from './sql-helpers';

/**
 * The most device records an account keeps (#689). A sign-in from a browser
 * the account has no record of adds one; past this many, the records of the
 * browsers last seen longest ago are forgotten, so whoever signs in to an
 * account from fresh browsers again and again cannot grow its list without
 * bound. A forgotten browser is new again at its next sign-in.
 */
export const USER_DEVICES_MAX_PER_USER = 50;

/**
 * The browsers that signed in to an account (#689, ADR-020 §3): device
 * recognition for the security log's "new device" entries and the new-device
 * notice.
 *
 * At every browser sign-in QAuth sets a signed `__Host-` device cookie that
 * holds a random device id, and keeps one row per account and device. A
 * sign-in whose browser holds no cookie, a cookie that does not verify, or
 * one this account has no row for, is from a new device: the sign-in adds the
 * row and records `user.new_device_seen`.
 *
 * `device_hash` is the SHA-256 of the device id bound to the account (its
 * user id), in hex: a read of the table gives no cookie value. A device id
 * is 256 random bits, so the hash cannot be reversed by trying ids. One
 * browser that signs in to two accounts has one row in each, with unrelated
 * hashes, so the table does not tell which accounts share a browser.
 *
 * The user must belong to `realm_id` (`user_devices_user_realm_fk`, as
 * `user_required_actions` does). Deleting the user or the realm deletes the
 * rows. An account keeps at most {@link USER_DEVICES_MAX_PER_USER}.
 */
export const userDevices = pgTable(
  'user_devices',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The account the browser signed in to. Must belong to `realm_id`. */
    userId: uuid('user_id').notNull(),
    /** SHA-256 of the device id the browser's cookie holds, bound to the account; 64 lowercase hex digits. */
    deviceHash: varchar('device_hash', { length: 64 }).notNull(),
    /** When the browser first signed in to the account, in epoch ms. */
    firstSeenAt: bigint('first_seen_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    /** When it last signed in to the account, in epoch ms. */
    lastSeenAt: bigint('last_seen_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    foreignKey({
      columns: [t.userId, t.realmId],
      foreignColumns: [users.id, users.realmId],
      name: 'user_devices_user_realm_fk',
    }).onDelete('cascade'),
    // One row per account and device; also serves the user foreign key's
    // cascade and an account's lookup.
    uniqueIndex('idx_user_devices_user_device_unique').on(
      t.userId,
      t.deviceHash
    ),
    // The account's records by when they were last seen: which to forget
    // past the cap.
    index('idx_user_devices_user_last_seen').on(t.userId, t.lastSeenAt),
    // Serves the realm foreign key's cascade.
    index('idx_user_devices_realm_id').on(t.realmId),
    check(
      'user_devices_device_hash_sha256',
      sql`${t.deviceHash} ~ '^[0-9a-f]{64}$'`
    ),
    check(
      'user_devices_seen_in_order',
      sql`${t.lastSeenAt} >= ${t.firstSeenAt}`
    ),
  ]
);

export const userDevicesRelations = relations(userDevices, ({ one }) => ({
  user: one(users, { fields: [userDevices.userId], references: [users.id] }),
  realm: one(realms, {
    fields: [userDevices.realmId],
    references: [realms.id],
  }),
}));
