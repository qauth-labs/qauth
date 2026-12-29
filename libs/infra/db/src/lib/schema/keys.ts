import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  jsonb,
  pgTable,
  primaryKey,
  smallint,
  text,
  unique,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms } from './core';
import { realmKeyStatusEnum } from './enums';
import { bytea, EPOCH_MS_NOW } from './sql-helpers';

/**
 * A realm's keys, envelope-encrypted (ADR-019 Decision 9, issue #461).
 *
 * One row per key, per realm and per purpose: token signing, event signing,
 * the cookie HMAC, data at rest and the rest of ADR-019's list. The purpose
 * vocabulary is data owned by the keys library (`KEY_PURPOSES`, #463), so
 * `purpose` and `algorithm` are plain strings here, the way
 * `user_credentials.provider_type` and `oid4vp_request_states.verifier_profile`
 * are.
 *
 * ## The secret columns
 *
 * `ciphertext` is the key material encrypted under a per-key data key (DEK)
 * with AES-256-GCM and `iv`; `wrapped_dek` is that DEK wrapped by the
 * key-encryption key (KEK) that `kek_ref` names. `aad_version` names the
 * layout of the associated data the envelope bound in (realm, purpose, scope,
 * `kid`, algorithm), so a row copied to another realm fails to decrypt. A KEK
 * rotation re-wraps `wrapped_dek` only and rewrites `kek_ref` (#545).
 *
 * Only the signer's database user may read this table (ADR-019 Decision 9; the
 * grants are #498). Every other role reads {@link realmPublicKeys}. Inside the
 * code base the same rule holds one level up: the repository returns the
 * three secret columns from ONE method, `getWrappedForSigner`, and no other
 * method selects them.
 *
 * ## Lifecycle
 *
 * `status` moves `next` → `active` → `retired`, or to `compromised` from any
 * of them (emergency retirement). The time columns record the schedule and
 * the facts, all epoch ms:
 *
 * - `publish_at` / `unpublish_at` — the JWKS window. `publish_at` is NULL for
 *   symmetric purposes (cookie HMAC, data at rest, webhook secrets), which
 *   are never published. On such a key, a retirement's `unpublish_at` is the
 *   end of its retention instead: the scheduled rotation (#542) sets when a
 *   retired cookie key stops verifying, or a data-at-rest key decrypting.
 *   NULL there keeps the retired key with no end.
 * - `activate_at` — when the key starts to sign or encrypt. The scheduled
 *   rotation writes a switch a little ahead (#542): `activate_at` of the new
 *   key and `retire_at` of the old one name the same moment, which may still
 *   be ahead, and the old key signs until then.
 * - `retire_at` — when it stops; it still verifies or decrypts after.
 * - `compromised_at` — set exactly when `status = 'compromised'` (a CHECK).
 *
 * ## Scoped keys and hybrid pairs
 *
 * `scope_id` names the one thing a scoped purpose belongs to: the webhook
 * subscription of a webhook signing key, or the upstream provider of a
 * client-assertion key (#547). It is a string with no foreign key because
 * those owners live in different tables (or in configuration), and the
 * owner's deletion removes its key rows. NULL for every unscoped purpose.
 *
 * `pair_id` is shared by the keys of a hybrid signing set (ADR-005): the
 * classical key, its ML-DSA key and, since #1248, its SLH-DSA key, so they
 * rotate and retire together. It is a group id, not a row reference, and
 * `realm_public_keys` carries a copy of it.
 */
export const realmKeys = pgTable(
  'realm_keys',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    /** Owning realm. A deleted realm takes its keys with it. */
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** Key purpose, e.g. `token_signing` or `cookie_hmac` (`KEY_PURPOSES`, #463). */
    purpose: varchar('purpose', { length: 64 }).notNull(),
    /** Owner of a scoped key (subscription or upstream provider id); NULL when unscoped. */
    scopeId: varchar('scope_id', { length: 255 }),
    /** Algorithm the key is for, e.g. `EdDSA`, `ML-DSA-65`, `ES256`, `HS256`. */
    algorithm: varchar('algorithm', { length: 32 }).notNull(),
    /**
     * Key id: the RFC 7638 thumbprint for an asymmetric key, a random id for a
     * symmetric one (#463). Unique within the realm, across every purpose and
     * status, so a `kid` in a token header names exactly one key.
     */
    kid: varchar('kid', { length: 255 }).notNull(),
    status: realmKeyStatusEnum('status').notNull(),
    /** Shared by both keys of a hybrid pair; NULL for a key outside a pair. */
    pairId: uuid('pair_id'),
    /** Key material, AES-256-GCM-encrypted under the data key. */
    ciphertext: bytea('ciphertext').notNull(),
    /** GCM nonce used for `ciphertext`. */
    iv: bytea('iv').notNull(),
    /** The data key, wrapped by the KEK `kek_ref` names. */
    wrappedDek: bytea('wrapped_dek').notNull(),
    /**
     * Which KEK wrapped `wrapped_dek`: a fingerprint for the local provider,
     * the key version for a KMS adapter. `text` because an adapter's key
     * version name is the adapter's to choose.
     */
    kekRef: text('kek_ref').notNull(),
    /** Version of the associated-data layout the envelope bound in. */
    aadVersion: smallint('aad_version').notNull(),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    publishAt: bigint('publish_at', { mode: 'number' }),
    activateAt: bigint('activate_at', { mode: 'number' }),
    retireAt: bigint('retire_at', { mode: 'number' }),
    unpublishAt: bigint('unpublish_at', { mode: 'number' }),
    compromisedAt: bigint('compromised_at', { mode: 'number' }),
  },
  (t) => [
    unique('realm_keys_realm_id_kid_unique').on(t.realmId, t.kid),
    // The target of `realm_public_keys_realm_key_fk`. Already unique through
    // `(realm_id, kid)`; it exists so the public row's copies of `purpose`,
    // `algorithm` and `status` are checked against this row and follow it on
    // update. A constraint rather than an index because drizzle-kit adds
    // foreign keys before it creates indexes.
    unique('realm_keys_public_mirror_unique').on(
      t.realmId,
      t.kid,
      t.purpose,
      t.algorithm,
      t.status
    ),
    // One key signs or encrypts per realm, purpose, scope and algorithm. A
    // hybrid set is several algorithms, so each of its keys may be active.
    // `scope_id` goes through `coalesce` because a unique index treats NULLs
    // as distinct: without it, any number of unscoped keys could be active.
    // The empty string is free to stand for NULL because the CHECK below
    // refuses it as a real scope.
    //
    // A set's post-quantum partner is the exception (#1235): every classical
    // token or event key leads a set of its own, so a realm's ES384 and RS256
    // token keys each hold an active ML-DSA key of the same algorithm. A
    // partner is one per set and algorithm instead, which the next index
    // holds; an ML-DSA key outside a set (#1241) stays one per realm.
    uniqueIndex('idx_realm_keys_one_active')
      .on(t.realmId, t.purpose, sql`coalesce(${t.scopeId}, '')`, t.algorithm)
      .where(
        sql`${t.status} = 'active' and not (${t.pairId} is not null and ${t.algorithm} in ('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128f'))`
      ),
    uniqueIndex('idx_realm_keys_one_active_partner')
      .on(t.pairId, t.algorithm)
      .where(
        sql`${t.status} = 'active' and ${t.pairId} is not null and ${t.algorithm} in ('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128f')`
      ),
    check('realm_keys_scope_id_not_empty', sql`${t.scopeId} <> ''`),
    // Both directions: a compromised key always says when, and only a
    // compromised key carries the timestamp.
    check(
      'realm_keys_compromised_at_matches_status',
      sql`(${t.status} = 'compromised') = (${t.compromisedAt} is not null)`
    ),
    check(
      'realm_keys_unpublish_not_before_publish',
      sql`${t.unpublishAt} is null or ${t.publishAt} is null or ${t.unpublishAt} >= ${t.publishAt}`
    ),
  ]
);

/**
 * The public half of every published realm key (ADR-019 Decision 9, #461).
 *
 * Every role may read this table; only the signer writes it, in the same
 * transaction as the {@link realmKeys} row it mirrors. It is what lets a role
 * that holds no key and cannot read `realm_keys` still serve the JWKS (#494)
 * and verify tokens (#497).
 *
 * Symmetric purposes (cookie HMAC, data at rest, webhook secrets) have no row
 * here: the CHECKs on `public_jwk` require a `kty` other than `oct` and refuse
 * every private JWK member, so a bug in the writer cannot hand secret material
 * to the roles that read this table.
 *
 * Keyed by `(realm_id, kid)`. The foreign key to the key row also covers
 * `purpose`, `algorithm` and `status`, with `ON UPDATE CASCADE`:
 *
 * - a public key always has a stored key behind it, with the same purpose,
 *   algorithm and status;
 * - a status change on the key row (`next` → `active` → `retired`, or
 *   `compromised`) reaches this row in the same statement, so the JWKS and
 *   the verifiers never see a stale status. A writer changes the status on
 *   `realm_keys` only; setting it here first fails the foreign key;
 * - deleting the key row removes its public row.
 *
 * `publish_at` and `unpublish_at` are this row's own: they are the JWKS window,
 * and the signer sets them here. `pair_id` is the key row's, copied by a
 * trigger (#1248).
 */
export const realmPublicKeys = pgTable(
  'realm_public_keys',
  {
    kid: varchar('kid', { length: 255 }).notNull(),
    realmId: uuid('realm_id').notNull(),
    purpose: varchar('purpose', { length: 64 }).notNull(),
    algorithm: varchar('algorithm', { length: 32 }).notNull(),
    status: realmKeyStatusEnum('status').notNull(),
    /** The public JWK as published in the JWKS (RFC 7517). */
    publicJwk: jsonb('public_jwk').notNull().$type<Record<string, unknown>>(),
    publishAt: bigint('publish_at', { mode: 'number' }).notNull(),
    unpublishAt: bigint('unpublish_at', { mode: 'number' }),
    /**
     * The key row's `pair_id` (#1248): which hybrid set the key belongs to,
     * so a role that cannot read `realm_keys` finds the set of a token's
     * `kid`. Never written by a caller: the `realm_public_keys_pair_id`
     * trigger copies it from the key row on insert, and keeps it on update.
     * NULL for a key outside a set.
     */
    pairId: uuid('pair_id'),
  },
  (t) => [
    primaryKey({ columns: [t.realmId, t.kid], name: 'realm_public_keys_pk' }),
    foreignKey({
      columns: [t.realmId, t.kid, t.purpose, t.algorithm, t.status],
      foreignColumns: [
        realmKeys.realmId,
        realmKeys.kid,
        realmKeys.purpose,
        realmKeys.algorithm,
        realmKeys.status,
      ],
      name: 'realm_public_keys_realm_key_fk',
    })
      .onDelete('cascade')
      .onUpdate('cascade'),
    check(
      'realm_public_keys_public_jwk_object',
      sql`jsonb_typeof(${t.publicJwk}) = 'object'`
    ),
    // A JWK must name its key type (RFC 7517 §4.1), and `oct` is a symmetric
    // key, whose only value is the secret itself (RFC 7518 §6.4).
    check(
      'realm_public_keys_public_jwk_asymmetric',
      sql`${t.publicJwk} ? 'kty' and ${t.publicJwk} ->> 'kty' <> 'oct'`
    ),
    // The private members of every JWK key type: `d` (EC, OKP, RSA; RFC 7518
    // §6.2.2, RFC 8037 §2), the RSA CRT members and `oth` (RFC 7518 §6.3.2),
    // `k` (oct; RFC 7518 §6.4) and `priv` (AKP / ML-DSA; RFC 9964).
    check(
      'realm_public_keys_public_jwk_no_private_members',
      sql`not (${t.publicJwk} ?| array['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'])`
    ),
    check(
      'realm_public_keys_unpublish_not_before_publish',
      sql`${t.unpublishAt} is null or ${t.unpublishAt} >= ${t.publishAt}`
    ),
  ]
);

/**
 * The `kid`s retired in an emergency (ADR-019 Decision 9, issue #551): the
 * keys that may be compromised, which no verifier inside the auth server
 * accepts, whatever its key cache holds.
 *
 * A key's status says the same (`compromised`), but only the signer reads
 * `realm_keys`, and every process caches its key lists for a minute. This
 * table is what every role reads, through a Redis copy and memory, every few
 * seconds, so a retirement reaches every node at once; a node that cannot
 * read it for 30 seconds refuses every token.
 *
 * The emergency retirement writes a row in the transaction that marks the key
 * `compromised`, and nothing ever removes one. The nodes read the recent rows
 * alone (`listDenied`): an older `kid` is refused because its key is marked
 * `compromised`, or gone. Keyed by `(realm_id, kid)`, as a `kid` names
 * one key within a realm; no foreign key to the key row, so that its deletion
 * leaves the denial in place. A deleted realm takes its rows with it.
 *
 * Every role may read it; only the signer writes it.
 */
export const realmKeyDenylist = pgTable(
  'realm_key_denylist',
  {
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The `kid` of the retired key. */
    kid: varchar('kid', { length: 255 }).notNull(),
    /** The key's purpose, e.g. `token_signing`. */
    purpose: varchar('purpose', { length: 64 }).notNull(),
    /** The key's algorithm, e.g. `EdDSA` or `ML-DSA-65`. */
    algorithm: varchar('algorithm', { length: 32 }).notNull(),
    /** When the key was retired, in epoch ms: its `compromised_at`. */
    deniedAt: bigint('denied_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    primaryKey({ columns: [t.realmId, t.kid], name: 'realm_key_denylist_pk' }),
  ]
);

export const realmKeysRelations = relations(realmKeys, ({ one }) => ({
  realm: one(realms, {
    fields: [realmKeys.realmId],
    references: [realms.id],
  }),
}));

export const realmPublicKeysRelations = relations(
  realmPublicKeys,
  ({ one }) => ({
    key: one(realmKeys, {
      fields: [
        realmPublicKeys.realmId,
        realmPublicKeys.kid,
        realmPublicKeys.purpose,
        realmPublicKeys.algorithm,
        realmPublicKeys.status,
      ],
      references: [
        realmKeys.realmId,
        realmKeys.kid,
        realmKeys.purpose,
        realmKeys.algorithm,
        realmKeys.status,
      ],
    }),
  })
);
