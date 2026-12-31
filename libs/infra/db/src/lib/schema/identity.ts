import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  index,
  jsonb,
  pgTable,
  text,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

import { realms, users } from './core';
import { EPOCH_MS_NOW, JSONB_EMPTY_OBJECT } from './sql-helpers';

/**
 * Three-table identity model — credentials + attributes (ADR-002, issue #225).
 *
 * ADR-002 abstracts identity away from email/password: `users` is the pure
 * identity anchor, `user_credentials` holds one row per authentication method,
 * and `user_attributes` holds claims as data (with source-based trust ordering).
 *
 * These two tables ARE the identity model (ADR-002, implemented via Epic
 * #224): `users` is a pure identity anchor, login resolves password
 * credentials via `(realm_id, provider_type, external_sub)`,
 * register/verify/resend write both tables, and OIDC email claims resolve
 * from verified attributes with trust ordering (#229). The legacy
 * `users.email` / `users.email_normalized` / `users.password_hash` columns
 * were dropped in migration 0011 (#230); the credentials unique index below
 * is the sole duplicate-registration guard.
 */

/**
 * One row per authentication method per user (ADR-002 §Decision.2).
 *
 * `providerType` discriminates the method (`'password'`, `'wallet'`, `'oidc_*'`,
 * `'did'`); `externalSub` is the method-specific subject identifier (normalized
 * email for password, DID/issuer subject for wallet, upstream `sub` for OIDC);
 * `credentialData` is a method-specific JSONB blob (password hash +
 * `email_verified` flag for `'password'`, wallet metadata for `'wallet'`,
 * upstream claims for `'oidc_*'`).
 *
 * `providerType` is deliberately a plain `text` column rather than a Postgres
 * enum: `'oidc_*'` is an open-ended family (one value per upstream OIDC
 * provider), so adding a new provider type must not require an enum-widening
 * schema migration.
 *
 * The unique constraint on `(realm_id, provider_type, external_sub)` enforces
 * per-method uniqueness with the same query performance the legacy
 * `(realm_id, email_normalized)` index gave password login.
 */
export const userCredentials = pgTable(
  'user_credentials',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /**
     * Authentication method discriminator: `'password' | 'wallet' | 'oidc_*' |
     * 'did'`. Plain text (not a pgEnum) so the open-ended `oidc_*` family can
     * gain new members without a schema migration.
     */
    providerType: text('provider_type').notNull(),
    /**
     * Method-specific subject identifier (email / DID / upstream `sub`). A
     * wallet's is the address the account's password signs in with, and
     * follows a change of it (migration 0144), or the digest of an issuer's
     * claim (ADR-009).
     */
    externalSub: text('external_sub').notNull(),
    /**
     * Method-specific JSONB payload. For `'password'`: `{ password_hash,
     * email_verified }`. For `'wallet'`: wallet/VC metadata. For `'oidc_*'`:
     * upstream claims. Guarded by a `jsonb_typeof = 'object'` CHECK so a
     * malformed (non-object) value cannot be persisted even if a future writer
     * bypasses the typed `$type` helper — mirrors the array guards on
     * `oauth_clients.audience` and `audit_logs.delegation_chain`.
     */
    credentialData: jsonb('credential_data')
      .notNull()
      .default(JSONB_EMPTY_OBJECT)
      .$type<Record<string, unknown>>(),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    /**
     * When the per-account failure ladder's hard action disabled this
     * authenticator, in epoch ms (ADR-017 Decision 7, #615); NULL while it is
     * usable. Authenticator-generic: the password's 100 consecutive counted
     * failures set it today, a second factor's later (#653).
     *
     * The mark counts only while the hard action is armed (the hosted reset
     * is on and the deployment can send the notices, checked at run time):
     * then every credential lookup returns the credential as unusable, and it
     * still counts as bound for the downgrade rule and the MFA policy. While
     * the hard action is unarmed the mark is ignored, and a successful
     * sign-in clears it, as the owner's next reset does.
     */
    disabledAt: bigint('disabled_at', { mode: 'number' }),
    /**
     * When the owner was told of the password's current mark, in epoch ms:
     * the notice of the hard action went out. NULL while it did not, so the
     * next failure at the ladder's ceiling sends it. A new mark starts at
     * NULL; the column says nothing while `disabled_at` is NULL. Only the
     * password's hard action writes it.
     */
    disabledNoticeAt: bigint('disabled_notice_at', { mode: 'number' }),
    /**
     * Whether this credential is the account's primary identity: the one that
     * created the account (ADR-015 Decision 8 and question 13, #846). An
     * account is a verified owner of an agent only when this credential is
     * proved, whatever any later credential proves.
     *
     * Migration 0068 holds the rule. At most one per user (the partial unique
     * index below). The database marks a user's first credential, unless it
     * is an authenticator app, whatever the writer passed, and refuses a
     * later credential that claims the mark. The mark never moves in 1.0: no
     * update sets or clears it, and a marked row never changes its user.
     * Deleting the primary credential leaves the account with none.
     */
    isPrimary: boolean('is_primary').notNull().default(false),
    /**
     * When this passkey or authenticator app stops being new, in epoch ms
     * (ADR-017 Decision 8, amended 2026-11-12, #1064); NULL for a credential
     * that never was new. A factor a sign-in bound after it proved only the
     * account's password is new for the realm's `accounts.newFactorWindowDays`:
     * until then the password alone, after a fresh sign-in, may remove it, and
     * it does not count as the account's strongest factor for a reset or for
     * the fresh authentication a change needs. It signs in as usual. Once the
     * time passes it is a full factor; nothing clears the column.
     */
    newUntil: bigint('new_until', { mode: 'number' }),
  },
  (t) => [
    uniqueIndex('idx_user_credentials_realm_provider_sub_unique').on(
      t.realmId,
      t.providerType,
      t.externalSub
    ),
    uniqueIndex('idx_user_credentials_primary_unique')
      .on(t.userId)
      .where(sql`${t.isPrimary}`),
    index('idx_user_credentials_user_id').on(t.userId),
    index('idx_user_credentials_realm_id').on(t.realmId),
    check(
      'user_credentials_credential_data_is_object',
      sql`jsonb_typeof(${t.credentialData}) = 'object'`
    ),
  ]
);

/**
 * Claims and attributes as data, not identity anchors (ADR-002 §Decision.3).
 *
 * Each row records one attribute (`attrKey`/`attrValue`, e.g. `email`) with the
 * `source` it came from (`'self_reported'`, `'wallet'`, `'oidc_google'`, …) and
 * whether it is `verified`. Email lives here, never on `users`.
 *
 * `source` is a plain `text` column (not a pgEnum) for the same open-ended
 * reason as `user_credentials.provider_type`. The claim-resolution trust order
 * (`wallet > oidc_* > self_reported`) is enforced in application code (issue
 * #229), NOT as a DB constraint.
 *
 * A unique constraint on `(user_id, source, attr_key)` IS enforced at the DB
 * level: one value per attribute per source per user (e.g. at most one
 * `source='wallet', attr_key='email'` row). The runtime writer (`upsertMany`,
 * shipped in #228) upserts on it
 * (`ON CONFLICT (user_id, source, attr_key) DO UPDATE`). Multiple *sources*
 * can still each hold their own value for the same `attr_key` — trust-order
 * resolution across those rows is the application-code concern noted above.
 */
export const userAttributes = pgTable(
  'user_attributes',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    /**
     * Origin of the attribute, e.g. `'self_reported' | 'wallet' | 'oidc_google'`.
     * Drives claim-resolution trust order in app code (#229). Plain text so new
     * upstream sources need no schema migration.
     */
    source: text('source').notNull(),
    /** Attribute name, e.g. `'email'`, `'name'`, `'birthdate'`. */
    attrKey: text('attr_key').notNull(),
    /** Attribute value as text. */
    attrValue: text('attr_value').notNull(),
    verified: boolean('verified').notNull().default(false),
    /** Optional expiry for VC-derived attributes; null for self-reported ones. */
    expiresAt: bigint('expires_at', { mode: 'number' }),
    /**
     * What a VC-derived attribute rests on: for `source='wallet'`, the
     * validated issuer and the issuer-signed `status` reference
     * (`walletAttributeProvenanceSchema` in `@qauth-labs/server-federation`
     * owns the shape). Lets claim resolution stop asserting a value whose
     * issuer is no longer trusted, and the next wallet sign-in re-check its
     * revocation status (ANT-2026-ULJIA4P4). NULL for self-reported rows and
     * for wallet rows written before this column existed; claim resolution
     * treats the latter as unbacked. On the rows of a method the plugin
     * loader built from an upstream OpenID Connect preset, the upstream
     * sign-in writes `{ "builtFrom": "upstream-oidc-preset" }`
     * (`UPSTREAM_PRESET_PROVENANCE`, #671), which ranks them with `oidc_*`;
     * NULL on every other upstream row. The address of an upstream row the
     * person proved by a code QAuth sent there also holds
     * `{ "addressProved": true }` (`ADDRESS_PROVED_PROVENANCE`).
     */
    provenance: jsonb('provenance'),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    uniqueIndex('idx_user_attributes_user_source_key_unique').on(
      t.userId,
      t.source,
      t.attrKey
    ),
    index('idx_user_attributes_user_id').on(t.userId),
    check(
      'user_attributes_provenance_is_object',
      sql`${t.provenance} IS NULL OR jsonb_typeof(${t.provenance}) = 'object'`
    ),
  ]
);

export const userCredentialsRelations = relations(
  userCredentials,
  ({ one }) => ({
    user: one(users, {
      fields: [userCredentials.userId],
      references: [users.id],
    }),
    realm: one(realms, {
      fields: [userCredentials.realmId],
      references: [realms.id],
    }),
  })
);

export const userAttributesRelations = relations(userAttributes, ({ one }) => ({
  user: one(users, { fields: [userAttributes.userId], references: [users.id] }),
}));
