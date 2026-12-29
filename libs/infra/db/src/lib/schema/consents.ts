import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  check,
  index,
  jsonb,
  pgTable,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

import { oauthClients, realms, users } from './core';
import {
  EPOCH_MS_NOW,
  JSONB_EMPTY_ARRAY,
  JSONB_EMPTY_OBJECT,
} from './sql-helpers';

/**
 * The most RFC 8707 resources one consent remembers. A grant past it is
 * stored, and other resources of the record are forgotten: the user is asked
 * again when the client next names one.
 */
export const CONSENT_MAX_RESOURCES = 100;

/**
 * The bytes of `resource_scopes`, as JSON, past which a grant forgets other
 * resources. The grant itself is always stored: its request bounds it.
 */
export const CONSENT_RESOURCE_SCOPES_TARGET_BYTES = 64 * 1024;

/**
 * The bytes of `resource_scopes` the table refuses (CHECK
 * `oauth_consents_resource_scopes_size`), well above the target and one grant.
 */
export const CONSENT_RESOURCE_SCOPES_MAX_BYTES = 1024 * 1024;

/**
 * OAuth user consent records.
 *
 * One row per (user, client, realm) — stores the set of scopes the user has
 * granted. Consent is indefinite once granted; revocation sets `revokedAt`
 * and the row is retained for audit purposes.
 *
 * Scope-subset check: a new authorization request can skip the consent screen
 * iff every requested scope is present in an active (not revoked) consent
 * record's `scopes` array and, for every RFC 8707 `resource` the request
 * names, in that resource's `resourceScopes` entry. See
 * `apps/auth-server/.../helpers/consent.ts`.
 */
export const oauthConsents = pgTable(
  'oauth_consents',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    oauthClientId: uuid('oauth_client_id')
      .notNull()
      .references(() => oauthClients.id, { onDelete: 'cascade' }),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    scopes: jsonb('scopes')
      .notNull()
      .default(JSONB_EMPTY_ARRAY)
      .$type<string[]>(),
    /**
     * RFC 8707 resource indicator → the scopes the user approved for it. A
     * `resource` becomes the token's `aud` and overrides the client's
     * configured audience, so it is part of what was consented to, like the
     * scopes. Kept per resource, not as a second flat union: approving scope A
     * at X and scope B at Y does not cover A at Y. Bounded: see
     * {@link CONSENT_MAX_RESOURCES}.
     */
    resourceScopes: jsonb('resource_scopes')
      .notNull()
      .default(JSONB_EMPTY_OBJECT)
      .$type<Record<string, string[]>>(),
    grantedAt: bigint('granted_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    revokedAt: bigint('revoked_at', { mode: 'number' }),
  },
  (t) => [
    // Active (not revoked) consent per (user, client) is unique — a revoke
    // followed by a new grant creates a new row rather than mutating.
    uniqueIndex('idx_oauth_consents_user_client_active')
      .on(t.userId, t.oauthClientId)
      .where(sql`${t.revokedAt} IS NULL`),
    index('idx_oauth_consents_user_id').on(t.userId),
    index('idx_oauth_consents_client_id').on(t.oauthClientId),
    index('idx_oauth_consents_realm_id').on(t.realmId),
    check(
      'oauth_consents_resource_scopes_size',
      sql`octet_length(${t.resourceScopes}::text) <= ${sql.raw(String(CONSENT_RESOURCE_SCOPES_MAX_BYTES))}`
    ),
  ]
);

export const oauthConsentsRelations = relations(oauthConsents, ({ one }) => ({
  user: one(users, { fields: [oauthConsents.userId], references: [users.id] }),
  oauthClient: one(oauthClients, {
    fields: [oauthConsents.oauthClientId],
    references: [oauthClients.id],
  }),
  realm: one(realms, {
    fields: [oauthConsents.realmId],
    references: [realms.id],
  }),
}));
