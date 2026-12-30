import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  index,
  integer,
  jsonb,
  pgTable,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { oauthClients, realms } from './core';
import { realmScopes } from './realm-scopes';
import { EPOCH_MS_NOW } from './sql-helpers';

/**
 * THE TOKEN MAPPERS OF EACH REALM (ADR-020 fork E, issue #703): what turns an
 * account's data into the claims of its tokens. Each row is one mapper of the
 * mapper language (`@qauth-labs/shared-claim-mappers`), attached to a client
 * of the realm or to a scope of its catalog, never both:
 *
 * - `oauth_client_id`: a client's mapper applies to every token of the
 *   client that names an account. The client is of the row's realm
 *   (`token_mappers_client_realm_fk`); deleting it deletes its mappers.
 * - `realm_scope_id`: a scope's mapper applies only to a token the scope was
 *   granted to, of any client. The scope is of the row's catalog
 *   (`token_mappers_scope_realm_fk`); deleting it deletes its mappers.
 * - `definition`: the mapper, in the canonical form `checkTokenMapper` gives.
 *   The repository writes only a mapper that passed that check, and the
 *   claim step checks every row again before it applies it: a row that
 *   fails then, because the reserved list grew or a resource is no longer
 *   registered, adds nothing.
 * - `name`: what an admin calls it, unique among the mappers of its client
 *   or its scope.
 * - `version` rises by one with every write: the admin API's entity tag.
 *
 * Written by the repository's `create`, `update` and `delete` (the admin
 * operations of #704 call them); read by the claim step of the token
 * endpoint and the userinfo endpoint.
 */
export const tokenMappers = pgTable(
  'token_mappers',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The client it is attached to, of the row's realm; NULL for a scope's mapper. */
    oauthClientId: uuid('oauth_client_id'),
    /** The catalog scope it is attached to, of the row's realm; NULL for a client's mapper. */
    realmScopeId: uuid('realm_scope_id'),
    /** What an admin calls it, unique among the mappers of its client or its scope. */
    name: varchar('name', { length: 100 }).notNull(),
    /** The mapper, in the canonical form of the mapper language. */
    definition: jsonb('definition').$type<Record<string, unknown>>().notNull(),
    /** Raised by one with every write. */
    version: integer('version').notNull().default(1),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    // Attached to a client or to a scope, never both, never neither.
    check(
      'token_mappers_one_attachment',
      sql`num_nonnulls(${t.oauthClientId}, ${t.realmScopeId}) = 1`
    ),
    foreignKey({
      columns: [t.oauthClientId, t.realmId],
      foreignColumns: [oauthClients.id, oauthClients.realmId],
      name: 'token_mappers_client_realm_fk',
    }).onDelete('cascade'),
    foreignKey({
      columns: [t.realmScopeId, t.realmId],
      foreignColumns: [realmScopes.id, realmScopes.realmId],
      name: 'token_mappers_scope_realm_fk',
    }).onDelete('cascade'),
    // A name is unique among the mappers of its client, and of its scope:
    // two partial indexes, since a NULL attachment is distinct in one. They
    // are also the indexes of an attachment's list.
    uniqueIndex('idx_token_mappers_client_name_unique')
      .on(t.oauthClientId, t.name)
      .where(sql`${t.oauthClientId} IS NOT NULL`),
    uniqueIndex('idx_token_mappers_scope_name_unique')
      .on(t.realmScopeId, t.name)
      .where(sql`${t.realmScopeId} IS NOT NULL`),
    index('idx_token_mappers_realm_id').on(t.realmId),
    check('token_mappers_name_not_empty', sql`${t.name} <> ''`),
    check(
      'token_mappers_definition_typed',
      sql`jsonb_typeof(${t.definition}) = 'object' AND COALESCE(${t.definition} ->> 'type' IN ('attribute', 'role', 'group', 'constant', 'audience'), false)`
    ),
    check('token_mappers_version_positive', sql`${t.version} > 0`),
  ]
);
