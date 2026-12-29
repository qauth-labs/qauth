import { sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  integer,
  jsonb,
  pgTable,
  unique,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms } from './core';
import { EPOCH_MS_NOW, JSONB_EMPTY_ARRAY } from './sql-helpers';

/**
 * THE SCOPE CATALOG OF EACH REALM (ADR-020 §3, issue #702): the scopes the
 * realm knows, each with the consent text the consent step shows for it by
 * BCP 47 locale (`en` always among them, the fallback), whether the realm
 * flags it as sensitive, and the clients it is open to.
 *
 * The catalog narrows; it never widens: a client gets a scope of the catalog
 * only when its own `scopes` list holds it AND the row opens it to the
 * client (`any_client`, or `client_ids` lists it). A scope with no row keeps
 * the client's own list as its only rule. Discovery's `scopes_supported` and
 * the consent step's texts are read from it.
 *
 * - `scope` is matched exactly; one row per realm and scope. No row holds a
 *   scope of the reserved `qauth:` namespace, in any case.
 * - `system` marks QAuth's own scopes (`openid`, `profile`, `email`,
 *   `offline_access`, `agent:readonly`, `agent:admin`, `agent:exec`): every
 *   realm has them, from migration 0114 and the trigger
 *   `realms_seed_system_scopes` on every realm created after it. They keep
 *   their meaning: never sensitive and open to every client; only their text
 *   is written. The writers never delete one; deleting the realm does.
 * - `any_client`: every client of the realm may get the scope (when its own
 *   list holds it). When false, `client_ids` lists the `client_id`s that
 *   may; a listed client that does not exist matches nothing.
 * - `version` rises by one with every write: the admin API's entity tag.
 *
 * Written by the admin API (`scopes.*`, security operations with the effect
 * `token-content`) and the realm-file import; read by every path that grants
 * a user's or a client's scopes, by discovery and by the consent step.
 */
export const realmScopes = pgTable(
  'realm_scopes',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The scope value (RFC 6749 §3.3), matched exactly. */
    scope: varchar('scope', { length: 128 }).notNull(),
    /** The consent text by BCP 47 locale; `en` is always among them. */
    text: jsonb('text').$type<Record<string, string>>().notNull(),
    /** Whether the realm flags the scope as sensitive on the consent step. */
    sensitive: boolean('sensitive').notNull().default(false),
    /** Whether every client of the realm may get the scope. */
    anyClient: boolean('any_client').notNull().default(true),
    /** The `client_id`s that may, when {@link anyClient} is false. */
    clientIds: jsonb('client_ids')
      .$type<string[]>()
      .notNull()
      .default(JSONB_EMPTY_ARRAY),
    /** Whether it is one of QAuth's own scopes, which keep their meaning. */
    system: boolean('system').notNull().default(false),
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
    // Also the index of a realm's list: `realm_id` leads it.
    unique('realm_scopes_realm_scope').on(t.realmId, t.scope),
    // The target of the composite foreign key that keeps a token mapper of
    // the scope in its realm (#703).
    unique('realm_scopes_id_realm_id_unique').on(t.id, t.realmId),
    check('realm_scopes_scope_not_empty', sql`${t.scope} <> ''`),
    check(
      'realm_scopes_scope_not_qauth',
      sql`${t.scope} !~ '^[qQ][aA][uU][tT][hH]:'`
    ),
    // `->` gives NULL for a text without `en`, and a CHECK passes on NULL:
    // COALESCE makes that a refusal.
    check(
      'realm_scopes_text_english',
      sql`jsonb_typeof(${t.text}) = 'object' AND COALESCE(jsonb_typeof(${t.text} -> 'en') = 'string', false)`
    ),
    check(
      'realm_scopes_client_ids_array',
      sql`jsonb_typeof(${t.clientIds}) = 'array'`
    ),
    // Open to every client, or to the listed ones: never both.
    check(
      'realm_scopes_any_client_lists_none',
      sql`NOT ${t.anyClient} OR ${t.clientIds} = '[]'::jsonb`
    ),
    // A system scope is one of QAuth's own, keeps its meaning, and no
    // other row takes one of their names.
    check(
      'realm_scopes_system_names',
      sql`${t.system} = (${t.scope} IN ('openid', 'profile', 'email', 'offline_access', 'agent:readonly', 'agent:admin', 'agent:exec'))`
    ),
    check(
      'realm_scopes_system_meaning',
      sql`NOT ${t.system} OR (NOT ${t.sensitive} AND ${t.anyClient})`
    ),
    check('realm_scopes_version_positive', sql`${t.version} > 0`),
  ]
);
