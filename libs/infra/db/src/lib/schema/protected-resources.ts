import {
  PROTECTED_RESOURCE_STATUSES,
  type ProtectedResourceStatus,
} from '@qauth-labs/shared-validation';
import { sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  index,
  integer,
  jsonb,
  pgTable,
  unique,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms, users } from './core';
import { EPOCH_MS_NOW, JSONB_EMPTY_ARRAY } from './sql-helpers';

/**
 * One scope a protected resource defines (#1087): its value, the consent
 * text the consent step shows for it by BCP 47 locale (`en` always among
 * them, the fallback), and whether the realm flags it as sensitive. The
 * shape of a scope catalog entry (#702).
 */
export interface ProtectedResourceScope {
  readonly scope: string;
  readonly text: Readonly<Record<string, string>>;
  readonly sensitive: boolean;
}

// Where a protected resource stands (#605): the list is
// `@qauth-labs/shared-validation`'s, which the API schemas take too.
export { PROTECTED_RESOURCE_STATUSES, type ProtectedResourceStatus };

/**
 * The protected resources a realm registered (RFC 8707 resource indicators,
 * RFC 9728 protected resources; issue #1087), with the scopes each defines
 * and the clients that may ask for them.
 *
 * A scope a registered resource defines is bound to it: `/oauth/authorize`
 * grants it only when the request names the resource (`resource`), and then
 * to any client the resource is open to, CIMD and dynamically registered
 * clients included, whatever the client's own `scopes` list holds; asked for
 * without the resource, or with another, it is dropped. So a token's `aud`
 * and the resource scopes it carries always agree. The user's consent is
 * still required, and is recorded per resource (`oauth_consents.resource_scopes`).
 *
 * - `resource` is the resource indicator, matched exactly: an absolute URI
 *   with no fragment, never a QAuth API audience (`urn:qauth:aud:`). One row
 *   per realm and resource.
 * - `scopes` holds the {@link ProtectedResourceScope} entries, one per scope
 *   value. None is one of QAuth's own scopes (`openid`, `profile`, `email`,
 *   `offline_access`, `agent:*`, `qauth:*`): the writers refuse them.
 * - `any_client`: every client of the realm may ask for the scopes. When it
 *   is false, `client_ids` lists the `client_id`s that may (a CIMD client by
 *   its URL), and every other client gets none of them. A listed client
 *   that does not exist matches nothing; one deleted and registered again
 *   under the same `client_id` matches again.
 * - `access_token_signing_alg` (#1177): the algorithm the resource's access
 *   tokens are signed with when it is not the realm's own. `RS256` signs them
 *   with the realm's active RS256 `token_signing` key, the key of its ID
 *   tokens, for a resource server that verifies RSA signatures only.
 *   `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (#1241) sign a plain ML-DSA JWS
 *   with the realm's `ml_dsa_token_signing` key of the set, a token with no
 *   classical signature, for a resource server that verifies ML-DSA. NULL,
 *   the default, signs them as every access token: with the realm's
 *   classical key, EdDSA, or ES384 on a realm whose key is P-384 (#1245).
 * - `name` (#605): what the resource is called where it is listed, the
 *   developer portal and the admin API; NULL when it was registered without
 *   one. It reaches no token and no consent screen.
 * - `owner_user_id` (#605): the developer who registered the resource
 *   through the developer API, who alone sees and changes it there (ADR-012);
 *   NULL for a resource an operator registered. Deleting the account leaves
 *   the resource to the operator.
 * - `status` (#605): a {@link ProtectedResourceStatus}. Only `approved` is in
 *   force. A release before this one names no such column: its inserts take
 *   the default, `approved`, which is what such a write means.
 * - `vouched`: an operator registered the resource, or an admin has approved
 *   it. Out of force, only such a resource is the audience of no token: one a
 *   developer registered and no admin ever approved changes nothing for the
 *   URL it names.
 * - `version` rises by one with every write: the admin API's entity tag.
 *
 * Written by the admin API (`resourceServers.*`, security operations), the
 * seed manifest's `resources` section and, for a developer's own resources,
 * the developer API (#605); read by every path that grants a user's scopes.
 * Deleting the realm deletes its rows.
 */
export const protectedResources = pgTable(
  'protected_resources',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The RFC 8707 resource indicator, matched exactly. */
    resource: varchar('resource', { length: 2048 }).notNull(),
    /** The scopes the resource defines, with their consent texts. */
    scopes: jsonb('scopes')
      .$type<ProtectedResourceScope[]>()
      .notNull()
      .default(JSONB_EMPTY_ARRAY),
    /** Whether every client of the realm may ask for the scopes. */
    anyClient: boolean('any_client').notNull().default(false),
    /** The `client_id`s that may, when {@link anyClient} is false. */
    clientIds: jsonb('client_ids')
      .$type<string[]>()
      .notNull()
      .default(JSONB_EMPTY_ARRAY),
    /**
     * The algorithm the resource's access tokens are signed with (#1177):
     * `RS256`, an ML-DSA parameter set (#1241), or NULL for the realm's own
     * access-token algorithm.
     */
    accessTokenSigningAlg: varchar('access_token_signing_alg', {
      length: 16,
    }).$type<'RS256' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'>(),
    /** What the resource is called where it is listed (#605); never in a token. */
    name: varchar('name', { length: 200 }),
    /** The developer who registered it through the developer API (#605), or NULL. */
    ownerUserId: uuid('owner_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    /** Where it stands (#605): only `approved` is in force. */
    status: varchar('status', { length: 16 })
      .$type<ProtectedResourceStatus>()
      .notNull()
      .default('approved'),
    /** Whether an operator registered it or an admin has approved it: never undone. */
    vouched: boolean('vouched').notNull().default(true),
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
    unique('protected_resources_realm_resource').on(t.realmId, t.resource),
    // A developer's own list (#605), newest first.
    index('idx_protected_resources_owner').on(
      t.realmId,
      t.ownerUserId,
      t.createdAt,
      t.id
    ),
    // The names of the scopes a resource defines, which every request that asks
    // for a scope looks up (`PROTECTED_RESOURCE_SCOPE_NAMES`).
    index('idx_protected_resources_scope_names').using(
      'gin',
      sql`jsonb_path_query_array(${t.scopes}, '$[*].scope'::jsonpath)`
    ),
    check(
      'protected_resources_resource_form',
      sql`${t.resource} <> '' AND strpos(${t.resource}, '#') = 0`
    ),
    check(
      'protected_resources_scopes_array',
      sql`jsonb_typeof(${t.scopes}) = 'array'`
    ),
    check(
      'protected_resources_client_ids_array',
      sql`jsonb_typeof(${t.clientIds}) = 'array'`
    ),
    // Open to every client, or to the listed ones: never both.
    check(
      'protected_resources_any_client_lists_none',
      sql`NOT ${t.anyClient} OR ${t.clientIds} = '[]'::jsonb`
    ),
    check('protected_resources_version_positive', sql`${t.version} > 0`),
    check(
      'protected_resources_status',
      sql`${t.status} IN ('pending', 'approved', 'rejected', 'disabled')`
    ),
    check(
      'protected_resources_name_form',
      sql`${t.name} IS NULL OR ${t.name} <> ''`
    ),
    // The realm's own algorithm (NULL), or one the realm also signs with.
    check(
      'protected_resources_access_token_signing_alg',
      sql`${t.accessTokenSigningAlg} IS NULL OR ${t.accessTokenSigningAlg} IN ('RS256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87')`
    ),
  ]
);
