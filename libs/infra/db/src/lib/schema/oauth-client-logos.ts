import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  integer,
  pgTable,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { oauthClients } from './core';
import { bytea, EPOCH_MS_NOW } from './sql-helpers';

/** The largest width or height of a stored client logo, in pixels. */
export const OAUTH_CLIENT_LOGO_MAX_DIMENSION = 1024;

/** The most bytes a stored client logo holds: the re-encoded PNG, at most 512 KiB. */
export const OAUTH_CLIENT_LOGO_MAX_STORED_BYTES = 512 * 1024;

/**
 * THE LOGOS OF A REALM'S CLIENTS (ADR-020 Appendix "Clients", ADR-019
 * Decision 6, issue #1511): at most one per client. The admin API checks an
 * uploaded PNG, re-encodes it with no ancillary chunk and stores only the
 * re-encoded bytes; the realm's origin serves them by their SHA-256.
 *
 * - `image` is the stored PNG, `width` and `height` its pixels, and `sha256`
 *   the lower-case hex SHA-256 of it: the logo's `ETag` in the admin API and
 *   what its URL names it by.
 *
 * Only an admin sets one: a logo a client names itself (`logo_uri`) is never
 * loaded, stored or shown. The client is of the logo's realm
 * (`oauth_client_logos_client_realm_fk`), and deleting it deletes its logo. A
 * realm file holds no logo.
 */
export const oauthClientLogos = pgTable(
  'oauth_client_logos',
  {
    /** The client the logo is of: at most one row each. */
    oauthClientId: uuid('oauth_client_id').primaryKey(),
    realmId: uuid('realm_id').notNull(),
    width: integer('width').notNull(),
    height: integer('height').notNull(),
    /** The re-encoded PNG. */
    image: bytea('image').notNull(),
    sha256: varchar('sha256', { length: 64 }).notNull(),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    foreignKey({
      columns: [t.oauthClientId, t.realmId],
      foreignColumns: [oauthClients.id, oauthClients.realmId],
      name: 'oauth_client_logos_client_realm_fk',
    }).onDelete('cascade'),
    check(
      'oauth_client_logos_dimensions',
      sql`${t.width} between 1 and ${sql.raw(String(OAUTH_CLIENT_LOGO_MAX_DIMENSION))} and ${t.height} between 1 and ${sql.raw(String(OAUTH_CLIENT_LOGO_MAX_DIMENSION))}`
    ),
    check(
      'oauth_client_logos_image_size',
      sql`octet_length(${t.image}) between 1 and ${sql.raw(String(OAUTH_CLIENT_LOGO_MAX_STORED_BYTES))}`
    ),
    check('oauth_client_logos_sha256_hex', sql`${t.sha256} ~ '^[0-9a-f]{64}$'`),
  ]
);
