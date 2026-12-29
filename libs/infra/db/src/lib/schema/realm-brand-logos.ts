import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  check,
  integer,
  pgTable,
  primaryKey,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms } from './core';
import { bytea, EPOCH_MS_NOW } from './sql-helpers';

/**
 * The colour schemes a realm keeps a logo for (#695): the Interaction API's
 * `Brand.logo` has a `light` and a `dark` member.
 */
export const BRAND_LOGO_SCHEMES = ['light', 'dark'] as const;

export type BrandLogoScheme = (typeof BRAND_LOGO_SCHEMES)[number];

/** The media types a stored logo may have: only PNG, which the admin API re-encodes. */
export const BRAND_LOGO_MEDIA_TYPES = ['image/png'] as const;

export type BrandLogoMediaType = (typeof BRAND_LOGO_MEDIA_TYPES)[number];

/**
 * The largest width or height of a stored logo, in pixels: the Interaction
 * API's `Asset` bounds both at 2048.
 */
export const BRAND_LOGO_MAX_DIMENSION = 2048;

/** The most bytes a stored logo holds: the re-encoded PNG, at most 1 MiB. */
export const BRAND_LOGO_MAX_STORED_BYTES = 1024 * 1024;

const inList = (values: readonly string[]) =>
  sql.raw(values.map((value) => `'${value}'`).join(', '));

/**
 * The brand logos of each realm (#695, the theme tier of ADR-019 Decision 5):
 * at most one per colour scheme. The admin API checks an uploaded image,
 * re-encodes it as a PNG with no ancillary chunk, and stores only the
 * re-encoded bytes here; the ceremony app and the emails read them later.
 *
 * - `image` holds the stored PNG, at most {@link BRAND_LOGO_MAX_STORED_BYTES}.
 * - `width` and `height` are its pixels, 1 to {@link BRAND_LOGO_MAX_DIMENSION}.
 * - `sha256` is the lower-case hex SHA-256 of `image`: an audit row and an
 *   `ETag` name a logo by it, never by its bytes.
 * - `updated_at` is when the logo was last stored, in epoch ms.
 *
 * Deleting the realm deletes its logos. A realm file holds no logo: the
 * export writes what an import plans, and an import plans no image.
 */
export const realmBrandLogos = pgTable(
  'realm_brand_logos',
  {
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    scheme: varchar('scheme', { length: 8 }).$type<BrandLogoScheme>().notNull(),
    mediaType: varchar('media_type', { length: 32 })
      .$type<BrandLogoMediaType>()
      .notNull(),
    width: integer('width').notNull(),
    height: integer('height').notNull(),
    image: bytea('image').notNull(),
    sha256: varchar('sha256', { length: 64 }).notNull(),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    // One logo per realm and scheme; the realm foreign key's cascade is
    // served by this key's leading column.
    primaryKey({
      name: 'realm_brand_logos_pk',
      columns: [t.realmId, t.scheme],
    }),
    check(
      'realm_brand_logos_scheme_known',
      sql`${t.scheme} in (${inList(BRAND_LOGO_SCHEMES)})`
    ),
    check(
      'realm_brand_logos_media_type_known',
      sql`${t.mediaType} in (${inList(BRAND_LOGO_MEDIA_TYPES)})`
    ),
    check(
      'realm_brand_logos_dimensions',
      sql`${t.width} between 1 and ${sql.raw(String(BRAND_LOGO_MAX_DIMENSION))} and ${t.height} between 1 and ${sql.raw(String(BRAND_LOGO_MAX_DIMENSION))}`
    ),
    check(
      'realm_brand_logos_image_size',
      sql`octet_length(${t.image}) between 1 and ${sql.raw(String(BRAND_LOGO_MAX_STORED_BYTES))}`
    ),
    check('realm_brand_logos_sha256_hex', sql`${t.sha256} ~ '^[0-9a-f]{64}$'`),
  ]
);

export const realmBrandLogosRelations = relations(
  realmBrandLogos,
  ({ one }) => ({
    realm: one(realms, {
      fields: [realmBrandLogos.realmId],
      references: [realms.id],
    }),
  })
);
