-- #695 (ADR-019 Decision 5, the theme tier): a realm's brand logos, at most
-- one per colour scheme (`light`, `dark`), as the Interaction API's
-- `Brand.logo` names them. The admin API checks an uploaded PNG, re-encodes
-- it with no ancillary chunk and stores only the re-encoded bytes, at most
-- 1 MiB, with its width and height (1 to 2048, the bounds of the contract's
-- `Asset`) and the hex SHA-256 the audit log names it by.
--
-- Additive: one new table, which the previous release never reads or writes,
-- so it keeps working on the new schema during a rolling upgrade. Deleting a
-- realm deletes its logos through the foreign key's cascade, as it deletes
-- every other realm-owned row. Nothing is rewritten or dropped.
CREATE TABLE "realm_brand_logos" (
	"realm_id" uuid NOT NULL,
	"scheme" varchar(8) NOT NULL,
	"media_type" varchar(32) NOT NULL,
	"width" integer NOT NULL,
	"height" integer NOT NULL,
	"image" "bytea" NOT NULL,
	"sha256" varchar(64) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "realm_brand_logos_pk" PRIMARY KEY("realm_id","scheme"),
	CONSTRAINT "realm_brand_logos_scheme_known" CHECK ("realm_brand_logos"."scheme" in ('light', 'dark')),
	CONSTRAINT "realm_brand_logos_media_type_known" CHECK ("realm_brand_logos"."media_type" in ('image/png')),
	CONSTRAINT "realm_brand_logos_dimensions" CHECK ("realm_brand_logos"."width" between 1 and 2048 and "realm_brand_logos"."height" between 1 and 2048),
	CONSTRAINT "realm_brand_logos_image_size" CHECK (octet_length("realm_brand_logos"."image") between 1 and 1048576),
	CONSTRAINT "realm_brand_logos_sha256_hex" CHECK ("realm_brand_logos"."sha256" ~ '^[0-9a-f]{64}$')
);
--> statement-breakpoint
ALTER TABLE "realm_brand_logos" ADD CONSTRAINT "realm_brand_logos_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;