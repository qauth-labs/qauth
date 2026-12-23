-- #714 (ADR-020 §3, ADR-019 Decision 7): what the admin API needs to
-- administer a realm's upstream identity providers.
--
-- upstream_provider_icons: the uploaded icon of a provider's button, at most
-- one per provider: a PNG the admin API re-encoded, at most 512 by 512 pixels
-- and 256 KiB. It names its provider as a mapper does (migration 0121): a
-- generic OpenID Connect provider by its type or an AuthMethod plugin by its
-- id, and is deleted with it. The provider's own row names its icon,
-- icon_sha256 for an uploaded one and icon_name for a built-in one, so the
-- sign-in page lists the providers without reading an image.
--
-- realm_upstream_providers also gets version, raised by one with every
-- write: the entity tag of the admin API. realm_auth_method_plugins gets the
-- display fields and the verified switch a generic provider has. Their
-- defaults are what a plugin's button showed before: its own name, listed
-- after the generic providers of the same order, an account it creates
-- verified.
--
-- upstream_provider_end_links: delete every account's link to one provider
-- of a realm, and answer the credential and the account of each. The admin
-- API calls it in the transaction that deletes the provider or changes what
-- it trusts: a link names an account by the provider's type and subject, so
-- a link left behind would sign its account in to whoever answers for that
-- type next. It deletes upstream identities alone (credential_data.kind),
-- and only of a provider the realm has, so no password, passkey,
-- authenticator app or wallet goes through it. Unlike
-- users_remove_credential it also ends the links of an admin's account: a
-- link the provider no longer stands behind is worth nothing to its holder,
-- and the caller records the change for the two-admin rule (#521).
--
-- It is SECURITY DEFINER: the admin role holds no DELETE on user_credentials
-- and reads no credential_data. Its search_path is pinned, every statement
-- names its schema, and EXECUTE is revoked from PUBLIC; the per-role grants
-- give it to the admin role alone.
--
-- Additive: one new table, new columns that are nullable or have a constant
-- default, and one new function. No row is rewritten, and the previous
-- release neither reads nor writes any of them.
CREATE TABLE "upstream_provider_icons" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"provider_type" text,
	"plugin_id" varchar(63),
	"width" integer NOT NULL,
	"height" integer NOT NULL,
	"image" "bytea" NOT NULL,
	"sha256" varchar(64) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "upstream_provider_icons_one_provider" CHECK (num_nonnulls("upstream_provider_icons"."provider_type", "upstream_provider_icons"."plugin_id") = 1),
	CONSTRAINT "upstream_provider_icons_dimensions" CHECK ("upstream_provider_icons"."width" between 1 and 512 and "upstream_provider_icons"."height" between 1 and 512),
	CONSTRAINT "upstream_provider_icons_image_size" CHECK (octet_length("upstream_provider_icons"."image") between 1 and 262144),
	CONSTRAINT "upstream_provider_icons_sha256_hex" CHECK ("upstream_provider_icons"."sha256" ~ '^[0-9a-f]{64}$')
);
--> statement-breakpoint
ALTER TABLE "realm_auth_method_plugins" ADD COLUMN "display_name" text;--> statement-breakpoint
ALTER TABLE "realm_auth_method_plugins" ADD COLUMN "display_order" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "realm_auth_method_plugins" ADD COLUMN "hidden" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "realm_auth_method_plugins" ADD COLUMN "marks_verified" boolean DEFAULT true NOT NULL;--> statement-breakpoint
ALTER TABLE "realm_auth_method_plugins" ADD COLUMN "icon_name" varchar(32);--> statement-breakpoint
ALTER TABLE "realm_auth_method_plugins" ADD COLUMN "icon_sha256" varchar(64);--> statement-breakpoint
ALTER TABLE "realm_upstream_providers" ADD COLUMN "icon_name" varchar(32);--> statement-breakpoint
ALTER TABLE "realm_upstream_providers" ADD COLUMN "icon_sha256" varchar(64);--> statement-breakpoint
ALTER TABLE "realm_upstream_providers" ADD COLUMN "version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "upstream_provider_icons" ADD CONSTRAINT "upstream_provider_icons_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "upstream_provider_icons" ADD CONSTRAINT "upstream_provider_icons_provider_fk" FOREIGN KEY ("realm_id","provider_type") REFERENCES "public"."realm_upstream_providers"("realm_id","type") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "upstream_provider_icons" ADD CONSTRAINT "upstream_provider_icons_plugin_fk" FOREIGN KEY ("realm_id","plugin_id") REFERENCES "public"."realm_auth_method_plugins"("realm_id","plugin_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "idx_upstream_provider_icons_provider_unique" ON "upstream_provider_icons" USING btree ("realm_id","provider_type");--> statement-breakpoint
CREATE UNIQUE INDEX "idx_upstream_provider_icons_plugin_unique" ON "upstream_provider_icons" USING btree ("realm_id","plugin_id");--> statement-breakpoint
ALTER TABLE "realm_auth_method_plugins" ADD CONSTRAINT "realm_auth_method_plugins_display_name_length" CHECK (char_length("realm_auth_method_plugins"."display_name") BETWEEN 1 AND 64);--> statement-breakpoint
ALTER TABLE "realm_auth_method_plugins" ADD CONSTRAINT "realm_auth_method_plugins_icon_form" CHECK (num_nonnulls("realm_auth_method_plugins"."icon_name", "realm_auth_method_plugins"."icon_sha256") <= 1 AND ("realm_auth_method_plugins"."icon_name" IS NULL OR "realm_auth_method_plugins"."icon_name" ~ '^[a-z][a-z0-9-]{0,31}$') AND ("realm_auth_method_plugins"."icon_sha256" IS NULL OR "realm_auth_method_plugins"."icon_sha256" ~ '^[0-9a-f]{64}$'));--> statement-breakpoint
ALTER TABLE "realm_upstream_providers" ADD CONSTRAINT "realm_upstream_providers_icon_form" CHECK (num_nonnulls("realm_upstream_providers"."icon_name", "realm_upstream_providers"."icon_sha256") <= 1 AND ("realm_upstream_providers"."icon_name" IS NULL OR "realm_upstream_providers"."icon_name" ~ '^[a-z][a-z0-9-]{0,31}$') AND ("realm_upstream_providers"."icon_sha256" IS NULL OR "realm_upstream_providers"."icon_sha256" ~ '^[0-9a-f]{64}$'));--> statement-breakpoint
ALTER TABLE "realm_upstream_providers" ADD CONSTRAINT "realm_upstream_providers_version_positive" CHECK ("realm_upstream_providers"."version" > 0);--> statement-breakpoint
CREATE FUNCTION "upstream_provider_end_links"(p_realm_id uuid, p_provider_type text)
RETURNS TABLE ("credential_id" uuid, "user_id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  DELETE FROM public."user_credentials" c
   WHERE c."realm_id" = p_realm_id
     AND c."provider_type" = p_provider_type
     AND c."credential_data" ->> 'kind' = 'upstream'
     AND c."provider_type" NOT IN ('password', 'webauthn', 'totp', 'wallet')
     AND (
       EXISTS (
         SELECT 1 FROM public."realm_upstream_providers" p
          WHERE p."realm_id" = p_realm_id AND p."type" = p_provider_type
       )
       OR EXISTS (
         SELECT 1 FROM public."realm_auth_method_plugins" m
          WHERE m."realm_id" = p_realm_id AND m."plugin_type" = p_provider_type
       )
     )
  RETURNING c."id", c."user_id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "upstream_provider_end_links"(uuid, text) FROM PUBLIC;
