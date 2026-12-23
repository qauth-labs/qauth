-- #713 (ADR-020 fork E): the mappers of a realm's upstream identity
-- providers. Each copies one claim the provider sends into one attribute of
-- the account, at each sign-in through it. It is stored with its provider and
-- deleted with it: a generic OpenID Connect provider by its type, or an
-- AuthMethod plugin by its id, never both. definition holds the mapper in the
-- canonical form of the mapper language (@qauth-labs/shared-claim-mappers);
-- the repository writes only a mapper that passed its check, and the sign-in
-- checks each row again before it applies it.
--
-- provider_fk points at the unique index of (realm_id, type) that migration
-- 0060 made: no table but the new one changes.
--
-- A new table: no existing row is rewritten, and the previous release
-- neither reads nor writes it.
CREATE TABLE "upstream_provider_mappers" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"provider_type" text,
	"plugin_id" varchar(63),
	"name" varchar(100) NOT NULL,
	"definition" jsonb NOT NULL,
	"version" integer DEFAULT 1 NOT NULL,
	"created_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "upstream_provider_mappers_one_provider" CHECK (num_nonnulls("upstream_provider_mappers"."provider_type", "upstream_provider_mappers"."plugin_id") = 1),
	CONSTRAINT "upstream_provider_mappers_name_not_empty" CHECK ("upstream_provider_mappers"."name" <> ''),
	CONSTRAINT "upstream_provider_mappers_definition_object" CHECK (jsonb_typeof("upstream_provider_mappers"."definition") = 'object'),
	CONSTRAINT "upstream_provider_mappers_version_positive" CHECK ("upstream_provider_mappers"."version" > 0)
);
--> statement-breakpoint
ALTER TABLE "upstream_provider_mappers" ADD CONSTRAINT "upstream_provider_mappers_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "upstream_provider_mappers" ADD CONSTRAINT "upstream_provider_mappers_provider_fk" FOREIGN KEY ("realm_id","provider_type") REFERENCES "public"."realm_upstream_providers"("realm_id","type") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "upstream_provider_mappers" ADD CONSTRAINT "upstream_provider_mappers_plugin_fk" FOREIGN KEY ("realm_id","plugin_id") REFERENCES "public"."realm_auth_method_plugins"("realm_id","plugin_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "idx_upstream_provider_mappers_provider_name_unique" ON "upstream_provider_mappers" USING btree ("realm_id","provider_type","name") WHERE "upstream_provider_mappers"."provider_type" IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "idx_upstream_provider_mappers_plugin_name_unique" ON "upstream_provider_mappers" USING btree ("realm_id","plugin_id","name") WHERE "upstream_provider_mappers"."plugin_id" IS NOT NULL;--> statement-breakpoint
CREATE INDEX "idx_upstream_provider_mappers_realm_id" ON "upstream_provider_mappers" USING btree ("realm_id");