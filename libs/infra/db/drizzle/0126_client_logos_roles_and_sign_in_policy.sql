-- #1511 (ADR-020 §2 B and Appendix "Clients", ADR-019 Decision 6): the client
-- settings the admin console still lacked.
--
-- oauth_client_logos: the uploaded logo of a client, at most one each: a PNG
-- the admin API re-encoded, at most 1024 by 1024 pixels and 512 KiB. Only an
-- admin sets one; a logo_uri a client names is never loaded or stored.
--
-- oauth_client_roles: the roles a client's service account holds. A token of
-- the client_credentials grant names no user, so the role mappers read these
-- in an account's place. The composite foreign keys keep the client and the
-- role in one realm.
--
-- oauth_clients.sign_in_policy: the client's own sign-in policy, only ever
-- stricter than its realm's; NULL asks for nothing beyond it.
--
-- Additive: two new tables and one nullable column with no default. No row
-- is rewritten, and the previous release neither reads nor writes any of
-- them: during a rolling upgrade its nodes apply the realm's policy alone,
-- as they did before a client could hold one.
CREATE TABLE "oauth_client_logos" (
	"oauth_client_id" uuid PRIMARY KEY NOT NULL,
	"realm_id" uuid NOT NULL,
	"width" integer NOT NULL,
	"height" integer NOT NULL,
	"image" "bytea" NOT NULL,
	"sha256" varchar(64) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "oauth_client_logos_dimensions" CHECK ("oauth_client_logos"."width" between 1 and 1024 and "oauth_client_logos"."height" between 1 and 1024),
	CONSTRAINT "oauth_client_logos_image_size" CHECK (octet_length("oauth_client_logos"."image") between 1 and 524288),
	CONSTRAINT "oauth_client_logos_sha256_hex" CHECK ("oauth_client_logos"."sha256" ~ '^[0-9a-f]{64}$')
);
--> statement-breakpoint
CREATE TABLE "oauth_client_roles" (
	"realm_id" uuid NOT NULL,
	"oauth_client_id" uuid NOT NULL,
	"role_id" uuid NOT NULL,
	"assigned_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "oauth_client_roles_pk" PRIMARY KEY("oauth_client_id","role_id")
);
--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD COLUMN "sign_in_policy" jsonb;--> statement-breakpoint
ALTER TABLE "oauth_client_logos" ADD CONSTRAINT "oauth_client_logos_client_realm_fk" FOREIGN KEY ("oauth_client_id","realm_id") REFERENCES "public"."oauth_clients"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "oauth_client_roles" ADD CONSTRAINT "oauth_client_roles_client_realm_fk" FOREIGN KEY ("oauth_client_id","realm_id") REFERENCES "public"."oauth_clients"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "oauth_client_roles" ADD CONSTRAINT "oauth_client_roles_role_realm_fk" FOREIGN KEY ("role_id","realm_id") REFERENCES "public"."roles"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_oauth_client_roles_role_id" ON "oauth_client_roles" USING btree ("role_id");--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_sign_in_policy_object" CHECK ("oauth_clients"."sign_in_policy" IS NULL OR jsonb_typeof("oauth_clients"."sign_in_policy") = 'object');
