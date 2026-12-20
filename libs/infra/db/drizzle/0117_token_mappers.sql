-- #703 (ADR-020 fork E): the token mappers of a realm, each attached to a
-- client or to a scope of the catalog, never both. A client's mapper applies
-- to every token of the client that names an account; a scope's only to a
-- token the scope was granted to. definition holds the mapper in the
-- canonical form of the mapper language (@qauth-labs/shared-claim-mappers);
-- the repository writes only a mapper that passed its check, and the claim
-- step checks each row again before it applies it.
--
-- realm_scopes gets a unique (id, realm_id) first, the target of the
-- composite foreign key that keeps a scope's mapper in the scope's realm,
-- as roles_id_realm_id_unique is for a role's assignments. id is the
-- primary key, so every existing row already meets it.
--
-- A new table: no existing row is rewritten, and the previous release
-- neither reads nor writes it.
ALTER TABLE "realm_scopes" ADD CONSTRAINT "realm_scopes_id_realm_id_unique" UNIQUE("id","realm_id");--> statement-breakpoint
CREATE TABLE "token_mappers" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"oauth_client_id" uuid,
	"realm_scope_id" uuid,
	"name" varchar(100) NOT NULL,
	"definition" jsonb NOT NULL,
	"version" integer DEFAULT 1 NOT NULL,
	"created_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "token_mappers_one_attachment" CHECK (num_nonnulls("token_mappers"."oauth_client_id", "token_mappers"."realm_scope_id") = 1),
	CONSTRAINT "token_mappers_name_not_empty" CHECK ("token_mappers"."name" <> ''),
	CONSTRAINT "token_mappers_definition_typed" CHECK (jsonb_typeof("token_mappers"."definition") = 'object' AND COALESCE("token_mappers"."definition" ->> 'type' IN ('attribute', 'role', 'group', 'constant', 'audience'), false)),
	CONSTRAINT "token_mappers_version_positive" CHECK ("token_mappers"."version" > 0)
);
--> statement-breakpoint
ALTER TABLE "token_mappers" ADD CONSTRAINT "token_mappers_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "token_mappers" ADD CONSTRAINT "token_mappers_client_realm_fk" FOREIGN KEY ("oauth_client_id","realm_id") REFERENCES "public"."oauth_clients"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "token_mappers" ADD CONSTRAINT "token_mappers_scope_realm_fk" FOREIGN KEY ("realm_scope_id","realm_id") REFERENCES "public"."realm_scopes"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "idx_token_mappers_client_name_unique" ON "token_mappers" USING btree ("oauth_client_id","name") WHERE "token_mappers"."oauth_client_id" IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "idx_token_mappers_scope_name_unique" ON "token_mappers" USING btree ("realm_scope_id","name") WHERE "token_mappers"."realm_scope_id" IS NOT NULL;--> statement-breakpoint
CREATE INDEX "idx_token_mappers_realm_id" ON "token_mappers" USING btree ("realm_id");