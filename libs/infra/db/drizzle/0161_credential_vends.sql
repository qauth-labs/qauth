-- #1716 (ADR-014 §2 and §9): the record of the credential service.
--
-- credential_vends has one row for each request of an agent for a credential of an
-- outside platform, granted or refused. It holds what was asked for, the token that
-- asked and an id of the credential, and never the credential. A granted row is
-- written before the agent has the credential, and no row is ever changed.
--
-- No key to the ledger, a client or an agent, as a refused token may have no row
-- there, and the record outlives all three. The ledger's purge job deletes a row
-- AGENT_LEDGER_RETENTION_DAYS after its credential expired or its request was refused,
-- which is what the index on both reads.
--
-- A new table, which no release before this one names. Forward-only.
CREATE TABLE "credential_vends" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"jti" uuid NOT NULL,
	"tree_id" uuid,
	"realm_id" uuid NOT NULL,
	"client_id" text NOT NULL,
	"jkt" text NOT NULL,
	"agent_id" uuid,
	"adapter" text NOT NULL,
	"resources" jsonb NOT NULL,
	"permissions" jsonb NOT NULL,
	"decision" text NOT NULL,
	"reason" text,
	"credential_id" uuid,
	"upstream_grant_id" text,
	"issued_at" bigint NOT NULL,
	"expires_at" bigint,
	"deleted_at" bigint,
	CONSTRAINT "credential_vends_decision" CHECK (("credential_vends"."decision" = 'granted' AND "credential_vends"."reason" IS NULL AND "credential_vends"."credential_id" IS NOT NULL AND "credential_vends"."expires_at" IS NOT NULL AND "credential_vends"."tree_id" IS NOT NULL AND "credential_vends"."deleted_at" IS NULL) OR ("credential_vends"."decision" = 'refused' AND "credential_vends"."reason" IS NOT NULL)),
	CONSTRAINT "credential_vends_credential" CHECK (("credential_vends"."credential_id" IS NULL) = ("credential_vends"."upstream_grant_id" IS NULL) AND ("credential_vends"."expires_at" IS NULL OR "credential_vends"."credential_id" IS NOT NULL) AND ("credential_vends"."deleted_at" IS NULL OR "credential_vends"."credential_id" IS NOT NULL)),
	CONSTRAINT "credential_vends_jkt_format" CHECK ("credential_vends"."jkt" ~ '^[A-Za-z0-9_-]{43}$'),
	CONSTRAINT "credential_vends_asked_are_lists" CHECK ((jsonb_typeof("credential_vends"."resources") = 'array' AND NOT jsonb_path_exists("credential_vends"."resources", 'strict $[*] ? (@.type() != "string")')) AND (jsonb_typeof("credential_vends"."permissions") = 'array' AND NOT jsonb_path_exists("credential_vends"."permissions", 'strict $[*] ? (@.type() != "string")')))
);
--> statement-breakpoint
ALTER TABLE "credential_vends" ADD CONSTRAINT "credential_vends_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_credential_vends_realm_id" ON "credential_vends" USING btree ("realm_id");--> statement-breakpoint
CREATE INDEX "idx_credential_vends_ended_at" ON "credential_vends" USING btree ((coalesce("expires_at", "issued_at")));