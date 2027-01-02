-- #1678 (ADR-014 §7, §9): what agents did, as others report it, and which client
-- may report about which resource.
--
-- agent_actions: one row for each event a resource server or a node reports. Every
-- row is its sender's claim, so none is in the event store. Nothing writes one yet:
-- the endpoint is #1708. It has no foreign key to users, clients or agents, as the
-- ledger has none. Deleting the realm deletes its rows, and the ledger's purge job,
-- on the api role, those of a tree it deletes and those past
-- AGENT_LEDGER_RETENTION_DAYS. api alone gets a grant on it.
--
-- An event is stored once: agent_actions_event_unique. Its NULLS NOT DISTINCT is
-- for a resource, whose signer_jkt is NULL.
--
-- oauth_clients.event_audiences: the resources a client may report about, as the
-- `aud` of a token names them. Only an operator writes it, in the seed manifest.
-- Nullable with no default, so every existing client reads NULL, which lets it
-- report nothing, and so does one the previous release creates during a rolling
-- upgrade, since it never names the column.
--
-- The statements on oauth_clients come last, since the runner holds its lock to the
-- commit: the CHECK reads the table once. Expand only; nothing is rewritten.
-- Forward-only.
CREATE TYPE "public"."agent_action_source" AS ENUM('resource', 'broker', 'agent');--> statement-breakpoint
CREATE TABLE "agent_actions" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"transmitter_client_id" text NOT NULL,
	"signer_jkt" text,
	"set_jti" text NOT NULL,
	"source" "agent_action_source" NOT NULL,
	"subject_jti" uuid NOT NULL,
	"tree_id" uuid NOT NULL,
	"agent_id" uuid,
	"user_id" uuid NOT NULL,
	"action" text NOT NULL,
	"resource" text NOT NULL,
	"decision" text NOT NULL,
	"tool" text,
	"arguments_digest" text,
	"outcome" text,
	"commits" jsonb,
	"model" text,
	"reason" text,
	"txn" text,
	"occurred_at" bigint NOT NULL,
	"received_at" bigint NOT NULL,
	CONSTRAINT "agent_actions_event_unique" UNIQUE NULLS NOT DISTINCT("realm_id","transmitter_client_id","signer_jkt","set_jti"),
	CONSTRAINT "agent_actions_signer_of_source" CHECK (("agent_actions"."source" <> 'resource' OR "agent_actions"."signer_jkt" IS NULL) AND ("agent_actions"."source" <> 'broker' OR "agent_actions"."signer_jkt" IS NOT NULL)),
	CONSTRAINT "agent_actions_signer_jkt_format" CHECK ("agent_actions"."signer_jkt" IS NULL OR "agent_actions"."signer_jkt" ~ '^[A-Za-z0-9_-]{43}$'),
	CONSTRAINT "agent_actions_set_jti_length" CHECK (char_length("agent_actions"."set_jti") BETWEEN 1 AND 255),
	CONSTRAINT "agent_actions_commits_is_list" CHECK ("agent_actions"."commits" IS NULL OR (jsonb_typeof("agent_actions"."commits") = 'array' AND NOT jsonb_path_exists("agent_actions"."commits", 'strict $[*] ? (@.type() != "string")')))
);--> statement-breakpoint
ALTER TABLE "agent_actions" ADD CONSTRAINT "agent_actions_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_agent_actions_subject_jti" ON "agent_actions" USING btree ("subject_jti");--> statement-breakpoint
CREATE INDEX "idx_agent_actions_tree" ON "agent_actions" USING btree ("tree_id","received_at" DESC NULLS FIRST,"id" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "idx_agent_actions_realm" ON "agent_actions" USING btree ("realm_id","received_at" DESC NULLS FIRST,"id" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "idx_agent_actions_user" ON "agent_actions" USING btree ("user_id","received_at" DESC NULLS FIRST,"id" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "idx_agent_actions_received_at" ON "agent_actions" USING btree ("received_at");--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD COLUMN "event_audiences" jsonb;--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_event_audiences_is_list" CHECK ("oauth_clients"."event_audiences" IS NULL OR (jsonb_typeof("oauth_clients"."event_audiences") = 'array' AND NOT jsonb_path_exists("oauth_clients"."event_audiences", 'strict $[*] ? (@.type() != "string")')));