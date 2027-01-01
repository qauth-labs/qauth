-- #1672 (ADR-014 §1 and §2, ADR-015 Decision 2): the agent token ledger, and
-- the tree of a refresh-token family.
--
-- agent_token_ledger: one row for every token minted in an Authority Tree. No
-- release writes one yet. Every column the later parts of the tree need is
-- here, so they add none. It has no foreign key to users, clients or agents:
-- the record of what was done outlives the account and the client. Deleting
-- the realm deletes its rows, and the `agent-ledger-purge` job of the api role
-- those past AGENT_LEDGER_RETENTION_DAYS.
--
-- refresh_tokens.tree_id and refresh_tokens.granted_aud: the tree a family
-- belongs to and the audience its code grant issued, both or neither. They are
-- nullable with no default, so every existing row reads NULL, and the previous
-- release, which never names them, goes on writing rows during a rolling
-- upgrade: a family it starts or rotates belongs to no tree.
--
-- The CHECK is added NOT VALID: every existing row holds two NULLs, which it
-- accepts, so a validating scan could find nothing. Every row written from now
-- on is checked. Hand-edited: drizzle-kit models no NOT VALID.
--
-- The statements on refresh_tokens come last, since the runner holds its lock
-- to the commit: building the index reads the table once, and until then
-- whatever reads or writes a refresh token waits. Expand only; nothing is
-- rewritten. Forward-only.
CREATE TYPE "public"."agent_token_kind" AS ENUM('root', 'refresh', 'spawn', 'narrow', 'id-jag', 'elevation');--> statement-breakpoint
CREATE TABLE "agent_token_ledger" (
	"jti" uuid PRIMARY KEY NOT NULL,
	"tree_id" uuid NOT NULL,
	"node_id" uuid NOT NULL,
	"realm_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"agent_id" uuid,
	"parent_node_id" uuid,
	"parent_jti" uuid,
	"kind" "agent_token_kind" NOT NULL,
	"origin_jti" uuid,
	"origin_client_id" text,
	"session_ref" text,
	"client_id" text NOT NULL,
	"instance_jkt" text,
	"scope" jsonb NOT NULL,
	"aud" jsonb NOT NULL,
	"authorization_details" jsonb,
	"spawn_receipt" jsonb,
	"approval_receipt" jsonb,
	"depth" integer NOT NULL,
	"issued_at" bigint NOT NULL,
	"expires_at" bigint NOT NULL,
	"revoked_at" bigint,
	"revoked_by" text,
	"revoke_reason" text,
	CONSTRAINT "agent_token_ledger_parent_of_derived" CHECK ("agent_token_ledger"."kind" NOT IN ('root', 'refresh') OR ("agent_token_ledger"."parent_node_id" IS NULL AND "agent_token_ledger"."parent_jti" IS NULL)),
	CONSTRAINT "agent_token_ledger_origin_of_root" CHECK (("agent_token_ledger"."origin_jti" IS NULL) = ("agent_token_ledger"."origin_client_id" IS NULL) AND ("agent_token_ledger"."origin_jti" IS NULL OR "agent_token_ledger"."kind" = 'root')),
	CONSTRAINT "agent_token_ledger_session_ref_of_root" CHECK ("agent_token_ledger"."session_ref" IS NULL OR ("agent_token_ledger"."kind" = 'root' AND "agent_token_ledger"."session_ref" ~ '^[ -~]{1,128}$')),
	CONSTRAINT "agent_token_ledger_instance_jkt_format" CHECK ("agent_token_ledger"."instance_jkt" IS NULL OR "agent_token_ledger"."instance_jkt" ~ '^[A-Za-z0-9_-]{43}$'),
	CONSTRAINT "agent_token_ledger_scope_and_aud_are_lists" CHECK ((jsonb_typeof("agent_token_ledger"."scope") = 'array' AND NOT jsonb_path_exists("agent_token_ledger"."scope", 'strict $[*] ? (@.type() != "string")')) AND (jsonb_typeof("agent_token_ledger"."aud") = 'array' AND NOT jsonb_path_exists("agent_token_ledger"."aud", 'strict $[*] ? (@.type() != "string")'))),
	CONSTRAINT "agent_token_ledger_depth_not_negative" CHECK ("agent_token_ledger"."depth" >= 0)
);
--> statement-breakpoint
ALTER TABLE "agent_token_ledger" ADD CONSTRAINT "agent_token_ledger_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_agent_token_ledger_tree_id" ON "agent_token_ledger" USING btree ("tree_id");--> statement-breakpoint
CREATE UNIQUE INDEX "idx_agent_token_ledger_root_unique" ON "agent_token_ledger" USING btree ("tree_id") WHERE "agent_token_ledger"."kind" = 'root';--> statement-breakpoint
CREATE INDEX "idx_agent_token_ledger_parent_jti" ON "agent_token_ledger" USING btree ("parent_jti");--> statement-breakpoint
CREATE INDEX "idx_agent_token_ledger_owner" ON "agent_token_ledger" USING btree ("realm_id","user_id","issued_at" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "idx_agent_token_ledger_tree_instance" ON "agent_token_ledger" USING btree ("tree_id","instance_jkt");--> statement-breakpoint
CREATE INDEX "idx_agent_token_ledger_expires_at" ON "agent_token_ledger" USING btree ("expires_at");--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD COLUMN "tree_id" uuid;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD COLUMN "granted_aud" jsonb;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_tree_granted_aud_paired" CHECK (("refresh_tokens"."tree_id" IS NULL) = ("refresh_tokens"."granted_aud" IS NULL) AND ("refresh_tokens"."granted_aud" IS NULL OR (jsonb_typeof("refresh_tokens"."granted_aud") = 'array' AND NOT jsonb_path_exists("refresh_tokens"."granted_aud", 'strict $[*] ? (@.type() != "string")')))) NOT VALID;--> statement-breakpoint
CREATE INDEX "idx_refresh_tokens_tree_id" ON "refresh_tokens" USING btree ("tree_id") WHERE "refresh_tokens"."tree_id" IS NOT NULL;