-- #700 (ADR-020 §3): an admin requires an action of an account at its next
-- sign-in, alone or for every member of a group. Two changes, both additive,
-- so the previous release keeps working on the new schema during a rolling
-- upgrade:
--
-- - `user_required_actions` gains who asked: `requested_by_type` (`user` for
--   a person's admin account, `client` for a service account, as an event
--   names its actor) and `requested_by_id` (the account's id or the service
--   account's `client_id`). Both nullable, with no default: the previous
--   release writes neither, and a row it writes keeps both NULL, which
--   `user_required_actions_requester_pair` allows. Adding them rewrites
--   nothing; the CHECK reads the existing rows, which hold neither.
-- - `required_action_jobs`, one row per request that every member of a group
--   take an action: the admin API writes it, and batches after the call add
--   the members' rows and move its counts and cursor. The previous release
--   never reads or writes it.
--
-- Forward-only: nothing is rewritten or dropped.
--
-- Locks first, in the order a realm's deletion takes them as it cascades:
-- `realms`, then `groups`, then `user_required_actions`. The foreign keys
-- below take SHARE ROW EXCLUSIVE on `realms` and `groups`, which lets reads
-- go on and makes writes wait for the runner's commit, and adding a column
-- takes ACCESS EXCLUSIVE on `user_required_actions`; taking all three up
-- front keeps a realm deletion that started while the migration waited from
-- deadlocking with it, as 0059 does.
LOCK TABLE "realms" IN SHARE ROW EXCLUSIVE MODE;--> statement-breakpoint
LOCK TABLE "groups" IN SHARE ROW EXCLUSIVE MODE;--> statement-breakpoint
LOCK TABLE "user_required_actions" IN ACCESS EXCLUSIVE MODE;--> statement-breakpoint
CREATE TABLE "required_action_jobs" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"group_id" uuid NOT NULL,
	"action" varchar(32) NOT NULL,
	"requested_by_type" varchar(8) NOT NULL,
	"requested_by_id" varchar(255) NOT NULL,
	"state" varchar(16) DEFAULT 'running' NOT NULL,
	"total" integer NOT NULL,
	"processed" integer DEFAULT 0 NOT NULL,
	"added" integer DEFAULT 0 NOT NULL,
	"already_pending" integer DEFAULT 0 NOT NULL,
	"skipped" integer DEFAULT 0 NOT NULL,
	"cursor" uuid,
	"created_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"finished_at" bigint,
	CONSTRAINT "required_action_jobs_action_known" CHECK ("required_action_jobs"."action" in ('update_password', 'setup_mfa', 'setup_passkey', 'complete_profile')),
	CONSTRAINT "required_action_jobs_requester_known" CHECK ("required_action_jobs"."requested_by_type" in ('user', 'client')),
	CONSTRAINT "required_action_jobs_state_known" CHECK ("required_action_jobs"."state" in ('running', 'completed', 'failed')),
	CONSTRAINT "required_action_jobs_counts" CHECK ("required_action_jobs"."total" >= 0 and "required_action_jobs"."processed" >= 0 and "required_action_jobs"."added" >= 0 and "required_action_jobs"."already_pending" >= 0 and "required_action_jobs"."skipped" >= 0 and "required_action_jobs"."added" + "required_action_jobs"."already_pending" + "required_action_jobs"."skipped" = "required_action_jobs"."processed")
);
--> statement-breakpoint
ALTER TABLE "user_required_actions" ADD COLUMN "requested_by_type" varchar(8);--> statement-breakpoint
ALTER TABLE "user_required_actions" ADD COLUMN "requested_by_id" varchar(255);--> statement-breakpoint
ALTER TABLE "required_action_jobs" ADD CONSTRAINT "required_action_jobs_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "required_action_jobs" ADD CONSTRAINT "required_action_jobs_group_realm_fk" FOREIGN KEY ("group_id","realm_id") REFERENCES "public"."groups"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "idx_required_action_jobs_running_unique" ON "required_action_jobs" USING btree ("group_id","action") WHERE "required_action_jobs"."state" = 'running';--> statement-breakpoint
CREATE INDEX "idx_required_action_jobs_group" ON "required_action_jobs" USING btree ("group_id","realm_id");--> statement-breakpoint
CREATE INDEX "idx_required_action_jobs_realm_id" ON "required_action_jobs" USING btree ("realm_id");--> statement-breakpoint
ALTER TABLE "user_required_actions" ADD CONSTRAINT "user_required_actions_requester_pair" CHECK (("user_required_actions"."requested_by_type" is null and "user_required_actions"."requested_by_id" is null) or ("user_required_actions"."requested_by_type" is not null and "user_required_actions"."requested_by_type" in ('user', 'client') and "user_required_actions"."requested_by_id" is not null));
