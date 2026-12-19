-- #605 (ADR-020 §3, ADR-012): a developer registers an MCP server as a
-- protected resource through the developer API, and the realm's admin
-- approves it when the realm's resourceServers.approvalRequired policy says
-- so. Three columns on protected_resources (#1087):
--
-- name: what the resource is called where it is listed; NULL for a row
-- registered without one, every existing row among them.
-- owner_user_id: the developer who registered it, NULL for an operator's
-- resource, every existing row among them. Deleting the account leaves the
-- resource to the operator (SET NULL), as oauth_clients.developer_id does.
-- status: pending, approved, rejected or disabled; only approved is in
-- force. The default is approved: every existing row was registered by an
-- operator and is in force, and an insert of the previous release, which
-- names no status, means the same during a rolling upgrade.
--
-- No row is rewritten: the new columns are NULL or the constant default, so
-- both CHECKs hold on every existing row.
ALTER TABLE "protected_resources" ADD COLUMN "name" varchar(200);--> statement-breakpoint
ALTER TABLE "protected_resources" ADD COLUMN "owner_user_id" uuid;--> statement-breakpoint
ALTER TABLE "protected_resources" ADD COLUMN "status" varchar(16) DEFAULT 'approved' NOT NULL;--> statement-breakpoint
ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_owner_user_id_users_id_fk" FOREIGN KEY ("owner_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_protected_resources_owner" ON "protected_resources" USING btree ("realm_id","owner_user_id","created_at","id");--> statement-breakpoint
ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_status" CHECK ("protected_resources"."status" IN ('pending', 'approved', 'rejected', 'disabled'));--> statement-breakpoint
ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_name_form" CHECK ("protected_resources"."name" IS NULL OR "protected_resources"."name" <> '');