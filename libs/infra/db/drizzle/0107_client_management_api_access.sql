-- #656 (ADR-017 Decision 12 and question 8): the management API's allowlist.
-- `assertManagementToken` takes the access tokens of a client whose
-- `management_api_access` is true beside the system client's, so an
-- operator-listed public CLI client gives scripts their management tokens
-- once `/auth/login` is gone. Operator-set: the `db:seed-oauth-clients`
-- manifest (a realm file's `clients` entry) writes it, and no registration
-- path, CIMD or the developer API can.
--
-- A new nullable column with no default, so every existing row reads NULL,
-- which lists no client, and the previous release, which never names it,
-- keeps working during a rolling upgrade: its nodes take only the system
-- client's tokens, as before. The CHECK refuses the flag on a row someone
-- other than the operator wrote (a developer's, an agent, a dynamic
-- registration, a CIMD client), as `oauth_clients_first_party_operator_only`
-- refuses a first-party profile. Every existing row holds NULL, so it holds
-- at once. Forward-only: nothing is rewritten.
ALTER TABLE "oauth_clients" ADD COLUMN "management_api_access" boolean;--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_management_api_access_operator_only" CHECK ("oauth_clients"."management_api_access" IS NOT TRUE OR ("oauth_clients"."dynamic_registered_at" IS NULL AND "oauth_clients"."developer_id" IS NULL AND "oauth_clients"."is_agent" = false AND coalesce("oauth_clients"."metadata"->>'registrationType', '') NOT IN ('dynamic', 'cimd')));
