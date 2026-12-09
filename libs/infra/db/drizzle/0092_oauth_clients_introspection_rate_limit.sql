-- #750: a client's own introspection budget, the most /oauth/introspect
-- requests it may make per INTROSPECT_RATE_WINDOW once it has authenticated,
-- set through the admin API's client operations. NULL gives the deployment's
-- INTROSPECT_CLIENT_RATE_LIMIT.
--
-- One nullable column with no default, so Postgres adds it without
-- rewriting the table, and every existing client takes the deployment's
-- budget. A release before this one never names it: during a rolling upgrade
-- its nodes count introspection per address, as they did, until every node
-- runs this release. Forward-only: nothing is rewritten.
--
-- The CHECK is added NOT VALID, as 0071 adds its own: every row already in
-- the table reads NULL, which the CHECK accepts, so a validating scan could
-- find nothing and would only hold the table's lock while it read it. Every
-- row written or updated from now on is checked. Hand-written: drizzle-kit
-- models no NOT VALID, so `db:generate` neither writes nor drops it.
ALTER TABLE "oauth_clients" ADD COLUMN "introspection_rate_limit" integer;--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_introspection_rate_limit_bounds" CHECK ("oauth_clients"."introspection_rate_limit" IS NULL OR "oauth_clients"."introspection_rate_limit" BETWEEN 1 AND 1000000) NOT VALID;
