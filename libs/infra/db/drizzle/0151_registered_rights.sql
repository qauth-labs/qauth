-- #1701 (ADR-014 §5): the most an agent of a type may ever hold, whatever a
-- person approves.
--
-- oauth_clients.registered_rights: for each credential adapter, its actions and,
-- where the operator bounds them, its places. With AUTHORITY_TREE_ENABLED on, an
-- authorization request of an agent type that asks for more is refused. Only an
-- operator writes it, in a realm file's `clients` entry.
--
-- Every existing client gets `{}`, which gives no right at all, and so does one
-- the previous release creates during a rolling upgrade, since it never names
-- the column. The default is a constant, so no row is rewritten; the CHECK reads
-- the table once.
--
-- Expand only. Forward-only.
ALTER TABLE "oauth_clients" ADD COLUMN "registered_rights" jsonb DEFAULT '{}'::jsonb NOT NULL;--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_registered_rights_is_object" CHECK (jsonb_typeof("oauth_clients"."registered_rights") = 'object');