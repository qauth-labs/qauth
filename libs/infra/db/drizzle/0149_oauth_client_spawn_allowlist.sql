-- #1687 (ADR-014 §1 and §11): the agent types an agent type may start, by
-- client_id. With AUTHORITY_TREE_ENABLED on, the root of a type with a list gets
-- them and itself in its `aud`. Only an operator writes the list, in a realm
-- file's `clients` entry (spawn_allowlist).
--
-- Every existing client gets the empty list, which adds nothing to any token,
-- and so does one the previous release creates during a rolling upgrade, since
-- it never names the column. The default is a constant, so no row is rewritten;
-- the CHECK reads the table once. Expand only. Forward-only.
ALTER TABLE "oauth_clients" ADD COLUMN "spawn_allowlist" jsonb DEFAULT '[]'::jsonb NOT NULL;--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_spawn_allowlist_is_list" CHECK ((jsonb_typeof("oauth_clients"."spawn_allowlist") = 'array' AND NOT jsonb_path_exists("oauth_clients"."spawn_allowlist", 'strict $[*] ? (@.type() != "string")')) AND jsonb_array_length("oauth_clients"."spawn_allowlist") <= 16);