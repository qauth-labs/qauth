-- #1687 (ADR-014 §1 and §11): the agent types an agent type may start, and the
-- ones an approval showed.
--
-- oauth_clients.spawn_allowlist: the types, by client_id. With
-- AUTHORITY_TREE_ENABLED on, the root of a type with a list gets them and
-- itself in its `aud`. Only an operator writes the list, in a realm file's
-- `clients` entry. Every existing client gets the empty list, which adds
-- nothing to any token, and so does one the previous release creates during a
-- rolling upgrade, since it never names the column. The default is a constant,
-- so no row is rewritten; the CHECK reads the table once.
--
-- authorization_codes.spawn_audience: those the consent step showed, which are
-- all the code can give. Nullable with no default: every existing row reads
-- NULL, and so does one the previous release writes, and such a code gives
-- none.
--
-- The CHECK on authorization_codes is added NOT VALID: every existing row holds
-- NULL, which it accepts, so a validating scan could find nothing. Every row
-- written from now on is checked. Hand-edited: drizzle-kit models no NOT VALID.
--
-- Expand only. Forward-only.
ALTER TABLE "oauth_clients" ADD COLUMN "spawn_allowlist" jsonb DEFAULT '[]'::jsonb NOT NULL;--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_spawn_allowlist_is_list" CHECK ((jsonb_typeof("oauth_clients"."spawn_allowlist") = 'array' AND NOT jsonb_path_exists("oauth_clients"."spawn_allowlist", 'strict $[*] ? (@.type() != "string")')) AND jsonb_array_length("oauth_clients"."spawn_allowlist") <= 16);--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD COLUMN "spawn_audience" jsonb;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_spawn_audience_is_list" CHECK ("authorization_codes"."spawn_audience" IS NULL OR (jsonb_typeof("authorization_codes"."spawn_audience") = 'array' AND NOT jsonb_path_exists("authorization_codes"."spawn_audience", 'strict $[*] ? (@.type() != "string")'))) NOT VALID;