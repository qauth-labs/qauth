-- #702 (ADR-020 §3): the scope catalog of each realm. Each scope has its
-- consent text by BCP 47 locale (`en` always among them, the fallback),
-- whether the realm flags it as sensitive, and the clients it is open to:
-- every client of the realm (`any_client`) or the listed `client_id`s. The
-- catalog narrows: a client gets a scope of the catalog only when its own
-- scope list (or a registered protected resource) grants it and the catalog
-- opens it to the client. A scope the catalog does not hold keeps the
-- client's own list, or its resource's rule, as its only rule.
--
-- Every realm holds the system scopes (`openid`, `profile`, `email`,
-- `offline_access` and the agent modes): this migration seeds the realms that
-- exist, and the trigger `realms_seed_system_scopes` seeds every realm
-- created after it, whoever creates it. The first four take the texts QAuth
-- showed before the catalog; the agent modes, which the consent step showed
-- by their value alone, get a text of their own. The system scopes keep
-- their meaning, open to every client and never sensitive, so the seeded
-- catalog grants exactly what the client lists granted before it, and
-- discovery's `scopes_supported` is unchanged.
--
-- Additive: one new table and a trigger that only inserts into it. A node of
-- the release before this one never reads the table, so during a rolling
-- upgrade it grants by the client's own list alone, as before; a realm it
-- creates is seeded by the trigger. Deleting a realm deletes its catalog
-- through the foreign key's cascade. Forward-only.
CREATE TABLE "realm_scopes" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"scope" varchar(128) NOT NULL,
	"text" jsonb NOT NULL,
	"sensitive" boolean DEFAULT false NOT NULL,
	"any_client" boolean DEFAULT true NOT NULL,
	"client_ids" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"system" boolean DEFAULT false NOT NULL,
	"version" integer DEFAULT 1 NOT NULL,
	"created_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "realm_scopes_realm_scope" UNIQUE("realm_id","scope"),
	CONSTRAINT "realm_scopes_scope_not_empty" CHECK ("realm_scopes"."scope" <> ''),
	CONSTRAINT "realm_scopes_scope_not_qauth" CHECK ("realm_scopes"."scope" !~ '^[qQ][aA][uU][tT][hH]:'),
	CONSTRAINT "realm_scopes_text_english" CHECK (jsonb_typeof("realm_scopes"."text") = 'object' AND COALESCE(jsonb_typeof("realm_scopes"."text" -> 'en') = 'string', false)),
	CONSTRAINT "realm_scopes_client_ids_array" CHECK (jsonb_typeof("realm_scopes"."client_ids") = 'array'),
	CONSTRAINT "realm_scopes_any_client_lists_none" CHECK (NOT "realm_scopes"."any_client" OR "realm_scopes"."client_ids" = '[]'::jsonb),
	CONSTRAINT "realm_scopes_system_names" CHECK ("realm_scopes"."system" = ("realm_scopes"."scope" IN ('openid', 'profile', 'email', 'offline_access', 'agent:readonly', 'agent:admin', 'agent:exec'))),
	CONSTRAINT "realm_scopes_system_meaning" CHECK (NOT "realm_scopes"."system" OR (NOT "realm_scopes"."sensitive" AND "realm_scopes"."any_client")),
	CONSTRAINT "realm_scopes_version_positive" CHECK ("realm_scopes"."version" > 0)
);
--> statement-breakpoint
ALTER TABLE "realm_scopes" ADD CONSTRAINT "realm_scopes_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
-- The system scopes of every realm that exists: the texts QAuth showed for
-- the first four, and a text of their own for the agent modes.
INSERT INTO "realm_scopes" ("realm_id", "scope", "text", "system")
SELECT r."id", s."scope", s."text", true
  FROM "realms" r
 CROSS JOIN (VALUES
   ('openid', '{"en": "Verify your identity"}'::jsonb),
   ('profile', '{"en": "View your basic profile information"}'::jsonb),
   ('email', '{"en": "View your email address"}'::jsonb),
   ('offline_access', '{"en": "Keep you signed in when you are not using the app"}'::jsonb),
   ('agent:readonly', '{"en": "Read your data, without changing it"}'::jsonb),
   ('agent:admin', '{"en": "Change your settings and data"}'::jsonb),
   ('agent:exec', '{"en": "Take actions on your behalf"}'::jsonb)
 ) AS s("scope", "text")
ON CONFLICT ("realm_id", "scope") DO NOTHING;
--> statement-breakpoint
-- Every realm created from now on starts with the system scopes, whichever
-- role creates it: the function runs as the table's owner.
CREATE FUNCTION "realms_seed_system_scopes"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  INSERT INTO public."realm_scopes" ("realm_id", "scope", "text", "system")
  VALUES
    (NEW."id", 'openid', '{"en": "Verify your identity"}'::jsonb, true),
    (NEW."id", 'profile', '{"en": "View your basic profile information"}'::jsonb, true),
    (NEW."id", 'email', '{"en": "View your email address"}'::jsonb, true),
    (NEW."id", 'offline_access', '{"en": "Keep you signed in when you are not using the app"}'::jsonb, true),
    (NEW."id", 'agent:readonly', '{"en": "Read your data, without changing it"}'::jsonb, true),
    (NEW."id", 'agent:admin', '{"en": "Change your settings and data"}'::jsonb, true),
    (NEW."id", 'agent:exec', '{"en": "Take actions on your behalf"}'::jsonb, true)
  ON CONFLICT ("realm_id", "scope") DO NOTHING;
  RETURN NULL;
END;
$$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION "realms_seed_system_scopes"() FROM PUBLIC;--> statement-breakpoint
CREATE TRIGGER "realms_seed_system_scopes"
  AFTER INSERT ON "realms"
  FOR EACH ROW
  EXECUTE FUNCTION "realms_seed_system_scopes"();
