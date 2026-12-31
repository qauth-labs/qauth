-- #1865 (ADR-018 §5): `redirect_uris`, `scopes`, `grant_types` and
-- `response_types` of a client hold a JSON list, as the newer list columns of
-- the table already must. The server searches them with `.includes()`: on a
-- string that matches a part of the text, and on an object it fails.
--
-- Every release writes lists only, the previous one included, so it keeps
-- working on this schema during a rolling upgrade. Only a row written by hand
-- can hold another value. What it was meant to allow is the operator's to
-- say, so such a row stops the migration, by name and before anything is
-- changed, and is not rewritten. Forward-only.
DO $$
DECLARE
  broken text;
BEGIN
  SELECT string_agg(
    format('%s of client "%s" in realm "%s"', list."column_name", c."client_id", r."name"),
    ', ' ORDER BY r."name", c."client_id", list."column_name"
  )
  INTO broken
  FROM "oauth_clients" c
  JOIN "realms" r ON r."id" = c."realm_id"
  CROSS JOIN LATERAL (VALUES
    ('redirect_uris', c."redirect_uris"),
    ('scopes', c."scopes"),
    ('grant_types', c."grant_types"),
    ('response_types', c."response_types")
  ) AS list ("column_name", "value")
  WHERE jsonb_typeof(list."value") <> 'array';
  IF broken IS NOT NULL THEN
    RAISE EXCEPTION 'migration 0145: these columns of oauth_clients hold no JSON list: %. Set each to a list, then run the migrations again', broken
      USING HINT = 'For example UPDATE oauth_clients SET scopes = ''["openid", "email"]''::jsonb WHERE client_id = ''<client_id>'' AND realm_id = (SELECT id FROM realms WHERE name = ''<realm>'');';
  END IF;
END
$$;
--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_redirect_uris_is_array" CHECK (jsonb_typeof("oauth_clients"."redirect_uris") = 'array');--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_scopes_is_array" CHECK (jsonb_typeof("oauth_clients"."scopes") = 'array');--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_grant_types_is_array" CHECK (jsonb_typeof("oauth_clients"."grant_types") = 'array');--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_response_types_is_array" CHECK (jsonb_typeof("oauth_clients"."response_types") = 'array');
