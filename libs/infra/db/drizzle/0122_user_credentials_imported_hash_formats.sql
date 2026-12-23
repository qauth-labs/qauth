-- #1342 (ADR-017 F1d, question 5): an import takes over PBKDF2 password
-- hashes, and an account's first sign-in replaces its own with Argon2id. The
-- admin API's user list and read say which accounts still hold an imported
-- one, so an operator knows who has not signed in since the import before the
-- rest are retired. The admin API runs as the admin role's database user,
-- which reads no `credential_data` (the grants map).
--
-- user_credentials_imported_hash_formats: the password credentials of the
-- realm's accounts `p_user_ids` whose hash is a PBKDF2 one, each with the
-- name of its format: `pbkdf2-sha1`, `pbkdf2-sha256` or `pbkdf2-sha512`, read
-- by a pattern that matches those names alone. It returns nothing else of the
-- hash: no salt, no cost, no digest. A credential with any other hash is no
-- row. STABLE.
--
-- It is SECURITY DEFINER: it reads the table as its owner. Its search_path is
-- pinned, it names the table with its schema, and EXECUTE is revoked from
-- PUBLIC; the per-role grants give it to the admin role alone. A new function
-- only: a release before this one never names it, so it is safe during a
-- rolling upgrade. Forward-only.
CREATE FUNCTION "user_credentials_imported_hash_formats"(p_realm_id uuid, p_user_ids uuid[])
RETURNS TABLE ("id" uuid, "format" text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT c."id",
         substring(c."credential_data" ->> 'password_hash' FROM '^\$(pbkdf2-sha(?:1|256|512))\$')
    FROM public."user_credentials" c
   WHERE c."realm_id" = p_realm_id
     AND c."user_id" = ANY (p_user_ids)
     AND c."provider_type" = 'password'
     AND (c."credential_data" ->> 'password_hash') ~ '^\$pbkdf2-sha(?:1|256|512)\$'
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "user_credentials_imported_hash_formats"(uuid, uuid[]) FROM PUBLIC;
