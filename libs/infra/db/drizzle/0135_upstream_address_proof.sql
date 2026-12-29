-- What an address an upstream provider gave rests on (#639, #714).
--
-- A verified address of a provider counts while the provider's verified
-- switch is on. Two cases need more than the switch.
--
-- An address the person proved by a code QAuth sent there rests on that code.
-- From this release on its row says so: `provenance` holds
-- `{"addressProved": true}`. The UPDATE marks the rows proved before. They are
-- told apart by their times: a sign-in writes an account's address once, with
-- `created_at` and `updated_at` equal, and only an answered code changes a
-- verified one after that. `updated_at` stays, as the value does.
--
-- upstream_provider_end_links (migration 0124) is replaced: when the
-- provider's verified switch is off, the addresses of the realm's accounts
-- that rest on the provider alone also lose their verified mark, in the same
-- statement. The provider's row, and its switch with it, is about to go or to
-- name another issuer, and what the operator distrusted must not count again
-- then. With the switch on nothing changes: such an address outlives its
-- provider.
--
-- The function keeps its signature, owner and grants, so a release before this
-- one calls it unchanged during a rolling upgrade. SECURITY DEFINER with a
-- pinned search_path, every name with its schema. Forward-only.
UPDATE "user_attributes"
   SET "provenance" = coalesce("provenance", '{}'::jsonb) || '{"addressProved": true}'::jsonb
 WHERE "attr_key" = 'email'
   AND "verified"
   AND "updated_at" > "created_at"
   AND "source" NOT IN ('self_reported', 'admin_reported', 'imported', 'wallet');--> statement-breakpoint
CREATE OR REPLACE FUNCTION "upstream_provider_end_links"(p_realm_id uuid, p_provider_type text)
RETURNS TABLE ("credential_id" uuid, "user_id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  WITH distrusted AS (
    UPDATE public."user_attributes" a
       SET "verified" = false,
           "updated_at" = (EXTRACT(EPOCH FROM now())::bigint * 1000)
      FROM public."users" u
     WHERE u."id" = a."user_id"
       AND u."realm_id" = p_realm_id
       AND a."source" = p_provider_type
       AND a."verified"
       AND coalesce(a."provenance" ->> 'addressProved', '') <> 'true'
       AND (
         EXISTS (
           SELECT 1 FROM public."realm_upstream_providers" p
            WHERE p."realm_id" = p_realm_id AND p."type" = p_provider_type AND NOT p."marks_verified"
         )
         OR EXISTS (
           SELECT 1 FROM public."realm_auth_method_plugins" m
            WHERE m."realm_id" = p_realm_id AND m."plugin_type" = p_provider_type AND NOT m."marks_verified"
         )
       )
  )
  DELETE FROM public."user_credentials" c
   WHERE c."realm_id" = p_realm_id
     AND c."provider_type" = p_provider_type
     AND c."credential_data" ->> 'kind' = 'upstream'
     AND c."provider_type" NOT IN ('password', 'webauthn', 'totp', 'wallet')
     AND (
       EXISTS (
         SELECT 1 FROM public."realm_upstream_providers" p
          WHERE p."realm_id" = p_realm_id AND p."type" = p_provider_type
       )
       OR EXISTS (
         SELECT 1 FROM public."realm_auth_method_plugins" m
          WHERE m."realm_id" = p_realm_id AND m."plugin_type" = p_provider_type
       )
     )
  RETURNING c."id", c."user_id"
$$;
