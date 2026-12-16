-- #432: an operator links an enterprise ID-JAG subject to an account (ADR-011
-- gate 14, ADR-019 Decision 7). The jwt-bearer grant turns an assertion's
-- `(iss, sub)` into an account through the `user_credentials` row whose
-- `provider_type` is `oidc_<issuer>` and whose `external_sub` is the `sub`;
-- until now nothing but a hand-written row created it. The admin API's
-- `users.idJagSubjects.create`, `users.idJagSubjects.delete` and the bulk
-- `idJagSubjects.imports.apply` write it, as the admin role's database user,
-- which holds no write on `user_credentials` and reads no `credential_data`
-- (the grants map holds that): the functions below give them that row and no
-- other.
--
-- An enterprise subject's row is told apart by its type alone: `oidc_`
-- followed by the issuer identifier, an `http` or `https` URL. An upstream
-- provider's type is `oidc_` followed by an alias of lower-case letters,
-- digits and underscores (0060's CHECK on `realm_upstream_providers.type`),
-- so no upstream identity, and no wallet binding, can be written or removed
-- here: the admin API links no other account (ADR-019 Decision 7, ADR-020
-- §3). The type holds the issuer as the allowlist canonicalised it; which
-- issuers the deployment trusts (`ID_JAG_TRUSTED_ISSUERS`) is the server's
-- configuration, checked before the call.
--
-- users_link_id_jag_subject: write the row for the realm's account, a
-- person's (not marked or bound as a service account's) that holds no admin
-- grant that is not revoked: an admin's credentials change through
-- `admins.credentials.update`, under the two-admin rule (#521). Its
-- `credential_data` is `{"kind": "id_jag"}`, which no sign-in reads. A pair
-- another row holds already is the unique index's 23505
-- (`idx_user_credentials_realm_provider_sub_unique`): a pair maps to at most
-- one account. A row 0068's trigger would mark as the account's primary
-- identity is refused: an enterprise subject never is one. An account that
-- does not pass the guard writes nothing and answers no row.
--
-- users_unlink_id_jag_subject: remove one such row of the realm's account,
-- under the same guard, whatever its issuer: one the allowlist no longer
-- holds too, and one written by hand before this migration, whose
-- `credential_data` may hold anything. It answers the row's id, type and
-- subject, for the audit row and the event.
--
-- Each is SECURITY DEFINER: it reads and writes the tables as their owner. Its
-- search_path is pinned, every statement names its schema, and EXECUTE is
-- revoked from PUBLIC; the per-role grants give them to the admin role alone.
-- Nothing runs now: the migration only creates them, and a release before
-- this one never names them.
CREATE FUNCTION "users_link_id_jag_subject"(
  p_realm_id uuid,
  p_user_id uuid,
  p_issuer text,
  p_subject text
)
RETURNS TABLE ("id" uuid, "created_at" bigint)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_id uuid;
  v_created_at bigint;
  v_primary boolean;
BEGIN
  IF p_issuer IS NULL
     OR p_issuer !~ '^https?://[^[:space:][:cntrl:]]+$'
     OR length(p_issuer) > 2048
     OR p_subject IS NULL
     OR length(p_subject) = 0
     OR length(p_subject) > 255
     OR p_subject ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'An enterprise subject is a sub of 1 to 255 characters with no control character, of an http or https issuer of at most 2048 characters'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'users_link_id_jag_subject';
  END IF;
  INSERT INTO public."user_credentials" AS c
    ("realm_id", "user_id", "provider_type", "external_sub", "credential_data", "is_primary")
  SELECT p_realm_id, p_user_id, 'oidc_' || p_issuer, p_subject, '{"kind": "id_jag"}'::jsonb, false
   WHERE EXISTS (
     SELECT 1 FROM public."users" u
      WHERE u."id" = p_user_id
        AND u."realm_id" = p_realm_id
        AND NOT u."is_service_account"
        AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
        AND NOT EXISTS (
          SELECT 1 FROM public."admin_grants" g
           WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
        )
   )
  RETURNING c."id", c."created_at", c."is_primary" INTO v_id, v_created_at, v_primary;
  IF v_id IS NULL THEN
    RETURN;
  END IF;
  IF v_primary THEN
    RAISE EXCEPTION 'An enterprise subject is never an account''s primary identity'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'users_link_id_jag_subject_primary';
  END IF;
  RETURN QUERY SELECT v_id, v_created_at;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_link_id_jag_subject"(uuid, uuid, text, text) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_unlink_id_jag_subject"(p_realm_id uuid, p_user_id uuid, p_credential_id uuid)
RETURNS TABLE ("id" uuid, "provider_type" text, "external_sub" text)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  DELETE FROM public."user_credentials" c
   WHERE c."id" = p_credential_id
     AND c."user_id" = p_user_id
     AND c."realm_id" = p_realm_id
     AND c."provider_type" ~ '^oidc_https?://'
     AND EXISTS (
       SELECT 1 FROM public."users" u
        WHERE u."id" = p_user_id
          AND u."realm_id" = p_realm_id
          AND NOT u."is_service_account"
          AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
          AND NOT EXISTS (
            SELECT 1 FROM public."admin_grants" g
             WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
          )
     )
  RETURNING c."id", c."provider_type"::text, c."external_sub"::text
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_unlink_id_jag_subject"(uuid, uuid, uuid) FROM PUBLIC;
