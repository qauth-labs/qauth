-- #690 (ADR-020 §3): a person changes the address their account signs in
-- with through the account API, after a fresh sign-in and a code mailed to
-- the new address. The account API runs as the api role's database user,
-- which holds no grant on `user_invitations` (the grants map): the function
-- below gives the change what it writes and no more.
--
-- users_change_own_password_identifier: replace the address `p_from` that
-- the account's password signs in with by `p_to`, which its mailbox just
-- proved: the password's `email_verified` and the self-reported `email`
-- attribute, which the email claim resolves from (#229), both turn true,
-- the attribute holding the new address. Nothing changes when the password
-- no longer signs in with `p_from`, a change that moved since the person
-- started this one, or when the addresses are one. The old address's
-- verification tokens stop, and so does the account's set-up or reset link,
-- which went to the old address: its holder must not reset the password of
-- an account that moved away from it. A clash with another account's
-- password address is the unique index's 23505. It keeps a call to an
-- enabled person's account of the realm, never a service account's (marked
-- or bound). Unlike `users_change_password_identifier` (migration 0100),
-- the admin's change, it takes an account that holds an admin grant: an
-- admin's own change through the account API takes one admin, who then
-- approves nothing for 7 days (ADR-020 §4, through the event it records).
-- It answers the password credential's id, or no row when nothing changed.
--
-- SECURITY DEFINER: it writes the tables as their owner. Its search_path is
-- pinned, every statement names its schema, and EXECUTE is revoked from
-- PUBLIC; the per-role grants give it to the api role alone. A new function
-- only: a release before this one never names it, so it is safe during a
-- rolling upgrade. Forward-only.
CREATE FUNCTION "users_change_own_password_identifier"(
  p_realm_id uuid,
  p_user_id uuid,
  p_from varchar,
  p_to varchar
)
RETURNS TABLE ("credential_id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_credential_id uuid;
  v_now bigint := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
BEGIN
  IF p_to IS NULL
     OR p_to <> lower(btrim(p_to))
     OR length(p_to) = 0
     OR length(p_to) > 320 THEN
    RAISE EXCEPTION 'A password address is normalized: lower case, trimmed, 1 to 320 characters'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'users_change_own_password_identifier';
  END IF;
  UPDATE public."user_credentials" c
     SET "external_sub" = p_to,
         "credential_data" = jsonb_set(c."credential_data", '{email_verified}', 'true'::jsonb),
         "updated_at" = v_now
   WHERE c."realm_id" = p_realm_id
     AND c."user_id" = p_user_id
     AND c."provider_type" = 'password'
     AND c."external_sub" = p_from
     AND p_from IS DISTINCT FROM p_to
     AND EXISTS (
       SELECT 1 FROM public."users" u
        WHERE u."id" = p_user_id
          AND u."realm_id" = p_realm_id
          AND u."enabled"
          AND NOT u."is_service_account"
          AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
     )
  RETURNING c."id" INTO v_credential_id;
  IF v_credential_id IS NULL THEN
    RETURN;
  END IF;
  INSERT INTO public."user_attributes" AS a
    ("user_id", "source", "attr_key", "attr_value", "verified", "expires_at", "provenance", "created_at", "updated_at")
  VALUES (p_user_id, 'self_reported', 'email', p_to, true, NULL, NULL, v_now, v_now)
  ON CONFLICT ("user_id", "source", "attr_key") DO UPDATE
     SET "attr_value" = EXCLUDED."attr_value",
         "verified" = true,
         "expires_at" = NULL,
         "provenance" = NULL,
         "updated_at" = EXCLUDED."updated_at";
  DELETE FROM public."email_verification_tokens" t WHERE t."credential_id" = v_credential_id;
  DELETE FROM public."user_invitations" i WHERE i."user_id" = p_user_id;
  RETURN QUERY SELECT v_credential_id;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_change_own_password_identifier"(uuid, uuid, varchar, varchar) FROM PUBLIC;
