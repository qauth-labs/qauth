-- #690 (ADR-020 §3): a person changes the address their account signs in
-- with, or the contact address of an account without a password, through
-- the account API, after a fresh sign-in and a code mailed to the new
-- address. The account API runs as the api role's database user, which
-- holds no grant on `user_invitations` (the grants map): the functions
-- below give the change what it reads and writes and no more.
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
-- users_own_contact_address: the address an account's notices and an
-- admin's links go to (ADR-020 §3), by the one rule the admin API's
-- `contactAddressOf` keeps as well: its password's address; else the
-- address of its set-up or reset link, which an admin chose; else the
-- self-reported `email` attribute its mailbox proved, which the person's own
-- change below writes. NULL for none.
--
-- users_change_own_contact_address: replace the contact address `p_from` of
-- an account without a password by `p_to`, which its mailbox just proved:
-- the self-reported `email` attribute holds it, verified, and the account's
-- set-up or reset link, which went to the address it moves away from, stops,
-- so the address no longer reached is shadowed by no link. Nothing changes
-- when the contact address is no longer `p_from` (an admin changed it since
-- the person started), when the account holds a password, whose address is
-- its contact address, or when the addresses are one. The account's row is
-- locked first, so an admin's change waits or is waited for. It keeps the
-- same accounts as the function above. It answers whether it changed.
--
-- SECURITY DEFINER: they read and write the tables as their owner. Their
-- search_path is pinned, every statement names its schema, and EXECUTE is
-- revoked from PUBLIC; the per-role grants give them to the api role alone.
-- New functions only: a release before this one never names them, so they
-- are safe during a rolling upgrade. Forward-only.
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
REVOKE ALL ON FUNCTION "users_change_own_password_identifier"(uuid, uuid, varchar, varchar) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_own_contact_address"(
  p_realm_id uuid,
  p_user_id uuid
)
RETURNS varchar
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT COALESCE(
    (SELECT c."external_sub"
       FROM public."user_credentials" c
      WHERE c."realm_id" = p_realm_id
        AND c."user_id" = p_user_id
        AND c."provider_type" = 'password'
      LIMIT 1),
    (SELECT i."address"
       FROM public."user_invitations" i
      WHERE i."realm_id" = p_realm_id
        AND i."user_id" = p_user_id),
    (SELECT a."attr_value"
       FROM public."user_attributes" a
       JOIN public."users" u ON u."id" = a."user_id"
      WHERE a."user_id" = p_user_id
        AND u."realm_id" = p_realm_id
        AND a."source" = 'self_reported'
        AND a."attr_key" = 'email'
        AND a."verified"
        AND (a."expires_at" IS NULL
             OR a."expires_at" > (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint))
  )::varchar;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_own_contact_address"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_change_own_contact_address"(
  p_realm_id uuid,
  p_user_id uuid,
  p_from varchar,
  p_to varchar
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_now bigint := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
BEGIN
  IF p_to IS NULL
     OR p_to <> lower(btrim(p_to))
     OR length(p_to) = 0
     OR length(p_to) > 320 THEN
    RAISE EXCEPTION 'A contact address is normalized: lower case, trimmed, 1 to 320 characters'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'users_change_own_contact_address';
  END IF;
  IF p_from IS NOT DISTINCT FROM p_to THEN
    RETURN false;
  END IF;
  PERFORM 1
     FROM public."users" u
    WHERE u."id" = p_user_id
      AND u."realm_id" = p_realm_id
      AND u."enabled"
      AND NOT u."is_service_account"
      AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
      AND NOT EXISTS (
        SELECT 1 FROM public."user_credentials" c
         WHERE c."user_id" = u."id"
           AND c."provider_type" = 'password'
      )
      FOR UPDATE OF u;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  -- Asked again in a statement of its own: the lock above read the
  -- credentials as they stood before it waited, and an account set-up that
  -- committed a password meanwhile held the row's key lock until then. Once
  -- the lock is held, no password can be added before this commits.
  IF EXISTS (
    SELECT 1 FROM public."user_credentials" c
     WHERE c."user_id" = p_user_id
       AND c."provider_type" = 'password'
  ) THEN
    RETURN false;
  END IF;
  IF public."users_own_contact_address"(p_realm_id, p_user_id) IS DISTINCT FROM p_from THEN
    RETURN false;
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
  DELETE FROM public."user_invitations" i WHERE i."user_id" = p_user_id;
  RETURN true;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_change_own_contact_address"(uuid, uuid, varchar, varchar) FROM PUBLIC;
