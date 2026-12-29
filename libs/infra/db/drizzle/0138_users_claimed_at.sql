-- users gains `claimed_at`: when an admin changed the sign-in address of an
-- account whose old address was proved (ADR-017 Decision 8). The new address
-- is unproved, and the account stays claimed: no proof of its mailbox ends it.
--
-- users_change_password_identifier (migration 0100) writes it when the address
-- it replaces was proved, and locks the account before the credential.
-- users_lock_unclaimed (migration 0104), which users_end_unclaimed reads its
-- conditions through, locks no account that has it. Both are otherwise as they
-- were, and keep their grants.
--
-- The UPDATE marks the accounts whose address an admin changed before this
-- migration and that nobody proved since, as far as the event log goes back.
-- It cannot tell whether the old address was proved, so it marks each.
--
-- Nullable and without a default, so no table is rewritten, and the previous
-- release keeps running on the new schema. Forward-only.
ALTER TABLE "users" ADD COLUMN "claimed_at" bigint;--> statement-breakpoint
UPDATE "users" u
   SET "claimed_at" = e."time"
  FROM (
    SELECT "realm_id", "subject_id", max("time") AS "time"
      FROM "events"
     WHERE "type" = 'urn:qauth:event:user.identifier_changed:v1-rc.0'
     GROUP BY "realm_id", "subject_id"
  ) e
 WHERE e."realm_id" = u."realm_id"
   AND e."subject_id" = u."id"::text
   AND EXISTS (
     SELECT 1 FROM "user_credentials" c
      WHERE c."user_id" = u."id"
        AND c."provider_type" = 'password'
        AND c."is_primary"
        AND c."credential_data" -> 'email_verified' IS DISTINCT FROM 'true'::jsonb
   );--> statement-breakpoint
CREATE OR REPLACE FUNCTION "users_change_password_identifier"(
  p_realm_id uuid,
  p_user_id uuid,
  p_identifier varchar
)
RETURNS TABLE ("credential_id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_credential_id uuid;
  v_proved boolean;
  v_now bigint := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
BEGIN
  IF p_identifier IS NULL
     OR p_identifier <> lower(btrim(p_identifier))
     OR length(p_identifier) = 0
     OR length(p_identifier) > 320 THEN
    RAISE EXCEPTION 'A password address is normalized: lower case, trimmed, 1 to 320 characters'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'users_change_password_identifier';
  END IF;
  -- The account before its credential, as users_lock_unclaimed takes them.
  PERFORM 1 FROM public."users" u
   WHERE u."id" = p_user_id AND u."realm_id" = p_realm_id
     FOR NO KEY UPDATE;
  UPDATE public."user_credentials" c
     SET "external_sub" = p_identifier,
         "credential_data" = jsonb_set(c."credential_data", '{email_verified}', 'false'::jsonb),
         "updated_at" = v_now
   WHERE c."realm_id" = p_realm_id
     AND c."user_id" = p_user_id
     AND c."provider_type" = 'password'
     AND c."external_sub" IS DISTINCT FROM p_identifier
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
  RETURNING WITH (OLD AS before) c."id",
            before."credential_data" -> 'email_verified' IS NOT DISTINCT FROM 'true'::jsonb
       INTO v_credential_id, v_proved;
  IF v_credential_id IS NULL THEN
    RETURN;
  END IF;
  IF v_proved THEN
    UPDATE public."users" u
       SET "claimed_at" = v_now
     WHERE u."id" = p_user_id AND u."realm_id" = p_realm_id AND u."claimed_at" IS NULL;
  END IF;
  INSERT INTO public."user_attributes" ("user_id", "source", "attr_key", "attr_value", "verified", "created_at", "updated_at")
  VALUES (p_user_id, 'self_reported', 'email', p_identifier, false, v_now, v_now)
  ON CONFLICT ("user_id", "source", "attr_key") DO UPDATE
    SET "attr_value" = EXCLUDED."attr_value",
        "verified" = false,
        "updated_at" = EXCLUDED."updated_at";
  DELETE FROM public."email_verification_tokens" t WHERE t."credential_id" = v_credential_id;
  DELETE FROM public."user_invitations" i WHERE i."user_id" = p_user_id;
  RETURN QUERY SELECT v_credential_id;
END;
$$;--> statement-breakpoint
CREATE OR REPLACE FUNCTION "users_lock_unclaimed"(
  p_realm_id uuid,
  p_user_id uuid,
  p_identifier varchar
)
RETURNS TABLE ("id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT u."id"
    FROM public."users" u
    JOIN public."user_credentials" c ON c."user_id" = u."id"
   WHERE u."realm_id" = p_realm_id
     AND u."id" = p_user_id
     AND u."enabled"
     AND u."operator_verified_at" IS NULL
     AND u."claimed_at" IS NULL
     AND NOT u."is_service_account"
     AND c."realm_id" = p_realm_id
     AND c."provider_type" = 'password'
     AND c."external_sub" = p_identifier
     AND c."is_primary"
     AND c."credential_data" -> 'email_verified' IS DISTINCT FROM 'true'::jsonb
     AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
     AND NOT EXISTS (
       SELECT 1 FROM public."admin_grants" g
        WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
     )
     AND NOT EXISTS (
       SELECT 1 FROM public."oauth_clients" o
        JOIN public."service_accounts" s ON s."client_id" = o."id"
        WHERE o."developer_id" = u."id"
     )
     FOR UPDATE OF u, c
$$;
