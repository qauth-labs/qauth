-- #1853 (ADR-009 §1): a linked wallet follows its account to a new address.
--
-- Unless an issuer's claim names its holder, a wallet's row keeps in
-- `external_sub` the address the account's password signs in with, and a
-- wallet sign-in finds the account by it. A change of that address left the
-- wallet at the old one, where the next owner of the old address could link
-- no wallet of their own.
--
-- users_change_own_password_identifier (migration 0119), the person's change,
-- and users_change_password_identifier (last replaced by migration 0138), an
-- admin's, now move the account's wallet row at the old address too, in the
-- same transaction. They match the value of `external_sub` alone:
-- - A row whose `external_sub` is the digest of an issuer's claim (`isc1:`)
--   equals no address and stays. `subject_resolution` in `credential_data`
--   does not tell the two apart: with the issuer's claim switched on, a
--   credential without that claim is stored under the address all the same.
-- - Where another wallet row holds the new address, this one stays, and the
--   change of the address goes through. The other row may be the only way in
--   of an account without a password, so it is not taken away.
-- An account without a password changes only its contact address, which is no
-- identifier (users_change_own_contact_address): its wallet row stays.
--
-- Both functions are otherwise as they were. They keep their signatures,
-- owner and grants, so a release before this one calls them unchanged during a
-- rolling upgrade. SECURITY DEFINER with a pinned search_path, every name with
-- its schema. Forward-only.
CREATE OR REPLACE FUNCTION "users_change_own_password_identifier"(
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
  BEGIN
    UPDATE public."user_credentials" c
       SET "external_sub" = p_to,
           "updated_at" = v_now
     WHERE c."realm_id" = p_realm_id
       AND c."user_id" = p_user_id
       AND c."provider_type" = 'wallet'
       AND c."external_sub" = p_from;
  EXCEPTION WHEN unique_violation THEN
    NULL; -- Another wallet row holds the new address: this one stays.
  END;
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
  v_from text;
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
  -- The old address is that of the row the update locked.
  RETURNING WITH (OLD AS before) c."id",
            before."external_sub",
            before."credential_data" -> 'email_verified' IS NOT DISTINCT FROM 'true'::jsonb
       INTO v_credential_id, v_from, v_proved;
  IF v_credential_id IS NULL THEN
    RETURN;
  END IF;
  BEGIN
    UPDATE public."user_credentials" c
       SET "external_sub" = p_identifier,
           "updated_at" = v_now
     WHERE c."realm_id" = p_realm_id
       AND c."user_id" = p_user_id
       AND c."provider_type" = 'wallet'
       AND c."external_sub" = v_from;
  EXCEPTION WHEN unique_violation THEN
    NULL; -- Another wallet row holds the new address: this one stays.
  END;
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
-- The rows that earlier changes left behind: a wallet row that holds an
-- address, of an account whose password signs in with another one. Each moves
-- to that address, unless a wallet row that stays holds it. Of several such
-- rows of one account the one linked last moves, and none does where the
-- account has linked a wallet at its address since: an address has one wallet
-- row in a realm.
--
-- The lock lets sign-ins read the table. What writes a credential (a link, a
-- change of an address, a new password, a passkey's use) waits until the
-- migration run commits, so no row takes an address between the two updates,
-- or between a look at the table and the write.
LOCK TABLE "user_credentials" IN SHARE ROW EXCLUSIVE MODE;--> statement-breakpoint
-- An address may be free only once another row has left it, or two accounts
-- may have swapped theirs, and the unique index is checked row by row. So the
-- rows leave their old addresses first, to the new one after a space, which
-- no address begins with.
WITH RECURSIVE "left_behind" AS (
  SELECT DISTINCT ON (w."user_id")
         w."id", w."realm_id", w."external_sub", p."external_sub" AS "address"
    FROM "user_credentials" w
    JOIN "user_credentials" p
      ON p."user_id" = w."user_id"
     AND p."realm_id" = w."realm_id"
     AND p."provider_type" = 'password'
   WHERE w."provider_type" = 'wallet'
     AND w."external_sub" <> p."external_sub"
     AND w."external_sub" NOT LIKE 'isc1:%'
     AND NOT EXISTS (
       SELECT 1 FROM "user_credentials" own
        WHERE own."user_id" = w."user_id"
          AND own."provider_type" = 'wallet'
          AND own."external_sub" = p."external_sub"
     )
   ORDER BY w."user_id", w."updated_at" DESC, w."id" DESC
), "stays" AS (
  SELECT l."id", l."realm_id", l."external_sub"
    FROM "left_behind" l
    JOIN "user_credentials" h
      ON h."realm_id" = l."realm_id"
     AND h."provider_type" = 'wallet'
     AND h."external_sub" = l."address"
   WHERE NOT EXISTS (SELECT 1 FROM "left_behind" m WHERE m."id" = h."id")
  UNION
  SELECT l."id", l."realm_id", l."external_sub"
    FROM "left_behind" l
    JOIN "stays" s
      ON s."realm_id" = l."realm_id"
     AND s."external_sub" = l."address"
)
UPDATE "user_credentials" c
   SET "external_sub" = ' ' || l."address"
  FROM "left_behind" l
 WHERE c."id" = l."id"
   AND NOT EXISTS (SELECT 1 FROM "stays" s WHERE s."id" = l."id");--> statement-breakpoint
UPDATE "user_credentials"
   SET "external_sub" = substr("external_sub", 2)
 WHERE "provider_type" = 'wallet'
   AND "external_sub" LIKE ' %';
