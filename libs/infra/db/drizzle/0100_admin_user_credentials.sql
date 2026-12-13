-- #1323: the admin API changes how an account signs in or recovers it
-- (ADR-019 Decision 7, ADR-020 §3): it sends or copies a one-time set-up or
-- reset link, changes the account's address, and removes a passkey, the
-- authenticator app, the recovery codes or a linked upstream or wallet
-- account. It runs as the admin role's database user, which holds no write
-- on `user_credentials`, `user_recovery_codes` or `user_invitations` and
-- reads no `credential_data` (the grants map holds that): the functions below
-- give each operation what it reads and writes and no more. Each keeps a call
-- to an account of the realm it names that is a person's (not marked or bound
-- as a service account's) and holds no admin grant that is not revoked: an
-- admin's credentials change through `admins.credentials.update` (#1320,
-- migration 0096), under the two-admin rule (#521).
--
-- user_invitations becomes the account's one live set-up or reset link: an
-- invitation's (#1322), or one an admin sent or copied since. `address` is
-- the contact address of an account that holds no password, and NULL for an
-- account that holds one (its contact address is its password's) or has
-- none; `delivery` says whether the live token was mailed or copied. Existing
-- rows are invitations, mailed: the column's default. A NULL address passes
-- the normalization CHECK, as a CHECK passes NULL. The trigger
-- `user_invitations_use_once` is replaced to keep `delivery` as it keeps the
-- rest of the row: a redemption changes `used_at` alone.
--
-- users_issue_setup_link: replace the account's link with a new one, of
-- which the caller passes only the token's SHA-256 hash: the account is
-- enabled, the token expires after it is made and, mailed, within 7 days,
-- copied, within a day. The row keeps the contact address the old one held
-- unless the caller passes a new one (an address change), and a mailed link
-- needs an address to go to: that one, or the account's password's. Which
-- address the mail goes to is the caller's (the account's contact address,
-- never one a request names).
--
-- user_credentials_for_removal: an account's credentials as a removal reads
-- them, nothing secret: each one's type, its failure-ladder mark, until when
-- it is new (#1064), whether it is an upstream identity, and of a passkey the
-- transports and backup flag its event names the authenticator from.
--
-- users_remove_credential: remove one passkey, authenticator app, upstream
-- identity or wallet binding of the account; never a password, which holds
-- the account's address.
--
-- users_delete_recovery_codes: delete the account's recovery codes, and
-- answer how many it deleted.
--
-- users_change_password_identifier: change the address the account's
-- password signs in with. The new address is unconfirmed until its mailbox
-- proves it: the password's `email_verified` and the self-reported `email`
-- attribute, which the email claim resolves from (#229), both turn false,
-- the attribute holding the new address. The old address's verification
-- tokens stop, and the account's link goes: it went to the old address, or
-- to an admin before the change. A clash with another account's password
-- address is the unique index's 23505.
--
-- Each is SECURITY DEFINER: it reads and writes the tables as their owner. Its
-- search_path is pinned, every statement names its schema, and EXECUTE is
-- revoked from PUBLIC; the per-role grants give them to the admin role alone.
-- Nothing runs now: the migration only creates them, so it rewrites no row
-- but the new column's default, and a release before this one never names
-- them.
ALTER TABLE "user_invitations" ALTER COLUMN "address" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "user_invitations" ADD COLUMN "delivery" varchar(8) DEFAULT 'mail' NOT NULL;--> statement-breakpoint
ALTER TABLE "user_invitations" ADD CONSTRAINT "user_invitations_delivery_known" CHECK ("user_invitations"."delivery" IN ('mail', 'copy'));
--> statement-breakpoint
CREATE OR REPLACE FUNCTION "user_invitations_use_once"() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD."used_at" IS NOT NULL
     OR NEW."used_at" IS NULL
     OR NEW."used_at" >= OLD."expires_at"
     OR (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint >= OLD."expires_at"
     OR NEW."id" IS DISTINCT FROM OLD."id"
     OR NEW."realm_id" IS DISTINCT FROM OLD."realm_id"
     OR NEW."user_id" IS DISTINCT FROM OLD."user_id"
     OR NEW."address" IS DISTINCT FROM OLD."address"
     OR NEW."delivery" IS DISTINCT FROM OLD."delivery"
     OR NEW."token_hash" IS DISTINCT FROM OLD."token_hash"
     OR NEW."created_at" IS DISTINCT FROM OLD."created_at"
     OR NEW."expires_at" IS DISTINCT FROM OLD."expires_at" THEN
    RAISE EXCEPTION 'An invitation only changes when its unused, unexpired token is redeemed, once'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'user_invitations_use_once',
            TABLE = 'user_invitations';
  END IF;
  RETURN NEW;
END;
$$;
--> statement-breakpoint
CREATE FUNCTION "users_issue_setup_link"(
  p_realm_id uuid,
  p_user_id uuid,
  p_address varchar,
  p_delivery varchar,
  p_token_hash bytea,
  p_created_at bigint,
  p_expires_at bigint
)
RETURNS TABLE ("link_id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  -- The database's clock, in epoch ms: the bounds hold whatever the caller
  -- passes, with a minute for the skew of the server's clock.
  v_now bigint := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
  v_max_life bigint := CASE p_delivery WHEN 'copy' THEN 86400000 ELSE 604800000 END;
  v_address varchar := coalesce(
    p_address,
    (SELECT i."address" FROM public."user_invitations" i
      WHERE i."user_id" = p_user_id AND i."realm_id" = p_realm_id)
  );
BEGIN
  IF p_delivery IS NULL
     OR p_delivery NOT IN ('mail', 'copy')
     OR p_token_hash IS NULL
     OR p_created_at IS NULL
     OR p_created_at > v_now + 60000
     OR p_expires_at IS NULL
     OR p_expires_at <= p_created_at
     OR p_expires_at > p_created_at + v_max_life
     OR p_expires_at > v_now + v_max_life + 60000
     OR NOT EXISTS (
       SELECT 1 FROM public."users" u
        WHERE u."id" = p_user_id
          AND u."realm_id" = p_realm_id
          AND NOT u."is_service_account"
          AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
          AND NOT EXISTS (
            SELECT 1 FROM public."admin_grants" g
             WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
          )
          AND u."enabled"
     )
     OR (p_delivery = 'mail'
         AND v_address IS NULL
         AND NOT EXISTS (
           SELECT 1 FROM public."user_credentials" c
            WHERE c."user_id" = p_user_id
              AND c."realm_id" = p_realm_id
              AND c."provider_type" = 'password'
         )) THEN
    RAISE EXCEPTION 'A link is issued to an enabled person''s account of the realm that holds no admin grant, expiring within 7 days when mailed, to an address the account has, and a day when copied'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'users_issue_setup_link';
  END IF;
  -- A link mailed to the address the account already has (the send, which
  -- names none) reaches only whom a self-service reset reaches: a password's
  -- address a mailbox proved, or the invitation's address of an account that
  -- holds no credential yet, where it repeats the invitation.
  IF p_delivery = 'mail'
     AND p_address IS NULL
     AND NOT EXISTS (
       SELECT 1 FROM public."user_credentials" c
        WHERE c."user_id" = p_user_id
          AND c."realm_id" = p_realm_id
          AND c."provider_type" = 'password'
          AND (c."credential_data" ->> 'email_verified') = 'true'
     )
     AND NOT (
       v_address IS NOT NULL
       AND NOT EXISTS (
         SELECT 1 FROM public."user_credentials" c
          WHERE c."user_id" = p_user_id AND c."realm_id" = p_realm_id
       )
     ) THEN
    RAISE EXCEPTION 'A link is mailed to the account''s own address only when a mailbox proved it, or as the invitation of an account that holds no credential'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'users_issue_setup_link_address';
  END IF;
  DELETE FROM public."user_invitations" i WHERE i."user_id" = p_user_id;
  RETURN QUERY
    INSERT INTO public."user_invitations" ("realm_id", "user_id", "address", "delivery", "token_hash", "created_at", "expires_at")
    VALUES (p_realm_id, p_user_id, v_address, p_delivery, p_token_hash, p_created_at, p_expires_at)
    RETURNING public."user_invitations"."id";
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_issue_setup_link"(uuid, uuid, varchar, varchar, bytea, bigint, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "user_credentials_for_removal"(p_realm_id uuid, p_user_id uuid)
RETURNS TABLE (
  "id" uuid,
  "provider_type" text,
  "disabled_at" bigint,
  "new_until" bigint,
  "upstream" boolean,
  "passkey" jsonb
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT c."id",
         c."provider_type"::text,
         c."disabled_at",
         c."new_until",
         coalesce(c."credential_data" ->> 'kind' = 'upstream', false),
         CASE WHEN c."provider_type" = 'webauthn' THEN jsonb_build_object(
           'transports', c."credential_data" -> 'transports',
           'backup_eligible', c."credential_data" -> 'backup_eligible'
         ) END
    FROM public."user_credentials" c
   WHERE c."realm_id" = p_realm_id
     AND c."user_id" = p_user_id
   ORDER BY c."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "user_credentials_for_removal"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_remove_credential"(p_realm_id uuid, p_user_id uuid, p_credential_id uuid)
RETURNS TABLE ("id" uuid, "provider_type" text)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  DELETE FROM public."user_credentials" c
   WHERE c."id" = p_credential_id
     AND c."user_id" = p_user_id
     AND c."realm_id" = p_realm_id
     AND (c."provider_type" IN ('webauthn', 'totp', 'wallet')
          OR (c."provider_type" <> 'password' AND c."credential_data" ->> 'kind' = 'upstream'))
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
  RETURNING c."id", c."provider_type"::text
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_remove_credential"(uuid, uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_delete_recovery_codes"(p_realm_id uuid, p_user_id uuid)
RETURNS integer
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  WITH deleted AS (
    DELETE FROM public."user_recovery_codes" r
     WHERE r."realm_id" = p_realm_id
       AND r."user_id" = p_user_id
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
    RETURNING 1
  )
  SELECT count(*)::integer FROM deleted
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_delete_recovery_codes"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_change_password_identifier"(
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
  RETURNING c."id" INTO v_credential_id;
  IF v_credential_id IS NULL THEN
    RETURN;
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
REVOKE ALL ON FUNCTION "users_change_password_identifier"(uuid, uuid, varchar) FROM PUBLIC;
