-- What ends an account's set-up or reset link (#1388), beside its use, its
-- expiry, a newer link and a change of the account's address.
--
-- user_invitations_end: delete the unused link of an account that holds a
-- password, in the transaction that replaces that password: the person's own
-- change through the account API (the api role) or a reset (the web role, and
-- the api role at the authorization challenge endpoint). An account with no
-- password keeps its link, which holds its contact address. Neither role
-- holds a grant on `user_invitations`.
--
-- user_invitations_find_redeemable, user_invitations_redeem and
-- user_invitations_redeem_reset (migration 0101) are replaced to refuse, as
-- they refuse a used link, one made no later than the account's
-- `not_valid_before`, which a disablement moves (migration 0044). The row
-- stays, for the contact address it holds.
--
-- The three keep their signatures, owners and grants, so a release before
-- this one calls them unchanged during a rolling upgrade; it never names the
-- new one. SECURITY DEFINER with a pinned search_path, every name with its
-- schema, EXECUTE revoked from PUBLIC. Forward-only.
CREATE OR REPLACE FUNCTION "user_invitations_find_redeemable"(
  p_realm_id uuid,
  p_token_hash bytea,
  p_now bigint
)
RETURNS TABLE (
  "link_id" uuid,
  "user_id" uuid,
  "address" varchar,
  "delivery" varchar,
  "created_at" bigint,
  "expires_at" bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT i."id", i."user_id", i."address", i."delivery", i."created_at", i."expires_at"
    FROM public."user_invitations" i
   WHERE i."token_hash" = p_token_hash
     AND i."realm_id" = p_realm_id
     AND i."used_at" IS NULL
     AND i."created_at" <= p_now
     AND i."expires_at" > p_now
     AND EXISTS (
       SELECT 1 FROM public."users" u
        WHERE u."id" = i."user_id"
          AND u."realm_id" = i."realm_id"
          AND u."enabled"
          AND (u."not_valid_before" IS NULL OR i."created_at" > u."not_valid_before")
          AND NOT u."is_service_account"
          AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
          AND NOT EXISTS (
            SELECT 1 FROM public."admin_grants" g
             WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
          )
     )
$$;--> statement-breakpoint
CREATE OR REPLACE FUNCTION "user_invitations_redeem"(
  p_realm_id uuid,
  p_link_id uuid,
  p_user_id uuid,
  p_now bigint,
  p_new_credential_id uuid
)
RETURNS TABLE ("link_id" uuid, "address" varchar, "delivery" varchar)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  UPDATE public."user_invitations" i
     SET "used_at" = p_now
   WHERE i."id" = p_link_id
     AND i."realm_id" = p_realm_id
     AND i."user_id" = p_user_id
     AND i."used_at" IS NULL
     AND i."created_at" <= p_now
     AND i."expires_at" > p_now
     AND EXISTS (
       SELECT 1 FROM public."users" u
        WHERE u."id" = i."user_id"
          AND u."realm_id" = i."realm_id"
          AND u."enabled"
          AND (u."not_valid_before" IS NULL OR i."created_at" > u."not_valid_before")
          AND NOT u."is_service_account"
          AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
          AND NOT EXISTS (
            SELECT 1 FROM public."admin_grants" g
             WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
          )
     )
     AND NOT EXISTS (
       SELECT 1 FROM public."user_credentials" c
        WHERE c."user_id" = i."user_id"
          AND c."realm_id" = i."realm_id"
          AND c."id" IS DISTINCT FROM p_new_credential_id
          AND (c."provider_type" = 'password' OR i."delivery" = 'mail')
     )
  RETURNING i."id", i."address", i."delivery"
$$;--> statement-breakpoint
CREATE OR REPLACE FUNCTION "user_invitations_redeem_reset"(
  p_realm_id uuid,
  p_link_id uuid,
  p_user_id uuid,
  p_now bigint,
  p_password_credential_id uuid
)
RETURNS TABLE ("link_id" uuid, "delivery" varchar)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  UPDATE public."user_invitations" i
     SET "used_at" = p_now
   WHERE i."id" = p_link_id
     AND i."realm_id" = p_realm_id
     AND i."user_id" = p_user_id
     AND i."used_at" IS NULL
     AND i."created_at" <= p_now
     AND i."expires_at" > p_now
     AND EXISTS (
       SELECT 1 FROM public."users" u
        WHERE u."id" = i."user_id"
          AND u."realm_id" = i."realm_id"
          AND u."enabled"
          AND (u."not_valid_before" IS NULL OR i."created_at" > u."not_valid_before")
          AND NOT u."is_service_account"
          AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
          AND NOT EXISTS (
            SELECT 1 FROM public."admin_grants" g
             WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
          )
     )
     AND EXISTS (
       SELECT 1 FROM public."user_credentials" c
        WHERE c."id" = p_password_credential_id
          AND c."user_id" = i."user_id"
          AND c."realm_id" = i."realm_id"
          AND c."provider_type" = 'password'
     )
  RETURNING i."id", i."delivery"
$$;--> statement-breakpoint
CREATE FUNCTION "user_invitations_end"(
  p_realm_id uuid,
  p_user_id uuid
)
RETURNS void
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  DELETE FROM public."user_invitations" i
   WHERE i."realm_id" = p_realm_id
     AND i."user_id" = p_user_id
     AND i."used_at" IS NULL
     AND EXISTS (
       SELECT 1 FROM public."user_credentials" c
        WHERE c."user_id" = i."user_id"
          AND c."realm_id" = i."realm_id"
          AND c."provider_type" = 'password'
     )
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "user_invitations_end"(uuid, uuid) FROM PUBLIC;
