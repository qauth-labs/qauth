-- #1388: the hosted step a set-up link opens (ADR-019 Decision 7, ADR-020
-- §3). An admin's invitation (#1322) or a link an admin sent or copied since
-- (#1323) lets the person choose how an account with no password signs in:
-- the web role, which serves `/auth/pass` and the Interaction API, reads
-- whether a token may still be redeemed when the link is opened, and redeems
-- it, once, in the transaction that stores the credential. No role holds a
-- grant on `user_invitations` but the admin role's SELECT: the functions
-- below give the web role what it reads and writes and no more.
--
-- user_invitations_find_redeemable: the link a token's SHA-256 names in the
-- realm while it may be redeemed at `p_now`: unused, made at or before it,
-- expiring after it, of a person's enabled account that holds no admin grant
-- not revoked (the account conditions of the redemption, so a link the
-- redemption would refuse opens nothing). Never the hash. It changes
-- nothing: opening a link spends nothing, so a mail scanner that opens it
-- first leaves it working.
--
-- user_invitations_redeem: mark the link `p_link_id` of `p_user_id` used at
-- `p_now`, once, when it may still be redeemed and the account may still be
-- set up through it: a person's enabled account of the realm that holds no
-- admin grant not revoked, and no password; a mailed link also only while
-- the account holds no credential at all, since a link a mailbox opens does
-- no more than a self-service reset could (ADR-019 Decision 7, ADR-017
-- Decision 8). `p_new_credential_id` is the credential the caller stored in
-- the same transaction, which the check leaves out. It answers the link's
-- address and delivery, which decide whether the address is proved, or no
-- row. Two redemptions of one link wait on its row: the second finds it used.
-- The trigger `user_invitations_use_once` refuses a redemption the
-- database's own clock finds expired.
--
-- user_invitations_redeem_reset: mark the link `p_link_id` of `p_user_id`
-- used at `p_now`, once, in the transaction that replaces the account's
-- password through it (a reset link: the account holds a password). It
-- redeems it when it may still be redeemed, the account is a person's enabled
-- account of the realm that holds no admin grant not revoked, and
-- `p_password_credential_id` is the account's password, the one the caller
-- replaced in the same transaction. Whether a mailed link may reset an
-- account that holds a factor beyond its password is the caller's to read,
-- as the sign-in engine's reset reads it (ADR-017 Decision 8). It answers the
-- link's delivery, which decides whether the address is proved, or no row.
-- The same row lock and trigger hold as for a set-up.
--
-- Each is SECURITY DEFINER: it reads and writes the tables as their owner.
-- Its search_path is pinned, every statement names its schema, and EXECUTE
-- is revoked from PUBLIC; the per-role grants give them to the web role
-- alone. Nothing runs now: the migration only creates them.
CREATE FUNCTION "user_invitations_find_redeemable"(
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
          AND NOT u."is_service_account"
          AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
          AND NOT EXISTS (
            SELECT 1 FROM public."admin_grants" g
             WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
          )
     )
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "user_invitations_find_redeemable"(uuid, bytea, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "user_invitations_redeem"(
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
REVOKE ALL ON FUNCTION "user_invitations_redeem"(uuid, uuid, uuid, bigint, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "user_invitations_redeem_reset"(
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
REVOKE ALL ON FUNCTION "user_invitations_redeem_reset"(uuid, uuid, uuid, bigint, uuid) FROM PUBLIC;
