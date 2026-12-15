-- #641: the first mailbox proof ends an unclaimed account (ADR-017 Decision 8,
-- PRO-17). An account is unclaimed while it holds a password credential and is
-- not verified: the password credential that created it (`is_primary`) names
-- the address, and nobody has proved that address (`email_verified` is not
-- true) or verified the account as an operator (`operator_verified_at`). An
-- account a wallet presentation, a passkey or an upstream sign-in created has
-- no password primary, so it is never unclaimed; neither is an account an
-- admin made, whose password is never its primary credential. When the
-- address's owner proves the mailbox in a registration or a reset on the
-- hosted pages, which the web role serves, that account is ended in one
-- transaction and the owner gets a new one.
--
-- users_lock_unclaimed: lock the account `p_user_id` of the realm and its
-- password credential for `p_identifier` `FOR UPDATE`, while the account is
-- unclaimed and may be ended: enabled, no service account's, holding no admin
-- grant not revoked, and owning no client a service account is bound to. It
-- answers the account's id, or no row. From here to the commit nothing adds a
-- row that refers to the account (a session, a token, a credential, a grant:
-- their foreign keys wait for the lock), nothing verifies its address (that
-- updates the locked credential) and no operator verifies it (that updates
-- the locked account), so the sessions the caller ends next are every session
-- the deletion removes.
--
-- users_end_unclaimed: the same conditions read again, then delete the API
-- keys and the clients the account owns as a developer in the realm (their
-- `developer_id` would only be set null), and the account, whose cascades
-- remove its credentials of every type, recovery codes, consents, attributes,
-- upstream identities, sessions, refresh tokens, codes, required actions and
-- session epoch. It answers the account's id and `successor`, a new
-- `uuidv7()` the address's new account takes, as every account's id is
-- allotted by the database; or no row when it deleted nothing.
--
-- Both are SECURITY DEFINER: the web role holds no DELETE on `users`,
-- `oauth_clients` or `api_keys`, and no UPDATE a locking clause on
-- `user_credentials` needs beyond its own. Each has its search_path pinned,
-- names the schema of every table, and EXECUTE is revoked from PUBLIC; the
-- per-role grants give them to the web role alone. They end nothing but an
-- account no one has claimed, which anyone who proves its address may end.
--
-- `audit_logs.user_id` stops being a foreign key: the key set it null when a
-- user was deleted, so the read-only legacy audit rows (#458) of an ended
-- account would lose who it was. It keeps the id as `events.subject_id` does.
ALTER TABLE "audit_logs" DROP CONSTRAINT "audit_logs_user_id_users_id_fk";--> statement-breakpoint
CREATE FUNCTION "users_lock_unclaimed"(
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
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_lock_unclaimed"(uuid, uuid, varchar) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_end_unclaimed"(
  p_realm_id uuid,
  p_user_id uuid,
  p_identifier varchar
)
RETURNS TABLE ("id" uuid, "successor" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_ended uuid;
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM public."users" u
      JOIN public."user_credentials" c ON c."user_id" = u."id"
     WHERE u."realm_id" = p_realm_id
       AND u."id" = p_user_id
       AND u."enabled"
       AND u."operator_verified_at" IS NULL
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
  ) THEN
    RETURN;
  END IF;
  DELETE FROM public."api_keys" k
   WHERE k."realm_id" = p_realm_id AND k."developer_id" = p_user_id;
  DELETE FROM public."oauth_clients" o
   WHERE o."realm_id" = p_realm_id AND o."developer_id" = p_user_id;
  DELETE FROM public."users" u
   WHERE u."realm_id" = p_realm_id AND u."id" = p_user_id
  RETURNING u."id" INTO v_ended;
  IF v_ended IS NULL THEN
    RETURN;
  END IF;
  "id" := v_ended;
  "successor" := uuidv7();
  RETURN NEXT;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_end_unclaimed"(uuid, uuid, varchar) FROM PUBLIC;
