-- #1320: the admin API serves the administration of admins (ADR-019 Decision
-- 7): admin accounts, their grants, custom admin roles and service accounts.
-- It runs as the admin role's database user, which writes no account,
-- enrolment, credential, admin grant, custom admin role or service account
-- through a table grant (the grants map holds that). The functions below give each operation what it
-- writes and no more. Each keeps a call to the realm it names and, where the
-- operation acts on one kind of account, to that kind; the rest of a grant's
-- rules (the realm rule, the times) stay with migration 0043's triggers, and a
-- role's catalog check with the caller. The host's
-- commands (`break-glass enrol-admin`, `service-accounts`), which run as the
-- tables' owner, write through the same functions (the repositories call them), so the two paths write
-- alike. Nothing runs now: the migration only creates them, so it rewrites no
-- row and a release before this one never names them.
--
-- admin_enrolments_issue: create an admin account, with no password and no
-- credential, and its one-time enrolment, of which the caller passes only the
-- token's SHA-256 hash. Its guard: the realm exists, and the enrolment expires
-- after it is made and within a day.
--
-- admin_enrolments_reissue: replace the enrolment of an admin account with a
-- new one, used or not, so the person registers a new passkey. Its guard: the
-- account is the realm's, a person's (not marked or bound as a service
-- account's) and holds an admin grant not revoked, and the enrolment lasts as
-- above.
--
-- admin_grants_insert: write a grant, live, at the database's time, for an
-- account of the realm the call names; for any other account it writes
-- nothing. The triggers of migration 0043 keep the realm rule and the times,
-- as for any insert.
--
-- admin_grants_revoke: revoke a live grant of an account of the realm, at the
-- times a revocation sets (migration 0043's admin_grants_revoke_only); never a
-- grant of another realm's account, the realm it covers included.
--
-- admin_credentials_remove: remove one passkey or authenticator app of an
-- admin account of the realm. Its guard: the account is a person's and holds
-- an admin grant not revoked. A credential of any other account, and any other
-- credential (a password holds the sign-in address), goes through the account
-- API or the hosted pages, never through here. Of a passkey it returns the
-- transports and the backup flag its event names the authenticator from;
-- nothing secret.
--
-- service_accounts_bind: make a client the operator realm's service account:
-- its account (a user with no credential, marked a service account's for good)
-- and the row that binds them. Its guard: the realm is the operator realm, and
-- the client is the realm's, made by the operator, authenticates with
-- private_key_jwt and uses the client_credentials grant alone.
--
-- service_accounts_set_enabled: enable or disable a service account and its
-- account with it (a disabled account's not_valid_before moves, migration
-- 0044).
--
-- service_accounts_delete: delete a service account, its client and its
-- account, with everything that hangs off them through the schema's cascades
-- (its grants among them).
--
-- admin_roles_create, admin_roles_update and admin_roles_delete: write a
-- realm's custom admin roles. The catalog checks of the permission ids and the
-- name are the caller's (the repository's, against the auth server's catalog);
-- the table's own constraints hold the name's grammar and the ids' form. An
-- update locks the role, changes nothing when the role no longer is what the
-- caller read (the permissions and the disabled flag its approval bound), and,
-- when what it gives changes (its permissions, or whether it is disabled),
-- moves last_security_change_at of every live grant
-- that names it to the database's time, never back, so the two-admin rule's
-- 7-day window (#521) moves with it. A deletion removes only a role no grant
-- names, a revoked one included: the two-admin rule reads every grant an
-- account held.
--
-- Each is SECURITY DEFINER: it reads and writes the tables as their owner. Its
-- search_path is pinned, every statement names its schema, and EXECUTE is
-- revoked from PUBLIC; the per-role grants give them to the admin role alone.
CREATE FUNCTION "admin_enrolments_issue"(
  p_realm_id uuid,
  p_account_id uuid,
  p_token_hash bytea,
  p_created_at bigint,
  p_expires_at bigint
)
RETURNS TABLE ("enrolment_id" uuid, "account_created_at" bigint)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF p_expires_at <= p_created_at
     OR p_expires_at > p_created_at + 86400000
     OR NOT EXISTS (SELECT 1 FROM public."realms" r WHERE r."id" = p_realm_id) THEN
    RAISE EXCEPTION 'An admin enrolment is issued in a realm that exists, and expires within a day'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'admin_enrolments_issue';
  END IF;
  INSERT INTO public."users" ("id", "realm_id", "created_at", "updated_at")
  VALUES (p_account_id, p_realm_id, p_created_at, p_created_at);
  RETURN QUERY
    INSERT INTO public."admin_enrolments" ("realm_id", "user_id", "token_hash", "created_at", "expires_at")
    VALUES (p_realm_id, p_account_id, p_token_hash, p_created_at, p_expires_at)
    RETURNING public."admin_enrolments"."id", p_created_at;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_enrolments_issue"(uuid, uuid, bytea, bigint, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_enrolments_reissue"(
  p_realm_id uuid,
  p_user_id uuid,
  p_token_hash bytea,
  p_created_at bigint,
  p_expires_at bigint
)
RETURNS TABLE ("enrolment_id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF p_expires_at <= p_created_at
     OR p_expires_at > p_created_at + 86400000
     OR NOT EXISTS (
       SELECT 1 FROM public."users" u
        WHERE u."id" = p_user_id
          AND u."realm_id" = p_realm_id
          AND NOT u."is_service_account"
          AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
          AND EXISTS (
            SELECT 1 FROM public."admin_grants" g
             WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
          )
     ) THEN
    RAISE EXCEPTION 'A new enrolment is issued only to an admin account of the realm, and expires within a day'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'admin_enrolments_reissue';
  END IF;
  DELETE FROM public."admin_enrolments" e WHERE e."user_id" = p_user_id;
  RETURN QUERY
    INSERT INTO public."admin_enrolments" ("realm_id", "user_id", "token_hash", "created_at", "expires_at")
    VALUES (p_realm_id, p_user_id, p_token_hash, p_created_at, p_expires_at)
    RETURNING public."admin_enrolments"."id";
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_enrolments_reissue"(uuid, uuid, bytea, bigint, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_grants_insert"(
  p_realm_id uuid,
  p_user_id uuid,
  p_built_in_role text,
  p_role_id uuid,
  p_target_realm_id uuid,
  p_created_by uuid
)
RETURNS TABLE ("id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  INSERT INTO public."admin_grants" ("user_id", "built_in_role", "role_id", "target_realm_id", "created_by")
  SELECT u."id", p_built_in_role, p_role_id, p_target_realm_id, p_created_by
    FROM public."users" u
   WHERE u."id" = p_user_id AND u."realm_id" = p_realm_id
  RETURNING public."admin_grants"."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_grants_insert"(uuid, uuid, text, uuid, uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_grants_revoke"(p_realm_id uuid, p_grant_id uuid)
RETURNS TABLE ("id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  UPDATE public."admin_grants" g
     SET "revoked_at" = greatest((EXTRACT(EPOCH FROM NOW())::bigint * 1000), g."last_security_change_at"),
         "last_security_change_at" = greatest((EXTRACT(EPOCH FROM NOW())::bigint * 1000), g."last_security_change_at")
   WHERE g."id" = p_grant_id
     AND g."revoked_at" IS NULL
     AND g."user_id" IN (SELECT u."id" FROM public."users" u WHERE u."realm_id" = p_realm_id)
  RETURNING g."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_grants_revoke"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_credentials_remove"(p_realm_id uuid, p_user_id uuid, p_credential_id uuid)
RETURNS TABLE ("id" uuid, "provider_type" text, "passkey" jsonb)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  DELETE FROM public."user_credentials" c
   WHERE c."id" = p_credential_id
     AND c."user_id" = p_user_id
     AND c."realm_id" = p_realm_id
     AND c."provider_type" IN ('webauthn', 'totp')
     AND EXISTS (
       SELECT 1 FROM public."users" u
        WHERE u."id" = p_user_id
          AND u."realm_id" = p_realm_id
          AND NOT u."is_service_account"
          AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
          AND EXISTS (
            SELECT 1 FROM public."admin_grants" g
             WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
          )
     )
  RETURNING c."id", c."provider_type",
            CASE WHEN c."provider_type" = 'webauthn' THEN jsonb_build_object(
              'transports', c."credential_data" -> 'transports',
              'backup_eligible', c."credential_data" -> 'backup_eligible'
            ) END
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_credentials_remove"(uuid, uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "service_accounts_bind"(
  p_realm_id uuid,
  p_name text,
  p_client_row_id uuid,
  p_created_by uuid
)
RETURNS TABLE ("id" uuid, "user_id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_user_id uuid;
BEGIN
  IF NOT EXISTS (
       SELECT 1 FROM public."realms" r WHERE r."id" = p_realm_id AND r."is_operator"
     )
     OR NOT EXISTS (
       SELECT 1 FROM public."oauth_clients" c
        WHERE c."id" = p_client_row_id
          AND c."realm_id" = p_realm_id
          AND c."provisioned_by_operator"
          AND c."developer_id" IS NULL
          AND c."token_endpoint_auth_method" = 'private_key_jwt'
          AND c."grant_types" = '["client_credentials"]'::jsonb
     ) THEN
    RAISE EXCEPTION 'A service account binds a client of the operator realm that the operator made, which authenticates with private_key_jwt and uses client_credentials alone'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'service_accounts_bind';
  END IF;
  INSERT INTO public."users" ("realm_id", "is_service_account")
  VALUES (p_realm_id, true)
  RETURNING public."users"."id" INTO v_user_id;
  RETURN QUERY
    INSERT INTO public."service_accounts" ("realm_id", "name", "user_id", "client_id", "created_by")
    VALUES (p_realm_id, p_name, v_user_id, p_client_row_id, p_created_by)
    RETURNING public."service_accounts"."id", public."service_accounts"."user_id";
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "service_accounts_bind"(uuid, text, uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "service_accounts_set_enabled"(p_realm_id uuid, p_id uuid, p_enabled boolean)
RETURNS TABLE ("id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_user_id uuid;
BEGIN
  UPDATE public."service_accounts" s
     SET "enabled" = p_enabled
   WHERE s."id" = p_id AND s."realm_id" = p_realm_id
  RETURNING s."user_id" INTO v_user_id;
  IF v_user_id IS NULL THEN
    RETURN;
  END IF;
  UPDATE public."users" u
     SET "enabled" = p_enabled
   WHERE u."id" = v_user_id AND u."realm_id" = p_realm_id;
  RETURN QUERY SELECT p_id;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "service_accounts_set_enabled"(uuid, uuid, boolean) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "service_accounts_delete"(p_realm_id uuid, p_id uuid)
RETURNS TABLE ("id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_user_id uuid;
  v_client_id uuid;
BEGIN
  DELETE FROM public."service_accounts" s
   WHERE s."id" = p_id AND s."realm_id" = p_realm_id
  RETURNING s."user_id", s."client_id" INTO v_user_id, v_client_id;
  IF v_user_id IS NULL THEN
    RETURN;
  END IF;
  DELETE FROM public."oauth_clients" c WHERE c."id" = v_client_id AND c."realm_id" = p_realm_id;
  DELETE FROM public."users" u
   WHERE u."id" = v_user_id AND u."realm_id" = p_realm_id AND u."is_service_account";
  RETURN QUERY SELECT p_id;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "service_accounts_delete"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_roles_create"(p_realm_id uuid, p_name text, p_permission_ids jsonb)
RETURNS TABLE ("id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  INSERT INTO public."admin_roles" ("realm_id", "name", "permission_ids")
  VALUES (p_realm_id, p_name, p_permission_ids)
  RETURNING public."admin_roles"."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_roles_create"(uuid, text, jsonb) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_roles_update"(
  p_realm_id uuid,
  p_role_id uuid,
  p_permission_ids jsonb,
  p_disabled boolean,
  p_expected_permission_ids jsonb,
  p_expected_disabled boolean
)
RETURNS TABLE ("id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_now bigint := (EXTRACT(EPOCH FROM NOW())::bigint * 1000);
  v_current public."admin_roles"%ROWTYPE;
  v_permissions_change boolean;
  v_disabled_change boolean;
BEGIN
  SELECT * INTO v_current
    FROM public."admin_roles" ar
   WHERE ar."id" = p_role_id AND ar."realm_id" = p_realm_id
     FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  -- The role the caller read, under the lock: a change made since then is
  -- never overwritten or merged into this one.
  IF (p_expected_permission_ids IS NOT NULL
        AND p_expected_permission_ids IS DISTINCT FROM v_current."permission_ids")
     OR (p_expected_disabled IS NOT NULL
        AND p_expected_disabled IS DISTINCT FROM (v_current."disabled_at" IS NOT NULL)) THEN
    RETURN;
  END IF;
  v_permissions_change := p_permission_ids IS NOT NULL
    AND p_permission_ids IS DISTINCT FROM v_current."permission_ids";
  v_disabled_change := p_disabled IS NOT NULL
    AND p_disabled IS DISTINCT FROM (v_current."disabled_at" IS NOT NULL);
  IF v_permissions_change OR v_disabled_change THEN
    UPDATE public."admin_roles" ar
       SET "permission_ids" = CASE WHEN v_permissions_change THEN p_permission_ids ELSE ar."permission_ids" END,
           "disabled_at" = CASE
             WHEN NOT v_disabled_change THEN ar."disabled_at"
             WHEN p_disabled THEN v_now
             ELSE NULL
           END,
           "updated_at" = v_now
     WHERE ar."id" = p_role_id;
    UPDATE public."admin_grants" g
       SET "last_security_change_at" = greatest(v_now, g."last_security_change_at")
     WHERE g."role_id" = p_role_id AND g."revoked_at" IS NULL;
  END IF;
  RETURN QUERY SELECT p_role_id;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_roles_update"(uuid, uuid, jsonb, boolean, jsonb, boolean) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_roles_delete"(p_realm_id uuid, p_role_id uuid)
RETURNS TABLE ("id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  DELETE FROM public."admin_roles" ar
   WHERE ar."id" = p_role_id
     AND ar."realm_id" = p_realm_id
     AND NOT EXISTS (SELECT 1 FROM public."admin_grants" g WHERE g."role_id" = ar."id")
  RETURNING ar."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_roles_delete"(uuid, uuid) FROM PUBLIC;
