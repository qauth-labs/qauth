-- #694: the admin API's realm lifecycle operations run as the admin role's
-- database user (ADR-019 Decision 7), which deletes no realm and writes no
-- account, enrolment or admin grant, and deletes no realm host, through a
-- table grant (the grants map holds that). Four functions give the deletion,
-- the removal of an endpoint host and the operator-realm split what they need
-- and no more. Nothing runs now: the migration only creates
-- them, so it rewrites no row and a release before this one never names them.
--
-- realms_delete: delete a realm and, through the schema's cascades,
-- everything in it. Its own guard, whoever calls it: never the operator realm;
-- it deletes nothing then. A live realm whose sandbox exists is refused by the
-- sandbox's ON DELETE RESTRICT foreign key, as a table delete is. It returns
-- the deleted id, or no row.
--
-- realm_hosts_remove_endpoint: remove one endpoint host of a realm. Its own
-- guard: only a row of kind endpoint, of that realm; a primary host goes only
-- with its realm. It returns the removed host, or no row.
--
-- admin_grants_revoke_void: once the operator flag has left a realm (the
-- operator-realm split, ADR-019 Decision 1), revoke the live grants its
-- accounts hold on every realm or on another realm: the realm rule
-- (migration 0043) lets them grant nothing. Its own guard: nothing while the
-- realm is the operator realm, and never a grant on the realm itself. The
-- times are set as a revocation sets them, never before the last change. It
-- returns the revoked ids.
--
-- admin_enrolments_issue_first_operator_admin: the operator realm's first
-- admin, which the split enrols: the account, with no password and no
-- credential, its enrolment, of which the caller passes only the token's
-- SHA-256 hash, and its security-admin grant on every realm. Its own guard:
-- only in the operator realm, and only while that realm holds no account,
-- which is so once, right after the split creates it; it raises otherwise
-- and writes nothing.
--
-- All four are SECURITY DEFINER: they read and write the tables as their
-- owner. Their search_path is pinned, every statement names its schema, and
-- EXECUTE is revoked from PUBLIC; the per-role grants give them to the admin
-- role alone.
CREATE FUNCTION "realms_delete"(p_realm_id uuid)
RETURNS TABLE ("id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  DELETE FROM public."realms" r
   WHERE r."id" = p_realm_id
     AND NOT r."is_operator"
  RETURNING r."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "realms_delete"(uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "realm_hosts_remove_endpoint"(p_realm_id uuid, p_host text)
RETURNS TABLE ("host" text)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  DELETE FROM public."realm_hosts" h
   WHERE h."realm_id" = p_realm_id
     AND h."host" = p_host
     AND h."kind" = 'endpoint'
  RETURNING h."host"::text
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "realm_hosts_remove_endpoint"(uuid, text) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_grants_revoke_void"(p_realm_id uuid)
RETURNS TABLE ("id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  UPDATE public."admin_grants" g
     SET "revoked_at" = greatest((EXTRACT(EPOCH FROM NOW())::bigint * 1000), g."last_security_change_at"),
         "last_security_change_at" = greatest((EXTRACT(EPOCH FROM NOW())::bigint * 1000), g."last_security_change_at")
   WHERE g."revoked_at" IS NULL
     AND (g."target_realm_id" IS NULL OR g."target_realm_id" <> p_realm_id)
     AND g."user_id" IN (SELECT u."id" FROM public."users" u WHERE u."realm_id" = p_realm_id)
     AND NOT EXISTS (
       SELECT 1 FROM public."realms" r WHERE r."id" = p_realm_id AND r."is_operator"
     )
  RETURNING g."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_grants_revoke_void"(uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_enrolments_issue_first_operator_admin"(
  p_realm_id uuid,
  p_account_id uuid,
  p_token_hash bytea,
  p_created_at bigint,
  p_expires_at bigint,
  p_created_by uuid
)
RETURNS TABLE ("grant_id" uuid, "grant_created_at" bigint)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public."realms" r WHERE r."id" = p_realm_id AND r."is_operator"
  ) OR EXISTS (
    SELECT 1 FROM public."users" u WHERE u."realm_id" = p_realm_id
  ) THEN
    RAISE EXCEPTION 'The first operator-realm admin is enrolled only in the operator realm, while it holds no account'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'admin_enrolments_first_operator_admin';
  END IF;
  INSERT INTO public."users" ("id", "realm_id", "created_at", "updated_at")
  VALUES (p_account_id, p_realm_id, p_created_at, p_created_at);
  INSERT INTO public."admin_enrolments" ("realm_id", "user_id", "token_hash", "created_at", "expires_at")
  VALUES (p_realm_id, p_account_id, p_token_hash, p_created_at, p_expires_at);
  RETURN QUERY
    INSERT INTO public."admin_grants" ("user_id", "built_in_role", "target_realm_id", "created_by")
    VALUES (p_account_id, 'security-admin', NULL, p_created_by)
    RETURNING public."admin_grants"."id", public."admin_grants"."created_at";
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_enrolments_issue_first_operator_admin"(uuid, uuid, bytea, bigint, bigint, uuid) FROM PUBLIC;
