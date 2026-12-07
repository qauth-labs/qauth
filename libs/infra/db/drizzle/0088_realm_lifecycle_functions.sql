-- #694: the admin API's realm lifecycle operations run as the admin role's
-- database user (ADR-019 Decision 7), which deletes no realm and no realm host,
-- and writes no account, enrolment or admin grant, through a table grant (the
-- grants map holds that). Three functions give the deletion, the removal of an
-- endpoint host and the operator-realm split what they need and no more, and a
-- trigger keeps the operator flag where the split puts it. Nothing runs now:
-- the migration only creates them, so it rewrites no row and a release before
-- this one never names them.
--
-- realms_delete: delete a realm and, through the schema's cascades,
-- everything in it. Its own guard, whoever calls it: never the operator realm,
-- and, while an operator realm exists, never the only realm beside it, so the
-- operator-realm split is never undone and realms_split_operator never runs
-- twice; it deletes nothing then. A live realm whose sandbox exists is refused
-- by the sandbox's ON DELETE RESTRICT foreign key, as a table delete is. It
-- returns the deleted id, or no row.
--
-- realm_hosts_remove_endpoint: remove one endpoint host of a realm. Its own
-- guard: only a row of kind endpoint, of that realm; a primary host goes only
-- with its realm. It returns the removed host, or no row.
--
-- realms_split_operator: the database side of the operator-realm split
-- (ADR-019 Decision 1), in one call. Its own guard, whoever calls it: the
-- former realm is the operator realm, the new realm is not, is no sandbox and
-- holds no account, and no third realm exists, which is so in simple mode
-- alone, right after the split creates the new realm; the enrolment lasts at
-- most a day; the creator, when named, is an account of the former realm. It
-- raises otherwise and writes nothing. Then it moves the operator flag;
-- revokes the live grants the former realm's accounts hold on every realm or
-- on another realm, which the realm rule (migration 0043) lets grant nothing
-- from then on, at the times a revocation sets; and enrols the new operator
-- realm's first admin: the account, with no password and no credential, its
-- enrolment, of which the caller passes only the token's SHA-256 hash, and its
-- security-admin grant on every realm. It returns the grant and the revoked
-- grants' ids.
--
-- The three are SECURITY DEFINER: they read and write the tables as their
-- owner. Their search_path is pinned, every statement names its schema, and
-- EXECUTE is revoked from PUBLIC; the per-role grants give them to the admin
-- role alone.
--
-- realms_operator_flag_kept: a trigger, so that no role moves the operator
-- flag off the operator realm through its UPDATE grant on realms; only the
-- tables' owner, which realms_split_operator runs as, clears it. Setting the
-- flag on a realm stays open, as the default realm's boot step does when no
-- realm has it; the unique index idx_realms_one_operator keeps it on one realm.
--
-- realm_hosts_primary_permanent (migration 0025), the trigger function that
-- lets a primary host go only with its realm, names "realms" without its
-- schema and pinned no search_path. Run by realms_delete's cascade, under the
-- definer's pinned path, it found no such table and failed the deletion; its
-- path is pinned here, with public after pg_catalog.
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
     AND (
       NOT EXISTS (SELECT 1 FROM public."realms" o WHERE o."is_operator")
       OR EXISTS (
         SELECT 1 FROM public."realms" o WHERE o."id" <> p_realm_id AND NOT o."is_operator"
       )
     )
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
CREATE FUNCTION "realms_split_operator"(
  p_former_id uuid,
  p_new_id uuid,
  p_account_id uuid,
  p_token_hash bytea,
  p_created_at bigint,
  p_expires_at bigint,
  p_created_by uuid
)
RETURNS TABLE ("grant_id" uuid, "grant_created_at" bigint, "revoked_grant_ids" uuid[])
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_now bigint := (EXTRACT(EPOCH FROM NOW())::bigint * 1000);
  v_revoked uuid[];
BEGIN
  -- Both rows, locked in id order, so the checks hold until the commit.
  PERFORM 1 FROM public."realms" r
   WHERE r."id" IN (p_former_id, p_new_id)
   ORDER BY r."id"
     FOR UPDATE;
  IF p_former_id = p_new_id
     OR NOT EXISTS (
       SELECT 1 FROM public."realms" r WHERE r."id" = p_former_id AND r."is_operator"
     )
     OR NOT EXISTS (
       SELECT 1 FROM public."realms" r
        WHERE r."id" = p_new_id AND NOT r."is_operator" AND r."sandbox_of_realm_id" IS NULL
     )
     OR EXISTS (
       SELECT 1 FROM public."realms" r WHERE r."id" <> p_former_id AND r."id" <> p_new_id
     )
     OR EXISTS (
       SELECT 1 FROM public."users" u WHERE u."realm_id" = p_new_id
     )
     OR p_expires_at <= p_created_at
     OR p_expires_at > p_created_at + 86400000
     OR (p_created_by IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM public."users" u WHERE u."id" = p_created_by AND u."realm_id" = p_former_id
     )) THEN
    RAISE EXCEPTION 'The operator realm is split only from the deployment''s only realm, onto a new realm that holds no account'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'realms_split_operator';
  END IF;
  -- Cleared first: one realm at most carries the flag.
  UPDATE public."realms" SET "is_operator" = false, "updated_at" = v_now WHERE "id" = p_former_id;
  UPDATE public."realms" SET "is_operator" = true, "updated_at" = v_now WHERE "id" = p_new_id;
  WITH revoked AS (
    UPDATE public."admin_grants" g
       SET "revoked_at" = greatest(v_now, g."last_security_change_at"),
           "last_security_change_at" = greatest(v_now, g."last_security_change_at")
     WHERE g."revoked_at" IS NULL
       AND (g."target_realm_id" IS NULL OR g."target_realm_id" <> p_former_id)
       AND g."user_id" IN (SELECT u."id" FROM public."users" u WHERE u."realm_id" = p_former_id)
    RETURNING g."id"
  )
  SELECT coalesce(array_agg(revoked."id" ORDER BY revoked."id"), '{}'::uuid[])
    INTO v_revoked
    FROM revoked;
  INSERT INTO public."users" ("id", "realm_id", "created_at", "updated_at")
  VALUES (p_account_id, p_new_id, p_created_at, p_created_at);
  INSERT INTO public."admin_enrolments" ("realm_id", "user_id", "token_hash", "created_at", "expires_at")
  VALUES (p_new_id, p_account_id, p_token_hash, p_created_at, p_expires_at);
  RETURN QUERY
    INSERT INTO public."admin_grants" ("user_id", "built_in_role", "target_realm_id", "created_by")
    VALUES (p_account_id, 'security-admin', NULL, p_created_by)
    RETURNING public."admin_grants"."id", public."admin_grants"."created_at", v_revoked;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "realms_split_operator"(uuid, uuid, uuid, bytea, bigint, bigint, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "realms_operator_flag_kept"() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD."is_operator" AND NOT NEW."is_operator"
     AND NOT pg_catalog.pg_has_role(
       current_user,
       (SELECT c."relowner" FROM pg_catalog.pg_class c WHERE c."oid" = 'public.realms'::regclass),
       'MEMBER'
     ) THEN
    RAISE EXCEPTION 'The operator flag leaves the operator realm only through the operator-realm split'
      USING ERRCODE = 'insufficient_privilege',
            TABLE = 'realms';
  END IF;
  RETURN NEW;
END;
$$;--> statement-breakpoint
CREATE TRIGGER "realms_operator_flag_kept"
  BEFORE UPDATE OF "is_operator" ON "realms"
  FOR EACH ROW
  EXECUTE FUNCTION "realms_operator_flag_kept"();--> statement-breakpoint
ALTER FUNCTION "realm_hosts_primary_permanent"() SET search_path = pg_catalog, public, pg_temp;
