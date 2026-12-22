-- #692 (ADR-020 §3): a person deletes their own account through the account
-- API, after a fresh sign-in with their strongest factor and a typed
-- confirmation, unless their realm's policy keeps the deletion for an admin.
-- The account API runs as the api role's database user, which deletes no
-- `users` row through a table grant (the grants map): the functions below
-- give the deletion what it needs and no more. The account's lock is
-- `users_lock_for_deletion` (migration 0080), which the admin's deletion
-- takes as well; the grants map now gives it to the api role too.
--
-- users_self_deletion_allowed: whether the realm's account `p_user_id` is
-- one its person may delete: enabled, no service account's (marked or
-- bound), holding no admin grant not revoked, since removing an admin is the
-- administration's own operation under the two-admin rule (ADR-019 Decision
-- 7), and owning no client a service account is bound to, which the deletion
-- would take with it. False for an account the realm does not hold. The
-- console shows what it answers before the person decides.
--
-- users_delete_own_account: lock the account and read that rule again in a
-- statement of its own, whoever calls it: a statement that waited for the
-- lock read the other tables as they stood before it waited, so an admin
-- grant committed meanwhile is only seen by the next one. Then delete the
-- API keys and the clients the account owns as a developer in the realm
-- (their `developer_id` would only be set null), as the end of an unclaimed
-- account does (migration 0104), and the account, whose cascades remove its
-- credentials of every type, recovery codes, consents, attributes, upstream
-- identities, sessions, refresh tokens, codes, required actions, session
-- epoch and devices. Audit rows and events keep its id, which is no foreign
-- key there. It answers the deleted id, or no row when it deleted nothing.
--
-- Both are SECURITY DEFINER: they read and write the tables as their owner.
-- Their search_path is pinned, every statement names its schema, and EXECUTE
-- is revoked from PUBLIC; the per-role grants give them to the api role
-- alone. New functions only: a release before this one never names them, so
-- they are safe during a rolling upgrade. Forward-only.
CREATE FUNCTION "users_self_deletion_allowed"(p_realm_id uuid, p_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
      FROM public."users" u
     WHERE u."realm_id" = p_realm_id
       AND u."id" = p_user_id
       AND u."enabled"
       AND NOT u."is_service_account"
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
  )
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_self_deletion_allowed"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_delete_own_account"(p_realm_id uuid, p_user_id uuid)
RETURNS TABLE ("id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM 1
     FROM public."users" u
    WHERE u."realm_id" = p_realm_id
      AND u."id" = p_user_id
      FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF NOT public."users_self_deletion_allowed"(p_realm_id, p_user_id) THEN
    RETURN;
  END IF;
  DELETE FROM public."api_keys" k
   WHERE k."realm_id" = p_realm_id AND k."developer_id" = p_user_id;
  DELETE FROM public."oauth_clients" o
   WHERE o."realm_id" = p_realm_id AND o."developer_id" = p_user_id;
  RETURN QUERY
    DELETE FROM public."users" u
     WHERE u."realm_id" = p_realm_id AND u."id" = p_user_id
    RETURNING u."id";
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_delete_own_account"(uuid, uuid) FROM PUBLIC;
