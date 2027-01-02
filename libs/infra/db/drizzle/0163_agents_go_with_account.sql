-- #1715 (ADR-014 §13, ADR-018 §3): the agents of an account go with it.
--
-- The key of an agent to its owner is ON DELETE RESTRICT (migration 0152), so an
-- account that owned any agent could not be deleted. The two functions that delete
-- one now delete its agents before it.
--
-- agents_delete_of_owner deletes every agent of an account, active or not, with its
-- avatar and its bindings by their cascades, and writes each handle to
-- agent_handles_retired, so that no later agent of the realm gets one. That row names
-- neither the person nor the agent. One statement does both, so it retires the handle
-- an agent has as it goes, also where a change of it had just committed. The ledger,
-- the tokens, the reports and the events keep an agent's id, which is no foreign key
-- there. It runs as its caller, and no role may execute it.
--
-- users_delete_own_account (migration 0120) deletes no account that owns an active
-- agent: its person deactivates it first, which ends what the agent may do. It locks
-- the agents after the account, and then reads the rule in a statement of its own: one
-- that waited for a lock saw the other rows as they stood before it waited, and an
-- agent may have been made active meanwhile. users_self_deletion_allowed stays as it is, so that whoever
-- asks can tell an account only an admin deletes from one whose agents are active.
--
-- users_delete_account (migration 0080) takes active agents too. Its guard is as it
-- was; it now locks the account, so that it still holds for the statements after it.
-- The live trees of the account end as its row goes, by the trigger
-- users_end_agent_trees (migration 0158), where the caller has not ended them before.
--
-- None of them asks AUTHORITY_TREE_ENABLED: the rows are there whatever it says.
--
-- A new function and two replaced ones, which keep their owner, their search_path and
-- their grants. During a rolling upgrade a release that knows agents refuses an account
-- that owns one before it calls either, and one that knows none gets what they answer.
-- No row is read or rewritten. Forward-only.
CREATE FUNCTION "agents_delete_of_owner"(p_realm_id uuid, p_user_id uuid)
RETURNS void
LANGUAGE sql
VOLATILE
SET search_path = pg_catalog, pg_temp
AS $$
  WITH "gone" AS (
    DELETE FROM public."agents" a
     WHERE a."realm_id" = p_realm_id
       AND a."owner_user_id" = p_user_id
    RETURNING a."realm_id", a."handle"
  )
  INSERT INTO public."agent_handles_retired" ("realm_id", "handle")
  SELECT g."realm_id", g."handle" FROM "gone" g
      ON CONFLICT ("realm_id", "handle") DO NOTHING
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agents_delete_of_owner"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE OR REPLACE FUNCTION "users_delete_own_account"(p_realm_id uuid, p_user_id uuid)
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
  PERFORM 1
     FROM public."agents" a
    WHERE a."realm_id" = p_realm_id
      AND a."owner_user_id" = p_user_id
    ORDER BY a."id"
      FOR UPDATE;
  IF NOT public."users_self_deletion_allowed"(p_realm_id, p_user_id) THEN
    RETURN;
  END IF;
  IF EXISTS (
    SELECT 1
      FROM public."agents" a
     WHERE a."realm_id" = p_realm_id
       AND a."owner_user_id" = p_user_id
       AND a."active"
  ) THEN
    RETURN;
  END IF;
  DELETE FROM public."api_keys" k
   WHERE k."realm_id" = p_realm_id AND k."developer_id" = p_user_id;
  DELETE FROM public."oauth_clients" o
   WHERE o."realm_id" = p_realm_id AND o."developer_id" = p_user_id;
  PERFORM public."agents_delete_of_owner"(p_realm_id, p_user_id);
  RETURN QUERY
    DELETE FROM public."users" u
     WHERE u."realm_id" = p_realm_id AND u."id" = p_user_id
    RETURNING u."id";
END;
$$;--> statement-breakpoint
CREATE OR REPLACE FUNCTION "users_delete_account"(p_realm_id uuid, p_user_id uuid)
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
      AND NOT u."is_service_account"
      FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF EXISTS (
    SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = p_user_id
  ) OR EXISTS (
    SELECT 1 FROM public."admin_grants" g
     WHERE g."user_id" = p_user_id AND g."revoked_at" IS NULL
  ) THEN
    RETURN;
  END IF;
  PERFORM public."agents_delete_of_owner"(p_realm_id, p_user_id);
  RETURN QUERY
    DELETE FROM public."users" u
     WHERE u."realm_id" = p_realm_id AND u."id" = p_user_id
    RETURNING u."id";
END;
$$;
