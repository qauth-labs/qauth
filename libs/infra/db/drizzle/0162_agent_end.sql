-- #1704 (ADR-014 §6 and §13, ADR-015 Decision 3 and question 10): the end of every
-- live Authority Tree that roots in one agent.
--
-- agent_trees_end ends each of them, by tree_id, through agent_tree_end (migration
-- 0153), which locks, marks and records. It answers how many trees and nodes that
-- ended, and when the last of their tokens expires. A tree is live while its root is
-- not revoked and a token or a refresh token of it works. A refresh token that
-- expired less than a minute ago counts here too: a refresh that took it before is
-- under way, and would bring the tree back.
--
-- Locks. The function takes none of its own. Its caller holds the agent's row, which
-- every mint of a code or of a root that names the agent locks first, so no tree of
-- the agent starts meanwhile; then the token lock of the agent's owner, exclusively,
-- so a refresh under way has committed. agents_lock takes the first one. It is a
-- function since the roles web, which issues the codes, and admin may read an agent
-- and not change it: a row lock takes the right to UPDATE. It answers the owner, and
-- NULL when the realm has no such agent.
--
-- agent_trees_count answers how many live trees each of the agents has, as the list
-- of its owner's sessions shows them: under the realm's sso_max_lifespan, when it has
-- one, a family past its end is none. An agent with no live tree has no row.
--
-- agent_tokens_revoked is a page of the agent's revoked tokens that have not expired:
-- what the denylist is written from after an end.
--
-- agent_trees_live is what the end and the count share. No role may execute it. It
-- asks each tree through the tree's own indexes: written with EXISTS, a plan for any
-- values reads every live token of the realm, and every refresh token.
--
-- SECURITY DEFINER: the admin API (admin) ends and counts the trees of an agent, and
-- holds no grant on the ledger. What it learns is how many there are, and the ids of
-- tokens that are revoked. Each search_path is pinned, every table is named with its
-- schema, and EXECUTE is revoked from PUBLIC; the per-role grants give it back.
--
-- New functions, and an index on few rows, which a release before this one never
-- names. Building it reads the ledger once, and a mint in a tree waits meanwhile.
-- Nothing is rewritten. Forward-only.
CREATE INDEX "idx_agent_token_ledger_agent_roots" ON "agent_token_ledger" USING btree ("agent_id") WHERE "agent_token_ledger"."kind" = 'root' AND "agent_token_ledger"."agent_id" IS NOT NULL AND "agent_token_ledger"."revoked_at" IS NULL;--> statement-breakpoint
CREATE FUNCTION "agents_lock"(p_realm_id uuid, p_agent_id uuid)
RETURNS uuid
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT a."owner_user_id"
    FROM public."agents" a
   WHERE a."realm_id" = p_realm_id
     AND a."id" = p_agent_id
     FOR UPDATE
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agents_lock"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "agent_trees_live"(
  p_realm_id uuid,
  p_agent_ids uuid[],
  p_now bigint,
  p_refresh_now bigint,
  p_family_lifespan bigint
)
RETURNS TABLE ("agent_id" uuid, "tree_id" uuid)
LANGUAGE sql
STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT o."agent_id", o."tree_id"
    FROM public."agent_token_ledger" o
   WHERE o."agent_id" = ANY (p_agent_ids)
     AND o."agent_id" IS NOT NULL
     AND o."kind" = 'root'
     AND o."revoked_at" IS NULL
     AND o."realm_id" = p_realm_id
     AND (
       (
         SELECT true
           FROM public."agent_token_ledger" l
          WHERE l."tree_id" = o."tree_id"
            AND l."revoked_at" IS NULL
            AND l."expires_at" > p_now
          LIMIT 1
       ) IS NOT NULL
       OR (
         SELECT true
           FROM public."refresh_tokens" r
          WHERE r."tree_id" = o."tree_id"
            AND r."tree_id" IS NOT NULL
            AND NOT r."revoked"
            AND r."expires_at" > p_refresh_now
            AND (
              p_family_lifespan IS NULL
              OR least(r."family_created_at" + p_family_lifespan, r."family_session_expires_at") > p_now
            )
          LIMIT 1
       ) IS NOT NULL
     )
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_trees_live"(uuid, uuid[], bigint, bigint, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "agent_trees_end"(
  p_realm_id uuid,
  p_agent_id uuid,
  p_ended_by text,
  p_reason text,
  p_at bigint
)
RETURNS TABLE ("trees" integer, "nodes" integer, "last_expires_at" bigint)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tree_id uuid;
  v_ended record;
BEGIN
  trees := 0;
  nodes := 0;
  FOR v_tree_id IN
    SELECT t."tree_id"
      FROM public."agent_trees_live"(
             p_realm_id, ARRAY[p_agent_id], p_at, p_at - 60000, NULL
           ) t
     ORDER BY t."tree_id"
  LOOP
    CONTINUE WHEN public."agent_tree_end"(
      p_realm_id, v_tree_id, NULL, NULL, p_ended_by, p_reason, p_at
    ) = 0;
    SELECT count(DISTINCT l."node_id")::integer AS "nodes", max(l."expires_at") AS "last"
      INTO v_ended
      FROM public."agent_token_ledger" l
     WHERE l."tree_id" = v_tree_id
       AND l."revoked_at" = p_at
       AND l."revoked_by" = p_ended_by;
    trees := trees + 1;
    nodes := nodes + v_ended."nodes";
    last_expires_at := greatest(last_expires_at, v_ended."last");
  END LOOP;
  RETURN NEXT;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_trees_end"(uuid, uuid, text, text, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "agent_trees_count"(
  p_realm_id uuid,
  p_agent_ids uuid[],
  p_now bigint,
  p_family_lifespan bigint
)
RETURNS TABLE ("agent_id" uuid, "trees" integer)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT t."agent_id", count(*)::integer
    FROM public."agent_trees_live"(
           p_realm_id, p_agent_ids, p_now, p_now, p_family_lifespan
         ) t
   GROUP BY t."agent_id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_trees_count"(uuid, uuid[], bigint, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "agent_tokens_revoked"(
  p_realm_id uuid,
  p_agent_id uuid,
  p_now bigint,
  p_after_expires_at bigint,
  p_after_jti uuid,
  p_limit integer
)
RETURNS TABLE ("jti" uuid, "client_id" text, "expires_at" bigint)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT l."jti", l."client_id", l."expires_at"
    FROM public."agent_token_ledger" l
   WHERE l."realm_id" = p_realm_id
     AND l."agent_id" = p_agent_id
     AND l."revoked_at" IS NOT NULL
     AND l."expires_at" > p_now
     AND (
       p_after_jti IS NULL
       OR (l."expires_at", l."jti") > (p_after_expires_at, p_after_jti)
     )
   ORDER BY l."expires_at", l."jti"
   LIMIT p_limit
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_tokens_revoked"(uuid, uuid, bigint, bigint, uuid, integer) FROM PUBLIC;
