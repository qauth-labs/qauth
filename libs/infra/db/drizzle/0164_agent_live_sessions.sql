-- #1730 (ADR-014 §2, §6 and §13, ADR-019 Decision 7): what the admin console shows of
-- the live Authority Trees that root in one agent, before an admin ends them.
--
-- agent_live_sessions is a page of them, the newest first: for each the client that
-- started it, when it started, how many of its nodes hold a token that works, and what
-- the end of its refresh token's family is reckoned from, as the owner's own list has
-- them (`pageTrees` of the ledger's repository). An ID-JAG is no node that works.
--
-- agent_live_totals is how many live trees the agent has and how many live nodes they
-- have together, read in one statement: what the approver of their end is shown.
--
-- Both take a tree for live as agent_trees_count does (migration 0162), through
-- agent_trees_live, so that the page, the totals and the count agree.
--
-- SECURITY DEFINER: the admin API (admin) holds no grant on the ledger, which has the
-- keys, the scopes and the purposes of a tree's nodes and the id an agent gives its own
-- session. Those are the owner's, and neither function answers one. Each search_path is
-- pinned, every table is named with its schema, and EXECUTE is revoked from PUBLIC; the
-- per-role grants give it back to admin.
--
-- Two new functions, which a release before this one never names. Forward-only.
CREATE FUNCTION "agent_live_sessions"(
  p_realm_id uuid,
  p_agent_id uuid,
  p_now bigint,
  p_family_lifespan bigint,
  p_before_started_at bigint,
  p_before_tree_id uuid,
  p_limit integer
)
RETURNS TABLE (
  "tree_id" uuid,
  "client_id" text,
  "started_at" bigint,
  "live_nodes" integer,
  "family_created_at" bigint,
  "family_session_expires_at" bigint,
  "refresh_expires_at" bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  WITH "page" AS MATERIALIZED (
    SELECT o."tree_id", o."client_id", o."issued_at"
      FROM public."agent_trees_live"(
             p_realm_id, ARRAY[p_agent_id], p_now, p_now, p_family_lifespan
           ) t
      JOIN public."agent_token_ledger" o
        ON o."tree_id" = t."tree_id"
       AND o."kind" = 'root'
     WHERE p_before_tree_id IS NULL
        OR (o."issued_at", o."tree_id") < (p_before_started_at, p_before_tree_id)
     ORDER BY o."issued_at" DESC, o."tree_id" DESC
     LIMIT p_limit
  )
  SELECT p."tree_id", p."client_id", p."issued_at", n."nodes",
         f."created_at", f."session_expires_at", f."token_expires_at"
    FROM "page" p
   CROSS JOIN LATERAL (
     SELECT count(DISTINCT l."node_id")::integer AS "nodes"
       FROM public."agent_token_ledger" l
      WHERE l."tree_id" = p."tree_id"
        AND l."revoked_at" IS NULL
        AND l."expires_at" > p_now
        AND l."kind" <> 'id-jag'
   ) n
   CROSS JOIN LATERAL (
     SELECT max(r."family_created_at") AS "created_at",
            max(r."family_session_expires_at") AS "session_expires_at",
            max(r."expires_at") AS "token_expires_at"
       FROM public."refresh_tokens" r
      WHERE r."tree_id" = p."tree_id"
        AND r."tree_id" IS NOT NULL
        AND NOT r."revoked"
        AND r."expires_at" > p_now
        AND (
          p_family_lifespan IS NULL
          OR least(r."family_created_at" + p_family_lifespan, r."family_session_expires_at") > p_now
        )
   ) f
   ORDER BY p."issued_at" DESC, p."tree_id" DESC
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_live_sessions"(uuid, uuid, bigint, bigint, bigint, uuid, integer) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "agent_live_totals"(
  p_realm_id uuid,
  p_agent_id uuid,
  p_now bigint,
  p_family_lifespan bigint
)
RETURNS TABLE ("trees" integer, "nodes" integer)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT count(*)::integer, coalesce(sum(n."nodes"), 0)::integer
    FROM public."agent_trees_live"(
           p_realm_id, ARRAY[p_agent_id], p_now, p_now, p_family_lifespan
         ) t
   CROSS JOIN LATERAL (
     SELECT count(DISTINCT l."node_id") AS "nodes"
       FROM public."agent_token_ledger" l
      WHERE l."tree_id" = t."tree_id"
        AND l."revoked_at" IS NULL
        AND l."expires_at" > p_now
        AND l."kind" <> 'id-jag'
   ) n
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_live_totals"(uuid, uuid, bigint, bigint) FROM PUBLIC;
