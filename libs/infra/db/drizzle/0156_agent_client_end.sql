-- #1725 (ADR-014 §6, ADR-015 Decisions 1 and 2): an agent type that is deleted,
-- suspended or lowered loses its nodes, and a deleted account its Authority Trees.
--
-- Two triggers, so that the rule holds for every writer: the admin API, a realm
-- file, the seed, the developer API, a script of an operator, a statement by hand.
--
-- oauth_clients_end_agent_nodes ends the live nodes of a client, each with
-- everything below it, and the whole tree where the node is its root:
--   - before the client is deleted, all of them (client_deleted);
--   - once it is suspended, all of them (client_suspended). Lifting the suspension
--     ends nothing and brings none back;
--   - once its cap is lower, those that hold an agent: scope above the new one
--     (agent_mode_lowered). The cap is max_agent_mode, and no mode at all for a
--     client that is no agent. Raising it ends nothing.
-- is_agent does not count for a client that is a Client ID Metadata Document: its
-- host writes that flag, no operator, and a document that stops declaring it ends
-- nothing here. Its max_agent_mode is an operator's, and counts.
--
-- users_end_agent_trees ends every live tree of a person before the account is
-- deleted (account_deleted).
--
-- Each calls agent_tree_end (migration 0153), which locks, marks and records, as
-- 'system'. It runs in the transaction that writes the row, so a walk that fails
-- keeps the client, its mode or the account. Each skips the walk while the realm
-- itself is being deleted: the cascade reaches clients, users, refresh tokens and
-- the ledger in an order nobody chose, and no record may name a realm that is gone.
--
-- A node is live while it has a token that is neither revoked nor expired. The
-- root's node is also live while its tree has such a refresh token, and holds what
-- that gives: an agent that waits for its next call holds no other token.
--
-- Locks. A trigger runs when its row is locked already, so none takes a token
-- lock: it would wait for a rotation that waits for the row. The writers take the
-- client's or the person's first (agent-token-ledger.ts has the order), and a mint
-- that starts a node or a tree holds the client's shared and reads the client under
-- it. So each such mint is one the walk sees, or one that sees what was written. A
-- statement by hand that takes no lock leaves a gap: a mint under way may store a
-- token after the walk. A refresh token is refused at its next use, since the
-- root's row is revoked, and an access token works until it expires, but where
-- introspection refuses it for a client that is suspended or gone.
--
-- agent_nodes_ending answers how many live nodes such a change of clients would
-- end, and nothing else, for the previews of the admin API: the admin role holds no
-- grant on the ledger. p_caps has an entry for each of p_client_ids: the mode the
-- client keeps, 'none' for no mode, or NULL for a client that goes altogether. It
-- counts nodes as countLiveNodes does, so an ID-JAG is none.
--
-- agent_mode_rank is AGENT_MODE_RANK of the auth server's scope-modes.ts, and a
-- test holds the two equal. What is no mode has rank 0: as a cap it permits none.
--
-- SECURITY DEFINER where a role that holds nothing on the ledger runs it. Every
-- search_path is pinned, every table is named with its schema, and EXECUTE is
-- revoked from PUBLIC; the per-role grants give the count to admin alone.
--
-- agent_nodes_above is planned for the clients and the time it is called with. A
-- plan for any values takes a third of the ledger for live and reads it all, for
-- each client of a purge that deletes hundreds in one statement.
--
-- A new index, functions and triggers, which a release before this one never names.
-- Building the index reads the ledger once, and a mint in a tree waits until the
-- migration commits. Nothing is rewritten. A later migration that deletes or
-- suspends clients or deletes users runs the triggers too. Forward-only.
CREATE INDEX "idx_agent_token_ledger_client_live" ON "agent_token_ledger" USING btree ("realm_id","client_id","expires_at") WHERE "agent_token_ledger"."revoked_at" IS NULL;--> statement-breakpoint
CREATE FUNCTION "agent_mode_rank"(p_mode text) RETURNS integer
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT CASE p_mode WHEN 'readonly' THEN 1 WHEN 'admin' THEN 2 WHEN 'exec' THEN 3 ELSE 0 END
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_mode_rank"(text) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "agent_nodes_above"(
  p_realm_id uuid,
  p_client_ids text[],
  p_caps text[],
  p_now bigint
)
RETURNS TABLE ("tree_id" uuid, "node_id" uuid, "depth" integer)
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, pg_temp
SET plan_cache_mode = force_custom_plan
AS $$
BEGIN
  RETURN QUERY
  WITH "client" AS MATERIALIZED (
    SELECT c."client_id", c."cap"
      FROM unnest(p_client_ids, p_caps) AS c ("client_id", "cap")
  ), "held" AS (
    SELECT l."tree_id", l."node_id", l."depth", l."scope", c."cap"
      FROM public."agent_token_ledger" l
      JOIN "client" c ON c."client_id" = l."client_id"
     WHERE l."realm_id" = p_realm_id
       AND l."revoked_at" IS NULL
       AND l."expires_at" > p_now
    UNION ALL
    SELECT l."tree_id", l."node_id", l."depth", r."scopes", c."cap"
      FROM "client" c
      JOIN public."oauth_clients" o
        ON o."realm_id" = p_realm_id AND o."client_id" = c."client_id"
      JOIN public."refresh_tokens" r
        ON r."oauth_client_id" = o."id" AND r."tree_id" IS NOT NULL
       AND NOT r."revoked" AND r."expires_at" > p_now
      JOIN public."agent_token_ledger" l
        ON l."tree_id" = r."tree_id" AND l."kind" = 'root' AND l."revoked_at" IS NULL
  )
  SELECT h."tree_id", h."node_id", min(h."depth")
    FROM "held" h
   WHERE h."cap" IS NULL
      OR EXISTS (
        SELECT 1
          FROM jsonb_array_elements_text(h."scope") AS s ("value")
         WHERE s."value" LIKE 'agent:%'
           AND public."agent_mode_rank"(substr(s."value", 7)) > public."agent_mode_rank"(h."cap")
      )
   GROUP BY h."tree_id", h."node_id";
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_nodes_above"(uuid, text[], text[], bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "agent_nodes_ending"(
  p_realm_id uuid,
  p_client_ids text[],
  p_caps text[]
)
RETURNS integer
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_now bigint := floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
BEGIN
  RETURN (
    WITH RECURSIVE "named" AS MATERIALIZED (
      SELECT n."tree_id", n."node_id", n."depth"
        FROM public."agent_nodes_above"(p_realm_id, p_client_ids, p_caps, v_now) n
    ), "children" AS MATERIALIZED (
      SELECT DISTINCT l."tree_id", l."parent_node_id", l."node_id"
        FROM public."agent_token_ledger" l
       WHERE l."tree_id" IN (SELECT n."tree_id" FROM "named" n)
         AND l."parent_node_id" <> l."node_id"
    ), "ended" AS (
      SELECT n."tree_id", n."node_id" FROM "named" n
       UNION
      SELECT c."tree_id", c."node_id"
        FROM "ended" e
        JOIN "children" c
          ON c."tree_id" = e."tree_id" AND c."parent_node_id" = e."node_id"
    ), "live" AS (
      SELECT l."tree_id", l."node_id"
        FROM public."agent_token_ledger" l
       WHERE l."tree_id" IN (SELECT n."tree_id" FROM "named" n)
         AND l."kind" <> 'id-jag'
         AND l."revoked_at" IS NULL
         AND l."expires_at" > v_now
         AND (
           EXISTS (SELECT 1 FROM "named" n WHERE n."tree_id" = l."tree_id" AND n."depth" = 0)
           OR (l."tree_id", l."node_id") IN (SELECT e."tree_id", e."node_id" FROM "ended" e)
         )
       UNION
      -- A root that its refresh token alone keeps.
      SELECT n."tree_id", n."node_id" FROM "named" n WHERE n."depth" = 0
    )
    SELECT count(*)::integer FROM "live"
  );
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_nodes_ending"(uuid, text[], text[]) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "oauth_clients_end_agent_nodes"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_now bigint := floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
  v_cap text;
  v_cap_before text;
  v_document boolean;
  v_reason text;
  v_node record;
  v_ended_tree uuid;
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF NOT EXISTS (SELECT 1 FROM public."realms" r WHERE r."id" = OLD."realm_id") THEN
      RETURN OLD;
    END IF;
    v_reason := 'client_deleted';
  ELSIF NEW."suspended" AND NOT OLD."suspended" THEN
    v_reason := 'client_suspended';
  ELSE
    v_document := coalesce(NEW."metadata" ->> 'registrationType' = 'cimd', false);
    v_cap_before := CASE WHEN OLD."is_agent" OR v_document THEN OLD."max_agent_mode"::text END;
    v_cap := coalesce(
      CASE WHEN NEW."is_agent" OR v_document THEN NEW."max_agent_mode"::text END,
      'none'
    );
    IF public."agent_mode_rank"(v_cap) >= public."agent_mode_rank"(v_cap_before) THEN
      RETURN NULL;
    END IF;
    v_reason := 'agent_mode_lowered';
  END IF;

  FOR v_node IN
    SELECT n."tree_id", n."node_id", n."depth"
      FROM public."agent_nodes_above"(
             OLD."realm_id", ARRAY[OLD."client_id"::text], ARRAY[v_cap], v_now
           ) n
     ORDER BY n."tree_id", n."depth", n."node_id"
  LOOP
    CONTINUE WHEN v_node."tree_id" = v_ended_tree;
    IF v_node."depth" = 0 THEN
      v_ended_tree := v_node."tree_id";
      v_node."node_id" := NULL;
    END IF;
    PERFORM public."agent_tree_end"(
      OLD."realm_id", v_node."tree_id", v_node."node_id", NULL, 'system', v_reason, v_now
    );
  END LOOP;
  RETURN OLD;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "oauth_clients_end_agent_nodes"() FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_end_agent_trees"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_now bigint := floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
  v_tree_id uuid;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public."realms" r WHERE r."id" = OLD."realm_id") THEN
    RETURN OLD;
  END IF;
  FOR v_tree_id IN
    SELECT o."tree_id"
      FROM public."agent_token_ledger" o
     WHERE o."realm_id" = OLD."realm_id"
       AND o."user_id" = OLD."id"
       AND o."kind" = 'root'
       AND o."revoked_at" IS NULL
       AND (
         EXISTS (
           SELECT 1
             FROM public."agent_token_ledger" l
            WHERE l."tree_id" = o."tree_id"
              AND l."revoked_at" IS NULL
              AND l."expires_at" > v_now
         )
         OR EXISTS (
           SELECT 1
             FROM public."refresh_tokens" r
            WHERE r."tree_id" = o."tree_id"
              AND NOT r."revoked"
              AND r."expires_at" > v_now
         )
       )
     ORDER BY o."tree_id"
  LOOP
    PERFORM public."agent_tree_end"(
      OLD."realm_id", v_tree_id, NULL, NULL, 'system', 'account_deleted', v_now
    );
  END LOOP;
  RETURN OLD;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_end_agent_trees"() FROM PUBLIC;--> statement-breakpoint
CREATE TRIGGER "oauth_clients_end_agent_nodes_on_delete"
  BEFORE DELETE ON "oauth_clients"
  FOR EACH ROW
  EXECUTE FUNCTION "oauth_clients_end_agent_nodes"();--> statement-breakpoint
CREATE TRIGGER "oauth_clients_end_agent_nodes_on_update"
  AFTER UPDATE OF "is_agent", "max_agent_mode", "suspended" ON "oauth_clients"
  FOR EACH ROW
  WHEN (
    (NEW."suspended" AND NOT OLD."suspended")
    OR OLD."is_agent" IS DISTINCT FROM NEW."is_agent"
    OR OLD."max_agent_mode" IS DISTINCT FROM NEW."max_agent_mode"
  )
  EXECUTE FUNCTION "oauth_clients_end_agent_nodes"();--> statement-breakpoint
CREATE TRIGGER "users_end_agent_trees"
  BEFORE DELETE ON "users"
  FOR EACH ROW
  EXECUTE FUNCTION "users_end_agent_trees"();
