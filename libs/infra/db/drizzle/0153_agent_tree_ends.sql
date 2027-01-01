-- #1702 (ADR-014 §6, ADR-015 Decision 1): the end of authority in an Authority
-- Tree, and the record of each.
--
-- agent_tree_end ends a node with everything below it, or the whole tree, and
-- returns how many tokens it marked. Whatever ends authority in a tree calls it.
--
-- It marks (revoked_at, revoked_by, revoke_reason) every row that is not marked
-- yet of the node p_node_id and of each node below it. Rows of expired tokens are
-- marked too: a mint asks the root's first row and every row of a node, however
-- old, whether it is revoked. Without a node, or with the root's, it marks the
-- tree and revokes the tree's refresh tokens, so that no refresh goes on with it.
-- The root's node is known by its node_id, since a root may hold more keys than
-- the one its first row names. A call that marked something writes one row to
-- agent_tree_ends; one that found everything marked writes none. A tree or a node
-- the realm does not have marks nothing. p_jti is the token the caller named, and
-- is only recorded.
--
-- Locks. First the tree's live refresh tokens, also when one node ends, then the
-- root row, then the rest: the order every mint and every purge takes them in.
-- Each mint holds the root row until it commits, so once this function has it no
-- new child can appear, and one read of the tree finds them all. It takes no
-- advisory lock, since it also runs where rows are locked already. A caller that
-- starts from the ledger takes the person's token lock exclusively before the
-- call, as every other end of a refresh family does: a rotation under way commits
-- first, and the next one waits.
--
-- It refuses a REPEATABLE READ or SERIALIZABLE transaction: its snapshot may be
-- older than the last child.
--
-- SECURITY DEFINER: the sign-in pages (web) and the admin API (admin) end grants
-- too, and neither holds a grant on the ledger. Its search_path is pinned, every
-- table is named with its schema, and EXECUTE is revoked from PUBLIC; the per-role
-- grants give it to web, api and admin. Keep its body whole: a later migration
-- that adds to what an end does replaces this function.
--
-- A new table, an index and a new function, which a release before this one never
-- names. Building the index reads the ledger once, and a mint in a tree waits
-- meanwhile. Nothing is rewritten. Forward-only.
CREATE TABLE "agent_tree_ends" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"tree_id" uuid NOT NULL,
	"realm_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"node_id" uuid,
	"jti" uuid,
	"whole_tree" boolean NOT NULL,
	"ended_by" text NOT NULL,
	"reason" text NOT NULL,
	"ended_at" bigint NOT NULL,
	"announced_at" bigint
);
--> statement-breakpoint
ALTER TABLE "agent_tree_ends" ADD CONSTRAINT "agent_tree_ends_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_agent_tree_ends_realm_id" ON "agent_tree_ends" USING btree ("realm_id");--> statement-breakpoint
CREATE INDEX "idx_agent_tree_ends_ended_at" ON "agent_tree_ends" USING btree ("ended_at");--> statement-breakpoint
CREATE INDEX "idx_agent_token_ledger_revoked_expires_at" ON "agent_token_ledger" USING btree ("expires_at") WHERE "agent_token_ledger"."revoked_at" IS NOT NULL;--> statement-breakpoint
CREATE FUNCTION "agent_tree_end"(
  p_realm_id uuid,
  p_tree_id uuid,
  p_node_id uuid,
  p_jti uuid,
  p_ended_by text,
  p_reason text,
  p_at bigint
)
RETURNS integer
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_root record;
  v_whole boolean;
  v_marked integer;
BEGIN
  IF current_setting('transaction_isolation') IN ('repeatable read', 'serializable') THEN
    RAISE EXCEPTION 'agent_tree_end runs in a READ COMMITTED transaction, so that it finds every child'
      USING ERRCODE = 'invalid_transaction_state';
  END IF;

  -- The realm's tree, before anything of it is locked.
  PERFORM 1
     FROM public."agent_token_ledger" l
    WHERE l."realm_id" = p_realm_id
      AND l."tree_id" = p_tree_id
      AND l."kind" = 'root';
  IF NOT FOUND THEN
    RETURN 0;
  END IF;

  PERFORM 1
     FROM public."refresh_tokens" r
    WHERE r."tree_id" = p_tree_id AND NOT r."revoked"
    ORDER BY r."id"
      FOR UPDATE;
  SELECT l."node_id", l."user_id"
    INTO v_root
    FROM public."agent_token_ledger" l
   WHERE l."realm_id" = p_realm_id
     AND l."tree_id" = p_tree_id
     AND l."kind" = 'root'
     FOR UPDATE;
  -- The purge took the tree meanwhile.
  IF NOT FOUND THEN
    RETURN 0;
  END IF;

  v_whole := p_node_id IS NULL OR p_node_id = v_root."node_id";
  IF v_whole THEN
    UPDATE public."refresh_tokens" r
       SET "revoked" = true, "revoked_at" = p_at, "revoked_reason" = p_reason
     WHERE r."tree_id" = p_tree_id AND NOT r."revoked";
  END IF;

  WITH RECURSIVE "children" AS MATERIALIZED (
    SELECT DISTINCT l."parent_node_id", l."node_id"
      FROM public."agent_token_ledger" l
     WHERE NOT v_whole
       AND l."tree_id" = p_tree_id
       AND l."parent_node_id" <> l."node_id"
  ), "ended" AS (
    SELECT p_node_id AS "node_id"
     UNION
    SELECT c."node_id"
      FROM "ended" e JOIN "children" c ON c."parent_node_id" = e."node_id"
  )
  UPDATE public."agent_token_ledger" l
     SET "revoked_at" = p_at, "revoked_by" = p_ended_by, "revoke_reason" = p_reason
   WHERE l."tree_id" = p_tree_id
     AND l."revoked_at" IS NULL
     AND (v_whole OR l."node_id" IN (SELECT e."node_id" FROM "ended" e));
  GET DIAGNOSTICS v_marked = ROW_COUNT;

  IF v_marked > 0 THEN
    INSERT INTO public."agent_tree_ends"
      ("tree_id", "realm_id", "user_id", "node_id", "jti", "whole_tree", "ended_by", "reason", "ended_at")
    VALUES
      (p_tree_id, p_realm_id, v_root."user_id", p_node_id, p_jti, v_whole, p_ended_by, p_reason, p_at);
  END IF;
  RETURN v_marked;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_tree_end"(uuid, uuid, uuid, uuid, text, text, bigint) FROM PUBLIC;
