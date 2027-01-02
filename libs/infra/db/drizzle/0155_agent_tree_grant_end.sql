-- #1711 (ADR-014 §6, ADR-015 Decision 1): the end of a root's grant ends its
-- Authority Tree.
--
-- A tree lives on the refresh tokens of its root. A transaction that revokes one
-- of them and leaves the tree none that is live ends the whole tree when it
-- commits, with the reason the token was revoked for, by `agent_tree_end`. Whoever
-- writes the revocation: each method of the refresh token repository, a script of
-- an operator, an UPDATE by hand. A walk that fails fails the transaction, so the
-- grant and its tree end together or neither does.
--
-- Live is a token that is not revoked and has not expired. A rotation has written
-- its successor when it commits, so it ends nothing, and a token that is deleted,
-- as the purge deletes expired ones, fires no trigger. A rotation by a process of
-- an earlier release writes a successor without a `tree_id`. That one does not keep
-- the tree alive: it is revoked with it, since no end of the tree would reach what
-- it gives.
--
-- A constraint trigger, deferred to the commit, as users_not_valid_before_at_commit
-- is. What agent_tree_end revokes fires it once more, and that call finds
-- everything ended and records nothing.
--
-- Locks. The transaction holds the rows it revoked, and every end of a tree takes
-- the tree's live refresh tokens before its root row: two ends of one tree do not
-- wait for each other, also where an admin's change holds the lock of the audit
-- chain by now. It takes no advisory lock: whoever ends many families holds the
-- person's, the client's or the realm's token lock already, and a revocation of one
-- token works on the row that a rotation needs too. Postgres counts no
-- statement_timeout at a commit, but it does count lock_timeout: that one is raised
-- here as for other bulk work, so that no wait for the root row keeps a grant alive.
--
-- SECURITY DEFINER: the sign-in pages (web) and the admin API (admin) revoke
-- refresh tokens and hold no grant on the ledger. EXECUTE is revoked from PUBLIC,
-- and a trigger needs none.
--
-- The index of a tree's tokens leaves out the revoked ones. Each rotation asks it
-- for a live token now, and the rotated ones stay as long as their family lives.
--
-- A new function and a new trigger, which a release before this one never names, and
-- an index that each query of that one can use as well. Nothing is rewritten. The
-- statements on refresh_tokens come last, since the runner holds their lock to the
-- commit: building the index reads the table once, and until then whatever reads or
-- writes a refresh token waits. A later migration that revokes refresh tokens leaves trigger events
-- pending until the commit, and the migrator applies every pending migration in one
-- transaction: nothing after it in that transaction may ALTER or TRUNCATE
-- "refresh_tokens" (55006). Forward-only.
CREATE FUNCTION "refresh_tokens_end_tree_at_commit"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_now bigint := floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
  -- An UPDATE by hand may give none.
  v_reason text := coalesce(NEW."revoked_reason", 'unknown');
  v_realm_id uuid;
  v_lock_timeout interval;
BEGIN
  IF EXISTS (
    SELECT 1
      FROM public."refresh_tokens" r
     WHERE r."tree_id" = NEW."tree_id"
       AND NOT r."revoked"
       AND r."expires_at" > v_now
  ) THEN
    RETURN NULL;
  END IF;

  -- It only raises: a longer limit, or none, stays as the operator set it. Not read
  -- from pg_settings, which costs more than the walk of a small tree.
  v_lock_timeout := current_setting('lock_timeout')::interval;
  IF v_lock_timeout > interval '0' AND v_lock_timeout < interval '1 hour' THEN
    PERFORM set_config('lock_timeout', '3600000', true);
  END IF;

  UPDATE public."refresh_tokens" r
     SET "revoked" = true, "revoked_at" = v_now, "revoked_reason" = v_reason
   WHERE r."family_id" = NEW."family_id"
     AND r."tree_id" IS NULL
     AND NOT r."revoked";

  SELECT l."realm_id"
    INTO v_realm_id
    FROM public."agent_token_ledger" l
   WHERE l."tree_id" = NEW."tree_id"
     AND l."kind" = 'root';
  -- None once the purge took the tree, or its realm is being deleted.
  IF FOUND THEN
    PERFORM public."agent_tree_end"(
      v_realm_id, NEW."tree_id", NULL, NULL, 'system', v_reason, v_now
    );
  END IF;
  RETURN NULL;
END;
$$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION "refresh_tokens_end_tree_at_commit"() FROM PUBLIC;--> statement-breakpoint
DROP INDEX "idx_refresh_tokens_tree_id";--> statement-breakpoint
CREATE INDEX "idx_refresh_tokens_tree_id" ON "refresh_tokens" USING btree ("tree_id") WHERE "refresh_tokens"."tree_id" IS NOT NULL AND NOT "refresh_tokens"."revoked";--> statement-breakpoint
CREATE CONSTRAINT TRIGGER "refresh_tokens_end_tree_at_commit"
  AFTER UPDATE OF "revoked" ON "refresh_tokens"
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  WHEN (NEW."tree_id" IS NOT NULL AND NOT OLD."revoked" AND NEW."revoked")
  EXECUTE FUNCTION "refresh_tokens_end_tree_at_commit"();
