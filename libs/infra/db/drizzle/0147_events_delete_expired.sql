-- #1866 (ADR-019 Decisions 7 and 8, ADR-020 §3): the database holds the rule
-- that an event stays for its realm's retention, and an admin event for at
-- least 90 days. Until now the retention job's code held it: its role had
-- DELETE on `events` and could move a realm's chain anchor to any row.
--
-- events_delete_expired deletes one batch of one realm's events of one
-- category, oldest first, and returns how many it deleted and, when admin
-- events of the chain are among them, the realm's new anchor.
--
-- What goes is older than the realm's own days (realms.user_event_retention_days
-- or realms.admin_event_retention_days), by the database's clock. Never fewer
-- than 90 days count for admin events and 1 for user events, also for a realm
-- whose row is gone. Every argument only narrows this: p_before is the
-- caller's own cut-off (epoch ms), (p_through_xid, p_through_seq) the last
-- position every delivery destination has finished, and p_limit is held to
-- 0..10000. STRICT: a NULL argument deletes nothing.
--
-- Rows outside the admin chain go first: every user event, and the admin
-- events written before migration 0032. The admin chain loses only its start.
-- p_chain lists the `seq` of the rows the caller has checked against their
-- hashes, from the oldest on. The function reads the chain itself and takes a
-- row only while it is the next one of p_chain and its prev_hash is the hash
-- of the row before it, the anchor's for the first. A list that skips a row,
-- or a row that does not link, fails the whole call. It stops before the first
-- row that is too young or not finished, and before the newest one, which
-- never goes. The last row deleted becomes the anchor, in the same
-- transaction and only forward.
--
-- It takes the realm's retention lock, which the job holds already, so two
-- calls for one realm run one after the other. It refuses a REPEATABLE READ or
-- SERIALIZABLE transaction: a snapshot from before an operator lengthened a
-- realm's retention would still apply the shorter one.
--
-- SECURITY DEFINER: the retention role reads `events` and
-- `event_chain_anchors` and writes neither. The function limits that role, not
-- the owner of the tables. Its search_path is pinned, the tables are named
-- with their schema, and EXECUTE is revoked from PUBLIC; the per-role grants
-- give it to the delivery role alone.
--
-- A new function: nothing is rewritten. The per-role grants of this release
-- take DELETE on `events` and the writes of `event_chain_anchors` from the
-- delivery role, so during a rolling upgrade a delivery node of the release
-- before it deletes no event, and its job fails each hour until the node runs
-- this one. Forward-only.
CREATE FUNCTION "events_delete_expired"(
  p_realm_id uuid,
  p_category text,
  p_before bigint,
  p_through_xid xid8,
  p_through_seq bigint,
  p_limit integer,
  p_chain bigint[]
)
RETURNS TABLE ("deleted" integer, "anchor_seq" bigint, "anchor_hash" bytea)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_limit integer := least(greatest(p_limit, 0), 10000);
  v_days integer;
  v_before bigint;
  v_deleted integer;
  v_head bigint;
  v_prev bytea;
  v_row record;
  v_taken integer := 0;
  v_last bigint;
  v_rows integer;
BEGIN
  IF p_category NOT IN ('user', 'admin') THEN
    RAISE EXCEPTION 'events_delete_expired: % is no event category', p_category
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF current_setting('transaction_isolation') IN ('repeatable read', 'serializable') THEN
    RAISE EXCEPTION 'events_delete_expired runs in a READ COMMITTED transaction, so that it reads the realm''s retention of now'
      USING ERRCODE = 'invalid_transaction_state';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('qauth:events:retention:' || p_realm_id::text, 0));

  -- No row leaves v_days NULL, which greatest() ignores.
  SELECT CASE p_category WHEN 'admin' THEN r."admin_event_retention_days"
                         ELSE r."user_event_retention_days" END
    INTO v_days
    FROM public."realms" r
   WHERE r."id" = p_realm_id;
  v_days := greatest(v_days, CASE p_category WHEN 'admin' THEN 90 ELSE 1 END);
  v_before := least(p_before, (EXTRACT(EPOCH FROM now()) * 1000)::bigint - v_days::bigint * 86400000);

  DELETE FROM public."events" e
   WHERE e."seq" IN (
     SELECT w."seq"
       FROM public."events" w
      WHERE w."realm_id" = p_realm_id
        AND w."category" = p_category
        AND w."hash" IS NULL
        AND w."time" < v_before
        AND (w."xid", w."seq") <= (p_through_xid, p_through_seq)
      ORDER BY w."time"
      LIMIT v_limit
   );
  GET DIAGNOSTICS v_deleted = ROW_COUNT;

  IF p_category = 'admin' AND v_deleted < v_limit AND cardinality(p_chain) > 0 THEN
    SELECT a."hash" INTO v_prev
      FROM public."event_chain_anchors" a
     WHERE a."realm_id" = p_realm_id;
    v_prev := coalesce(v_prev, decode(repeat('00', 32), 'hex'));
    SELECT e."seq" INTO v_head
      FROM public."events" e
     WHERE e."realm_id" = p_realm_id AND e."hash" IS NOT NULL
     ORDER BY e."seq" DESC
     LIMIT 1;

    FOR v_row IN
      SELECT e."seq", e."xid", e."time", e."prev_hash", e."hash"
        FROM public."events" e
       WHERE e."realm_id" = p_realm_id AND e."hash" IS NOT NULL
       ORDER BY e."seq"
       LIMIT least(v_limit - v_deleted, cardinality(p_chain))
    LOOP
      IF v_row."seq" IS DISTINCT FROM p_chain[v_taken + 1]
         OR v_row."prev_hash" IS DISTINCT FROM v_prev THEN
        RAISE EXCEPTION 'events_delete_expired: admin event at seq % of realm % is not the next one listed, or does not follow the one before it; nothing was deleted', v_row."seq", p_realm_id
          USING ERRCODE = 'check_violation',
                CONSTRAINT = 'events_delete_expired_chain';
      END IF;
      EXIT WHEN v_row."seq" = v_head
             OR v_row."time" >= v_before
             OR (v_row."xid", v_row."seq") > (p_through_xid, p_through_seq);
      v_taken := v_taken + 1;
      v_last := v_row."seq";
      v_prev := v_row."hash";
    END LOOP;

    IF v_taken > 0 THEN
      INSERT INTO public."event_chain_anchors" AS a ("realm_id", "seq", "hash", "updated_at")
      VALUES (p_realm_id, v_last, v_prev, (EXTRACT(EPOCH FROM now()) * 1000)::bigint)
      ON CONFLICT ("realm_id") DO UPDATE
         SET "seq" = excluded."seq", "hash" = excluded."hash", "updated_at" = excluded."updated_at"
       WHERE a."seq" < excluded."seq";
      GET DIAGNOSTICS v_rows = ROW_COUNT;
      IF v_rows <> 1 THEN
        RAISE EXCEPTION 'events_delete_expired: the chain anchor of realm % is already past seq %; nothing was deleted', p_realm_id, v_last
          USING ERRCODE = 'check_violation',
                CONSTRAINT = 'events_delete_expired_chain';
      END IF;
      DELETE FROM public."events" e
       WHERE e."realm_id" = p_realm_id AND e."seq" = ANY (p_chain[1:v_taken]);
      GET DIAGNOSTICS v_rows = ROW_COUNT;
      IF v_rows <> v_taken THEN
        RAISE EXCEPTION 'events_delete_expired: deleted % of % admin events of realm %; nothing was deleted', v_rows, v_taken, p_realm_id
          USING ERRCODE = 'check_violation',
                CONSTRAINT = 'events_delete_expired_chain';
      END IF;
      RETURN QUERY SELECT v_deleted + v_taken, v_last, v_prev;
      RETURN;
    END IF;
  END IF;
  RETURN QUERY SELECT v_deleted, NULL::bigint, NULL::bytea;
END
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_delete_expired"(uuid, text, bigint, xid8, bigint, integer, bigint[]) FROM PUBLIC;
