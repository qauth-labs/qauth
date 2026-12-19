-- #706 (ADR-020 §3): the admin console's event viewers read a realm's events
-- through the event API (#539), filtered by what migration 0084's
-- events_read_page cannot filter by, and show how far back each category
-- reaches.
--
-- events_read_page, with thirteen arguments: the read of 0084, with four
-- more filters, each skipped when NULL: the actor's id, the request's IP
-- address, an admin event's target, and the end of a time range (epoch ms,
-- exclusive). Within the same window of 5000 rows after the position, so one
-- call still never scans more than that, and the same position rule: the
-- filters never move where a reader reads on from. The address is compared
-- as `inet`, so two spellings of one IPv6 address match; a stored value that
-- is not an address matches nothing. The target is an admin event's own:
-- the `data.target.id` of an admin change, or the subject of an admin event
-- that names one, such as `user.disabled`.
--
-- events_oldest_kept: the time of the oldest event each category of a realm
-- still holds, NULL for a category that holds none. One descent of
-- idx_events_retention (realm_id, category, time) per category.
--
-- Both are SECURITY DEFINER, as 0084's: they read `events` as its owner, one
-- realm per call, and return only what the event API returns, since the
-- roles that write the log hold no SELECT on it (#827). Their search_path is
-- pinned, the table is named with its schema, and EXECUTE is revoked from
-- PUBLIC; the per-role grants give them to `admin`.
--
-- Two new functions: nothing is rewritten, and the release before this one
-- never names them. It calls 0084's events_read_page, with nine arguments,
-- which this migration leaves as it is, so a rolling upgrade is safe. A
-- later release may drop that one once no node calls it. Forward-only.
CREATE FUNCTION "events_read_page"(
  p_realm_id uuid,
  p_after_xid xid8,
  p_after_seq bigint,
  p_limit integer,
  p_types text[],
  p_category text,
  p_subject_id text,
  p_client_id text,
  p_from_time bigint,
  p_actor_id text,
  p_request_ip text,
  p_target_id text,
  p_to_time bigint
)
RETURNS SETOF public."events"
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT e.*
    FROM (
      SELECT w.*
        FROM public."events" w
       WHERE w."realm_id" = p_realm_id
         AND (w."xid", w."seq") > (p_after_xid, p_after_seq)
         AND w."xid" < pg_snapshot_xmin(pg_current_snapshot())
       ORDER BY w."xid", w."seq"
       LIMIT 5000
    ) e
   WHERE (p_types IS NULL OR e."type" = ANY (p_types))
     AND (p_category IS NULL OR e."category" = p_category)
     AND (p_subject_id IS NULL OR e."subject_id" = p_subject_id)
     AND (p_client_id IS NULL OR e."client_id" = p_client_id)
     AND (p_from_time IS NULL OR e."time" >= p_from_time)
     AND (p_actor_id IS NULL OR e."actor_id" = p_actor_id)
     AND (
       p_request_ip IS NULL
       OR CASE
            WHEN pg_input_is_valid(e."request_ip", 'inet')
            THEN e."request_ip"::inet = p_request_ip::inet
            ELSE false
          END
     )
     AND (
       p_target_id IS NULL
       OR (
         e."category" = 'admin'
         AND ((e."data" -> 'target' ->> 'id') = p_target_id OR e."subject_id" = p_target_id)
       )
     )
     AND (p_to_time IS NULL OR e."time" < p_to_time)
   ORDER BY e."xid", e."seq"
   LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint, text, text, text, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "events_oldest_kept"(p_realm_id uuid)
RETURNS TABLE ("category" text, "time" bigint)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT c."category",
         (SELECT min(e."time")
            FROM public."events" e
           WHERE e."realm_id" = p_realm_id
             AND e."category" = c."category")
    FROM (VALUES ('user'::text), ('admin'::text)) AS c("category")
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_oldest_kept"(uuid) FROM PUBLIC;
