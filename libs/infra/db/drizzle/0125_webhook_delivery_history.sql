-- #1509 (ADR-020 §4): the admin console shows a webhook subscription's
-- delivery history with each event's type, filtered by result and by type.
--
-- event_deliveries_read_history: one page of a subscription's deliveries,
-- newest first, each with the type of its event. p_status and p_event_types
-- each narrow the page, and are skipped when NULL. Like events_read_page
-- (0084, 0115), one call reads at most a window of 5000 deliveries after the
-- position, so a filter that few deliveries match never reads the whole
-- history. The window's last row is answered even when the filters leave it
-- out: "window_end" says it is that row, "matches" whether it belongs on the
-- page, and the reader reads on from it.
--
-- SECURITY DEFINER: the roles that write `events` hold no SELECT on it
-- (#827), so `admin` cannot join it. The function reads it as its owner and
-- returns the event's type and nothing else of it, for the webhook
-- deliveries of one subscription in one realm. Its search_path is pinned,
-- the tables are named with their schema, and EXECUTE is revoked from
-- PUBLIC; the per-role grants give it to `admin`.
--
-- A new function: nothing is rewritten, and the release before this one
-- never names it, so a rolling upgrade is safe. Forward-only.
CREATE FUNCTION "event_deliveries_read_history"(
  p_realm_id uuid,
  p_subscription_id uuid,
  p_before_at bigint,
  p_before_id uuid,
  p_limit integer,
  p_status text,
  p_event_types text[]
)
RETURNS TABLE (
  "id" uuid,
  "event_id" uuid,
  "event_type" text,
  "status" text,
  "attempt_count" integer,
  "next_attempt_at" bigint,
  "last_status_code" smallint,
  "last_error_class" text,
  "created_at" bigint,
  "updated_at" bigint,
  "finished_at" bigint,
  "matches" boolean,
  "window_end" boolean
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT h."id", h."event_id", h."event_type", h."status", h."attempt_count",
         h."next_attempt_at", h."last_status_code", h."last_error_class",
         h."created_at", h."updated_at", h."finished_at", h."matches",
         h."place" = 5000
    FROM (
      SELECT w.*,
             e."type"::text AS "event_type",
             (p_status IS NULL OR w."status" = p_status)
               AND (p_event_types IS NULL OR e."type" = ANY (p_event_types)) AS "matches"
        FROM (
          SELECT d.*,
                 row_number() OVER (ORDER BY d."created_at" DESC, d."id" DESC) AS "place"
            FROM public."event_deliveries" d
           WHERE d."destination_kind" = 'webhook'
             AND d."destination_id" = p_subscription_id::text
             AND d."realm_id" = p_realm_id
             AND (d."created_at", d."id") < (
               coalesce(p_before_at, 9223372036854775807),
               coalesce(p_before_id, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::uuid)
             )
           ORDER BY d."created_at" DESC, d."id" DESC
           LIMIT 5000
        ) w
        JOIN public."events" e ON e."id" = w."event_id"
    ) h
   WHERE h."matches" OR h."place" = 5000
   ORDER BY h."created_at" DESC, h."id" DESC
   LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "event_deliveries_read_history"(uuid, uuid, bigint, uuid, integer, text, text[]) FROM PUBLIC;
