-- #539: the cursor-based event API reads a realm's events, in (xid, seq)
-- order, from a cursor, and tells a reader whose cursor is older than what
-- retention has deleted (ADR-018 §3, ADR-019 Decisions 7 and 8).
--
-- event_retention_marks: per realm and category, the position of the newest
-- event deleted. A trigger on `events` moves it forward in every statement
-- that deletes rows, as the table's owner, so it moves with every deletion,
-- the retention job's (#536) or any other, and no role writes it. The API
-- compares a cursor with it in the statement that reads the page. `admin`,
-- which serves the event API, reads it.
--
-- events_read_page and events_read_window_end: one page of a realm's events,
-- read as the table's owner, since a role that writes events holds INSERT on
-- `events` and no SELECT (#827, ADR-019 Decision 7: the roles that write the
-- log only insert into it). `admin` executes them.
--
-- A new, empty table, two new functions and a trigger that only writes that
-- table: nothing is rewritten, and a release before this one never names
-- them, so the migration is safe during a rolling upgrade. The trigger moves
-- the marks for a retention job of the previous release too, so a cursor
-- handed out during the upgrade is never passed by a deletion it is not told
-- of. Forward-only. The functions and the trigger are custom: drizzle-kit
-- models neither.
CREATE TABLE "event_retention_marks" (
	"realm_id" uuid NOT NULL,
	"category" varchar(16) NOT NULL,
	"xid" "xid8" NOT NULL,
	"seq" bigint NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "event_retention_marks_pkey" PRIMARY KEY("realm_id","category"),
	CONSTRAINT "event_retention_marks_category_known" CHECK ("event_retention_marks"."category" in ('user', 'admin')),
	CONSTRAINT "event_retention_marks_seq_positive" CHECK ("event_retention_marks"."seq" >= 1)
);
--> statement-breakpoint
-- events_read_page: up to p_limit rows of p_realm_id after the position
-- (p_after_xid, p_after_seq), in (xid, seq) order, below the horizon,
-- narrowed by each filter that is not NULL: the types, the category, the
-- subject id, the client id and the earliest time (epoch ms). p_limit is held
-- to 0..1000.
--
-- The horizon is the xmin of the snapshot the function runs in: every
-- transaction below it has ended, so no row can still appear before the last
-- one returned, and a caller cannot read past it. STABLE, so the query runs
-- in the calling statement's snapshot: the rows, the horizon and the
-- retention marks the caller reads beside them are one view of the table.
--
-- The filters apply within a window of the 5000 rows after the position, so
-- one call never scans more than that, whatever the filters match:
-- events_read_window_end names where the window ends, and a short page reads
-- on from there.
--
-- SECURITY DEFINER: it reads the table as its owner, one realm per call, and
-- returns only what the event API returns. Its search_path is pinned, the
-- table is named with its schema, and EXECUTE is revoked from PUBLIC; the
-- per-role grants give it to `admin`.
CREATE FUNCTION "events_read_page"(
  p_realm_id uuid,
  p_after_xid xid8,
  p_after_seq bigint,
  p_limit integer,
  p_types text[],
  p_category text,
  p_subject_id text,
  p_client_id text,
  p_from_time bigint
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
   ORDER BY e."xid", e."seq"
   LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint) FROM PUBLIC;--> statement-breakpoint
-- events_read_window_end: the position of the last row of the window
-- events_read_page scans from (p_after_xid, p_after_seq), the 5000th row of
-- p_realm_id after it below the horizon, or no row when fewer are there. A
-- page shorter than its limit has returned every row of the window the
-- filters match, so the reader reads on from here. STABLE and SECURITY
-- DEFINER, as events_read_page, and in the same snapshot when called in the
-- same statement.
CREATE FUNCTION "events_read_window_end"(p_realm_id uuid, p_after_xid xid8, p_after_seq bigint)
RETURNS TABLE ("xid" xid8, "seq" bigint)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT w."xid", w."seq"
    FROM public."events" w
   WHERE w."realm_id" = p_realm_id
     AND (w."xid", w."seq") > (p_after_xid, p_after_seq)
     AND w."xid" < pg_snapshot_xmin(pg_current_snapshot())
   ORDER BY w."xid", w."seq"
  OFFSET 4999
   LIMIT 1
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_read_window_end"(uuid, xid8, bigint) FROM PUBLIC;--> statement-breakpoint
-- events_move_retention_marks: after a statement deletes rows of `events`,
-- move each realm's and category's mark forward to the newest row deleted,
-- never back. SECURITY DEFINER, so the deleting role needs no grant on the
-- marks; a trigger function, which no one calls directly.
CREATE FUNCTION "events_move_retention_marks"()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  INSERT INTO public."event_retention_marks" AS m ("realm_id", "category", "xid", "seq", "updated_at")
  SELECT DISTINCT ON (g."realm_id", g."category")
         g."realm_id", g."category", g."xid", g."seq", EXTRACT(EPOCH FROM now())::bigint * 1000
    FROM gone g
   ORDER BY g."realm_id", g."category", g."xid" DESC, g."seq" DESC
  ON CONFLICT ("realm_id", "category") DO UPDATE
     SET "xid" = excluded."xid", "seq" = excluded."seq", "updated_at" = excluded."updated_at"
   WHERE (m."xid", m."seq") < (excluded."xid", excluded."seq");
  RETURN NULL;
END
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_move_retention_marks"() FROM PUBLIC;--> statement-breakpoint
CREATE TRIGGER "events_move_retention_marks"
  AFTER DELETE ON "events"
  REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT
  EXECUTE FUNCTION "events_move_retention_marks"();
