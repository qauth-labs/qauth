-- #539: the cursor-based event API reads a realm's events, in (xid, seq)
-- order, from a cursor, and tells a reader whose cursor is older than what
-- retention has deleted (ADR-018 §3, ADR-019 Decisions 7 and 8).
--
-- event_retention_marks: per realm and category, the position of the newest
-- row the retention job (#536) deleted. The job moves it forward in the
-- transaction that deletes the rows; the API compares a cursor with it in
-- the statement that reads the page. It holds positions, no event. `delivery`,
-- which runs the retention job, reads and writes it; `admin` reads it.
--
-- events_read_page: one page of a realm's events, read as the table's owner,
-- since a role that writes events holds INSERT on `events` and no SELECT
-- (#827, ADR-019 Decision 7: the roles that write the log only insert into
-- it). `admin`, which serves the event API, executes it.
--
-- A new, empty table and a new function: nothing is rewritten, and a release
-- before this one never names them, so the migration is safe during a rolling
-- upgrade. A retention job of the previous release deletes without moving the
-- marks until its node is upgraded; the API is new in this release, so no
-- cursor predates it. Forward-only. The function is custom: drizzle-kit models
-- no function.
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
-- (p_after_xid, p_after_seq) and below p_before_xid, in (xid, seq) order,
-- narrowed by each filter that is not NULL: the types, the category, the
-- subject id, the client id and the earliest time (epoch ms). p_limit is held
-- to 0..1000.
--
-- The caller passes its read's horizon, its snapshot's xmin, as p_before_xid:
-- every transaction below it has ended, so no row can still appear before
-- the last one returned. STABLE, so the query runs in the calling statement's
-- snapshot: the rows, the horizon and the retention marks the caller reads
-- beside it are one view of the table.
--
-- SECURITY DEFINER: it reads the table as its owner, one realm per call, and
-- returns only what the event API returns. Its search_path is pinned, the
-- table is named with its schema, and EXECUTE is revoked from PUBLIC; the
-- per-role grants give it to `admin`.
CREATE FUNCTION "events_read_page"(
  p_realm_id uuid,
  p_after_xid xid8,
  p_after_seq bigint,
  p_before_xid xid8,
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
    FROM public."events" e
   WHERE e."realm_id" = p_realm_id
     AND (e."xid", e."seq") > (p_after_xid, p_after_seq)
     AND e."xid" < p_before_xid
     AND (p_types IS NULL OR e."type" = ANY (p_types))
     AND (p_category IS NULL OR e."category" = p_category)
     AND (p_subject_id IS NULL OR e."subject_id" = p_subject_id)
     AND (p_client_id IS NULL OR e."client_id" = p_client_id)
     AND (p_from_time IS NULL OR e."time" >= p_from_time)
   ORDER BY e."xid", e."seq"
   LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_read_page"(uuid, xid8, bigint, xid8, integer, text[], text, text, text, bigint) FROM PUBLIC;