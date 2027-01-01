-- #1868: releases before 0.4.2 answered the event API's position as plain text:
-- a transaction number and a sequence number of the whole database. Later ones
-- seal it, and still read a plain one that a reader stored. Nothing
-- authenticates a plain one, so a reader could make positions up and find by
-- trial where the two counters stand.
--
-- event_plain_cursor_limits: one row, the number of this migration's own
-- transaction. The event API refuses a plain position with a greater one, so
-- trials say nothing of what happens after the upgrade. While this
-- transaction is open no read's horizon lies after it, so every position that
-- was answered before it commits is at or before the limit, and is still read.
-- One that a node of the previous release answers later may lie after it, and
-- the new release then refuses it. `admin`, which serves the event API, reads
-- the row; nothing but this migration writes it.
--
-- A new table that no other release names: nothing is rewritten or locked, and
-- the migration is safe during a rolling upgrade. Forward-only.
CREATE TABLE "event_plain_cursor_limits" (
	"only_row" boolean PRIMARY KEY DEFAULT true NOT NULL,
	"xid" "xid8" NOT NULL,
	"created_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "event_plain_cursor_limits_one_row" CHECK ("event_plain_cursor_limits"."only_row")
);
--> statement-breakpoint
INSERT INTO "event_plain_cursor_limits" ("xid") VALUES (pg_current_xact_id());
