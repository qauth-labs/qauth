-- #689 (ADR-018 §3, ADR-020 §3): the account security log, device
-- recognition and "this wasn't me".
--
-- user_devices: the browsers that signed in to each account. At every
-- browser sign-in the auth server sets a signed `__Host-` device cookie that
-- holds a random device id, and keeps one row per account and device, keyed
-- by the SHA-256 of the id bound to the account (never the id; one browser
-- leaves unrelated hashes in two accounts). A sign-in from a browser the
-- account has no row for is a new device: `user.new_device_seen`. The web
-- role writes it at sign-in; nothing else reads it. A new, empty table.
--
-- The security log is read from the event store, which the roles that write
-- it cannot read (#827). Three SECURITY DEFINER functions give the account
-- API, on `api`, one account's own events and nothing else:
--
-- events_security_log_page: one account's user events of a realm, newest
-- first, at or after a time (the realm's user-event retention), before a
-- (time, id) cursor, at most 1000, as events_read_page. Which events:
-- `p_matches`, a JSON array of {"type": <event type>, "data": <object>?};
-- an event matches an element of its type whose `data`, when given, its
-- data contains (`@>`), so the log's allowlist and its rules for which
-- events of a type it lists (a refused TOTP code, not a refused password)
-- are applied before the limit, and a page is never short of matching rows.
-- Served by idx_events_subject_id.
--
-- events_security_log_entry: one event by id, when it is one of the
-- account's user events in the realm: the entry "this wasn't me" names.
--
-- events_security_log_reported: of the session ids given, those a report of
-- the account (an event of `p_report_type`, `user.sign_in_reported`) names in
-- its data's `sid`: the sign-ins already reported, which are reportable no
-- more.
--
-- Their search_path is pinned, the table is named with its schema, and
-- EXECUTE is revoked from PUBLIC; the per-role grants give them to `api`.
-- Three new functions and a new table: nothing is rewritten, nothing the
-- release before this one uses changes, so a rolling upgrade is safe.
-- Forward-only.
CREATE TABLE "user_devices" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"device_hash" varchar(64) NOT NULL,
	"first_seen_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"last_seen_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "user_devices_device_hash_sha256" CHECK ("user_devices"."device_hash" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "user_devices_seen_in_order" CHECK ("user_devices"."last_seen_at" >= "user_devices"."first_seen_at")
);
--> statement-breakpoint
ALTER TABLE "user_devices" ADD CONSTRAINT "user_devices_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_devices" ADD CONSTRAINT "user_devices_user_realm_fk" FOREIGN KEY ("user_id","realm_id") REFERENCES "public"."users"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "idx_user_devices_user_device_unique" ON "user_devices" USING btree ("user_id","device_hash");--> statement-breakpoint
CREATE INDEX "idx_user_devices_user_last_seen" ON "user_devices" USING btree ("user_id","last_seen_at");--> statement-breakpoint
CREATE INDEX "idx_user_devices_realm_id" ON "user_devices" USING btree ("realm_id");--> statement-breakpoint
CREATE FUNCTION "events_security_log_page"(
  p_realm_id uuid,
  p_user_id text,
  p_matches jsonb,
  p_from_time bigint,
  p_before_time bigint,
  p_before_id uuid,
  p_limit integer
)
RETURNS SETOF public."events"
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT e.*
    FROM public."events" e
   WHERE e."subject_id" = p_user_id
     AND e."subject_type" = 'user'
     AND e."realm_id" = p_realm_id
     AND e."category" = 'user'
     AND e."time" >= p_from_time
     AND (
       p_before_time IS NULL
       OR (e."time", e."id") < (p_before_time, p_before_id)
     )
     AND EXISTS (
       SELECT 1
         FROM jsonb_array_elements(
                CASE WHEN jsonb_typeof(p_matches) = 'array' THEN p_matches ELSE '[]'::jsonb END
              ) AS m("match")
        WHERE e."type" = m."match" ->> 'type'
          AND (
            (m."match" -> 'data') IS NULL
            OR e."data" @> (m."match" -> 'data')
          )
     )
   ORDER BY e."time" DESC, e."id" DESC
   LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_security_log_page"(uuid, text, jsonb, bigint, bigint, uuid, integer) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "events_security_log_entry"(
  p_realm_id uuid,
  p_user_id text,
  p_event_id uuid
)
RETURNS SETOF public."events"
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT e.*
    FROM public."events" e
   WHERE e."id" = p_event_id
     AND e."realm_id" = p_realm_id
     AND e."subject_type" = 'user'
     AND e."subject_id" = p_user_id
     AND e."category" = 'user'
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_security_log_entry"(uuid, text, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "events_security_log_reported"(
  p_realm_id uuid,
  p_user_id text,
  p_report_type text,
  p_sids text[]
)
RETURNS TABLE ("sid" text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT DISTINCT e."data" ->> 'sid'
    FROM public."events" e
   WHERE e."subject_id" = p_user_id
     AND e."subject_type" = 'user'
     AND e."realm_id" = p_realm_id
     AND e."category" = 'user'
     AND e."type" = p_report_type
     AND (e."data" ->> 'sid') = ANY (p_sids)
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_security_log_reported"(uuid, text, text, text[]) FROM PUBLIC;
