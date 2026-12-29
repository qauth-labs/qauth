-- The SSF subject sweep (#540) marks a user subject ended once the relation has
-- ended and the fan-out has passed every event about the user, while a delivery
-- about the user still waits. ended_at is that mark; NULL is a live subject, and
-- every row of today is one. The previous release neither reads nor writes it.
--
-- ssf_subject_fan_out_pending: whether the realm's SSF fan-out has yet to pass
-- an event about the user a stream's subject names. It is the first half of
-- ssf_subject_events_pending (migration 0055), for the role that runs the sweep
-- (api), which holds no SELECT on the event store. It shows a boolean and
-- nothing of the events.
--
-- SECURITY DEFINER: it reads the tables as their owner. Its search_path is
-- pinned, and EXECUTE is revoked from PUBLIC; the per-role grants give it to the
-- api role alone. Forward-only.
ALTER TABLE "ssf_stream_subjects" ADD COLUMN "ended_at" bigint;--> statement-breakpoint
CREATE FUNCTION "ssf_subject_fan_out_pending"(p_stream_id uuid, p_subject_id text) RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
      FROM public."ssf_streams" s
      JOIN public."events" e ON e."realm_id" = s."realm_id"
      JOIN public."event_delivery_positions" p
        ON p."realm_id" = e."realm_id" AND p."destination_kind" = 'ssf'
     WHERE s."id" = p_stream_id
       AND e."subject_type" = 'user'
       AND e."subject_id" = p_subject_id
       AND (e."xid", e."seq") > (p."xid", p."seq")
  )
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "ssf_subject_fan_out_pending"(uuid, text) FROM PUBLIC;
