-- #1659 (ADR-014 §6): poll delivery (RFC 8936) for the Shared Signals
-- Framework transmitter.
--
-- ssf_streams takes `urn:ietf:rfc:8936` as a delivery method. A poll stream has
-- no `endpoint_url`: its address is QAuth's own. A push stream still needs one,
-- which ssf_streams_endpoint_url_of_push holds now that the column is nullable.
-- Both CHECKs accept every row the previous release writes; it reads a poll
-- stream as one it cannot reach, so create one only once every node is upgraded.
--
-- ssf_poll_sets: the signed SETs that wait for a poll stream's receiver. They go
-- with their stream.
--
-- Two functions change a delivery whose SET waits, so that the role that answers
-- a poll (api) holds no UPDATE on event_deliveries. Each reaches only the SETs
-- that wait on the stream it is given:
--
-- ssf_poll_sets_fail: the receiver reported an error for these SETs, or their
-- time ran out. It deletes them and marks their deliveries failed, with the
-- error class of each, where the stream's status shows a failed push. It returns
-- how many it deleted.
--
-- ssf_poll_sets_requeue: the stream was paused, or changed to push. It gives the
-- SETs nobody acknowledged back to the delivery queue, without the attempt that
-- stored them, and deletes them here: they are signed again when they are sent.
-- A SET whose event the retention job has deleted has no delivery left, and
-- stays. It returns how many it gave back.
--
-- Both lock the SETs first, in `jti` order, and the deliveries after them, so
-- two that meet on one stream wait for each other and never deadlock.
--
-- SECURITY DEFINER: each runs as the tables' owner. Its search_path is pinned,
-- and EXECUTE is revoked from PUBLIC; the per-role grants give it to the api
-- role alone. Expand only, apart from the two CHECKs. Forward-only.
CREATE TABLE "ssf_poll_sets" (
	"stream_id" uuid NOT NULL,
	"jti" uuid NOT NULL,
	"compact_set" text NOT NULL,
	"pqc_signatures" jsonb,
	"created_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"expires_at" bigint NOT NULL,
	CONSTRAINT "ssf_poll_sets_pk" PRIMARY KEY("stream_id","jti"),
	CONSTRAINT "ssf_poll_sets_compact_set_not_empty" CHECK ("ssf_poll_sets"."compact_set" <> '')
);
--> statement-breakpoint
ALTER TABLE "ssf_streams" DROP CONSTRAINT "ssf_streams_delivery_method_known";--> statement-breakpoint
ALTER TABLE "ssf_streams" ALTER COLUMN "endpoint_url" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "ssf_poll_sets" ADD CONSTRAINT "ssf_poll_sets_stream_id_ssf_streams_id_fk" FOREIGN KEY ("stream_id") REFERENCES "public"."ssf_streams"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_ssf_poll_sets_expires_at" ON "ssf_poll_sets" USING btree ("expires_at");--> statement-breakpoint
ALTER TABLE "ssf_streams" ADD CONSTRAINT "ssf_streams_endpoint_url_of_push" CHECK (("ssf_streams"."delivery_method" = 'urn:ietf:rfc:8935') = ("ssf_streams"."endpoint_url" is not null));--> statement-breakpoint
ALTER TABLE "ssf_streams" ADD CONSTRAINT "ssf_streams_delivery_method_known" CHECK ("ssf_streams"."delivery_method" in ('urn:ietf:rfc:8935', 'urn:ietf:rfc:8936'));--> statement-breakpoint
CREATE FUNCTION "ssf_poll_sets_fail"(
  p_stream_id uuid,
  p_jtis uuid[],
  p_error_classes text[],
  p_now bigint
)
RETURNS integer
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  WITH "reported" AS (
    SELECT DISTINCT ON (r."jti") r."jti", r."error_class"
      FROM unnest(p_jtis, p_error_classes) AS r("jti", "error_class")
     WHERE r."jti" IS NOT NULL AND r."error_class" IS NOT NULL
     ORDER BY r."jti"
  ), "waiting" AS (
    SELECT p."jti", r."error_class"
      FROM public."ssf_poll_sets" p
      JOIN "reported" r ON r."jti" = p."jti"
     WHERE p."stream_id" = p_stream_id
     ORDER BY p."jti"
       FOR UPDATE OF p
  ), "gone" AS (
    DELETE FROM public."ssf_poll_sets" p
     USING "waiting" w
     WHERE p."stream_id" = p_stream_id AND p."jti" = w."jti"
    RETURNING p."jti", w."error_class"
  ), "marked" AS (
    UPDATE public."event_deliveries" d
       SET "status" = 'failed',
           "last_status_code" = NULL,
           "last_error_class" = g."error_class",
           "finished_at" = p_now,
           "updated_at" = p_now
      FROM "gone" g
     WHERE d."event_id" = g."jti"
       AND d."destination_kind" = 'ssf'
       AND d."destination_id" = p_stream_id::text
       AND d."status" = 'delivered'
  )
  SELECT count(*)::integer FROM "gone"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "ssf_poll_sets_fail"(uuid, uuid[], text[], bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "ssf_poll_sets_requeue"(p_stream_id uuid, p_now bigint)
RETURNS integer
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  WITH "waiting" AS (
    SELECT p."jti"
      FROM public."ssf_poll_sets" p
     WHERE p."stream_id" = p_stream_id
     ORDER BY p."jti"
       FOR UPDATE
  ), "again" AS (
    UPDATE public."event_deliveries" d
       SET "status" = 'pending',
           "attempt_count" = greatest(d."attempt_count" - 1, 0),
           "next_attempt_at" = p_now,
           "locked_until" = NULL,
           "finished_at" = NULL,
           "updated_at" = p_now
      FROM "waiting" w
     WHERE d."event_id" = w."jti"
       AND d."destination_kind" = 'ssf'
       AND d."destination_id" = p_stream_id::text
       AND d."status" = 'delivered'
    RETURNING d."event_id"
  ), "gone" AS (
    DELETE FROM public."ssf_poll_sets" p
     USING "again" a
     WHERE p."stream_id" = p_stream_id AND p."jti" = a."event_id"
    RETURNING p."jti"
  )
  SELECT count(*)::integer FROM "gone"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "ssf_poll_sets_requeue"(uuid, bigint) FROM PUBLIC;
