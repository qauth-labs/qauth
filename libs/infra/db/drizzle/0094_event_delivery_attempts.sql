-- #538: the delivery history and the sender's failure count.
--
-- event_delivery_attempts keeps one row per attempt of a delivery: when it
-- ran, its result, the HTTP status, the error class (a short word, never a
-- message) and at most 256 characters of the answer. The delivery role writes
-- it in the statement that records the attempt; a hold writes none. It goes
-- with its delivery, which goes with its event.
--
-- idx_event_deliveries_destination_history serves a destination's history,
-- newest first, whatever each delivery's status (the admin API's
-- webhooks.deliveries.list).
--
-- A new, empty table and an index: nothing is rewritten, and a release before
-- this one names neither, so both are safe during a rolling upgrade. An older
-- delivery node records its attempts without history rows. Forward-only.
CREATE TABLE "event_delivery_attempts" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"delivery_id" uuid NOT NULL,
	"attempt" integer NOT NULL,
	"result" varchar(16) NOT NULL,
	"status_code" smallint,
	"error_class" varchar(64),
	"response_excerpt" varchar(256),
	"started_at" bigint NOT NULL,
	"finished_at" bigint NOT NULL,
	CONSTRAINT "event_delivery_attempts_result_known" CHECK ("event_delivery_attempts"."result" in ('delivered', 'retry', 'failed')),
	CONSTRAINT "event_delivery_attempts_attempt_valid" CHECK ("event_delivery_attempts"."attempt" >= 1),
	CONSTRAINT "event_delivery_attempts_status_code_valid" CHECK ("event_delivery_attempts"."status_code" is null or "event_delivery_attempts"."status_code" between 100 and 599),
	CONSTRAINT "event_delivery_attempts_error_class" CHECK (("event_delivery_attempts"."result" = 'delivered') = ("event_delivery_attempts"."error_class" is null)),
	CONSTRAINT "event_delivery_attempts_excerpt_not_empty" CHECK ("event_delivery_attempts"."response_excerpt" is null or "event_delivery_attempts"."response_excerpt" <> '')
);
--> statement-breakpoint
ALTER TABLE "event_delivery_attempts" ADD CONSTRAINT "event_delivery_attempts_delivery_id_event_deliveries_id_fk" FOREIGN KEY ("delivery_id") REFERENCES "public"."event_deliveries"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_event_delivery_attempts_delivery" ON "event_delivery_attempts" USING btree ("delivery_id","id");--> statement-breakpoint
CREATE INDEX "idx_event_deliveries_destination_history" ON "event_deliveries" USING btree ("destination_kind","destination_id","created_at","id");
--> statement-breakpoint
-- webhook_subscriptions_record_delivery: the sender's count of a webhook
-- subscription's events, once each has finished for good (#538). A delivered
-- event starts the consecutive failure count again at zero. A failed one adds
-- one to it and to the total, and sets last_failure_at; when the consecutive
-- count reaches p_disable_after (WEBHOOK_DISABLE_AFTER_FAILURES) on an
-- enabled subscription, it disables it with the reason
-- `consecutive_failures` and raises its version, as an admin change would,
-- so an approval filed against the enabled subscription no longer applies.
-- It returns whether this call disabled it and the consecutive count, or no
-- row when the subscription is gone.
--
-- SECURITY DEFINER: it reads and writes the table as its owner, and touches
-- no column but those, so the delivery role holds no UPDATE on
-- webhook_subscriptions: it cannot change a destination, an event filter or a
-- secret reference, nor enable a subscription. Its search_path is pinned and
-- EXECUTE is revoked from PUBLIC; the per-role grants give it to the delivery
-- role alone.
CREATE FUNCTION "webhook_subscriptions_record_delivery"(p_realm_id uuid, p_id uuid, p_delivered boolean, p_at bigint, p_disable_after integer)
RETURNS TABLE ("disabled" boolean, "failures" integer)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_enabled boolean;
  v_failures integer;
BEGIN
  SELECT s."enabled", s."consecutive_failures" INTO v_enabled, v_failures
    FROM public."webhook_subscriptions" s
   WHERE s."realm_id" = p_realm_id AND s."id" = p_id
     FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF p_delivered THEN
    IF v_failures <> 0 THEN
      UPDATE public."webhook_subscriptions" s
         SET "consecutive_failures" = 0
       WHERE s."realm_id" = p_realm_id AND s."id" = p_id;
    END IF;
    RETURN QUERY SELECT false, 0;
    RETURN;
  END IF;
  v_failures := v_failures + 1;
  IF v_enabled AND p_disable_after >= 1 AND v_failures >= p_disable_after THEN
    UPDATE public."webhook_subscriptions" s
       SET "consecutive_failures" = v_failures,
           "failure_count" = s."failure_count" + 1,
           "last_failure_at" = p_at,
           "enabled" = false,
           "disabled_reason" = 'consecutive_failures',
           "version" = s."version" + 1,
           "updated_at" = p_at
     WHERE s."realm_id" = p_realm_id AND s."id" = p_id;
    RETURN QUERY SELECT true, v_failures;
    RETURN;
  END IF;
  UPDATE public."webhook_subscriptions" s
     SET "consecutive_failures" = v_failures,
         "failure_count" = s."failure_count" + 1,
         "last_failure_at" = p_at
   WHERE s."realm_id" = p_realm_id AND s."id" = p_id;
  RETURN QUERY SELECT false, v_failures;
END
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "webhook_subscriptions_record_delivery"(uuid, uuid, boolean, bigint, integer) FROM PUBLIC;--> statement-breakpoint
-- event_deliveries_redeliver: an admin's redelivery of one webhook delivery
-- that has finished, delivered or failed (#538, the admin API's
-- webhooks.deliveries.redeliver). The row is pending again, due at p_at,
-- with a fresh attempt count, so the delivery role sends it on its whole
-- retry schedule, with the same webhook-id. Its history stays: the attempts
-- of the redelivery follow those before it. It returns the row it moved, or
-- no row when the realm's subscription has no such delivery or it is still
-- pending.
--
-- SECURITY DEFINER: the admin role holds no UPDATE on event_deliveries, so
-- it can move only a finished webhook delivery of a realm it names, never
-- lease, finish or re-route a row. Its search_path is pinned and EXECUTE is
-- revoked from PUBLIC; the per-role grants give it to the admin role alone.
CREATE FUNCTION "event_deliveries_redeliver"(p_realm_id uuid, p_subscription_id uuid, p_id uuid, p_at bigint)
RETURNS TABLE ("id" uuid, "next_attempt_at" bigint)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  UPDATE public."event_deliveries" d
     SET "status" = 'pending',
         "attempt_count" = 0,
         "next_attempt_at" = p_at,
         "locked_until" = NULL,
         "finished_at" = NULL,
         "updated_at" = p_at
   WHERE d."id" = p_id
     AND d."realm_id" = p_realm_id
     AND d."destination_kind" = 'webhook'
     AND d."destination_id" = p_subscription_id::text
     AND d."status" IN ('delivered', 'failed')
  RETURNING d."id", d."next_attempt_at"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "event_deliveries_redeliver"(uuid, uuid, uuid, bigint) FROM PUBLIC;--> statement-breakpoint
-- events_append_webhook_subscription_disabled: the one event the delivery
-- role writes, webhook.subscription_disabled (#538), for a subscription that
-- webhook_subscriptions_record_delivery disabled in the calling transaction
-- (the row's xmin is that transaction's xid), with the data that call left
-- on it. The writer computes the admin chain's prev_hash and hash as for any
-- admin event (events_admin_chain_head, then events_own_row to check the row
-- it wrote); the function checks every other column against the one event
-- it may write and inserts the row as given, so it hashes as written.
--
-- SECURITY DEFINER: the delivery role holds no INSERT on events, so it
-- cannot write any other event, of any realm, into a stream or the admin
-- chain (ADR-019 Decision 8). Its search_path is pinned and EXECUTE is
-- revoked from PUBLIC; the per-role grants give it to the delivery role
-- alone.
CREATE FUNCTION "events_append_webhook_subscription_disabled"(p_id uuid, p_realm_id uuid, p_category varchar, p_type varchar, p_time bigint, p_actor_type varchar, p_actor_id varchar, p_actor_delegation_chain jsonb, p_subject_type varchar, p_subject_id varchar, p_client_id varchar, p_request_id varchar, p_request_ip varchar, p_request_user_agent varchar, p_data jsonb, p_schema_version smallint, p_prev_hash bytea, p_hash bytea)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_failures integer;
BEGIN
  SELECT s."consecutive_failures" INTO v_failures
    FROM public."webhook_subscriptions" s
   WHERE s."id"::text = p_subject_id
     AND s."realm_id" = p_realm_id
     AND NOT s."enabled"
     AND s."disabled_reason" = 'consecutive_failures'
     AND s."xmin"::text = (pg_current_xact_id()::text::bigint % 4294967296)::text;
  IF NOT FOUND
     OR p_category IS DISTINCT FROM 'admin'
     OR p_type IS DISTINCT FROM 'urn:qauth:event:webhook.subscription_disabled:v1-rc.0'
     OR p_actor_type IS DISTINCT FROM 'system'
     OR p_actor_id IS NOT NULL
     OR p_actor_delegation_chain IS NOT NULL
     OR p_subject_type IS DISTINCT FROM 'webhook_subscription'
     OR p_client_id IS NOT NULL
     OR p_request_id IS NOT NULL
     OR p_request_ip IS NOT NULL
     OR p_request_user_agent IS NOT NULL
     OR p_data IS DISTINCT FROM jsonb_build_object('reason', 'consecutive_failures', 'consecutiveFailures', v_failures)
  THEN
    RAISE EXCEPTION 'events_append_webhook_subscription_disabled: not the event of a subscription this transaction disabled'
      USING ERRCODE = '42501';
  END IF;
  INSERT INTO public."events" ("id", "realm_id", "category", "type", "time", "actor_type",
    "actor_id", "actor_delegation_chain", "subject_type", "subject_id", "client_id",
    "request_id", "request_ip", "request_user_agent", "data", "schema_version",
    "prev_hash", "hash")
  VALUES (p_id, p_realm_id, p_category, p_type, p_time, p_actor_type,
    p_actor_id, p_actor_delegation_chain, p_subject_type, p_subject_id, p_client_id,
    p_request_id, p_request_ip, p_request_user_agent, p_data, p_schema_version,
    p_prev_hash, p_hash);
END
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "events_append_webhook_subscription_disabled"(uuid, uuid, varchar, varchar, bigint, varchar, varchar, jsonb, varchar, varchar, varchar, varchar, varchar, varchar, jsonb, smallint, bytea, bytea) FROM PUBLIC;
