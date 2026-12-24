-- #1510 (ADR-019 Decisions 7 and 9, ADR-020 Appendix): what the admin API needs
-- to show a realm's keys, and to list its sessions and sign the whole realm
-- out.
--
-- realm_session_revocations: one row per realm-wide sign-out, asked for by an
-- admin or by an emergency key retirement. The admin call writes it with the
-- revocation of the realm's refresh tokens; the sessions are ended after the
-- call, one batch per transaction that also moves the row's count and cursor.
-- A run whose process stopped stays `running`, and a job of the admin role
-- goes on from its cursor.
--
-- idx_sessions_realm_created_active and idx_sessions_realm_revoked: a page of
-- a realm's live sessions by when they began, and of its ended ones by when
-- they ended. Both are partial, so a live session is in the first alone and an
-- ended one in the second alone. Neither holds `last_seen_at`, so recording a
-- session's use stays a heap-only update.
--
-- realm_keys_metadata: a realm's keys as an admin may see them: which key,
-- what it is for, its state and its dates. The admin role holds nothing on
-- realm_keys and still holds nothing: the function names its columns, and
-- none of them is ciphertext, iv, wrapped_dek, kek_ref or aad_version, so
-- neither a key's material nor what wraps it goes through it.
--
-- session_logout_deliveries: for each named session of a realm that ended,
-- the clients its end was told to by back-channel logout
-- (user.client_session_ended, #624) and where each one's delivery stands. The
-- admin role writes events and never reads the table (#827); this reads those
-- of one type, about sessions of one realm, and answers neither a request's
-- address nor anything else the event holds. At most 200 sessions a call: a
-- page of the list.
--
-- Both functions are SECURITY DEFINER with a pinned search_path, name every
-- table with its schema, and have EXECUTE revoked from PUBLIC; the per-role
-- grants give them to the admin role alone.
--
-- Additive: a new table, two indexes and two functions. No row is rewritten,
-- and the previous release neither reads nor writes any of them, so a rolling
-- upgrade is safe. The foreign key locks `realms` against writes first and
-- the indexes then lock `sessions` against writes, in the order a realm's
-- deletion takes them, until the migration run commits: a sign-in and a
-- sign-out wait for it, a read does not. Forward-only.
CREATE TABLE "realm_session_revocations" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"reason" varchar(16) NOT NULL,
	"retired_kid" varchar(255),
	"active_since" bigint,
	"created_through" bigint NOT NULL,
	"requested_by_type" varchar(8) NOT NULL,
	"requested_by_id" varchar(255) NOT NULL,
	"state" varchar(16) DEFAULT 'running' NOT NULL,
	"total" integer NOT NULL,
	"ended" integer DEFAULT 0 NOT NULL,
	"families" integer DEFAULT 0 NOT NULL,
	"cursor" uuid,
	"created_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"finished_at" bigint,
	CONSTRAINT "realm_session_revocations_reason_known" CHECK ("realm_session_revocations"."reason" in ('admin', 'key_retired')),
	CONSTRAINT "realm_session_revocations_retired_kid" CHECK (("realm_session_revocations"."reason" = 'key_retired') = ("realm_session_revocations"."retired_kid" is not null)),
	CONSTRAINT "realm_session_revocations_requester_known" CHECK ("realm_session_revocations"."requested_by_type" in ('user', 'client')),
	CONSTRAINT "realm_session_revocations_state_known" CHECK ("realm_session_revocations"."state" in ('running', 'completed')),
	CONSTRAINT "realm_session_revocations_finished" CHECK (("realm_session_revocations"."state" = 'completed') = ("realm_session_revocations"."finished_at" is not null)),
	CONSTRAINT "realm_session_revocations_counts" CHECK ("realm_session_revocations"."total" >= 0 and "realm_session_revocations"."ended" >= 0 and "realm_session_revocations"."families" >= 0)
);
--> statement-breakpoint
ALTER TABLE "realm_session_revocations" ADD CONSTRAINT "realm_session_revocations_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_realm_session_revocations_realm_id" ON "realm_session_revocations" USING btree ("realm_id");--> statement-breakpoint
CREATE INDEX "idx_realm_session_revocations_running" ON "realm_session_revocations" USING btree ("updated_at") WHERE "realm_session_revocations"."state" = 'running';--> statement-breakpoint
CREATE INDEX "idx_sessions_realm_created_active" ON "sessions" USING btree ("realm_id","created_at","id") WHERE "sessions"."revoked_at" IS NULL;--> statement-breakpoint
CREATE INDEX "idx_sessions_realm_revoked" ON "sessions" USING btree ("realm_id","revoked_at","id") WHERE "sessions"."revoked_at" IS NOT NULL;--> statement-breakpoint
CREATE FUNCTION "realm_keys_metadata"(p_realm_id uuid)
RETURNS TABLE (
  "kid" varchar,
  "purpose" varchar,
  "scope_id" varchar,
  "algorithm" varchar,
  "status" text,
  "pair_id" uuid,
  "created_at" bigint,
  "publish_at" bigint,
  "activate_at" bigint,
  "retire_at" bigint,
  "unpublish_at" bigint,
  "compromised_at" bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT k."kid", k."purpose", k."scope_id", k."algorithm", k."status"::text, k."pair_id",
         k."created_at", k."publish_at", k."activate_at", k."retire_at", k."unpublish_at",
         k."compromised_at"
    FROM public."realm_keys" k
   WHERE k."realm_id" = p_realm_id
   ORDER BY k."purpose", k."created_at", k."kid"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "realm_keys_metadata"(uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "session_logout_deliveries"(p_realm_id uuid, p_session_ids uuid[])
RETURNS TABLE (
  "session_id" uuid,
  "client_id" varchar,
  "queued_at" bigint,
  "status" varchar,
  "attempt_count" integer,
  "next_attempt_at" bigint,
  "last_status_code" smallint,
  "last_error_class" varchar,
  "finished_at" bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT s."id", e."client_id", e."time", d."status", d."attempt_count", d."next_attempt_at",
         d."last_status_code", d."last_error_class", d."finished_at"
    FROM public."sessions" s
    JOIN public."events" e
      ON e."subject_id" = s."user_id"::text
     AND e."realm_id" = s."realm_id"
     AND e."type" = 'urn:qauth:event:user.client_session_ended:v1-rc.0'
     AND (e."data" ->> 'sid') = s."id"::text
    LEFT JOIN public."event_deliveries" d
      ON d."event_id" = e."id"
     AND d."destination_kind" = 'backchannel_logout'
   WHERE s."realm_id" = p_realm_id
     AND s."revoked_at" IS NOT NULL
     AND s."id" = ANY (p_session_ids[1:200])
   ORDER BY s."id", e."time", e."client_id", e."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "session_logout_deliveries"(uuid, uuid[]) FROM PUBLIC;
