-- #617: the approval page decides approvals as the web role's database user,
-- which reads and writes neither `admin_approvals` nor the admin audit log
-- through a table grant (the grants map holds that). Four functions give the
-- page what an approver's decision needs. Nothing runs now: the migration
-- only creates them, so it rewrites no row and a release before this one
-- never names them.
--
-- What they can and cannot hold the web role to: the database cannot verify
-- a passkey assertion, nor work out the approve permission (the role catalog
-- is the application's), so the web process's word is taken for both, as it
-- is the process that verifies the factor (ADR-019 Decision 8 puts the
-- approval page on the browser-facing host). Everything else an approval
-- needs is checked here, from the rows: who may give which approval of the
-- request (the requester at most their own first one, never a second), that
-- the approver is an account of its realm, the two-admin rule's dates (a
-- live grant made before the request; no account, grant or security change
-- in the 7 days before it), the approval's time, and who made the approver
-- an admin.
--
-- admin_approval_for_approver: one approval of a realm, as an approver reads
-- it: its request is left out (method, params and query, which may hold a
-- sealed secret), and so is its nonce. It returns the approval, or no row.
--
-- admin_approval_add_approval: add one approver's approval, under the
-- approval's row lock, while it is pending and unexpired at the later of the
-- caller's time and the database's clock, holds exactly the approvals the
-- caller read, and holds none by this approver; the approval is `approved`
-- once it holds every approval it needs. The approver is an account of its
-- realm. A human requester gives at most their own first approval; any other
-- approver gives one only while the approvals from accounts other than the
-- requester are fewer than the approval needs from them, and only when, by
-- the two-admin rule (#521), it held a live admin grant made before the
-- request, and neither the account, nor any of its grants, nor a live
-- grant's last security change is newer than 7 days before the request. The
-- approval's time is the web node's clock, so it is held within a minute of
-- the database's, either way (a node's clock may run ahead of the
-- database's), and who made the approver an admin is the maker of one of its
-- grants, or no one. The stored entry is built from the arguments, member by
-- member. It returns the approval as written, or no row.
--
-- admin_approval_deny: decline an approval for good, under the same lock and
-- conditions, retiring its nonce (#901). It returns the approval as written,
-- or no row.
--
-- admin_audit_append_approval_decision: the audit row of one decision on an
-- approval of the realm, which the caller hashed after reading the chain head
-- with admin_audit_act_chain_head (0082). Its actor is an account of its
-- realm; its
-- operation approvals.approve or approvals.deny, of class security; its
-- effects and request digest are the approval's own; its time is the
-- database's clock of the last minute. The row must match what the approval
-- holds by then: a refused answer, on an approval still pending, records no
-- approval and no change; a given approval is one the approval holds, by
-- this actor, with this credential, time and maker, every member of it; a
-- declined approval is `denied`. Any other row is not inserted, and
-- the caller gets no row back. The chain triggers of 0026 check its place.
--
-- The four are SECURITY DEFINER: they read and write the tables as their
-- owner. Their search_path is pinned, every table and type is named with its
-- schema, and EXECUTE is revoked from PUBLIC; the per-role grants give them
-- to the web role alone.
CREATE FUNCTION "admin_approval_for_approver"(p_realm_id uuid, p_id uuid)
RETURNS TABLE (
  "id" uuid,
  "realm_id" uuid,
  "requester_kind" varchar,
  "requester_realm_id" uuid,
  "requester_id" uuid,
  "operation_id" varchar,
  "display" jsonb,
  "op_hash" bytea,
  "reason" varchar,
  "classification" jsonb,
  "approvals_required" smallint,
  "approvals" jsonb,
  "status" varchar,
  "created_at" bigint,
  "expires_at" bigint,
  "used_at" bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT a."id", a."realm_id", a."requester_kind", a."requester_realm_id", a."requester_id",
         a."operation_id", a."display", a."op_hash", a."reason", a."classification",
         a."approvals_required", a."approvals", a."status", a."created_at", a."expires_at",
         a."used_at"
    FROM public."admin_approvals" a
   WHERE a."realm_id" = p_realm_id
     AND a."id" = p_id
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_approval_for_approver"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_approval_add_approval"(
  p_realm_id uuid,
  p_id uuid,
  p_expected_count integer,
  p_approver_realm_id uuid,
  p_approver_id uuid,
  p_credential_id text,
  p_factor text,
  p_approved_at bigint,
  p_approver_created_by uuid,
  p_now bigint
)
RETURNS TABLE (
  "id" uuid,
  "realm_id" uuid,
  "requester_kind" varchar,
  "requester_realm_id" uuid,
  "requester_id" uuid,
  "operation_id" varchar,
  "display" jsonb,
  "op_hash" bytea,
  "reason" varchar,
  "classification" jsonb,
  "approvals_required" smallint,
  "approvals" jsonb,
  "status" varchar,
  "created_at" bigint,
  "expires_at" bigint,
  "used_at" bigint
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT 1
    FROM public."admin_approvals" l
   WHERE l."realm_id" = p_realm_id
     AND l."id" = p_id
     FOR NO KEY UPDATE;
  UPDATE public."admin_approvals" a
     SET "approvals" = a."approvals" || jsonb_build_array(jsonb_build_object(
           'approverRealmId', p_approver_realm_id,
           'approverId', p_approver_id,
           'credentialId', p_credential_id,
           'factor', p_factor,
           'approvedAt', p_approved_at,
           'approverCreatedBy', p_approver_created_by
         )),
         "status" = CASE
           WHEN jsonb_array_length(a."approvals") + 1 >= a."approvals_required" THEN 'approved'
           ELSE 'pending'
         END
   WHERE a."realm_id" = p_realm_id
     AND a."id" = p_id
     AND p_approver_realm_id IS NOT NULL
     AND p_approver_id IS NOT NULL
     AND p_credential_id <> ''
     AND p_factor <> ''
     AND p_approved_at BETWEEN (extract(epoch FROM clock_timestamp()) * 1000)::bigint - 60000
                           AND (extract(epoch FROM clock_timestamp()) * 1000)::bigint + 60000
     AND a."expires_at" > greatest(p_now, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint)
     AND a."status" = 'pending'
     AND jsonb_array_length(a."approvals") = p_expected_count
     AND NOT (a."approvals" @> jsonb_build_array(jsonb_build_object(
           'approverRealmId', p_approver_realm_id,
           'approverId', p_approver_id
         )))
     AND EXISTS (
       SELECT 1
         FROM public."users" u
        WHERE u."id" = p_approver_id
          AND u."realm_id" = p_approver_realm_id
     )
     AND (
       (a."requester_kind" = 'human'
         AND p_approver_realm_id = a."requester_realm_id"
         AND p_approver_id = a."requester_id")
       OR (
         NOT (p_approver_realm_id = a."requester_realm_id" AND p_approver_id = a."requester_id")
         AND (
           SELECT count(*)
             FROM jsonb_array_elements(a."approvals") e
            WHERE NOT (a."requester_kind" = 'human'
              AND e ->> 'approverRealmId' = a."requester_realm_id"::text
              AND e ->> 'approverId' = a."requester_id"::text)
         ) < a."approvals_required" - CASE WHEN a."requester_kind" = 'human' THEN 1 ELSE 0 END
         AND EXISTS (
           SELECT 1
             FROM public."users" u
            WHERE u."id" = p_approver_id
              AND u."created_at" <= a."created_at" - 604800000
         )
         AND EXISTS (
           SELECT 1
             FROM public."admin_grants" g
            WHERE g."user_id" = p_approver_id
              AND (g."revoked_at" IS NULL
                OR g."revoked_at" > (extract(epoch FROM clock_timestamp()) * 1000)::bigint)
              AND g."created_at" < a."created_at"
         )
         AND NOT EXISTS (
           SELECT 1
             FROM public."admin_grants" g
            WHERE g."user_id" = p_approver_id
              AND (g."created_at" > a."created_at" - 604800000
                OR ((g."revoked_at" IS NULL
                    OR g."revoked_at" > (extract(epoch FROM clock_timestamp()) * 1000)::bigint)
                  AND g."last_security_change_at" > a."created_at" - 604800000))
         )
       )
     )
     AND (p_approver_created_by IS NULL OR EXISTS (
       SELECT 1
         FROM public."admin_grants" g
        WHERE g."user_id" = p_approver_id
          AND g."created_by" = p_approver_created_by
     ))
  RETURNING a."id", a."realm_id", a."requester_kind", a."requester_realm_id", a."requester_id",
            a."operation_id", a."display", a."op_hash", a."reason", a."classification",
            a."approvals_required", a."approvals", a."status", a."created_at", a."expires_at",
            a."used_at"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_approval_add_approval"(uuid, uuid, integer, uuid, uuid, text, text, bigint, uuid, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_approval_deny"(
  p_realm_id uuid,
  p_id uuid,
  p_expected_count integer,
  p_now bigint
)
RETURNS TABLE (
  "id" uuid,
  "realm_id" uuid,
  "requester_kind" varchar,
  "requester_realm_id" uuid,
  "requester_id" uuid,
  "operation_id" varchar,
  "display" jsonb,
  "op_hash" bytea,
  "reason" varchar,
  "classification" jsonb,
  "approvals_required" smallint,
  "approvals" jsonb,
  "status" varchar,
  "created_at" bigint,
  "expires_at" bigint,
  "used_at" bigint
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT 1
    FROM public."admin_approvals" l
   WHERE l."realm_id" = p_realm_id
     AND l."id" = p_id
     FOR NO KEY UPDATE;
  UPDATE public."admin_approvals" a
     SET "status" = 'denied',
         "nonce" = sha256(convert_to(gen_random_uuid()::text || gen_random_uuid()::text, 'UTF8'))
   WHERE a."realm_id" = p_realm_id
     AND a."id" = p_id
     AND a."expires_at" > greatest(p_now, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint)
     AND a."status" = 'pending'
     AND jsonb_array_length(a."approvals") = p_expected_count
  RETURNING a."id", a."realm_id", a."requester_kind", a."requester_realm_id", a."requester_id",
            a."operation_id", a."display", a."op_hash", a."reason", a."classification",
            a."approvals_required", a."approvals", a."status", a."created_at", a."expires_at",
            a."used_at"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_approval_deny"(uuid, uuid, integer, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_audit_append_approval_decision"(
  p_realm_id uuid,
  p_approval_id uuid,
  p_seq bigint,
  p_prev_hash bytea,
  p_row_hash bytea,
  p_actor_id text,
  p_actor_realm_id uuid,
  p_operation_id text,
  p_outcome text,
  p_masked_diff jsonb,
  p_approvals jsonb,
  p_trace_id text,
  p_created_at bigint
)
RETURNS SETOF public."admin_audit_log"
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  INSERT INTO public."admin_audit_log" (
    "realm_id", "seq", "prev_hash", "row_hash", "actor_kind", "actor_id", "actor_realm_id",
    "act_chain", "operation_id", "operation_class", "effects", "outcome", "masked_diff",
    "approvals", "request_digest", "trace_id", "created_at"
  )
  SELECT p_realm_id, p_seq, p_prev_hash, p_row_hash, 'human_admin'::public."admin_actor_kind",
         p_actor_id, p_actor_realm_id, NULL, p_operation_id,
         'security'::public."admin_operation_class", a."classification" -> 'effects',
         p_outcome::public."admin_audit_outcome", p_masked_diff, p_approvals, a."op_hash",
         p_trace_id, p_created_at
    FROM public."admin_approvals" a
   WHERE a."realm_id" = p_realm_id
     AND a."id" = p_approval_id
     AND p_actor_realm_id IS NOT NULL
     AND EXISTS (
       SELECT 1
         FROM public."users" u
        WHERE u."id" = CASE
                WHEN p_actor_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                  THEN p_actor_id::uuid
              END
          AND u."realm_id" = p_actor_realm_id
     )
     AND p_created_at BETWEEN (extract(epoch FROM clock_timestamp()) * 1000)::bigint - 60000
                          AND (extract(epoch FROM clock_timestamp()) * 1000)::bigint
     AND (
       (p_operation_id = 'approvals.approve'
         AND p_outcome = 'denied'
         AND a."status" = 'pending'
         AND p_masked_diff IS NULL
         AND p_approvals = '[]'::jsonb)
       OR (p_operation_id = 'approvals.approve'
         AND p_outcome = 'succeeded'
         AND jsonb_typeof(p_approvals) = 'array'
         AND jsonb_array_length(p_approvals) = 1
         AND jsonb_typeof(p_approvals -> 0) = 'object'
         AND (SELECT count(*) FROM jsonb_object_keys(p_approvals -> 0)) = 4
         AND p_approvals -> 0 ?& ARRAY['approverId', 'credentialId', 'approverCreatedBy', 'approvedAt']
         AND p_approvals -> 0 ->> 'approverId' = p_actor_id
         AND a."approvals" @> jsonb_build_array(jsonb_build_object(
               'approverRealmId', p_actor_realm_id,
               'approverId', p_actor_id,
               'credentialId', p_approvals -> 0 -> 'credentialId',
               'approvedAt', p_approvals -> 0 -> 'approvedAt',
               'approverCreatedBy', p_approvals -> 0 -> 'approverCreatedBy'
             )))
       OR (p_operation_id = 'approvals.deny'
         AND p_outcome = 'succeeded'
         AND a."status" = 'denied'
         AND p_approvals = '[]'::jsonb)
     )
  RETURNING *
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_audit_append_approval_decision"(uuid, uuid, bigint, bytea, bytea, text, uuid, text, text, jsonb, jsonb, text, bigint) FROM PUBLIC;
