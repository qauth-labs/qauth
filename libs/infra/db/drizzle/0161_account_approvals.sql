-- #1665 (ADR-014 Decisions 15 and 17, ADR-019 Decision 7): a person's approvals of
-- their own account operations. One new table and three functions; no row of another
-- table changes, and a release before this one names none of them.
--
-- account_approvals is no part of admin_approvals: another person files these, the
-- account API (`api`) and the approval page (`web`) read them, and they go 30 days
-- after they expired. The `admin` role gets nothing. A row holds no part of the
-- request it approves, whose body may be a key: only op_hash, its SHA-256 with the
-- server's nonce, and `display`, what the person was shown. A move that closes an
-- approval overwrites the nonce.
--
-- The approval page decides as the web role's database user, which holds no grant on
-- the table. Three functions give it what the person's answer needs. Each takes the
-- person, and finds another person's approval as little as one that does not exist.
--
-- account_approval_for_person: one approval of the person, without its nonce.
--
-- account_approval_approve: approve it, under its row lock, while it is pending and
-- unexpired at the later of the caller's time and the database's clock. It names the
-- passkey that did it, which must be one of the person's then: registered to the
-- account, not disabled, and past the waiting time of a factor that was bound after a
-- sign-in with the password alone (user_credentials.new_until). A removal that came
-- first wins. The database cannot verify the assertion: for that it takes the word of
-- the web process, which does.
--
-- account_approval_decline: decline it for good, under the same lock and conditions.
--
-- The three are SECURITY DEFINER: they read and write the tables as their owner. Their
-- search_path is pinned, every table is named with its schema, and EXECUTE is revoked
-- from PUBLIC; the per-role grants give them to the web role alone.
--
-- Locks first, in the order the writers of both referenced tables take them, as 0045
-- does: a realm's deletion takes `realms` and then cascades into `users`. Reads go on,
-- writes wait for the runner's commit. Forward-only.
LOCK TABLE "realms" IN SHARE ROW EXCLUSIVE MODE;--> statement-breakpoint
LOCK TABLE "users" IN SHARE ROW EXCLUSIVE MODE;--> statement-breakpoint
CREATE TABLE "account_approvals" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"realm_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"operation_id" varchar(128) NOT NULL,
	"display" jsonb NOT NULL,
	"op_hash" "bytea" NOT NULL,
	"nonce" "bytea" NOT NULL,
	"status" varchar(16) DEFAULT 'pending' NOT NULL,
	"credential_id" varchar(1366),
	"approved_at" bigint,
	"created_at" bigint NOT NULL,
	"expires_at" bigint NOT NULL,
	"used_at" bigint,
	CONSTRAINT "account_approvals_status" CHECK ("account_approvals"."status" in ('pending', 'approved', 'declined', 'withdrawn', 'used', 'expired')),
	CONSTRAINT "account_approvals_operation_id_not_empty" CHECK ("account_approvals"."operation_id" <> ''),
	CONSTRAINT "account_approvals_display_object" CHECK (jsonb_typeof("account_approvals"."display") = 'object'),
	CONSTRAINT "account_approvals_op_hash_sha256" CHECK (octet_length("account_approvals"."op_hash") = 32),
	CONSTRAINT "account_approvals_nonce_length" CHECK (octet_length("account_approvals"."nonce") = 32),
	CONSTRAINT "account_approvals_passkey_when_approved" CHECK (("account_approvals"."credential_id" is null) = ("account_approvals"."approved_at" is null) and ("account_approvals"."status" not in ('approved', 'used') or "account_approvals"."credential_id" is not null) and ("account_approvals"."status" not in ('pending', 'declined') or "account_approvals"."credential_id" is null) and "account_approvals"."credential_id" is distinct from ''),
	CONSTRAINT "account_approvals_expires_after_created" CHECK ("account_approvals"."expires_at" > "account_approvals"."created_at"),
	CONSTRAINT "account_approvals_used_exactly_when_used" CHECK (("account_approvals"."status" = 'used') = ("account_approvals"."used_at" is not null))
);
--> statement-breakpoint
ALTER TABLE "account_approvals" ADD CONSTRAINT "account_approvals_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "account_approvals" ADD CONSTRAINT "account_approvals_user_realm_fk" FOREIGN KEY ("user_id","realm_id") REFERENCES "public"."users"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_account_approvals_user" ON "account_approvals" USING btree ("user_id","realm_id");--> statement-breakpoint
CREATE INDEX "idx_account_approvals_realm" ON "account_approvals" USING btree ("realm_id");--> statement-breakpoint
CREATE INDEX "idx_account_approvals_open_expiry" ON "account_approvals" USING btree ("expires_at") WHERE "account_approvals"."status" in ('pending', 'approved');--> statement-breakpoint
CREATE INDEX "idx_account_approvals_closed_expiry" ON "account_approvals" USING btree ("expires_at") WHERE "account_approvals"."status" in ('declined', 'withdrawn', 'used', 'expired');--> statement-breakpoint
CREATE FUNCTION "account_approval_for_person"(p_realm_id uuid, p_user_id uuid, p_id uuid)
RETURNS TABLE (
  "id" uuid,
  "realm_id" uuid,
  "user_id" uuid,
  "operation_id" varchar,
  "display" jsonb,
  "op_hash" bytea,
  "status" varchar,
  "created_at" bigint,
  "expires_at" bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT a."id", a."realm_id", a."user_id", a."operation_id", a."display", a."op_hash",
         a."status", a."created_at", a."expires_at"
    FROM public."account_approvals" a
   WHERE a."realm_id" = p_realm_id
     AND a."user_id" = p_user_id
     AND a."id" = p_id
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "account_approval_for_person"(uuid, uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "account_approval_approve"(
  p_realm_id uuid,
  p_user_id uuid,
  p_id uuid,
  p_credential_id text,
  p_now bigint
)
RETURNS TABLE (
  "id" uuid,
  "realm_id" uuid,
  "user_id" uuid,
  "operation_id" varchar,
  "display" jsonb,
  "op_hash" bytea,
  "status" varchar,
  "created_at" bigint,
  "expires_at" bigint
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT 1
    FROM public."account_approvals" l
   WHERE l."realm_id" = p_realm_id
     AND l."user_id" = p_user_id
     AND l."id" = p_id
     FOR NO KEY UPDATE;
  UPDATE public."account_approvals" a
     SET "status" = 'approved',
         "credential_id" = p_credential_id,
         "approved_at" = floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint
   WHERE a."realm_id" = p_realm_id
     AND a."user_id" = p_user_id
     AND a."id" = p_id
     AND a."status" = 'pending'
     AND a."expires_at" > greatest(p_now, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint)
     AND EXISTS (
       SELECT 1
         FROM public."user_credentials" c
        WHERE c."realm_id" = p_realm_id
          AND c."user_id" = p_user_id
          AND c."provider_type" = 'webauthn'
          AND c."external_sub" = p_credential_id
          AND c."disabled_at" IS NULL
          AND (c."new_until" IS NULL OR c."new_until" <= greatest(p_now, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint))
     )
  RETURNING a."id", a."realm_id", a."user_id", a."operation_id", a."display", a."op_hash",
            a."status", a."created_at", a."expires_at"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "account_approval_approve"(uuid, uuid, uuid, text, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "account_approval_decline"(
  p_realm_id uuid,
  p_user_id uuid,
  p_id uuid,
  p_now bigint
)
RETURNS TABLE (
  "id" uuid,
  "realm_id" uuid,
  "user_id" uuid,
  "operation_id" varchar,
  "display" jsonb,
  "op_hash" bytea,
  "status" varchar,
  "created_at" bigint,
  "expires_at" bigint
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT 1
    FROM public."account_approvals" l
   WHERE l."realm_id" = p_realm_id
     AND l."user_id" = p_user_id
     AND l."id" = p_id
     FOR NO KEY UPDATE;
  UPDATE public."account_approvals" a
     SET "status" = 'declined',
         "nonce" = sha256(convert_to(gen_random_uuid()::text || gen_random_uuid()::text, 'UTF8'))
   WHERE a."realm_id" = p_realm_id
     AND a."user_id" = p_user_id
     AND a."id" = p_id
     AND a."status" = 'pending'
     AND a."expires_at" > greatest(p_now, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint)
  RETURNING a."id", a."realm_id", a."user_id", a."operation_id", a."display", a."op_hash",
            a."status", a."created_at", a."expires_at"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "account_approval_decline"(uuid, uuid, uuid, bigint) FROM PUBLIC;
