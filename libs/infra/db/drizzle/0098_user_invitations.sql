-- #1322: the admin API creates, edits, disables and enables accounts
-- (ADR-020 §3). It runs as the admin role's database user, which holds no
-- INSERT or UPDATE on `users` (the grants map holds that): the functions
-- below give each operation what it writes and no more.
--
-- user_invitations: an account an admin created with a contact address, the
-- address, and the SHA-256 of the one-time set-up token the mail to that
-- address carries. The token itself is never stored. The composite foreign
-- key keeps the account in the row's realm (`users_id_realm_id_unique`); one
-- invitation per account. Deleting the account or the realm removes the row.
-- The trigger `user_invitations_use_once` lets a row change in one way only,
-- whoever writes it: an unused, unexpired token is marked used, and the
-- database's own clock decides "unexpired" too.
--
-- users_invite: create an account of the realm with no password and no
-- credential, its names, and, with an address, its invitation, of which the
-- caller passes only the token's hash. Its guard: the realm exists, the
-- address and the hash come together, and the token expires after it is made
-- and within 7 days. It sets nothing else of the account: never a service
-- account's mark or an operator's verification.
--
-- users_update_profile: change the names of an account of the realm, never a
-- service account's (marked or bound).
--
-- users_lock_for_change: lock an account of the realm FOR NO KEY UPDATE in
-- the caller's transaction, before the admin API reads the account it
-- changes and compares its version with the one the call names: the admin
-- role holds no UPDATE on `users`, which a locking clause needs. A second
-- change of the account waits for the first; a session, a token or a
-- credential of the account (a key-share lock) does not, as with the
-- operator's `db:disable-user`.
--
-- users_set_enabled: disable or enable an account of the realm, never a
-- service account's (marked or bound) or one that holds an admin grant not
-- revoked: removing or restoring an admin is the administration's own
-- operation, under the two-admin rule (#521). An account already in that
-- state is left as it is. Disabling moves not_valid_before through the
-- triggers of migration 0044. The UPDATE takes the row's FOR NO KEY UPDATE
-- lock, as the operator's `db:disable-user` does, not FOR UPDATE: a refresh
-- token rotation holds a token lock and then takes the row's key-share lock,
-- which FOR UPDATE would block while the disablement waits for that token.
--
-- idx_users_realm_created_at: the admin API's user list pages a realm's
-- accounts newest first by created_at and then id, and reads this index
-- backwards from its cursor. CREATE INDEX reads `users` once and holds off
-- its writes (SHARE lock) until it is built; reads go on.
--
-- A new, empty table, a trigger on it, new functions and an index: nothing
-- is rewritten, and a release before this one never names them, so it is
-- safe during a rolling upgrade. Forward-only.
CREATE TABLE "user_invitations" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"address" varchar(320) NOT NULL,
	"token_hash" "bytea" NOT NULL,
	"created_at" bigint NOT NULL,
	"expires_at" bigint NOT NULL,
	"used_at" bigint,
	CONSTRAINT "user_invitations_token_hash_unique" UNIQUE("token_hash"),
	CONSTRAINT "user_invitations_user_id_unique" UNIQUE("user_id"),
	CONSTRAINT "user_invitations_token_hash_sha256" CHECK (octet_length("user_invitations"."token_hash") = 32),
	CONSTRAINT "user_invitations_expires_after_created" CHECK ("user_invitations"."expires_at" > "user_invitations"."created_at"),
	CONSTRAINT "user_invitations_used_after_created" CHECK ("user_invitations"."used_at" IS NULL OR "user_invitations"."used_at" >= "user_invitations"."created_at"),
	CONSTRAINT "user_invitations_address_normalized" CHECK ("user_invitations"."address" = lower(btrim("user_invitations"."address")) AND length("user_invitations"."address") > 0)
);
--> statement-breakpoint
ALTER TABLE "user_invitations" ADD CONSTRAINT "user_invitations_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_invitations" ADD CONSTRAINT "user_invitations_user_realm_fk" FOREIGN KEY ("user_id","realm_id") REFERENCES "public"."users"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_users_realm_created_at" ON "users" USING btree ("realm_id","created_at","id");--> statement-breakpoint
-- The one change a row takes: its redemption, once, before it expires.
CREATE FUNCTION "user_invitations_use_once"() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD."used_at" IS NOT NULL
     OR NEW."used_at" IS NULL
     OR NEW."used_at" >= OLD."expires_at"
     OR (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint >= OLD."expires_at"
     OR NEW."id" IS DISTINCT FROM OLD."id"
     OR NEW."realm_id" IS DISTINCT FROM OLD."realm_id"
     OR NEW."user_id" IS DISTINCT FROM OLD."user_id"
     OR NEW."address" IS DISTINCT FROM OLD."address"
     OR NEW."token_hash" IS DISTINCT FROM OLD."token_hash"
     OR NEW."created_at" IS DISTINCT FROM OLD."created_at"
     OR NEW."expires_at" IS DISTINCT FROM OLD."expires_at" THEN
    RAISE EXCEPTION 'An invitation only changes when its unused, unexpired token is redeemed, once'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'user_invitations_use_once',
            TABLE = 'user_invitations';
  END IF;
  RETURN NEW;
END;
$$;
--> statement-breakpoint
CREATE TRIGGER "user_invitations_use_once"
  BEFORE UPDATE ON "user_invitations"
  FOR EACH ROW
  EXECUTE FUNCTION "user_invitations_use_once"();
--> statement-breakpoint
CREATE FUNCTION "users_invite"(
  p_realm_id uuid,
  p_first_name varchar,
  p_last_name varchar,
  p_address varchar,
  p_token_hash bytea,
  p_created_at bigint,
  p_expires_at bigint
)
RETURNS TABLE ("account_id" uuid, "account_created_at" bigint)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_account_id uuid;
  -- The database's clock, in epoch ms: the bounds hold whatever the caller
  -- passes, with a minute for the skew of the server's clock.
  v_now bigint := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
BEGIN
  IF p_created_at IS NULL
     OR p_created_at > v_now + 60000
     OR NOT EXISTS (SELECT 1 FROM public."realms" r WHERE r."id" = p_realm_id)
     OR (p_address IS NULL) <> (p_token_hash IS NULL)
     OR (p_address IS NOT NULL
         AND (p_expires_at IS NULL
              OR p_expires_at <= p_created_at
              OR p_expires_at > p_created_at + 604800000
              OR p_expires_at > v_now + 604800000 + 60000)) THEN
    RAISE EXCEPTION 'An account is invited in a realm that exists, its address and set-up token together, the token expiring within 7 days'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'users_invite';
  END IF;
  INSERT INTO public."users" ("realm_id", "first_name", "last_name", "created_at", "updated_at")
  VALUES (p_realm_id, p_first_name, p_last_name, p_created_at, p_created_at)
  RETURNING public."users"."id" INTO v_account_id;
  IF p_address IS NOT NULL THEN
    INSERT INTO public."user_invitations" ("realm_id", "user_id", "address", "token_hash", "created_at", "expires_at")
    VALUES (p_realm_id, v_account_id, p_address, p_token_hash, p_created_at, p_expires_at);
  END IF;
  RETURN QUERY SELECT v_account_id, p_created_at;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_invite"(uuid, varchar, varchar, varchar, bytea, bigint, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_update_profile"(
  p_realm_id uuid,
  p_user_id uuid,
  p_first_name varchar,
  p_last_name varchar,
  p_at bigint
)
RETURNS TABLE ("account_id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  UPDATE public."users" u
     SET "first_name" = p_first_name,
         "last_name" = p_last_name,
         "updated_at" = p_at
   WHERE u."realm_id" = p_realm_id
     AND u."id" = p_user_id
     AND NOT u."is_service_account"
     AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
  RETURNING u."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_update_profile"(uuid, uuid, varchar, varchar, bigint) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_lock_for_change"(p_realm_id uuid, p_user_id uuid)
RETURNS TABLE ("account_id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT u."id"
    FROM public."users" u
   WHERE u."realm_id" = p_realm_id
     AND u."id" = p_user_id
     FOR NO KEY UPDATE
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_lock_for_change"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "users_set_enabled"(p_realm_id uuid, p_user_id uuid, p_enabled boolean)
RETURNS TABLE ("account_id" uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  UPDATE public."users" u
     SET "enabled" = p_enabled,
         "updated_at" = (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint
   WHERE u."realm_id" = p_realm_id
     AND u."id" = p_user_id
     AND u."enabled" IS DISTINCT FROM p_enabled
     AND NOT u."is_service_account"
     AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
     AND NOT EXISTS (
       SELECT 1 FROM public."admin_grants" g
        WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
     )
  RETURNING u."id"
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_set_enabled"(uuid, uuid, boolean) FROM PUBLIC;
