ALTER TABLE "oauth_clients" ADD COLUMN "not_valid_before" bigint;--> statement-breakpoint
-- #1111: a client already suspended when this runs was suspended at a time
-- that may not be recorded (`suspended_at` is cleared by a lift, and a
-- suspension by hand may not have set it). A suspended client obtains
-- nothing, so now is a time after its suspension and before anything it can
-- be issued again: every token and code it holds stays refused once the
-- suspension lifts.
UPDATE "oauth_clients"
   SET "not_valid_before" = floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint
 WHERE "suspended";
--> statement-breakpoint
-- #1111: oauth_clients.not_valid_before is when the client was last
-- suspended. Every session, refresh token, authorization code and access
-- token issued to the client before it is refused, also after the suspension
-- lifts. It is set here, from the database's clock, whenever suspended turns
-- from false to true, however the client is suspended: the
-- db:suspend-oauth-client tool, the admin API's clients.disable, or an UPDATE
-- by hand. It only moves forward, so lifting the suspension cannot clear it.
-- The owner's switch, "enabled", does not move it: switching a client off
-- that way stays a pause (ADR-012, as amended 2026-10-19).
CREATE FUNCTION "oauth_clients_not_valid_before"() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD."not_valid_before" IS NOT NULL
     AND (NEW."not_valid_before" IS NULL OR NEW."not_valid_before" < OLD."not_valid_before") THEN
    RAISE EXCEPTION 'oauth_clients.not_valid_before only moves forward'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'oauth_clients_not_valid_before_forward_only',
            TABLE = 'oauth_clients';
  END IF;
  IF NOT OLD."suspended" AND NEW."suspended" THEN
    NEW."not_valid_before" := GREATEST(
      NEW."not_valid_before",
      floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint
    );
  END IF;
  RETURN NEW;
END;
$$;
--> statement-breakpoint
CREATE TRIGGER "oauth_clients_not_valid_before"
  BEFORE UPDATE OF "suspended", "not_valid_before" ON "oauth_clients"
  FOR EACH ROW
  EXECUTE FUNCTION "oauth_clients_not_valid_before"();
--> statement-breakpoint
-- #1111: until the suspending transaction commits, every other transaction
-- still reads the client as not suspended, and may issue it a code or a token
-- meanwhile. So the time moves once more, to the end of that transaction:
-- what was issued while it was open counts as issued before the suspension.
-- A constraint trigger, deferred to the commit; its own UPDATE names no
-- "suspended", so it does not fire itself again, and
-- oauth_clients_not_valid_before checks that it only moves the time forward.
-- A later migration that suspends clients leaves its trigger events pending
-- until the commit, and the migrator applies every pending migration in one
-- transaction: nothing after it in that transaction may ALTER or TRUNCATE
-- "oauth_clients" (55006).
CREATE FUNCTION "oauth_clients_not_valid_before_at_commit"() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  UPDATE public."oauth_clients"
     SET "not_valid_before" = GREATEST(
           "not_valid_before",
           floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint
         )
   WHERE "id" = NEW."id" AND "suspended";
  RETURN NULL;
END;
$$;
--> statement-breakpoint
CREATE CONSTRAINT TRIGGER "oauth_clients_not_valid_before_at_commit"
  AFTER UPDATE OF "suspended" ON "oauth_clients"
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  WHEN (NOT OLD."suspended" AND NEW."suspended")
  EXECUTE FUNCTION "oauth_clients_not_valid_before_at_commit"();
