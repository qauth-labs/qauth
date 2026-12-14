CREATE TABLE "oauth_client_secrets" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"client_id" uuid NOT NULL,
	"slot" smallint NOT NULL,
	"secret_hash" text NOT NULL,
	"label" varchar(64) NOT NULL,
	"created_at" bigint DEFAULT (floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint) NOT NULL,
	"last_used_at" bigint,
	CONSTRAINT "oauth_client_secrets_client_slot_unique" UNIQUE("client_id","slot"),
	CONSTRAINT "oauth_client_secrets_slot" CHECK ("oauth_client_secrets"."slot" IN (1, 2)),
	CONSTRAINT "oauth_client_secrets_label" CHECK (char_length("oauth_client_secrets"."label") BETWEEN 1 AND 64 AND "oauth_client_secrets"."label" !~ '[[:cntrl:]\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]')
);
--> statement-breakpoint
ALTER TABLE "oauth_client_secrets" ADD CONSTRAINT "oauth_client_secrets_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "oauth_client_secrets" ADD CONSTRAINT "oauth_client_secrets_client_realm_fk" FOREIGN KEY ("client_id","realm_id") REFERENCES "public"."oauth_clients"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
-- #606: every client that authenticates with a secret keeps the secret it
-- has, as its first secret here. A client of another method (`none`,
-- `private_key_jwt`) gets none: no secret authenticates it, and none did.
-- The secret's time is the client's, when nothing older is known; its label
-- names that day.
INSERT INTO "oauth_client_secrets" ("realm_id", "client_id", "slot", "secret_hash", "label", "created_at")
SELECT "realm_id",
       "id",
       1,
       "client_secret_hash",
       'Secret ' || to_char(to_timestamp("created_at" / 1000.0) AT TIME ZONE 'UTC', 'YYYY-MM-DD'),
       "created_at"
  FROM "oauth_clients"
 WHERE "token_endpoint_auth_method" IN ('client_secret_basic', 'client_secret_post');
--> statement-breakpoint
-- #606, expand before contract (ADR-018 §5): oauth_clients.client_secret_hash
-- stays, and every writer that does not know oauth_client_secrets still writes
-- it: the previous release during a rolling upgrade, and the paths that
-- create a client with its secret. This keeps the table in step with them.
--
-- A client inserted with a secret method gets the column's hash as its secret.
-- A change of the column to a hash the client's secrets do not hold is the
-- one-step rotation the column always meant: the client's secrets are
-- replaced by it, or removed when its method takes no secret. A change to a
-- hash they hold is this release keeping the column equal to one of the
-- client's secrets (the one held before a second was added, until it is
-- retired), so a node of the previous release authenticates the client with
-- it, and changes nothing here. A change of the method alone to one that
-- takes a secret gives a client that holds none here the column's hash: one
-- that left a secret method before this migration, which the backfill
-- skipped, authenticates with the secret it kept, as it did.
--
-- SECURITY DEFINER, as the table's owner, so a role that writes
-- oauth_clients needs no grant on oauth_client_secrets for this.
CREATE FUNCTION "oauth_clients_secret_sync"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  created bigint;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW."client_secret_hash" IS NOT DISTINCT FROM OLD."client_secret_hash" THEN
      IF NEW."token_endpoint_auth_method" IS NOT DISTINCT FROM OLD."token_endpoint_auth_method"
         OR EXISTS (
           SELECT 1 FROM public."oauth_client_secrets" s WHERE s."client_id" = NEW."id"
         ) THEN
        RETURN NULL;
      END IF;
    ELSIF EXISTS (
      SELECT 1
        FROM public."oauth_client_secrets" s
       WHERE s."client_id" = NEW."id"
         AND s."secret_hash" = NEW."client_secret_hash"
    ) THEN
      RETURN NULL;
    ELSE
      DELETE FROM public."oauth_client_secrets" WHERE "client_id" = NEW."id";
    END IF;
    created := floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint;
  ELSE
    -- The client's time, never after the clock: created_at defaults to the
    -- second rounded to the nearest, up to half a second ahead, and a secret
    -- added in that half second would otherwise sort as the older one.
    created := LEAST(NEW."created_at", floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint);
  END IF;
  IF NEW."token_endpoint_auth_method" IN ('client_secret_basic', 'client_secret_post') THEN
    INSERT INTO public."oauth_client_secrets"
      ("realm_id", "client_id", "slot", "secret_hash", "label", "created_at")
    VALUES (
      NEW."realm_id",
      NEW."id",
      1,
      NEW."client_secret_hash",
      'Secret ' || to_char(to_timestamp(created / 1000.0) AT TIME ZONE 'UTC', 'YYYY-MM-DD'),
      created
    );
  END IF;
  RETURN NULL;
END;
$$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION "oauth_clients_secret_sync"() FROM PUBLIC;--> statement-breakpoint
CREATE TRIGGER "oauth_clients_secret_sync"
  AFTER INSERT OR UPDATE OF "client_secret_hash", "token_endpoint_auth_method" ON "oauth_clients"
  FOR EACH ROW
  EXECUTE FUNCTION "oauth_clients_secret_sync"();
