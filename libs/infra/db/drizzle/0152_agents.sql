-- #1654 (ADR-014 §13, ADR-015 Decisions 8 and 9, ADR-016 §1): the tables of the
-- agent principal. No release reads or writes them yet.
--
-- agents: a durable record in a realm, owned by a user of that realm. The key
-- to its owner is ON DELETE RESTRICT, so an account that owns an agent is not
-- deleted under it. agent_avatars: one PNG per agent. agent_bindings: the
-- identity an agent acts as on a platform. agent_handles_retired: the handles
-- no agent of a realm gets again; it names no person and no agent.
--
-- agent_bindings_fix_handle and agents_handle_fixed: the first binding of an
-- agent sets handle_fixed, and from then on neither the handle nor the mark
-- changes. What the agent did on the platform names the handle, and is still
-- there when the binding is not. The mark is on the agent's own row, so a
-- binding and a rename at the same time wait for each other.
--
-- agents_handle_not_retired: no agent takes a retired handle. It runs AFTER
-- the row is written, not before: an insert that meets a handle whose agent is
-- being deleted waits in the unique index for that transaction, which retires
-- the handle as well. A check made before the wait would not see the row. It
-- sees it after the wait under READ COMMITTED, which every write of QAuth uses.
--
-- The three are SECURITY DEFINER, so the role that writes an agent or a
-- binding needs no grant on what they read and write. Their search_path is
-- pinned, and EXECUTE is revoked from PUBLIC.
--
-- realms_delete (migration 0088) deletes the realm's agents in a statement of
-- their own, before the realm. ON DELETE RESTRICT is checked inside a cascade
-- too, and one DELETE of the realm reaches its users and its agents in an
-- order nobody chose. The guard is as it was; it now locks the realm's row, so
-- that it still holds for the second statement and no agent is added between
-- the two. The retired handles go by the cascade. CREATE OR REPLACE keeps its
-- owner and its grants.
--
-- New tables, triggers on two of them, and a function: no row is rewritten. The
-- foreign keys make writes to realms and users wait until the runner commits.
-- Forward-only.
CREATE TYPE "public"."agent_profile_visibility" AS ENUM('public', 'private');--> statement-breakpoint
CREATE TABLE "agent_avatars" (
	"agent_id" uuid PRIMARY KEY NOT NULL,
	"realm_id" uuid NOT NULL,
	"width" integer NOT NULL,
	"height" integer NOT NULL,
	"image" "bytea" NOT NULL,
	"sha256" varchar(64) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "agent_avatars_dimensions" CHECK ("agent_avatars"."width" between 1 and 1024 and "agent_avatars"."height" between 1 and 1024),
	CONSTRAINT "agent_avatars_image_size" CHECK (octet_length("agent_avatars"."image") between 1 and 524288),
	CONSTRAINT "agent_avatars_sha256_hex" CHECK ("agent_avatars"."sha256" ~ '^[0-9a-f]{64}$')
);
--> statement-breakpoint
CREATE TABLE "agent_bindings" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"agent_id" uuid NOT NULL,
	"realm_id" uuid NOT NULL,
	"platform" varchar(32) NOT NULL,
	"external_id" varchar(255) NOT NULL,
	"upstream_id" varchar(255),
	"external_login" varchar(255),
	"external_email" varchar(320),
	"adapter_ref" varchar(255) NOT NULL,
	"proof" jsonb NOT NULL,
	"bound_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "agent_bindings_agent_platform_unique" UNIQUE("agent_id","platform"),
	CONSTRAINT "agent_bindings_realm_adapter_ref_unique" UNIQUE("realm_id","platform","adapter_ref"),
	CONSTRAINT "agent_bindings_external_id_unique" UNIQUE("platform","external_id"),
	CONSTRAINT "agent_bindings_platform_format" CHECK ("agent_bindings"."platform" ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
	CONSTRAINT "agent_bindings_ids_not_empty" CHECK ("agent_bindings"."external_id" <> '' AND "agent_bindings"."adapter_ref" <> ''),
	CONSTRAINT "agent_bindings_proof_object" CHECK (jsonb_typeof("agent_bindings"."proof") = 'object')
);
--> statement-breakpoint
CREATE TABLE "agent_handles_retired" (
	"realm_id" uuid NOT NULL,
	"handle" varchar(63) NOT NULL,
	"retired_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "agent_handles_retired_pk" PRIMARY KEY("realm_id","handle")
);
--> statement-breakpoint
CREATE TABLE "agents" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"handle" varchar(63) NOT NULL,
	"handle_fixed" boolean DEFAULT false NOT NULL,
	"display_name" varchar(100) NOT NULL,
	"description" varchar(500),
	"active" boolean DEFAULT true NOT NULL,
	"profile_visibility" "agent_profile_visibility" DEFAULT 'public' NOT NULL,
	"root_ceiling" jsonb DEFAULT '{"scopes": [], "rights": {}}'::jsonb NOT NULL,
	"owner_user_id" uuid NOT NULL,
	"version" integer DEFAULT 1 NOT NULL,
	"created_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "agents_realm_handle_unique" UNIQUE("realm_id","handle"),
	CONSTRAINT "agents_id_realm_id_unique" UNIQUE("id","realm_id"),
	CONSTRAINT "agents_handle_format" CHECK ("agents"."handle" ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
	CONSTRAINT "agents_handle_not_uuid" CHECK ("agents"."handle" !~ '^([0-9a-f]{4}-?){7}[0-9a-f]{4}$'),
	CONSTRAINT "agents_display_name_not_empty" CHECK ("agents"."display_name" <> ''),
	CONSTRAINT "agents_root_ceiling_shape" CHECK (jsonb_typeof("agents"."root_ceiling") = 'object' AND jsonb_typeof("agents"."root_ceiling" -> 'scopes') IS NOT DISTINCT FROM 'array' AND jsonb_typeof("agents"."root_ceiling" -> 'rights') IS NOT DISTINCT FROM 'object'),
	CONSTRAINT "agents_version_positive" CHECK ("agents"."version" > 0)
);
--> statement-breakpoint
ALTER TABLE "agent_avatars" ADD CONSTRAINT "agent_avatars_agent_realm_fk" FOREIGN KEY ("agent_id","realm_id") REFERENCES "public"."agents"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agent_bindings" ADD CONSTRAINT "agent_bindings_agent_realm_fk" FOREIGN KEY ("agent_id","realm_id") REFERENCES "public"."agents"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agent_handles_retired" ADD CONSTRAINT "agent_handles_retired_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agents" ADD CONSTRAINT "agents_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agents" ADD CONSTRAINT "agents_owner_realm_fk" FOREIGN KEY ("owner_user_id","realm_id") REFERENCES "public"."users"("id","realm_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_agents_owner" ON "agents" USING btree ("owner_user_id","created_at");--> statement-breakpoint
CREATE FUNCTION "agents_handle_fixed"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD."handle_fixed"
  THEN
    RAISE EXCEPTION 'The handle of an agent does not change once something outside has named it'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'agents_handle_fixed',
            TABLE = 'agents';
  END IF;
  RETURN NEW;
END;
$$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION "agents_handle_fixed"() FROM PUBLIC;--> statement-breakpoint
CREATE TRIGGER "agents_handle_fixed"
  BEFORE UPDATE OF "handle", "handle_fixed" ON "agents"
  FOR EACH ROW
  WHEN (OLD."handle" IS DISTINCT FROM NEW."handle" OR (OLD."handle_fixed" AND NOT NEW."handle_fixed"))
  EXECUTE FUNCTION "agents_handle_fixed"();
--> statement-breakpoint
CREATE FUNCTION "agent_bindings_fix_handle"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  UPDATE public."agents" a
     SET "handle_fixed" = true
   WHERE a."id" = NEW."agent_id"
     AND NOT a."handle_fixed";
  RETURN NULL;
END;
$$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION "agent_bindings_fix_handle"() FROM PUBLIC;--> statement-breakpoint
CREATE TRIGGER "agent_bindings_fix_handle"
  AFTER INSERT ON "agent_bindings"
  FOR EACH ROW
  EXECUTE FUNCTION "agent_bindings_fix_handle"();
--> statement-breakpoint
CREATE FUNCTION "agents_handle_not_retired"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF EXISTS (
    SELECT 1
      FROM public."agent_handles_retired" r
     WHERE r."realm_id" = NEW."realm_id"
       AND r."handle" = NEW."handle"
  ) THEN
    RAISE EXCEPTION 'The handle was another agent''s, and is not given again in its realm'
      USING ERRCODE = 'unique_violation',
            CONSTRAINT = 'agents_handle_not_retired',
            TABLE = 'agents';
  END IF;
  RETURN NULL;
END;
$$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION "agents_handle_not_retired"() FROM PUBLIC;--> statement-breakpoint
CREATE TRIGGER "agents_handle_not_retired_insert"
  AFTER INSERT ON "agents"
  FOR EACH ROW
  EXECUTE FUNCTION "agents_handle_not_retired"();
--> statement-breakpoint
CREATE TRIGGER "agents_handle_not_retired_update"
  AFTER UPDATE OF "handle", "realm_id" ON "agents"
  FOR EACH ROW
  WHEN (OLD."handle" IS DISTINCT FROM NEW."handle" OR OLD."realm_id" IS DISTINCT FROM NEW."realm_id")
  EXECUTE FUNCTION "agents_handle_not_retired"();
--> statement-breakpoint
CREATE OR REPLACE FUNCTION "realms_delete"(p_realm_id uuid)
RETURNS TABLE ("id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM 1
     FROM public."realms" r
    WHERE r."id" = p_realm_id
      AND NOT r."is_operator"
      AND (
        NOT EXISTS (SELECT 1 FROM public."realms" o WHERE o."is_operator")
        OR EXISTS (
          SELECT 1 FROM public."realms" o WHERE o."id" <> p_realm_id AND NOT o."is_operator"
        )
      )
      FOR UPDATE OF r;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  DELETE FROM public."agents" a WHERE a."realm_id" = p_realm_id;
  RETURN QUERY
    DELETE FROM public."realms" r WHERE r."id" = p_realm_id RETURNING r."id";
END;
$$;
