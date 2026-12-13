-- #1324: realm roles, client roles and flat groups in the admin API and the
-- realm file (ADR-020 §2 D). No composite roles, no group hierarchy: no
-- column here names another role or a parent group.
--
-- groups: a realm's flat groups, each with its attributes (one string per
-- name) and whether it is a default group. group_members: a group's
-- accounts. group_roles: the roles a group carries. Each row of the two keeps
-- its group, its account and its role in one realm through composite foreign
-- keys (`groups_id_realm_id_unique`, `users_id_realm_id_unique`,
-- `roles_id_realm_id_unique`), and goes with any of them.
--
-- roles: a realm role's name was meant to be unique in its realm, and a
-- client role's in its client, but `idx_roles_realm_name_unique` covered
-- (realm_id, name, oauth_client_id), where two NULL clients are distinct: two
-- realm roles could share a name. Two partial unique indexes replace it. A
-- client role's client was `ON DELETE SET NULL`, which would have made a
-- deleted client's roles realm roles; `roles_client_realm_fk` replaces it,
-- in the same transaction: the client is of the role's realm
-- (`oauth_clients_id_realm_id_unique`), and deleting it deletes its roles,
-- with every assignment of them. No release before this one writes a role,
-- so the dropped foreign key protects no row a running node relies on.
-- `version`, raised by one with every change, is a role's and a group's
-- `ETag` in the admin API; a role's existing rows start at 1.
--
-- user_roles_same_realm: an account holds only a role of its own realm,
-- whoever writes the row. user_roles keeps its columns, so no running node
-- meets a new NOT NULL one; the trigger checks every row written from now on.
--
-- users_join_default_groups: every account created in a realm joins the
-- realm's default groups, whichever path creates it (sign-up, an upstream or
-- wallet sign-in, an admin's invitation, the account import). SECURITY
-- DEFINER, so the roles that create accounts need no grant on group_members.
--
-- New tables, constraints and indexes on tables no release writes, a unique
-- constraint on oauth_clients' primary key with its realm (always true), and
-- two triggers: nothing is rewritten. Forward-only.
CREATE TABLE "group_members" (
	"realm_id" uuid NOT NULL,
	"group_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"added_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "group_members_pk" PRIMARY KEY("group_id","user_id")
);
--> statement-breakpoint
CREATE TABLE "group_roles" (
	"realm_id" uuid NOT NULL,
	"group_id" uuid NOT NULL,
	"role_id" uuid NOT NULL,
	"added_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "group_roles_pk" PRIMARY KEY("group_id","role_id")
);
--> statement-breakpoint
CREATE TABLE "groups" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"realm_id" uuid NOT NULL,
	"name" varchar(100) NOT NULL,
	"description" varchar(500),
	"attributes" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"is_default" boolean DEFAULT false NOT NULL,
	"version" integer DEFAULT 1 NOT NULL,
	"created_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL,
	CONSTRAINT "groups_realm_name_unique" UNIQUE("realm_id","name"),
	CONSTRAINT "groups_id_realm_id_unique" UNIQUE("id","realm_id"),
	CONSTRAINT "groups_attributes_object" CHECK (jsonb_typeof("groups"."attributes") = 'object')
);
--> statement-breakpoint
-- The targets of the composite foreign keys below, before them.
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_id_realm_id_unique" UNIQUE("id","realm_id");--> statement-breakpoint
ALTER TABLE "roles" ADD CONSTRAINT "roles_id_realm_id_unique" UNIQUE("id","realm_id");--> statement-breakpoint
ALTER TABLE "roles" DROP CONSTRAINT "roles_oauth_client_id_oauth_clients_id_fk";
--> statement-breakpoint
DROP INDEX "idx_roles_realm_name_unique";--> statement-breakpoint
ALTER TABLE "roles" ADD COLUMN "version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "group_members" ADD CONSTRAINT "group_members_group_realm_fk" FOREIGN KEY ("group_id","realm_id") REFERENCES "public"."groups"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "group_members" ADD CONSTRAINT "group_members_user_realm_fk" FOREIGN KEY ("user_id","realm_id") REFERENCES "public"."users"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "group_roles" ADD CONSTRAINT "group_roles_group_realm_fk" FOREIGN KEY ("group_id","realm_id") REFERENCES "public"."groups"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "group_roles" ADD CONSTRAINT "group_roles_role_realm_fk" FOREIGN KEY ("role_id","realm_id") REFERENCES "public"."roles"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "groups" ADD CONSTRAINT "groups_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_group_members_user_id" ON "group_members" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "idx_group_roles_role_id" ON "group_roles" USING btree ("role_id");--> statement-breakpoint
CREATE INDEX "idx_groups_realm_default" ON "groups" USING btree ("realm_id") WHERE "groups"."is_default";--> statement-breakpoint
ALTER TABLE "roles" ADD CONSTRAINT "roles_client_realm_fk" FOREIGN KEY ("oauth_client_id","realm_id") REFERENCES "public"."oauth_clients"("id","realm_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "idx_roles_client_name_unique" ON "roles" USING btree ("oauth_client_id","name") WHERE "roles"."oauth_client_id" IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "idx_roles_realm_name_unique" ON "roles" USING btree ("realm_id","name") WHERE "roles"."oauth_client_id" IS NULL;--> statement-breakpoint
-- An account holds only a role of its own realm.
CREATE FUNCTION "user_roles_same_realm"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM public."users" u
      JOIN public."roles" r ON r."realm_id" = u."realm_id"
     WHERE u."id" = NEW."user_id"
       AND r."id" = NEW."role_id"
  ) THEN
    RAISE EXCEPTION 'An account holds only a role of its own realm'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'user_roles_same_realm',
            TABLE = 'user_roles';
  END IF;
  RETURN NEW;
END;
$$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION "user_roles_same_realm"() FROM PUBLIC;--> statement-breakpoint
CREATE TRIGGER "user_roles_same_realm"
  BEFORE INSERT OR UPDATE ON "user_roles"
  FOR EACH ROW
  EXECUTE FUNCTION "user_roles_same_realm"();
--> statement-breakpoint
-- Every account created in a realm joins the realm's default groups; a
-- service account's (migration 0078), whose roles an operator grants it
-- alone, joins none.
CREATE FUNCTION "users_join_default_groups"() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW."is_service_account" THEN
    RETURN NULL;
  END IF;
  INSERT INTO public."group_members" ("realm_id", "group_id", "user_id")
  SELECT NEW."realm_id", g."id", NEW."id"
    FROM public."groups" g
   WHERE g."realm_id" = NEW."realm_id"
     AND g."is_default";
  RETURN NULL;
END;
$$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION "users_join_default_groups"() FROM PUBLIC;--> statement-breakpoint
CREATE TRIGGER "users_join_default_groups"
  AFTER INSERT ON "users"
  FOR EACH ROW
  EXECUTE FUNCTION "users_join_default_groups"();
