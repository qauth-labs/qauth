-- #695: the session limits (#552) and the event retention (#536) become realm
-- policies, kept in the columns that already hold them (`sso_max_lifespan`,
-- `sso_idle_timeout`, `user_event_retention_days`,
-- `admin_event_retention_days`), as #516 kept the token lifetimes, the
-- registration allowlist and the ceiling. `realms.policies_version` is the
-- ETag of a realm's policies, so it must change whenever one of these does,
-- whoever writes it: the trigger of migration 0046 is replaced by one that
-- watches the four columns as well. Its rules are those of 0046: the counter
-- never moves back, a write that sets it keeps it, and a realm without
-- policies (0) keeps 0.
--
-- No row is written. CREATE OR REPLACE swaps the function and the trigger in
-- place, so no UPDATE runs between a drop and a create without the trigger;
-- the previous release's node, which writes these columns through
-- `realms.update` during a rolling upgrade, has its write counted as the
-- trigger of 0046 counted a write of the token lifetimes.
CREATE OR REPLACE FUNCTION "realms_policies_version"() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW."policies_version" < OLD."policies_version" THEN
    RAISE EXCEPTION 'realms.policies_version only moves forward'
      USING ERRCODE = 'check_violation',
            CONSTRAINT = 'realms_policies_version_forward_only',
            TABLE = 'realms';
  END IF;
  IF OLD."policies_version" > 0
     AND NEW."policies_version" = OLD."policies_version"
     AND (NEW."policies" IS DISTINCT FROM OLD."policies"
          OR NEW."policy_schema_version" IS DISTINCT FROM OLD."policy_schema_version"
          OR NEW."access_token_lifespan" IS DISTINCT FROM OLD."access_token_lifespan"
          OR NEW."refresh_token_lifespan" IS DISTINCT FROM OLD."refresh_token_lifespan"
          OR NEW."dynamic_registration_allowed_scopes" IS DISTINCT FROM OLD."dynamic_registration_allowed_scopes"
          OR NEW."max_environment_laxity" IS DISTINCT FROM OLD."max_environment_laxity"
          OR NEW."sso_max_lifespan" IS DISTINCT FROM OLD."sso_max_lifespan"
          OR NEW."sso_idle_timeout" IS DISTINCT FROM OLD."sso_idle_timeout"
          OR NEW."user_event_retention_days" IS DISTINCT FROM OLD."user_event_retention_days"
          OR NEW."admin_event_retention_days" IS DISTINCT FROM OLD."admin_event_retention_days") THEN
    NEW."policies_version" := OLD."policies_version" + 1;
  END IF;
  RETURN NEW;
END;
$$;
--> statement-breakpoint
CREATE OR REPLACE TRIGGER "realms_policies_version"
  BEFORE UPDATE OF "policies", "policy_schema_version", "policies_version",
    "access_token_lifespan", "refresh_token_lifespan",
    "dynamic_registration_allowed_scopes", "max_environment_laxity",
    "sso_max_lifespan", "sso_idle_timeout",
    "user_event_retention_days", "admin_event_retention_days" ON "realms"
  FOR EACH ROW
  EXECUTE FUNCTION "realms_policies_version"();
