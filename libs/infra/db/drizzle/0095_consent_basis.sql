-- #958 (ADR-017 Decision 9): record what authorized each authorization code,
-- the user's own decision ('user') or the operator's administrative consent
-- of a first-party client ('administrative'), and carry it onto the
-- refresh-token family the code's exchange starts. /oauth/token starts a
-- family for an administrative code without a stored consent, and the
-- refresh grant then holds such a family to the browser session behind its
-- code and to the client's first-party profile, at every use.
--
-- Locks first, in the order every writer of both tables takes them: a
-- redemption spends its code in `authorization_codes` and then inserts into
-- `refresh_tokens` (migration 0038 explains the deadlock the other order
-- risks). ADD COLUMN needs ACCESS EXCLUSIVE on each table; the runner applies
-- every pending migration in one transaction, so codes and refresh tokens are
-- neither read nor written until it commits. Nothing below rewrites a row:
-- each column comes with a constant default, which PostgreSQL stores once.
LOCK TABLE "authorization_codes" IN ACCESS EXCLUSIVE MODE;
--> statement-breakpoint
LOCK TABLE "refresh_tokens" IN ACCESS EXCLUSIVE MODE;
--> statement-breakpoint
CREATE TYPE "public"."consent_basis" AS ENUM('user', 'administrative');
--> statement-breakpoint
-- Every code already here, at most AUTHORIZATION_CODE_TTL_MS old, reads
-- 'user', and so does every code the previous release writes during a rolling
-- upgrade, since it names no such column: a waived code from either is
-- redeemed as before, with a refresh token only under a stored consent.
ALTER TABLE "authorization_codes" ADD COLUMN "consent_basis" "consent_basis" DEFAULT 'user' NOT NULL;
--> statement-breakpoint
-- Every family that exists now was started under a stored consent or by
-- /auth/login, so 'user' is right for each of its rows. The default only
-- fills them: it is dropped at once, so a writer that forgets the column gets
-- the trigger below, never the laxer 'user' for a family that is not.
ALTER TABLE "refresh_tokens" ADD COLUMN "consent_basis" "consent_basis" DEFAULT 'user' NOT NULL;
--> statement-breakpoint
ALTER TABLE "refresh_tokens" ALTER COLUMN "consent_basis" DROP DEFAULT;
--> statement-breakpoint
-- A writer that predates the column inserts no value: the previous release,
-- which keeps serving on this schema during a rolling upgrade
-- (operate/upgrades), or after the application is rolled back with this
-- migration left in place. A token that starts a family gets 'user', since
-- that release starts a family only under a stored consent or at /auth/login,
-- and so does its rotation of a user family. Its rotation of an
-- administrative family is refused: that release checks neither the session
-- nor the profile such a family is bound to, and would give it a token that
-- outlives the session, so the family stops refreshing there instead (the
-- request fails, the rotated token stays live for a current release, and the
-- family still ends with its session). Every token of a family has the same
-- basis. The current release always sets the column, so the trigger never
-- fires for it. NOT NULL is checked after BEFORE triggers.
--
-- The function pins its search_path and names the table and the type with
-- their schema, so no caller can swap in its own operators, tables or types.
CREATE FUNCTION "refresh_tokens_consent_basis_fill"() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  SELECT t."consent_basis"
    INTO NEW."consent_basis"
    FROM public."refresh_tokens" t
    WHERE t."family_id" = NEW."family_id"
    LIMIT 1;
  IF NEW."consent_basis" = 'administrative'::public."consent_basis" THEN
    RAISE EXCEPTION 'refresh family % was started under administrative consent; a release that does not write consent_basis cannot rotate it (#958)', NEW."family_id"
      USING ERRCODE = 'object_not_in_prerequisite_state';
  END IF;
  NEW."consent_basis" := COALESCE(NEW."consent_basis", 'user'::public."consent_basis");
  RETURN NEW;
END;
$$;
--> statement-breakpoint
CREATE TRIGGER "refresh_tokens_consent_basis_fill"
  BEFORE INSERT ON "refresh_tokens"
  FOR EACH ROW
  WHEN (NEW."consent_basis" IS NULL)
  EXECUTE FUNCTION "refresh_tokens_consent_basis_fill"();
