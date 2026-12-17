-- #664 (ADR-017 Decision 10): codes of the authorization challenge endpoint.
-- Such a code reaches its client in a response body, never through a browser,
-- so it names no redirect URI; and while its client's operator has switched
-- PKCE off (`pkce_required: false`, ADR-017 Decision 2) it carries no
-- challenge either, nor a challenge method, bound to the authenticated client
-- alone. Each code now
-- says where it was issued (`issued_via`), the token endpoint's `redirect_uri`
-- rule reads it, and the CHECKs keep the redirect flow's rules for every code
-- that came through a browser: it names its redirect URI and is PKCE-bound.
-- `challenge_redirect_uri` keeps a `redirect_uri` the challenge request
-- carried, which the token request may name again, identically.
--
-- Nothing is rewritten. `issued_via` comes with a constant default, which
-- PostgreSQL stores once: every code already here, at most
-- AUTHORIZATION_CODE_TTL_MS old, reads 'authorize', and so does every code the
-- previous release writes during a rolling upgrade, since it names no such
-- column. That release writes a redirect URI, a challenge and its method on
-- every code, so dropping NOT NULL on the three changes nothing it writes; and it never reads a
-- challenge code, since none is minted before the endpoint issues codes
-- (#665). ALTER TABLE takes the table's ACCESS EXCLUSIVE lock, held to the
-- runner's commit; only this one table is altered, so there is no lock order
-- to keep with another writer.
--
-- The CHECKs are added NOT VALID: every row already in the table names its
-- redirect URI, a challenge and its method, reads 'authorize' and has no
-- `challenge_redirect_uri`, which each CHECK accepts, so a validating scan
-- could find nothing and would only hold the lock while it read the table.
-- Every row written or updated from now on is checked. Hand-edited:
-- drizzle-kit models no NOT VALID.
CREATE TYPE "public"."authorization_code_issued_via" AS ENUM('authorize', 'authorization_challenge');--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD COLUMN "issued_via" "authorization_code_issued_via" DEFAULT 'authorize' NOT NULL;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD COLUMN "challenge_redirect_uri" text;--> statement-breakpoint
ALTER TABLE "authorization_codes" ALTER COLUMN "redirect_uri" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "authorization_codes" ALTER COLUMN "code_challenge" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "authorization_codes" ALTER COLUMN "code_challenge_method" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_redirect_uri_issued_via" CHECK (("authorization_codes"."issued_via" = 'authorization_challenge') = ("authorization_codes"."redirect_uri" IS NULL)) NOT VALID;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_challenge_redirect_uri_challenge_only" CHECK ("authorization_codes"."challenge_redirect_uri" IS NULL OR "authorization_codes"."issued_via" = 'authorization_challenge') NOT VALID;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_browser_code_pkce" CHECK ("authorization_codes"."code_challenge" IS NOT NULL OR "authorization_codes"."issued_via" = 'authorization_challenge') NOT VALID;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_code_challenge_method_paired" CHECK (("authorization_codes"."code_challenge" IS NULL) = ("authorization_codes"."code_challenge_method" IS NULL)) NOT VALID;
