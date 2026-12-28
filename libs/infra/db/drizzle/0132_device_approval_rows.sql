-- A person's approval of a device authorization (RFC 8628, #659) is a row of
-- `authorization_codes` until the device collects it, `issued_via`
-- `device_authorization`: it names the user, the client and the session, and
-- the device's token request spends it as a code is spent. It names no
-- redirect URI and no challenge, so the two CHECKs that ask for them take it
-- beside a challenge code. Its `code` is a random value nobody is given, and
-- the authorization code grant does not find the row.
--
-- One added label and two widened CHECKs; no row is rewritten. The CHECKs
-- compare as text: PostgreSQL refuses a new enum label as such until the
-- transaction that added it commits, and the runner applies every migration
-- in one. They are added NOT VALID: every row passed the narrower CHECK, so a
-- validating scan could find nothing. The previous release writes neither the
-- label nor a row the CHECKs refuse, so it keeps working during a rolling
-- upgrade. Hand-edited: drizzle-kit models no NOT VALID. Forward-only.
ALTER TYPE "public"."authorization_code_issued_via" ADD VALUE 'device_authorization';--> statement-breakpoint
ALTER TABLE "authorization_codes" DROP CONSTRAINT "authorization_codes_redirect_uri_issued_via";--> statement-breakpoint
ALTER TABLE "authorization_codes" DROP CONSTRAINT "authorization_codes_browser_code_pkce";--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_redirect_uri_issued_via" CHECK (("authorization_codes"."issued_via"::text IN ('authorization_challenge', 'device_authorization')) = ("authorization_codes"."redirect_uri" IS NULL)) NOT VALID;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_browser_code_pkce" CHECK ("authorization_codes"."code_challenge" IS NOT NULL OR "authorization_codes"."issued_via"::text IN ('authorization_challenge', 'device_authorization')) NOT VALID;
