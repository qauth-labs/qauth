-- #1695 (ADR-014 §5): what an agent asked to do, from the authorization request
-- to the tokens of its grant.
--
-- authorization_codes.authorization_details and .session_ref: what the person
-- approved, and the id the asking program gave its own session, until the code
-- is redeemed. refresh_tokens.authorization_details: what every access token of
-- the family carries. The ledger has its columns since 0148.
--
-- All three are nullable with no default, so every existing row reads NULL, and
-- the previous release, which never names them, goes on writing rows during a
-- rolling upgrade.
--
-- The CHECKs are added NOT VALID: every existing row holds NULLs, which they
-- accept, so a validating scan could find nothing. Every row written from now on
-- is checked. Hand-edited: drizzle-kit models no NOT VALID.
--
-- No statement reads a row, so each lock is held for an instant.
-- authorization_codes comes first, as in the redemption of a code, which locks
-- both tables. Expand only; nothing is rewritten. Forward-only.
ALTER TABLE "authorization_codes" ADD COLUMN "authorization_details" jsonb;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD COLUMN "session_ref" text;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_agent_task_of_agent" CHECK ("authorization_codes"."agent_client" OR ("authorization_codes"."authorization_details" IS NULL AND "authorization_codes"."session_ref" IS NULL)) NOT VALID;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_authorization_details_is_list" CHECK ("authorization_codes"."authorization_details" IS NULL OR (jsonb_typeof("authorization_codes"."authorization_details") = 'array' AND "authorization_codes"."authorization_details" <> '[]'::jsonb)) NOT VALID;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_session_ref_format" CHECK ("authorization_codes"."session_ref" IS NULL OR "authorization_codes"."session_ref" ~ '^[ -~]{1,128}$') NOT VALID;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD COLUMN "authorization_details" jsonb;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_authorization_details_of_tree" CHECK ("refresh_tokens"."authorization_details" IS NULL OR ("refresh_tokens"."tree_id" IS NOT NULL AND (jsonb_typeof("refresh_tokens"."authorization_details") = 'array' AND "refresh_tokens"."authorization_details" <> '[]'::jsonb))) NOT VALID;