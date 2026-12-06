-- #1241: a client's own ID-token algorithm, and ML-DSA access tokens for a
-- registered protected resource (ADR-022, amended 2026-12-06).
--
-- oauth_clients.id_token_signed_response_alg is OpenID Connect Dynamic Client
-- Registration 1.0 §2's member: the algorithm the client's ID tokens and the
-- logout tokens QAuth sends it are signed with. NULL, every row's value,
-- keeps the realm's rule (RS256 while the realm holds an active RS256 key,
-- else its classical key's). A nullable column with no default, so Postgres
-- adds it without rewriting the table. Its CHECK is added NOT VALID, as 0071
-- adds its own: every row already there reads NULL, which the CHECK accepts,
-- so a validating scan could find nothing and would only hold the table's
-- lock while it read it. Every row written or updated from now on is checked.
-- Hand-written: drizzle-kit models no NOT VALID.
--
-- protected_resources.access_token_signing_alg (#1177) also takes the ML-DSA
-- parameter sets. Postgres cannot widen a CHECK in place, so it is dropped
-- and added again with a superset of its values, in this one transaction:
-- every row (NULL or RS256) passes the new one, and no write between the two
-- statements is possible.
--
-- A release before this one names no client column and reads only RS256 from
-- the resource column: during a rolling upgrade its nodes sign a client's ID
-- tokens by the realm's rule, and a resource's ML-DSA access tokens with the
-- realm's own algorithm. Set either value once every node runs this release.
-- Forward-only: nothing is rewritten.
ALTER TABLE "oauth_clients" ADD COLUMN "id_token_signed_response_alg" varchar(16);--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_id_token_signed_response_alg" CHECK ("oauth_clients"."id_token_signed_response_alg" IS NULL OR "oauth_clients"."id_token_signed_response_alg" IN ('RS256', 'ES384', 'EdDSA', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87')) NOT VALID;--> statement-breakpoint
ALTER TABLE "protected_resources" DROP CONSTRAINT "protected_resources_access_token_signing_alg";--> statement-breakpoint
ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_access_token_signing_alg" CHECK ("protected_resources"."access_token_signing_alg" IS NULL OR "protected_resources"."access_token_signing_alg" IN ('RS256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'));
