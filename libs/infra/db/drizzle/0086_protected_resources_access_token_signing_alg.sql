-- #1177: the algorithm a registered protected resource's access tokens are
-- signed with. NULL, every row's value, keeps the realm's own access-token
-- algorithm (its classical key: EdDSA, or ES384 on a P-384 realm); RS256
-- signs them with the realm's active RS256 token_signing key, for a resource
-- server that verifies RSA signatures only. A release before this one names
-- no such column and writes NULL through the default, so a rolling upgrade
-- reads and writes the table as before.
ALTER TABLE "protected_resources" ADD COLUMN "access_token_signing_alg" varchar(16);--> statement-breakpoint
ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_access_token_signing_alg" CHECK ("protected_resources"."access_token_signing_alg" IS NULL OR "protected_resources"."access_token_signing_alg" IN ('RS256'));
