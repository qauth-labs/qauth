-- oauth_clients gains `unused_since`: since when a CIMD client has been stored
-- without obtaining a token. The API role's hourly purge deletes such a client
-- after a day. NULL for every other client.
--
-- The UPDATE gives the CIMD clients stored before this migration that nothing
-- names or configures the time it runs, so each of them has a day to obtain a
-- token before the purge looks at it. A client somebody consented to, or that
-- holds a code, a refresh token or a session, stays NULL and is never purged.
--
-- Nullable and without a default, so no table is rewritten, and the previous
-- release keeps running on the new schema: a client it stores stays NULL.
-- Forward-only.
ALTER TABLE "oauth_clients" ADD COLUMN "unused_since" bigint;--> statement-breakpoint
CREATE INDEX "idx_oauth_clients_unused_since" ON "oauth_clients" USING btree ("unused_since") WHERE "oauth_clients"."unused_since" is not null;--> statement-breakpoint
UPDATE "oauth_clients" c
   SET "unused_since" = floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint
 WHERE c."metadata" ->> 'registrationType' = 'cimd'
   AND c."scopes" = '[]'::jsonb
   AND c."client_credentials_scopes" IS NULL
   AND c."audience" IS NULL
   AND NOT EXISTS (SELECT 1 FROM "authorization_codes" t WHERE t."oauth_client_id" = c."id")
   AND NOT EXISTS (SELECT 1 FROM "refresh_tokens" t WHERE t."oauth_client_id" = c."id")
   AND NOT EXISTS (SELECT 1 FROM "oauth_consents" t WHERE t."oauth_client_id" = c."id")
   AND NOT EXISTS (SELECT 1 FROM "session_clients" t WHERE t."oauth_client_id" = c."id");
