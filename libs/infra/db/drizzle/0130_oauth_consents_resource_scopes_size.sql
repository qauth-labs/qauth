-- A consent remembers a bounded set of RFC 8707 resources: the repository keeps
-- resource_scopes near 64 KiB, and oauth_consents_resource_scopes_size refuses
-- more than 1 MiB.
--
-- The UPDATE empties the resources of a record already past that size, which no
-- ordinary use reaches, so the CHECK holds for every row. The person is asked
-- again when the client next names a resource; the consent itself and its
-- scopes stay. It changes no other row.
--
-- The lock comes first and is the one ADD CONSTRAINT needs, so no such record
-- appears between the statements and none waits for an approval that waits for
-- this run. Reading, approving and revoking a consent wait until the migration
-- run commits; the table is read twice. No ordinary grant of the previous
-- release comes near the size, so a rolling upgrade is safe. Forward-only.
LOCK TABLE "oauth_consents" IN ACCESS EXCLUSIVE MODE;--> statement-breakpoint
UPDATE "oauth_consents" SET "resource_scopes" = '{}'::jsonb WHERE octet_length("resource_scopes"::text) > 1048576;--> statement-breakpoint
ALTER TABLE "oauth_consents" ADD CONSTRAINT "oauth_consents_resource_scopes_size" CHECK (octet_length("oauth_consents"."resource_scopes"::text) <= 1048576);
