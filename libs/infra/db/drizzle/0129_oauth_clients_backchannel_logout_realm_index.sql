-- The delivery role asks every cycle which realms have a client that receives
-- back-channel logout: idx_oauth_clients_backchannel_logout_realm answers it
-- by one index entry per realm.
--
-- Additive: no row is rewritten, and the previous release does not name the
-- index, so a rolling upgrade is safe. Building it reads oauth_clients once and
-- locks the table against writes until the migration run commits: registering
-- or changing a client waits for it, a read does not. Forward-only.
CREATE INDEX "idx_oauth_clients_backchannel_logout_realm" ON "oauth_clients" USING btree ("realm_id") WHERE "oauth_clients"."backchannel_logout_uri" is not null and "oauth_clients"."enabled" and not "oauth_clients"."suspended";
