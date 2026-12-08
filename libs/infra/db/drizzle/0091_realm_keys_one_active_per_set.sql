-- #1235: every classical token or event key leads a hybrid set of its own.
--
-- A realm's ES384 token key and its RS256 token key each lead a set, and each
-- set holds an active ML-DSA key of the mode's parameter set (and an SLH-DSA
-- key when the mode names one). `idx_realm_keys_one_active`, one active key
-- per realm, purpose, scope and algorithm, refuses the second set's partner.
--
-- 1. The partner index: an active set partner (an ML-DSA or SLH-DSA key with
--    a `pair_id`) is one per set and algorithm. `pair_id` is a fresh UUID per
--    set, so the index needs no realm.
-- 2. `idx_realm_keys_one_active` again, without the set partners: every other
--    key, an ML-DSA key outside a set (#1241) included, is still one per
--    realm, purpose, scope and algorithm.
--
-- The old index is dropped and the new one built in the migration run's
-- transaction, which holds ACCESS EXCLUSIVE on `realm_keys` until it commits:
-- no key is created or switched without one of them. `realm_keys` holds a few
-- rows per realm. The new indexes refuse nothing the old one let in: a
-- release before this one creates no second set in a purpose, and two active
-- partners of one set and algorithm were already refused.
DROP INDEX "idx_realm_keys_one_active";--> statement-breakpoint
CREATE UNIQUE INDEX "idx_realm_keys_one_active_partner" ON "realm_keys" USING btree ("pair_id","algorithm") WHERE "realm_keys"."status" = 'active' and "realm_keys"."pair_id" is not null and "realm_keys"."algorithm" in ('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128f');--> statement-breakpoint
CREATE UNIQUE INDEX "idx_realm_keys_one_active" ON "realm_keys" USING btree ("realm_id","purpose",coalesce("scope_id", ''),"algorithm") WHERE "realm_keys"."status" = 'active' and not ("realm_keys"."pair_id" is not null and "realm_keys"."algorithm" in ('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128f'));
