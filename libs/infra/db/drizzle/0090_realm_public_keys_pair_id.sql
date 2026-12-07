-- #1248: which hybrid key set a published key belongs to.
--
-- A hybrid set is the keys of one `pair_id` in `realm_keys`: the classical key
-- (EdDSA or ES384), its ML-DSA key and, from #1248 on, its SLH-DSA key. The
-- server's own check of its hybrid tokens (#1187) requires every signature
-- the set that signed a token makes, and finds that set from the token's
-- `kid` (ADR-022, the 2026-12-05 amendment). Every role but the signer
-- verifies with `realm_public_keys` and cannot read `realm_keys`, so the
-- public row carries a copy of the key row's `pair_id`.
--
-- 1. A nullable column with no default: the statement changes the catalog
--    only. ADD COLUMN takes ACCESS EXCLUSIVE on `realm_public_keys`, held
--    until the migration run commits, as the runner applies every pending
--    migration in one transaction: no key is published or read until then.
-- 2. The backfill copies `pair_id` from every key row that has one: a few
--    rows per realm.
-- 3. From now on the database copies it on insert, whatever the writer
--    passed, so a release before this one, which never names the column,
--    publishes its keys with their set during a rolling upgrade. An update,
--    such as the status change `realm_keys` cascades here, keeps the copy: a
--    key's `pair_id` is set when the key is created and never changes.
ALTER TABLE "realm_public_keys" ADD COLUMN "pair_id" uuid;--> statement-breakpoint
UPDATE "realm_public_keys" AS p
SET "pair_id" = k."pair_id"
FROM "realm_keys" AS k
WHERE k."realm_id" = p."realm_id" AND k."kid" = p."kid" AND k."pair_id" IS NOT NULL;
--> statement-breakpoint
CREATE FUNCTION "realm_public_keys_pair_id"() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    NEW."pair_id" := OLD."pair_id";
  ELSE
    NEW."pair_id" := (
      SELECT k."pair_id" FROM public."realm_keys" k
      WHERE k."realm_id" = NEW."realm_id" AND k."kid" = NEW."kid"
    );
  END IF;
  RETURN NEW;
END;
$$;
--> statement-breakpoint
CREATE TRIGGER "realm_public_keys_pair_id"
  BEFORE INSERT OR UPDATE ON "realm_public_keys"
  FOR EACH ROW
  EXECUTE FUNCTION "realm_public_keys_pair_id"();
