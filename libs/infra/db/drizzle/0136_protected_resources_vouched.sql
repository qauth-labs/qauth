-- protected_resources gains `vouched`: whether an operator registered the
-- resource or an admin has approved it (#605).
--
-- The default is true: an operator's registration, and an insert of the
-- previous release, which names no such column, are an operator's word. The
-- UPDATE takes it from the rows a developer registered that wait for an admin
-- or were rejected. One of them that an admin had approved before counts as
-- never approved; an admin who wants no token issued for its URL disables it.
-- No release before this one lets a developer register a resource.
--
-- The index holds the names of the scopes each resource defines. A request
-- that asks for a scope looks it up there, and reads no other row.
ALTER TABLE "protected_resources" ADD COLUMN "vouched" boolean DEFAULT true NOT NULL;--> statement-breakpoint
UPDATE "protected_resources"
   SET "vouched" = false
 WHERE "owner_user_id" IS NOT NULL
   AND "status" IN ('pending', 'rejected');--> statement-breakpoint
CREATE INDEX "idx_protected_resources_scope_names" ON "protected_resources" USING gin (jsonb_path_query_array("scopes", '$[*].scope'::jsonpath));
