-- user_credentials gains `disabled_notice_at`: when the owner was told that
-- the password's failure ladder disabled it (`disabled_at`, ADR-017 Decision
-- 7). NULL while the notice did not go out, so the next failure at the ladder's
-- ceiling sends it. A password disabled before this migration holds NULL too:
-- its owner may be told once more, at most once a day.
--
-- Nullable and without a default, so no table is rewritten, and the previous
-- release keeps running on the new schema. Forward-only.
ALTER TABLE "user_credentials" ADD COLUMN "disabled_notice_at" bigint;