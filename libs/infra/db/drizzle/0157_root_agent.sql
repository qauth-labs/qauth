-- #1696 (ADR-014 §1, §13): the agent an Authority Tree roots in.
--
-- authorization_codes.agent_id: the agent the person allowed the tree for, until
-- the code is redeemed. refresh_tokens.agent_id: the same, on every token of the
-- family, so that the families of an agent can be found. The ledger has its column
-- since 0148.
--
-- Plain ids with no foreign key, as tree_id is. Both are nullable with no default,
-- so every existing row reads NULL, which is "no agent named", and the previous
-- release, which never names them, goes on writing rows during a rolling upgrade.
--
-- Grants: none to add. The roles that write a code or a refresh token hold theirs
-- on the whole table, and `web` and `api` read "agents" since 0152.
--
-- The CHECKs are added NOT VALID: every existing row holds a NULL, which they
-- accept, so a validating scan could find nothing. Every row written from now on
-- is checked. Hand-edited: drizzle-kit models no NOT VALID.
--
-- No statement reads a row, so each lock is held for an instant.
-- authorization_codes comes first, as in the redemption of a code, which locks
-- both tables. Expand only; nothing is rewritten. Forward-only.
ALTER TABLE "authorization_codes" ADD COLUMN "agent_id" uuid;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_agent_id_of_agent" CHECK ("authorization_codes"."agent_client" OR "authorization_codes"."agent_id" IS NULL) NOT VALID;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD COLUMN "agent_id" uuid;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_agent_id_of_tree" CHECK ("refresh_tokens"."agent_id" IS NULL OR "refresh_tokens"."tree_id" IS NOT NULL) NOT VALID;
