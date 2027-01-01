-- #1713 (ADR-014 §2, ADR-015 Decision 3): the indexes a person's reads of their own
-- Authority Trees use in the account API.
--
-- An agent decides how many tokens it gets, and each is a row of the ledger that
-- stays for AGENT_LEDGER_RETENTION_DAYS. So that no agent can make the list of its
-- owner's trees too slow to answer:
--
-- - idx_agent_token_ledger_owner_roots finds a person's trees and no other row;
-- - idx_agent_token_ledger_tree_expires_at says when the last token of a tree expires.
--   It starts with tree_id, so it serves what idx_agent_token_ledger_tree_id did, and
--   that one goes;
-- - idx_agent_token_ledger_node finds the newest tokens of one node.
--
-- Nothing names an index, so the previous release goes on beside it. Each one is built
-- with one read of the ledger, and a mint in a tree waits meanwhile. Nothing is
-- rewritten. Forward-only.
CREATE INDEX "idx_agent_token_ledger_tree_expires_at" ON "agent_token_ledger" USING btree ("tree_id","expires_at");--> statement-breakpoint
CREATE INDEX "idx_agent_token_ledger_node" ON "agent_token_ledger" USING btree ("tree_id","node_id","issued_at" DESC NULLS FIRST,"jti" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "idx_agent_token_ledger_owner_roots" ON "agent_token_ledger" USING btree ("realm_id","user_id") WHERE "agent_token_ledger"."kind" = 'root';--> statement-breakpoint
DROP INDEX "idx_agent_token_ledger_tree_id";
