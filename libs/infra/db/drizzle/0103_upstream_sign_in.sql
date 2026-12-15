-- #1176 (ADR-017, the `upstream` step, amended 2026-12-15): the upstream
-- identity provider a sign-in went through, on its tokens. An upstream
-- sign-in adds no `amr` value, so a relying party could not tell from the
-- tokens that the person signed in through a given provider. Now the browser
-- session stores the provider's type (`sessions.upstream`), the code copies
-- it at mint time beside its `auth_time` (`authorization_codes.upstream`),
-- and the refresh family keeps the code's value through every rotation
-- (`refresh_tokens.upstream`): the ID token and the JWT access tokens carry
-- it as `qauth_upstream`, as `amr` travels since migration 0065.
--
-- Three nullable columns with no default, so every existing row reads NULL:
-- a session, a code or a family from before names no provider, and its tokens
-- carry no `qauth_upstream`. The previous release, which never names the
-- columns, keeps working during a rolling upgrade; a session it creates or a
-- token it rotates meanwhile names no provider, so the claim is missing, never
-- wrong. Forward-only: nothing is rewritten.
--
-- The CHECKs keep the value in the form of the `upstream` step's provider
-- type, and on a code or a family only beside an `auth_time`, as `amr` is.
-- They are added NOT VALID: every row already in the three tables reads NULL,
-- which each accepts, so a validating scan could find nothing and would only
-- hold the tables' locks while it read them. Every row written or updated
-- from now on is checked. Hand-edited: drizzle-kit models no NOT VALID.
--
-- Locks first, in the order the code mint, the most frequent writer of these
-- tables, takes them: it locks the session's row and then writes the code.
-- The runner applies every pending migration in one transaction and holds
-- each lock to its commit; nothing below scans a table. No order of the three
-- suits every writer: a code exchange spends the code, then inserts the
-- refresh token and reads the code's session to link the family. An exchange
-- caught between the first two locks deadlocks with this migration, Postgres
-- ends one of the two, and when it ends the runner nothing is applied and the
-- run can simply be started again (operate/upgrades.md).
LOCK TABLE "sessions" IN ACCESS EXCLUSIVE MODE;--> statement-breakpoint
LOCK TABLE "authorization_codes" IN ACCESS EXCLUSIVE MODE;--> statement-breakpoint
LOCK TABLE "refresh_tokens" IN ACCESS EXCLUSIVE MODE;--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN "upstream" text;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD COLUMN "upstream" text;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD COLUMN "upstream" text;--> statement-breakpoint
ALTER TABLE "sessions" ADD CONSTRAINT "sessions_upstream_form" CHECK ("sessions"."upstream" IS NULL OR "sessions"."upstream" ~ '^[a-z][a-z0-9_]{0,62}$') NOT VALID;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_upstream_valid" CHECK ("authorization_codes"."upstream" IS NULL OR ("authorization_codes"."auth_time" IS NOT NULL AND "authorization_codes"."upstream" ~ '^[a-z][a-z0-9_]{0,62}$')) NOT VALID;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_upstream_valid" CHECK ("refresh_tokens"."upstream" IS NULL OR ("refresh_tokens"."auth_time" IS NOT NULL AND "refresh_tokens"."upstream" ~ '^[a-z][a-z0-9_]{0,62}$')) NOT VALID;
