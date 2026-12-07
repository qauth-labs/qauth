-- #916: whether the approval behind an authorization code stands for later
-- requests ("remembered"): "Remember this decision" ticked, the agent consent
-- screen that said a stored consent already covers the request, or the
-- consent skip of /oauth/authorize; and whether the client was an AI agent
-- when that approval was given ("agent_client"). /oauth/token gives a code
-- whose client is an agent, then or now, a refresh token only when it is
-- remembered, and then only under a stored consent that covers it, as every
-- client gets one.
--
-- Two columns with a constant default, so PostgreSQL stores the defaults once
-- and rewrites no row; ADD COLUMN holds ACCESS EXCLUSIVE on
-- `authorization_codes` only while it updates the catalog. Every code already
-- here, at most AUTHORIZATION_CODE_TTL_MS old, reads false in both, and so
-- does every code the previous release writes during a rolling upgrade, since
-- it names neither column: an agent's code from either gets no refresh token,
-- and the agent comes back through /oauth/authorize when its access token
-- expires. Every other client's code is redeemed as before.
ALTER TABLE "authorization_codes" ADD COLUMN "remembered" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD COLUMN "agent_client" boolean DEFAULT false NOT NULL;