import type { AgentTaskDetail } from '@qauth-labs/shared-validation';
import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  index,
  jsonb,
  pgTable,
  text,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { oauthClients, users } from './core';
import {
  authorizationCodeIssuedViaEnum,
  codeChallengeMethodEnum,
  consentBasisEnum,
} from './enums';
import { userCredentials } from './identity';
import { sessions } from './sessions';
import {
  EPOCH_MS_NOW,
  isFilledList,
  isListOfStrings,
  JSONB_EMPTY_ARRAY,
} from './sql-helpers';

export const emailVerificationTokens = pgTable(
  'email_verification_tokens',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    /** SHA-256 hash of the verification token (64 hex characters) */
    tokenHash: varchar('token_hash', { length: 64 }).notNull().unique(),
    /**
     * Password credential this verification targets (ADR-002: email
     * verification is a property of the password authentication method, not
     * of the abstract identity). NOT NULL since #230 — the token's identity
     * link is the credential; user resolution goes through
     * `user_credentials.user_id`. Cascade covers both levels
     * (user → credential → token).
     */
    credentialId: uuid('credential_id')
      .notNull()
      .references(() => userCredentials.id, { onDelete: 'cascade' }),
    expiresAt: bigint('expires_at', { mode: 'number' }).notNull(),
    used: boolean('used').notNull().default(false),
    usedAt: bigint('used_at', { mode: 'number' }),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    index('idx_email_verification_tokens_credential_id').on(t.credentialId),
    index('idx_email_verification_tokens_active')
      .on(t.tokenHash, t.expiresAt)
      .where(sql`${t.used} = false`),
    index('idx_email_verification_tokens_expires_at').on(t.expiresAt),
  ]
);

export const authorizationCodes = pgTable(
  'authorization_codes',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    code: varchar('code', { length: 255 }).notNull().unique(),
    oauthClientId: uuid('oauth_client_id')
      .notNull()
      .references(() => oauthClients.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    /**
     * Where the code was issued (issue #664, ADR-017 Decision 10):
     * `authorize` for the redirect flow, `authorization_challenge` for the
     * authorization challenge endpoint, `device_authorization` for a device's
     * approval, which is no code anybody holds. The token endpoint's
     * `redirect_uri` rule depends on it.
     *
     * `authorize` on every row written before migration 0109, and on every row
     * a release before it writes, since that release names no such column:
     * each of those came through a browser.
     */
    issuedVia: authorizationCodeIssuedViaEnum('issued_via')
      .notNull()
      .default('authorize'),
    /**
     * The redirect URI the authorization request named, which the token
     * request must name again, exactly (RFC 6749 §4.1.3). NULL exactly for a
     * code of the authorization challenge endpoint, which reaches its client
     * in a response body and names none (CHECK
     * `authorization_codes_redirect_uri_issued_via`).
     */
    redirectUri: text('redirect_uri'),
    /**
     * The `redirect_uri` an authorization challenge request carried, for the
     * browser leg a `redirect_to_web` would continue on (ADR-017 Decision 3).
     * The token request may leave it out or name it again, identically
     * (ADR-017 Decision 10). NULL for every other code (CHECK
     * `authorization_codes_challenge_redirect_uri_challenge_only`).
     */
    challengeRedirectUri: text('challenge_redirect_uri'),
    /**
     * RFC 7636 §4.2 `code_challenge`. NULL only for a code of the
     * authorization challenge endpoint whose client's operator set
     * `pkce_required: false` (ADR-017 Decision 2, question 11): that code is
     * bound to the authenticated client alone. Every code of the redirect
     * flow carries one (CHECK `authorization_codes_browser_code_pkce`).
     */
    codeChallenge: text('code_challenge'),
    /**
     * RFC 7636 §4.3 `code_challenge_method`; only `S256`. Present exactly
     * beside a challenge (CHECK
     * `authorization_codes_code_challenge_method_paired`): a code minted
     * without PKCE names no method. The default serves a writer that names
     * no method beside its challenge, as releases before #664 may.
     */
    codeChallengeMethod: codeChallengeMethodEnum(
      'code_challenge_method'
    ).default('S256'),
    /**
     * OIDC Core §3.1.2.1 `nonce` — opaque, client-owned, and replayed verbatim
     * into the ID token. `text` rather than a bounded varchar because neither
     * OIDC Core nor RFC 6749 places ANY length limit on it: the storage layer
     * must never be the thing that truncates or rejects a value the client is
     * entitled to choose. The DoS bound lives in the app layer
     * (`OAUTH_OPAQUE_PARAM_MAX_LENGTH`), which is the single place it belongs.
     * See qauth-labs/qauth#316.
     */
    nonce: text('nonce'),
    /**
     * OIDC Core §2 `auth_time` (epoch MILLISECONDS): when the end-user
     * authentication that backs this code actually occurred — the browser
     * session's establishment time, captured at code-mint time so /oauth/token
     * can assert `auth_time` (epoch seconds) in the ID token. Deliberately
     * DISTINCT from `createdAt` (when THIS code row was minted): a code minted
     * from a long-lived session MUST report when the user authenticated, not
     * "now" — otherwise a stale session would silently pass a `max_age` check it
     * should fail. Nullable for backward-compat with in-flight codes minted
     * before this column existed (those simply omit the claim).
     */
    authTime: bigint('auth_time', { mode: 'number' }),
    /**
     * RFC 8176 `amr`: the authentication methods of the sign-in that backs
     * this code, such as `["pwd"]` (ADR-017 Decision 10, #662), copied from
     * the browser session at mint time. The code exchange puts it in the ID
     * token and the JWT access token, and the refresh family it starts keeps
     * it.
     *
     * NULL when no method is known: a code from a registration or a password
     * reset (which proved a mailbox, not an authenticator), one from a browser
     * session created before the session stored its methods, one from a
     * sign-in that proved none (a wallet or upstream sign-in), and one minted
     * before migration 0065. Never an empty list, so "no method" has one
     * representation; and only beside an `auth_time`.
     */
    amr: jsonb('amr').$type<string[]>(),
    /**
     * The type of the upstream identity provider whose proof the sign-in that
     * backs this code took (#1176), such as `oidc_corp`, copied from the
     * browser session at mint time. The code exchange puts it in the ID token
     * and the JWT access token as `qauth_upstream`, and the refresh family it
     * starts keeps it. An upstream sign-in adds no `amr` value, so this is the
     * one place the code says it.
     *
     * NULL for every other sign-in, for a code from a registration or a
     * reset, and for one minted before migration 0103. Only beside an
     * `auth_time`.
     */
    upstream: text('upstream'),
    /**
     * Whether that sign-in rests on the upstream provider's answer alone,
     * which did not show that the person signed in there just then
     * (`sessions.silent_sign_in`): the code's tokens then carry no
     * `auth_time`. NULL for a sign-in with no provider, and for a row an older
     * release wrote, which is read as silent when it names a provider and no
     * `amr` value.
     */
    silentSignIn: boolean('silent_sign_in'),
    /**
     * eIDAS Level of Assurance of the authentication that backs this code
     * (ADR-004, ADR-010, issue #237). `'substantial'` or `'high'`; NULL means no
     * assurance above `low` was established — which is every password login, and
     * every wallet login whose issuer the realm assures nothing about.
     *
     * Captured at code-mint time from the browser session, exactly as
     * {@link authTime} is, because /oauth/token has no other view of HOW the
     * user authenticated: the ID token is minted from this row long after the
     * session that produced it stopped being in scope.
     *
     * The internal LEVEL is stored, never the rendered `acr` string. The eIDAS
     * LoA → `acr` vocabulary is deployment configuration (`ACR_VALUE_STYLE`), so
     * storing the rendered value would freeze in-flight codes into whichever
     * vocabulary was configured when they were minted and make a config change
     * observable as two different `acr` values for the same level.
     *
     * NULL — not `'low'` — for the unassured case, so "no assurance was
     * established" is one value everywhere and no code path has to remember that
     * `'low'` means "omit the claim".
     */
    assuranceLevel: text('assurance_level'),
    /**
     * The absolute end, in epoch ms, of the browser session that backs this
     * code, as the session service gave it when the code was minted (ADR-019
     * Decision 3, issue #552). The refresh-token family the exchange starts
     * copies it, so no token of that family outlives the session's maximum
     * lifespan, even when the code came from a silent re-authorization just
     * before the session's end.
     *
     * NULL when no browser session backs the code (the legacy Bearer path,
     * retired by #524), and
     * for a code minted by a release before migration 0038.
     */
    sessionExpiresAt: bigint('session_expires_at', { mode: 'number' }),
    /**
     * The browser session that backs this code (ADR-019 Decisions 3 and 4,
     * issue #549): its `sid`, which the code exchange puts in the ID token's
     * `sid` claim and back-channel logout names.
     *
     * NULL when no browser session backs the code (the legacy Bearer path,
     * retired by #524, whose ID token then has no `sid`), and for a code minted by a release
     * before migration 0042. Deleting the session sets it to NULL and keeps
     * the code, so a session purge never removes a code mid-flight.
     *
     * Not to be confused with the Authority Tree's `tree_id` (ADR-014): `sid`
     * names the browser session and nothing else.
     */
    sessionId: uuid('session_id').references(() => sessions.id, {
      onDelete: 'set null',
    }),
    scopes: jsonb('scopes')
      .notNull()
      .default(JSONB_EMPTY_ARRAY)
      .$type<string[]>(),
    /**
     * RFC 8707 `resource` parameter(s) from /oauth/authorize. Absolute URIs
     * identifying the protected resource(s) the issued access token is
     * intended for. Becomes the token's `aud` claim at /oauth/token time.
     * Empty array means "no resource indicated; fall back to
     * client.audience / light-mode default" (backward-compatible path).
     */
    resource: jsonb('resource')
      .notNull()
      .default(JSONB_EMPTY_ARRAY)
      .$type<string[]>(),
    /**
     * RFC 6749 §4.1.1 `state` — opaque, client-owned, and round-tripped to the
     * client verbatim on the authorization response. `text` for the same reason
     * as `nonce`: the spec sets no length limit and real clients pack context
     * in (Cursor's MCP client base64url-encodes ~275 chars of workspace state),
     * so a varchar(255) here rejected the code-mint AFTER both schema layers
     * had already accepted the request. See qauth-labs/qauth#316.
     */
    state: text('state'),
    /**
     * RFC 9449 §10 `dpop_jkt` (issue #480): the RFC 7638 SHA-256 thumbprint
     * of the DPoP key the authorization request bound this code to. The code
     * is redeemed only with a DPoP proof under that key. NULL for a code not
     * bound to a key, which is every code minted while `DPOP_ENABLED` is off.
     */
    dpopJkt: varchar('dpop_jkt', { length: 43 }),
    /**
     * Whether the approval behind this code stands for later requests (issue
     * #916): "Remember this decision" ticked on the consent screen or in its
     * Interaction API step, the agent consent screen that said a stored
     * consent already covers the request and showed no box, or the consent
     * skip of `/oauth/authorize`, which rests on a stored consent or on the
     * operator's administrative consent. False for an approval given for this
     * code alone.
     *
     * `/oauth/token` reads it for an AI agent client only: an agent's code
     * starts a refresh-token family only when it is true, and then only under
     * a stored consent that covers it, as for every client. For any other
     * client the stored consent alone decides.
     *
     * False on every row written before migration 0089, and on every row a
     * release before it writes, since that release names no such column: an
     * agent's code from either gets no refresh token.
     */
    remembered: boolean('remembered').notNull().default(false),
    /**
     * Whether the client was an AI agent when the approval behind this code
     * was given (issue #916): `oauth_clients.is_agent` as the mint read it,
     * through the fail-closed `isAgentClient`. `/oauth/token` applies the
     * agent rule of {@link remembered} when this is true or the client is an
     * agent now, so a client that stops being an agent between the approval
     * and the exchange (a Client ID Metadata Document can change `is_agent`)
     * does not escape it.
     *
     * False on every row written before migration 0089 and on every row a
     * release before it writes: the client as `/oauth/token` reads it then
     * decides alone, as before.
     */
    agentClient: boolean('agent_client').notNull().default(false),
    /**
     * What authorized this code (issue #958, ADR-017 Decision 9): `user` for
     * the user's own decision (the consent screen, or a stored consent the
     * consent skip re-checked), `administrative` for the operator's
     * administrative consent of a first-party client, under which no screen
     * was shown and no consent row exists.
     *
     * `/oauth/token` reads it to choose the rule a refresh token is minted
     * under: a stored consent that covers the code for `user`; for
     * `administrative`, the client's first-party profile still resolving, no
     * dangerous scope, and a browser session behind the code, whatever is
     * stored. It never re-derives the basis from the client row.
     *
     * `user` on every row written before migration 0095, and on every row a
     * release before it writes, since that release names no such column: a
     * waived code from either is redeemed as before, a refresh token only
     * under a stored consent.
     */
    consentBasis: consentBasisEnum('consent_basis').notNull().default('user'),
    /**
     * What the agent asked to do and where, as the person approved it (ADR-014
     * §5, #1695): the `authorization_details` of the grant this code starts.
     *
     * NULL when the request held none, and on every code of a client that was
     * no agent at the approval. Never an empty list.
     */
    authorizationDetails: jsonb('authorization_details').$type<
      AgentTaskDetail[]
    >(),
    /**
     * The id the asking program gave its own session in that request (#1695),
     * for the root row of the ledger (`agent_token_ledger.session_ref`). No
     * token carries it. NULL when it gave none.
     */
    sessionRef: text('session_ref'),
    /**
     * The agent the person roots the tree in (ADR-014 §13, #1696): an
     * `agents.id`, which the exchange of the code checks again before it writes
     * the tree's first row. A plain id with no foreign key, as `tree_id` and the
     * ledger's `agent_id` are. NULL when the request names none, and on every
     * code of a client that was no agent at the approval.
     */
    agentId: uuid('agent_id'),
    /**
     * The agents the consent step showed beside the resources (issue #1687,
     * ADR-014 §11): the client itself and the agent types of its
     * `oauth_clients.spawn_allowlist`. `/oauth/token` puts one in the token's
     * `aud` only when it is here and still on the list, so a type an operator
     * lists after the approval waits for the next consent.
     *
     * NULL for a code that starts no Authority Tree or whose client may start
     * no other agent, on every row written before migration 0149, and on
     * every row a release before it writes: such a code gives none.
     */
    spawnAudience: jsonb('spawn_audience').$type<string[]>(),
    expiresAt: bigint('expires_at', { mode: 'number' }).notNull(),
    used: boolean('used').notNull().default(false),
    usedAt: bigint('used_at', { mode: 'number' }),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    index('idx_authorization_codes_active')
      .on(t.code, t.expiresAt)
      .where(sql`${t.used} = false`),
    index('idx_authorization_codes_expires_at').on(t.expiresAt),
    index('idx_authorization_codes_user_id').on(t.userId),
    index('idx_authorization_codes_oauth_client_id').on(t.oauthClientId),
    // Serves the session foreign key's ON DELETE SET NULL, which would
    // otherwise scan the table once per deleted session.
    index('idx_authorization_codes_session_id').on(t.sessionId),
    /**
     * Only the two levels that BEAR an `acr` claim may be stored. `'low'` is
     * excluded deliberately: NULL is the single representation of "no assurance
     * established", so a row can never carry a level the claim builder would
     * have to remember to drop. A corrupt or hand-edited value is refused by the
     * database rather than reaching the ID token.
     */
    check(
      'authorization_codes_assurance_level_valid',
      sql`${t.assuranceLevel} IS NULL OR ${t.assuranceLevel} IN ('substantial', 'high')`
    ),
    /** A SHA-256 thumbprint in base64url is 43 characters of its alphabet, nothing else. */
    check(
      'authorization_codes_dpop_jkt_format',
      sql`${t.dpopJkt} IS NULL OR ${t.dpopJkt} ~ '^[A-Za-z0-9_-]{43}$'`
    ),
    /**
     * `amr` is NULL or a non-empty list, and only beside an `auth_time`: a
     * method with no time could not tell a resource server whether the
     * sign-in is fresh (#662).
     */
    check(
      'authorization_codes_amr_valid',
      sql`${t.amr} IS NULL OR (${t.authTime} IS NOT NULL AND jsonb_typeof(${t.amr}) = 'array' AND ${t.amr} <> '[]'::jsonb)`
    ),
    /**
     * `upstream` is NULL or a provider's type, in the form the `upstream`
     * step's schema gives it, and only beside an `auth_time`, as `amr` is
     * (#1176).
     */
    check(
      'authorization_codes_upstream_valid',
      sql`${t.upstream} IS NULL OR (${t.authTime} IS NOT NULL AND ${t.upstream} ~ '^[a-z][a-z0-9_]{0,62}$')`
    ),
    /**
     * A code names a redirect URI exactly when it came through a browser
     * (issue #664, ADR-017 Decision 10): a browser code without one, or a
     * challenge code or a device's approval with one, is refused. Compared as
     * text: the migration that adds `device_authorization` to the type also
     * writes this CHECK, and PostgreSQL refuses a new enum value as such until
     * the transaction that added it commits.
     */
    check(
      'authorization_codes_redirect_uri_issued_via',
      sql`(${t.issuedVia}::text IN ('authorization_challenge', 'device_authorization')) = (${t.redirectUri} IS NULL)`
    ),
    /** The challenge request's `redirect_uri` exists only on a challenge code. */
    check(
      'authorization_codes_challenge_redirect_uri_challenge_only',
      sql`${t.challengeRedirectUri} IS NULL OR ${t.issuedVia} = 'authorization_challenge'`
    ),
    /**
     * Every code of the redirect flow is PKCE-bound (ADR-017 Decision 10):
     * only a challenge code or a device's approval may lack a challenge.
     */
    check(
      'authorization_codes_browser_code_pkce',
      sql`${t.codeChallenge} IS NOT NULL OR ${t.issuedVia}::text IN ('authorization_challenge', 'device_authorization')`
    ),
    /**
     * A method names a challenge's: a code has one exactly when it has a
     * challenge, so no row without a challenge reads as PKCE-bound.
     */
    check(
      'authorization_codes_code_challenge_method_paired',
      sql`(${t.codeChallenge} IS NULL) = (${t.codeChallengeMethod} IS NULL)`
    ),
    /**
     * What an agent asked for is on an agent's code alone: the person saw it
     * on the screen that named the client one.
     */
    check(
      'authorization_codes_agent_task_of_agent',
      sql`${t.agentClient} OR (${t.authorizationDetails} IS NULL AND ${t.sessionRef} IS NULL)`
    ),
    /** So is the agent its tree roots in. */
    check(
      'authorization_codes_agent_id_of_agent',
      sql`${t.agentClient} OR ${t.agentId} IS NULL`
    ),
    check(
      'authorization_codes_authorization_details_is_list',
      sql`${t.authorizationDetails} IS NULL OR ${isFilledList(t.authorizationDetails)}`
    ),
    // As `agent_token_ledger_session_ref_of_root` holds it.
    check(
      'authorization_codes_session_ref_format',
      sql`${t.sessionRef} IS NULL OR ${t.sessionRef} ~ '^[ -~]{1,128}$'`
    ),
    check(
      'authorization_codes_spawn_audience_is_list',
      sql`${t.spawnAudience} IS NULL OR ${isListOfStrings(t.spawnAudience)}`
    ),
  ]
);

export const refreshTokens = pgTable(
  'refresh_tokens',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    /** SHA-256 hash of the refresh token (64 hex characters) */
    tokenHash: varchar('token_hash', { length: 64 }).notNull().unique(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    oauthClientId: uuid('oauth_client_id')
      .notNull()
      .references(() => oauthClients.id, { onDelete: 'cascade' }),
    /**
     * Refresh token family identifier (OAuth 2.1 §4.3.1 / RFC 9700 §2.2.2).
     *
     * Every rotation MUST preserve this value so that a single "family"
     * can be revoked atomically when replay of a revoked token is detected.
     * Tokens created at initial issuance (authorization_code, password login)
     * generate a new UUID; rotations inherit the predecessor's family_id.
     */
    familyId: uuid('family_id')
      .notNull()
      .default(sql`uuidv7()`),
    /**
     * When the family started, in epoch ms (ADR-019 Decision 3, issue #552):
     * the moment the code exchange or sign-in issued its first token. Every
     * rotation copies it, and a realm's `sso_max_lifespan` counts from it, so
     * no token of the family lives past that limit. Migration 0038 filled it
     * from each family's earliest `created_at`.
     *
     * No default on purpose: a default would restart the family's clock for an
     * insert that forgot to copy it. Instead the trigger
     * `refresh_tokens_family_created_at_fill` (migration 0038) gives an insert
     * without a value the start of the family it joins, or now for a new
     * family, for the previous release during a rolling upgrade.
     */
    familyCreatedAt: bigint('family_created_at', { mode: 'number' }).notNull(),
    /**
     * The absolute end, in epoch ms, of the browser session that started the
     * family (ADR-019 Decision 3, issue #552): the authorization code's
     * `session_expires_at`. Every rotation copies it. When the realm sets
     * `sso_max_lifespan`, the family ends at the earlier of its start plus the
     * limit and this, so no token outlives the SSO session that granted it.
     *
     * NULL when no browser session started the family (a route QAuth has since
     * removed started it) or the family predates migration 0038; the
     * family's start plus the limit then applies alone. The repository's insert
     * type requires the key, so a rotation cannot forget to copy it; the 0038
     * trigger copies it for the previous release during a rolling upgrade.
     */
    familySessionExpiresAt: bigint('family_session_expires_at', {
      mode: 'number',
    }),
    /**
     * What authorized the family (issue #958, ADR-017 Decision 9): the
     * `consent_basis` of the code whose exchange started it, `user` for a
     * family the password route #711 removed started. Every rotation copies it.
     *
     * A family on `administrative` has no consent row the user could revoke,
     * so the refresh grant holds it to the administrative consent's own
     * bounds at every use: it ends at the absolute end of the browser session
     * behind its code whatever the realm's `sso_max_lifespan`, once that
     * session ends earlier (its link in `session_refresh_families`), and once
     * the client's first-party profile no longer resolves.
     *
     * No default on purpose, as for `family_created_at`: a rotation that
     * forgot to copy it would fall back to the laxer `user`. The repository's
     * insert type requires it, and the trigger
     * `refresh_tokens_consent_basis_fill` (migration 0095) gives an insert
     * without a value, from the previous release during a rolling upgrade,
     * the basis of the family it joins or of the code that starts it, or
     * `user` with neither, and refuses it when that basis is `administrative`.
     */
    consentBasis: consentBasisEnum('consent_basis').notNull(),
    /**
     * When the user signed in, in epoch ms (ADR-017 Decision 10, #662): the
     * authorization code's `auth_time`, which every access token of the family
     * carries as `auth_time`. Every rotation copies it, so a refresh never
     * makes a sign-in look fresher (RFC 9068 §2.2.1).
     *
     * NULL when no sign-in backs the family (a code from a registration or a
     * reset, or the password route #711 removed), for a family that predates
     * migration 0065, and
     * for a token the previous release rotated during a rolling upgrade, which
     * does not copy it: the family's tokens then carry neither claim, and an
     * operation that asks for a fresh sign-in asks for one. The repository's
     * insert type requires the key, so a rotation cannot forget to copy it.
     */
    authTime: bigint('auth_time', { mode: 'number' }),
    /**
     * RFC 8176 `amr` of that sign-in (#662): the authorization code's `amr`,
     * copied by every rotation, as `auth_time` is. NULL when no method is
     * known, in the cases `auth_time` lists and for a code that carried none.
     * Never an empty list, and only beside an `auth_time`. The repository's
     * insert type requires the key.
     */
    amr: jsonb('amr').$type<string[]>(),
    /**
     * The upstream provider of that sign-in (#1176): the authorization code's
     * `upstream`, copied by every rotation, as `auth_time` is, for the access
     * tokens' `qauth_upstream`. NULL when no provider's proof signed the user
     * in, in the cases `auth_time` lists, for a family that predates migration
     * 0103, and for a token the previous release rotated during a rolling
     * upgrade, which does not copy it: the family's later tokens then carry no
     * `qauth_upstream`. Only beside an `auth_time`. The repository's insert
     * type requires the key.
     */
    upstream: text('upstream'),
    /**
     * The authorization code's `silent_sign_in`, copied by every rotation: the
     * family's access tokens then carry no `auth_time`. NULL as there, and for
     * a token the previous release rotated, which does not copy it.
     */
    silentSignIn: boolean('silent_sign_in'),
    scopes: jsonb('scopes')
      .notNull()
      .default(JSONB_EMPTY_ARRAY)
      .$type<string[]>(),
    /**
     * RFC 8707 resource indicator(s) carried from the originating
     * authorization code. All access tokens minted from this refresh
     * token MUST have `aud` equal to (or a subset of) this list. Empty
     * array means "no resource bound; use light-mode default".
     */
    resource: jsonb('resource')
      .notNull()
      .default(JSONB_EMPTY_ARRAY)
      .$type<string[]>(),
    expiresAt: bigint('expires_at', { mode: 'number' }).notNull(),
    revoked: boolean('revoked').notNull().default(false),
    revokedAt: bigint('revoked_at', { mode: 'number' }),
    revokedReason: varchar('revoked_reason', { length: 255 }),
    /** SHA-256 hash of the previous token for rotation tracking (64 hex characters) */
    previousTokenHash: varchar('previous_token_hash', { length: 64 }),
    /**
     * The RFC 7638 SHA-256 thumbprint of the DPoP key this refresh token is
     * bound to (RFC 9449 §5, issue #480). Set for a PUBLIC client that sent a
     * DPoP proof when the token was issued; each use then needs a proof under
     * the same key, and every rotation keeps it. NULL for a confidential
     * client, whose refresh tokens client authentication already binds
     * (RFC 9449 §5), and for every token issued without a proof.
     */
    cnfJkt: varchar('cnf_jkt', { length: 43 }),
    /**
     * The Authority Tree the family belongs to (ADR-014 §1, #1672), minted at
     * its code grant. Every rotation copies it, and none adds one.
     *
     * NULL for a family that belongs to no tree. The tree ends once a
     * transaction leaves it no live refresh token: the trigger
     * `refresh_tokens_end_tree_at_commit` (migration 0155) sees to it at the
     * commit, whoever revoked the last one. A token that an earlier release
     * rotated does not copy the column, so that rotation ends the tree, and the
     * trigger revokes the new token too. The repository's insert type requires
     * the key.
     */
    treeId: uuid('tree_id'),
    /**
     * The `aud` the code grant of a tree's family issued (ADR-015 Decision 2,
     * #1672), which every rotation copies: no later refresh issues an audience
     * outside it, whatever an operator adds to the client since. Not
     * `resource`, which is empty for a client whose `aud` comes from its
     * registration. Set exactly beside a `tree_id`. The repository's insert
     * type requires the key.
     */
    grantedAud: jsonb('granted_aud').$type<string[]>(),
    /**
     * The `authorization_details` the person approved for a tree's family
     * (ADR-014 §5, #1695), the authorization code's, which every rotation
     * copies: each access token of the family carries them. NULL when the grant
     * has none; never an empty list, and only beside a `tree_id`. The
     * repository's insert type requires the key.
     */
    authorizationDetails: jsonb('authorization_details').$type<
      AgentTaskDetail[]
    >(),
    /**
     * The agent a tree's family roots in (ADR-014 §1, §13, #1696): the
     * authorization code's, which every rotation copies. The root row of the
     * ledger decides what each token's row says, and this names the families of
     * an agent. NULL when the grant names none, and for a token that an earlier
     * release rotated. Only beside a `tree_id`. The repository's insert type
     * requires the key.
     */
    agentId: uuid('agent_id'),
    /**
     * The `jti` of the access token a rotation in an Authority Tree issued with
     * this token (ADR-015 Decision 2, #1729): its row in `agent_token_ledger`. A
     * client that lost the answer sends the rotated token again, and this says
     * which access token nobody has used yet.
     *
     * NULL for the first token of a family, for a family of no tree, and for a
     * token that an earlier release rotated: a repeat is then a replay.
     */
    accessTokenJti: uuid('access_token_jti'),
    /**
     * The authorization code whose redemption issued this token (ADR-017
     * Decision 10, issue #627). Set only on the first token of a family the
     * code exchange starts; rotations leave it NULL and share the family's
     * `family_id`, and the purge job deletes a family only whole, so the first
     * token, and with it the link, stays while any token of the family lives.
     * A second redemption of the code finds the family through it and revokes
     * it (OAuth 2.1 §4.1.3).
     *
     * NULL for every other token, for a family that predates migration 0041,
     * and once the code row is purged (`ON DELETE SET NULL`): a code that is
     * gone can no longer be replayed, since the token endpoint finds no row.
     */
    authorizationCodeId: uuid('authorization_code_id').references(
      () => authorizationCodes.id,
      {
        onDelete: 'set null',
      }
    ),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    lastUsedAt: bigint('last_used_at', { mode: 'number' }),
  },
  (t) => [
    index('idx_refresh_tokens_active')
      .on(t.tokenHash, t.expiresAt)
      .where(sql`${t.revoked} = false`),
    index('idx_refresh_tokens_expires_at').on(t.expiresAt),
    index('idx_refresh_tokens_user_id').on(t.userId),
    index('idx_refresh_tokens_oauth_client_id').on(t.oauthClientId),
    index('idx_refresh_tokens_user_active')
      .on(t.userId, t.expiresAt)
      .where(sql`${t.revoked} = false`),
    // Fast family-wide revocation lookups for replay detection.
    index('idx_refresh_tokens_family_id').on(t.familyId),
    // One family per code, and the index the code purge's `ON DELETE SET NULL`
    // reads: without it every deleted code would scan the table.
    uniqueIndex('idx_refresh_tokens_authorization_code_id')
      .on(t.authorizationCodeId)
      .where(sql`${t.authorizationCodeId} IS NOT NULL`),
    // Whether a tree has a live token, which each rotation of one asks. Without
    // the rotated ones, which stay as long as their family lives.
    index('idx_refresh_tokens_tree_id')
      .on(t.treeId)
      .where(sql`${t.treeId} IS NOT NULL AND NOT ${t.revoked}`),
    check(
      'refresh_tokens_cnf_jkt_format',
      sql`${t.cnfJkt} IS NULL OR ${t.cnfJkt} ~ '^[A-Za-z0-9_-]{43}$'`
    ),
    check(
      'refresh_tokens_auth_time_positive',
      sql`${t.authTime} IS NULL OR ${t.authTime} > 0`
    ),
    /** As `authorization_codes_amr_valid`: NULL or a non-empty list, only beside an `auth_time`. */
    check(
      'refresh_tokens_amr_valid',
      sql`${t.amr} IS NULL OR (${t.authTime} IS NOT NULL AND jsonb_typeof(${t.amr}) = 'array' AND ${t.amr} <> '[]'::jsonb)`
    ),
    /** As `authorization_codes_upstream_valid`: NULL or a provider's type, only beside an `auth_time`. */
    check(
      'refresh_tokens_upstream_valid',
      sql`${t.upstream} IS NULL OR (${t.authTime} IS NOT NULL AND ${t.upstream} ~ '^[a-z][a-z0-9_]{0,62}$')`
    ),
    /** A family has a tree and its granted audience, or neither. */
    check(
      'refresh_tokens_tree_granted_aud_paired',
      sql`(${t.treeId} IS NULL) = (${t.grantedAud} IS NULL) AND (${t.grantedAud} IS NULL OR ${isListOfStrings(t.grantedAud)})`
    ),
    /** What an agent was approved for belongs to a tree. */
    check(
      'refresh_tokens_authorization_details_of_tree',
      sql`${t.authorizationDetails} IS NULL OR (${t.treeId} IS NOT NULL AND ${isFilledList(t.authorizationDetails)})`
    ),
    /** An agent is what a tree roots in. */
    check(
      'refresh_tokens_agent_id_of_tree',
      sql`${t.agentId} IS NULL OR ${t.treeId} IS NOT NULL`
    ),
  ]
);

export const emailVerificationTokensRelations = relations(
  emailVerificationTokens,
  ({ one }) => ({
    credential: one(userCredentials, {
      fields: [emailVerificationTokens.credentialId],
      references: [userCredentials.id],
    }),
  })
);

export const authorizationCodesRelations = relations(
  authorizationCodes,
  ({ one }) => ({
    user: one(users, {
      fields: [authorizationCodes.userId],
      references: [users.id],
    }),
    oauthClient: one(oauthClients, {
      fields: [authorizationCodes.oauthClientId],
      references: [oauthClients.id],
    }),
    session: one(sessions, {
      fields: [authorizationCodes.sessionId],
      references: [sessions.id],
    }),
  })
);

export const refreshTokensRelations = relations(refreshTokens, ({ one }) => ({
  user: one(users, { fields: [refreshTokens.userId], references: [users.id] }),
  oauthClient: one(oauthClients, {
    fields: [refreshTokens.oauthClientId],
    references: [oauthClients.id],
  }),
}));
