/**
 * Security-related constants
 */

/** Authorization code TTL in milliseconds (5 minutes, OAuth 2.1) */
export const AUTHORIZATION_CODE_TTL_MS = 5 * 60 * 1000;

/**
 * The life of a code of the authorization challenge endpoint (ADR-017
 * Decision 10, #664): 60 seconds. It goes straight to the backend that asked
 * for it, which redeems it at once, so it needs none of the browser round
 * trip a redirect flow's code waits through ({@link AUTHORIZATION_CODE_TTL_MS}).
 */
export const AUTHORIZATION_CHALLENGE_CODE_TTL_MS = 60 * 1000;

/**
 * The transaction options of an authorization code's mint (#549): READ
 * COMMITTED whatever the server's default. The mint re-reads the consent and
 * the browser session under share locks, and only at that level does a
 * re-read that waited see the revocation that made it wait; the session's
 * revocation relies on the same level to see the client the mint recorded.
 */
export const MINT_TRANSACTION = { isolationLevel: 'read committed' } as const;

/**
 * Step-up authentication freshness window in milliseconds (ADR-007 §2, #185).
 *
 * When a request triggers a fresh-authentication step-up (`prompt=login` or a
 * dangerous scope), an authentication performed within this window is accepted
 * as "fresh". This both (a) prevents an infinite login→authorize→login redirect
 * loop after the user re-authenticates, and (b) bounds how long a single
 * re-authentication stays valid for issuing a dangerous/elevated grant.
 *
 * Tradeoff: a dangerous scope is satisfied by ANY authentication within this
 * window — including an unrelated login that happened ~110s earlier — so the
 * window is a deliberate usability relaxation of the dangerous-op gate, not a
 * guarantee of an immediate prompt. A relying party (e.g. `resource-guard`) that
 * needs *exact* immediacy must send `max_age` (e.g. `max_age=0`), which is
 * enforced against its own value at OIDC second-granularity and is NOT widened
 * by this window. Two minutes balances usability against the "authenticate
 * shortly before the dangerous operation" intent.
 */
export const STEP_UP_FRESH_AUTH_WINDOW_MS = 2 * 60 * 1000;

/**
 * Minimum response time in milliseconds to prevent timing attacks
 * Used in authentication endpoints to prevent user enumeration
 */
export const MIN_RESPONSE_TIME_MS = {
  /** Login endpoint minimum response time (500ms) */
  LOGIN: 500,
  /** Resend verification endpoint minimum response time (200ms) */
  RESEND_VERIFICATION: 200,
  /**
   * Registration endpoint minimum response time (500ms). Both outcomes, a new
   * account and an address that already has one, hash the password and run
   * the same insert transaction (the second rolls back), so this pads the
   * remaining difference: the extra inserts and the commit of a new account.
   */
  REGISTRATION: 500,
  /** Refresh endpoint minimum response time (300ms) */
  REFRESH: 300,
  /** Token endpoint minimum response time (300ms) */
  TOKEN: 300,
  /** Introspect endpoint minimum response time (300ms) */
  INTROSPECT: 300,
  /** Userinfo endpoint minimum response time (300ms) */
  USERINFO: 300,
  /**
   * API-key authentication minimum response time (300ms, ADR-008 §6 / #97).
   * Pads the verify path so a present-but-wrong key, a revoked key, an unknown
   * prefix, and a now-forbidden client are indistinguishable by timing.
   */
  API_KEY_AUTH: 300,
  /**
   * The developer API's token inspection minimum response time (300ms,
   * #607): a token of another realm, a forgery and a token of another
   * developer's client are one answer, 404, and not told apart by how long
   * the key lookup and the signature check took.
   */
  TOKEN_INSPECT: 300,
} as const;

/**
 * Maximum length of the opaque, client-owned OAuth/OIDC params `state` and
 * `nonce`.
 *
 * RFC 6749 §4.1.1 and OIDC Core place NO length limit on these — they are
 * opaque and round-tripped to the client verbatim, and real clients pack
 * context into them. Cursor's MCP client base64url-encodes ~275 chars of
 * workspace context into `state`, and it varies at runtime (short from an
 * empty window, longer from a real project), so an over-tight cap fails
 * intermittently. Bound at 2048 — the same ceiling as the `resource` URI — as
 * a DoS guard, not a spec limit.
 *
 * This MUST be the single source for the bound: `state`/`nonce` appear both in
 * the `/oauth/authorize` query schema and in the `/ui/consent` form mirror,
 * and the two silently drifted once (query raised, body missed), which broke
 * the flow one step later. Reference this constant from every such schema.
 * See qauth-labs/qauth#316.
 */
export const OAUTH_OPAQUE_PARAM_MAX_LENGTH = 2048;

/**
 * Maximum length of the `scope` request parameter.
 *
 * RFC 6749 §3.3 places no limit on `scope` either, and the value is
 * round-tripped through the login/consent flow exactly like `state` and
 * `nonce`. It was the one such parameter left unbounded, which mattered once
 * the login bounce started parking the authorize URL server-side (#316
 * follow-up): `POST /oauth/authorize` accepts a body, so an unbounded `scope`
 * was an unauthenticated, pre-login write of arbitrary size into the Redis that
 * also holds live browser sessions. 2048 matches the ceiling this codebase
 * already applies to `scope` on the other OAuth schemas (token exchange, CIMD
 * client metadata) and is far above any real scope set.
 */
export const OAUTH_SCOPE_PARAM_MAX_LENGTH = 2048;

/**
 * Maximum length of a URI request parameter: `redirect_uri`, RFC 8707
 * `resource`, the registered redirect URIs and the RFC 7591 `*_uri` metadata.
 *
 * Checked BEFORE the value is parsed (`exactUrl()` in `schemas/common.ts`).
 * `new URL()` does work quadratic in the number of distinct non-ASCII
 * characters in a host, so a cap checked after the parse bounds nothing. The
 * same 2048 that dynamic registration and CIMD documents already apply.
 */
export const OAUTH_URI_PARAM_MAX_LENGTH = 2048;

/**
 * Maximum length of a `client_id` request parameter.
 *
 * Server-issued identifiers are UUIDs and `oauth_clients.client_id` holds 255
 * characters, but a Client ID Metadata Document `client_id` is an https URL,
 * which the CIMD document schema caps at 2048 (`helpers/cimd.ts`). The value is
 * written to `audit_logs` when it is refused and parsed as a URL on the CIMD
 * path, so it is bounded before either happens.
 */
export const OAUTH_CLIENT_ID_MAX_LENGTH = 2048;

/**
 * Lifetime of a pending-authorization stash — the server-side record that lets
 * `/ui/login` carry a SHORT opaque handle instead of the whole authorize query
 * string. See `helpers/pending-authorization.ts` and qauth-labs/qauth#316.
 *
 * Longer than {@link AUTHORIZATION_CODE_TTL_MS} (5 min) because this window has
 * to cover an INTERACTIVE step — reading the login page, unlocking a password
 * manager, completing the form — whereas an authorization code is redeemed by a
 * machine within milliseconds. Ten minutes is the same order as the code TTL
 * (not the session TTL): the stash is auth-flow state, not user state, so it
 * must not linger. Expiry degrades to the "sign-in request expired" page at
 * `/ui/resume`, never to a silent redirect.
 */
export const PENDING_AUTHORIZATION_TTL_MS = 10 * 60 * 1000;

/**
 * Hard ceiling on the authorize URL a pending-authorization stash will hold.
 *
 * The stash is written BEFORE the end user authenticates, into the same Redis
 * that holds `session:` browser sessions and `rate:` counters, and it lives for
 * {@link PENDING_AUTHORIZATION_TTL_MS}. It must therefore never be an unbounded
 * write primitive for an unauthenticated caller. The per-parameter `max()`
 * bounds in `schemas/oauth.ts` are the primary control; this is the backstop
 * that survives one of them being dropped or a new parameter landing without
 * one.
 *
 * 16 KiB is well above any realistic request — the largest plausible one is a
 * 2048-char `state` plus a 2048-char `nonce` plus a handful of RFC 8707
 * `resource` URIs, ~8 KiB once percent-encoded — and a request larger than this
 * could not have arrived as a GET through a standard reverse proxy anyway
 * (nginx's default 8 KB request-line/header buffer), so rejecting it with a
 * crisp 400 is more honest than either a 500 or a `Location` header no proxy
 * will forward.
 *
 * Known tradeoff: a request at the ABSOLUTE schema maximum — ten `resource`
 * URIs of 2048 characters each, ~60 KiB percent-encoded — exceeds this and gets
 * a 400 on the unauthenticated login bounce (only there; an authenticated
 * request never touches the stash). No real client is shaped that way (resource
 * indicators are short service URLs; the 2048 is a bound, not a description),
 * and such a request is unserviceable through a browser login round-trip in any
 * case. Raise this constant rather than removing the check if that ever stops
 * being true.
 */
export const PENDING_AUTHORIZATION_MAX_URL_BYTES = 16 * 1024;

/**
 * Longest `return_to` the sign-in surfaces accept (`isSafeReturnTo`).
 *
 * The value is written to `audit_logs` on a successful sign-in and into the
 * wallet-login flow record in Redis. The longest legitimate value is the inline
 * authorize URL the login bounce falls back to when the pending-authorization
 * stash is unavailable, and that URL is capped at
 * {@link PENDING_AUTHORIZATION_MAX_URL_BYTES}.
 */
export const RETURN_TO_MAX_LENGTH = PENDING_AUTHORIZATION_MAX_URL_BYTES;

/**
 * Longest email address accepted in a request: 254 characters.
 *
 * RFC 5321 §4.5.3.1.3 caps a path at 256 octets including its angle brackets,
 * so no deliverable mailbox is longer. The address reaches `audit_logs` when a
 * sign-in is refused and a Redis key on resend-verification, both before any
 * account lookup, so it is bounded before either happens.
 */
export const EMAIL_MAX_LENGTH = 254;

/**
 * Per-route body limit for `POST /oauth/authorize` (OIDC Core §3.1.2.1).
 *
 * The endpoint is unauthenticated and its body is a handful of short,
 * individually bounded form fields. Fastify's 1 MB default is simply the wrong
 * order of magnitude for it: it lets an unauthenticated caller push a megabyte
 * through body parsing and Zod on every request. 128 KiB is above the
 * theoretical schema maximum (~60 KiB, dominated by the RFC 8707 `resource`
 * array) so no valid request is refused, and an order of magnitude below the
 * default.
 */
export const AUTHORIZE_BODY_LIMIT_BYTES = 128 * 1024;

/**
 * The body bound of `POST /oauth/end-session` (#675): six optional form
 * fields, each bounded by `endSessionParamsSchema` (an 8 KiB `id_token_hint`,
 * three 2 KiB values and two short hints), with room for percent-encoding.
 * Bounded at the edge, as the authorization endpoint's body is.
 */
export const END_SESSION_BODY_LIMIT_BYTES = 64 * 1024;

/**
 * Lifetime of a wallet-login flow record — the server-side state tying one
 * browser to one in-flight OID4VP presentation request (#239).
 *
 * Deliberately DERIVED from nothing: it is set to the same five minutes as
 * `DEFAULT_OID4VP_REQUEST_TTL_MS` in `@qauth-labs/server-federation`, plus a
 * grace window so the browser can still be told "this expired" instead of
 * "this never existed" for a short while after the presentation request itself
 * is dead. The authoritative expiry is the one stored on the flow record and
 * enforced on every read; this TTL only bounds how long the record survives in
 * Redis if nothing ever polls it again.
 */
export const WALLET_LOGIN_FLOW_TTL_MS = 6 * 60 * 1000;

/**
 * Lifetime of a same-device Response Code — the fresh secret the `direct_post`
 * Response Endpoint puts in the `redirect_uri` it hands a wallet, which the
 * wallet's browser must bring back to the wallet return leg (OID4VP 1.0
 * §8.2 and §14.2, HAIP 1.0 §5.1; #405, ADR-013).
 *
 * Policy, not tuning, and so a constant rather than an environment variable
 * (the precedent is the status-list checker's timeout in `server-config`:
 * "policy rather than tuning"). It sets one window with TWO edges that must
 * agree:
 *
 * - On the wallet's side it bounds the code in the database
 *   (`response_code_expires_at`): the return route's guarded `UPDATE` refuses a
 *   code older than this, so a value copied out of a log or a browser history
 *   is worth nothing after three minutes even if it was never spent.
 * - On the browser's side it is the poll's REJECTION DEADLINE. A same-device
 *   flow is never completed by polling — OID4VP §14.2: the Response URI "MUST
 *   require the frontend to pass the respective Response Code" — so the
 *   original tab's status poll answers `pending` while the redirect could still
 *   arrive, and once the `received` signal is older than this it terminates the
 *   flow as `rejected`. That is HAIP §5.1's "Verifiers MUST reject presentations
 *   if Wallets do not follow the redirect back", enforced ACTIVELY rather than
 *   left to expire, which caps how long a user watches a spinner for a wallet
 *   that never came back.
 *
 * One constant for both so the feedback and the expiry cannot disagree: a code
 * the database would still accept is never one the flow has already given up
 * on, and vice versa. Three minutes is long enough for wallets that require an
 * explicit "Done" tap after presenting, and short because the code is a bearer
 * secret riding in a URL. Shorter than {@link WALLET_LOGIN_FLOW_TTL_MS}
 * deliberately: the flow's own expiry still governs, and a live code cannot
 * revive a flow that is gone.
 */
export const WALLET_RETURN_CODE_TTL_MS = 3 * 60 * 1000;

/**
 * Lifetime of the done-marker a link's return leg leaves for the page that
 * started it (`wallet-login-done:<handle>`; #405, ADR-013).
 *
 * A wallet opens the `redirect_uri` in a NEW tab, while the application that
 * started the link through `/auth/link/wallet` waits in the ORIGINAL one. So
 * the return leg links the credential and leaves this marker for that
 * application's next poll to consume ONCE — the marker carries the flow's
 * binder so only that browser can consume it. A sign-in leaves none: its
 * outcome is the interaction's `wallet_result` step (#620).
 *
 * Deliberately DERIVED from {@link WALLET_LOGIN_FLOW_TTL_MS}, where the flow
 * TTL is derived from nothing: the marker is the flow's last word, and it
 * should survive as long as the browser can still be told anything about the
 * flow. A backgrounded phone tab's poll gap routinely exceeds a minute, so a
 * short marker would strand the very tab the leg exists to continue. The
 * marker's clock starts at completion and the cookie binding's at flow start,
 * so the marker can outlive the binding by the time the flow took — harmless,
 * because a poll whose binding has expired presents no binder and answers
 * `expired`, the documented fallback, without reading it. In practice the
 * marker is therefore bounded by the binding's life; tying the two constants
 * keeps that bound from drifting when the flow TTL changes.
 */
export const WALLET_LOGIN_DONE_MARKER_TTL_MS = WALLET_LOGIN_FLOW_TTL_MS;

/**
 * How often a page that waits for a wallet asks whether the presentation has
 * arrived (#239): `poll_interval` of the `wallet_presentation` step (#620).
 *
 * A wallet round-trip is a human action — unlock the phone, open the wallet,
 * approve the disclosure — so sub-second polling buys nothing and costs a
 * request per client per second. Three seconds keeps the perceived latency
 * under a wallet's own animation while capping a five-minute wait at ~100
 * requests, which is what {@link WALLET_LOGIN_STATUS_RATE_LIMIT} is sized for.
 */
export const WALLET_LOGIN_POLL_INTERVAL_MS = 3000;

/**
 * Per-IP cap on the status reads of a wallet's presentation, over
 * {@link WALLET_LOGIN_STATUS_RATE_WINDOW_S}: the Interaction API's
 * `…/wallet-status` (#620) and the return leg, each with a bucket of its own.
 *
 * The global default (`RATE_LIMIT_MAX`, 100/hour) is the wrong shape for a
 * polling endpoint: one legitimate five-minute wait would exhaust it and the
 * user would watch their own sign-in fail. This is the correction, not a
 * relaxation — it is still a hard cap, sized at roughly two concurrent flows
 * from one IP (each ~100 polls at {@link WALLET_LOGIN_POLL_INTERVAL_MS}), and
 * the endpoints it protects reveal nothing without an unguessable value AND the
 * matching cookie. A status read validates nothing: the answer to the step
 * does, once per presentation (`claimWalletPresentation`, ANT-2026-IOU62CQU).
 */
export const WALLET_LOGIN_STATUS_RATE_LIMIT = 200;

/** Window for {@link WALLET_LOGIN_STATUS_RATE_LIMIT}, in seconds. */
export const WALLET_LOGIN_STATUS_RATE_WINDOW_S = 300;

/**
 * Maximum length of the account identifier a user asserts on the wallet-login
 * form (ADR-009 §1).
 *
 * The value is written into an `external_sub` lookup, so it is bounded for the
 * same reason every other pre-authentication input in this codebase is: it
 * arrives from an unauthenticated caller and reaches Redis and the database.
 * 320 characters is the maximum length of an email address (RFC 3696 §3), which
 * is the identifier shape `PasswordProvider` already stores in that column.
 */
export const ASSERTED_IDENTIFIER_MAX_LENGTH = 320;

/**
 * The `Cache-Control` of every JWKS the server publishes: the realm JWKS and
 * the SSF transmitter's. A key set is cached for at most five minutes
 * (ADR-019 Decision 9), so a key that is unpublished leaves relying parties'
 * caches within that window.
 */
export const JWKS_CACHE_CONTROL = 'public, max-age=300';

/**
 * Hard ceiling on the authorization request an interaction holds (#592),
 * serialised as JSON. The record is written BEFORE anyone signs in, into the
 * Redis that also holds sessions and rate-limit counters, so what a caller
 * puts in it is bounded three ways: by the per-parameter bounds of the
 * authorize request, by this backstop, and by how long an unanswered record
 * stays ({@link INTERACTION_UNANSWERED_TTL_MS}).
 *
 * 16 KiB, the ceiling of the authorize URL the pending-authorization stash
 * holds ({@link PENDING_AUTHORIZATION_MAX_URL_BYTES}), holds any realistic
 * request twice over: the largest plausible one, a 2048-character `state` and
 * `nonce` and a few RFC 8707 `resource` values, is under 8 KiB. A request
 * near the schema maximum (ten 2048-character `resource` values, or opaque
 * values whose every character JSON escapes to six bytes) is refused with
 * `invalid_request`, as the stash refuses an authorize URL over its ceiling.
 */
export const INTERACTION_MAX_REQUEST_BYTES = 16 * 1024;

/**
 * Hard ceiling on one whole interaction record (#592), serialised: the
 * request ({@link INTERACTION_MAX_REQUEST_BYTES} at most) plus the current
 * step and its personal data, which the engine writes. The headroom keeps a
 * request at its own ceiling from leaving no room for the steps. A first step
 * that does not fit beside the request refuses the start with
 * `invalid_request`; a later state that does not fit fails the answer.
 */
export const INTERACTION_MAX_RECORD_BYTES = 32 * 1024;

/**
 * How long an interaction nobody has answered lives (#592): ten minutes from
 * its creation, or its absolute expiry (`INTERACTION_TTL`) if that is sooner.
 * The record, its turn and its expiry-index entry are written with this
 * deadline; the first answer the server processes, which only the browser
 * holding the flow cookie can send, moves all three to the absolute expiry.
 * The absolute expiry itself never moves.
 *
 * Starting an interaction needs no account, so this is what bounds the Redis
 * an unauthenticated caller can fill by starting ceremonies and leaving them:
 * ten minutes of records rather than `INTERACTION_TTL` of them. Past the
 * deadline the server refuses the interaction as expired, and the expiry
 * sweep audits it once, as it audits an absolute expiry. Ten minutes is ample
 * for a person to read the first step and answer it.
 */
export const INTERACTION_UNANSWERED_TTL_MS = 10 * 60 * 1000;

/**
 * How long an interaction record stays in Redis after it expires (#592), at
 * its absolute expiry or at the deadline of an unanswered one
 * ({@link INTERACTION_UNANSWERED_TTL_MS}). The server refuses an expired
 * interaction on every read whatever Redis still holds; the grace only lets
 * the expiry sweep find the record and audit the step it ended at. Longer
 * than two sweep intervals.
 */
export const INTERACTION_SWEEP_GRACE_MS = 5 * 60 * 1000;
