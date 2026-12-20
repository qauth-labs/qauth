import { reservedQauthScopesIn } from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { parseRealmEndpointHosts } from './realm-endpoint-hosts';
import { parseRedirectUriCustomSchemes } from './redirect-uri-schemes';

/**
 * The published development value of {@link SESSION_COOKIE_SECRET}: its
 * default until the session cookie moved onto the realm cookie keys (#493),
 * and the value `.env.example` still ships.
 *
 * Exported so the auth server refuses the SAME constant rather than a
 * hand-copied literal: its env schema rejects it when `NODE_ENV='production'`,
 * and its key boot step never imports it into a realm's key store, so a
 * development stack generates a random cookie key instead.
 */
export const DEV_SESSION_COOKIE_SECRET_DEFAULT =
  'dev-only-session-secret-change-me-1234567890abcdef';

/**
 * Every {@link SESSION_COOKIE_SECRET} value QAuth's examples published: the
 * development value above, and the one `.env.docker.example` shipped before
 * the cookie moved onto the realm keys (#493). Anyone can sign cookies with
 * them, so the auth server refuses each in production, and its key boot step
 * never imports one into a key store.
 */
export const PUBLISHED_SESSION_COOKIE_SECRETS: readonly string[] = Object.freeze([
  DEV_SESSION_COOKIE_SECRET_DEFAULT,
  'change-me-to-a-strong-secret-at-least-32-characters',
]);

/**
 * Whether `value` is one of {@link PUBLISHED_SESSION_COOKIE_SECRETS}, around
 * whitespace too: a published value with a trailing newline, as a secrets
 * file often ends, is just as public.
 */
export function isPublishedSessionCookieSecret(value: string): boolean {
  return PUBLISHED_SESSION_COOKIE_SECRETS.includes(value.trim());
}

/**
 * A `'true'` / `'false'` flag. Unset and blank both take `defaultValue`.
 *
 * Uses `z.enum(['true', 'false'])`, NOT `z.coerce.boolean()`. `coerce.boolean`
 * treats ANY non-empty string as `true`, so `"false"` would become `true`. That
 * would invert operator intent. The enum also rejects malformed values, such as
 * `0` or `TRUE`, instead of coercing them.
 *
 * Blank is read as unset because `docker-compose.yml` forwards these flags in
 * the `${VAR:-}` form. An absent variable then reaches the process as `''`.
 * The `z.preprocess` sits on the field, so the schema stays a plain `z.object`.
 */
function strictBoolean(defaultValue: boolean) {
  return z
    .preprocess(
      (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
      z.enum(['true', 'false']).optional()
    )
    .transform((value) => (value === undefined ? defaultValue : value === 'true'));
}

/**
 * Authentication environment configuration schema
 * Auth-specific settings
 */
export const authEnvSchema = z.object({
  /**
   * The name of the default realm: a single-realm (simple mode) setting, with
   * `JWT_ISSUER` (ADR-019 Decision 1, #484).
   *
   * At boot the auth server finds the realm of this name, or creates it, and
   * gives it `JWT_ISSUER` as its issuer and that URL's host as its primary
   * host. In simple mode the default realm is also the operator realm.
   */
  DEFAULT_REALM_NAME: z.string().min(1).default('master'),

  /**
   * Endpoint hosts of the default realm, comma-separated (ADR-019 Decision 1,
   * #484): the names a server-to-server caller reaches the auth server by,
   * such as `auth-server`, the Compose service name in the developer portal's
   * `AUTH_SERVER_URL`.
   *
   * A bootstrap aid, like `JWT_ISSUER`. At boot each name is added to the
   * default realm when it is missing, and none is ever removed, so a shorter
   * list later changes nothing; once the admin API manages endpoint hosts, the
   * realm row owns the list. Boot refuses a name that cannot be a host, and
   * one that another realm, or the default realm as its primary host, already
   * has. Empty by default.
   */
  DEFAULT_REALM_ENDPOINT_HOSTS: z.string().default('').transform(parseRealmEndpointHosts),

  /**
   * System OAuth client ID (defaults to "system")
   * Used for direct login operations (not OAuth flow)
   */
  SYSTEM_CLIENT_ID: z.string().optional().default('system'),

  /**
   * Require a verified account before password login succeeds: the seed of a
   * new realm's `accounts.requireVerifiedAccount` (#528). The auth server
   * reads each realm's own policy from the realm row; a later change of this
   * key leaves a realm that has its policies as it is.
   *
   * Email is a user attribute, not the trust gate. The gate is a verified
   * account. For a password account, the proof is still a confirmed address:
   * the password credential's `credential_data.email_verified`.
   *
   * Defaults to `true` (maintainer decision of 2026-10-19). A password login
   * by an unverified account then fails before any token or session is issued,
   * with the same answer as a wrong password.
   *
   * The default is what keeps registration from revealing whether an address
   * has an account. Anyone may register any address with a password of their
   * choice. With the gate off, logging in with that password afterwards
   * succeeds for an address that was free and fails for one that was taken.
   * With the gate on, both fail the same way until the mailbox owner verifies.
   *
   * Setting `false` lets an unverified account sign in and gives that
   * register-then-login answer back. Do it only knowingly, for example on a
   * local development stack whose mail provider delivers nothing.
   *
   * Parsed by {@link strictBoolean}, never `z.coerce.boolean()`. Unset and
   * blank mean `true`.
   *
   * The deprecated name `REQUIRE_EMAIL_VERIFIED` (renamed on 2026-10-09) still
   * works through the 1.x deprecation window. It is an alias in the
   * configuration key registry: `applyKeyAliases` moves its value onto this
   * name, with a boot warning, before the schema sees the environment, and
   * fails the boot when the two names disagree.
   */
  REQUIRE_VERIFIED_ACCOUNT: strictBoolean(true),

  /**
   * Whether a person may create a new account through the hosted sign-in
   * (#639). Seeds a new realm's `accounts.allowSignUp`; the auth server reads
   * each realm's own policy from the realm row. Defaults to `false`: an
   * upstream identity no account holds yet ends at the generic error page.
   * Parsed by {@link strictBoolean}; unset and blank mean `false`.
   */
  ALLOW_SIGN_UP: strictBoolean(false),

  /**
   * Seeds a new realm's `accounts.newFactorWindowDays` (#1064): how many
   * days, 0 to 30, a passkey or authenticator app bound after a sign-in that
   * proved only the password stays new, removable with the password alone;
   * 0 is no window (#1143). The auth server reads each realm's own policy from
   * the realm row. Defaults to 7.
   */
  // A blank value is unset, not 0: 0 turns the window off, so it must be
  // written out (#1143).
  NEW_FACTOR_WINDOW_DAYS: z.preprocess(
    (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
    z.coerce.number().int().min(0).max(30).default(7)
  ),

  /**
   * Maximum registration attempts per window
   */
  REGISTRATION_RATE_LIMIT: z.coerce.number().int().min(1).default(3),

  /**
   * Registration rate limit window in seconds
   * Note: Converted to milliseconds in route handlers (value * 1000)
   */
  REGISTRATION_RATE_WINDOW: z.coerce.number().int().min(1).default(3600),

  /**
   * Maximum email verification attempts per window
   */
  VERIFICATION_RATE_LIMIT: z.coerce.number().int().min(1).default(10),

  /**
   * Email verification rate limit window in seconds (default: 900 = 15 minutes)
   * Note: Converted to milliseconds in route handlers (value * 1000)
   */
  VERIFICATION_RATE_WINDOW: z.coerce.number().int().min(1).default(900),

  /**
   * Maximum resend verification attempts per window (per-IP)
   */
  RESEND_VERIFICATION_RATE_LIMIT: z.coerce.number().int().min(1).default(100),

  /**
   * Resend verification rate limit window in seconds (default: 60 = 1 minute)
   * Note: Converted to milliseconds in route handlers (value * 1000)
   */
  RESEND_VERIFICATION_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Maximum resend verification attempts per email address per window
   * Prevents inbox bombing attacks
   */
  RESEND_VERIFICATION_EMAIL_LIMIT: z.coerce.number().int().min(1).default(3),

  /**
   * Per-email resend verification rate limit window in seconds (default: 3600 = 1 hour)
   */
  RESEND_VERIFICATION_EMAIL_WINDOW: z.coerce.number().int().min(1).default(3600),

  /**
   * Minimum interval between resend requests to same email in seconds (default: 60)
   * Prevents rapid repeated requests
   */
  RESEND_VERIFICATION_MIN_INTERVAL: z.coerce.number().int().min(1).default(60),

  /**
   * Maximum login attempts per window
   */
  LOGIN_RATE_LIMIT: z.coerce.number().int().min(1).default(5),

  /**
   * Login rate limit window in seconds (default: 900 = 15 minutes)
   * Note: Converted to milliseconds in route handlers (value * 1000)
   */
  LOGIN_RATE_WINDOW: z.coerce.number().int().min(1).default(900),

  /**
   * Maximum refresh token attempts per window
   */
  REFRESH_RATE_LIMIT: z.coerce.number().int().min(1).default(10),

  /**
   * Refresh token rate limit window in seconds (default: 60 = 1 minute)
   * Note: Converted to milliseconds in route handlers (value * 1000)
   */
  REFRESH_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Maximum logout attempts per window
   */
  LOGOUT_RATE_LIMIT: z.coerce.number().int().min(1).default(20),

  /**
   * Logout rate limit window in seconds (default: 60 = 1 minute)
   * Note: Converted to milliseconds in route handlers (value * 1000)
   */
  LOGOUT_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Maximum authorize attempts per window. This is the `strict` rate-limit tier
   * cap (ADR-008 §5, issue #197), applied to `production`-profile realms.
   */
  AUTHORIZE_RATE_LIMIT: z.coerce.number().int().min(1).default(60),

  /**
   * Maximum authorize attempts per window for the `lenient` rate-limit tier
   * (ADR-008 §5, issue #197) — `development` / `staging` realms. Defaults
   * higher than the strict cap so local iteration and load testing are not
   * throttled. Selected per-request via `resolveRateLimitMax` only when the
   * realm's effective profile is non-production; an unset realm resolves to
   * `production` and therefore gets the strict cap (fail-safe).
   */
  AUTHORIZE_RATE_LIMIT_LENIENT: z.coerce.number().int().min(1).default(600),

  /**
   * Authorize rate limit window in seconds (default: 60 = 1 minute). Shared by
   * both tiers — environment moves the cap, not the window (ADR-008 §5).
   */
  AUTHORIZE_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Maximum token exchange attempts per window. This is the `strict`
   * rate-limit tier cap (ADR-008 §5, issue #197), applied to `production`.
   */
  TOKEN_RATE_LIMIT: z.coerce.number().int().min(1).default(30),

  /**
   * Maximum token exchange attempts per window for the `lenient` tier
   * (ADR-008 §5, issue #197) — `development` / `staging` realms. See
   * AUTHORIZE_RATE_LIMIT_LENIENT for the selection rationale (fail-safe to
   * the strict cap for an unset/production realm).
   */
  TOKEN_RATE_LIMIT_LENIENT: z.coerce.number().int().min(1).default(300),

  /**
   * Token rate limit window in seconds (default: 60 = 1 minute). Shared by
   * both tiers.
   */
  TOKEN_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Per client address and realm, the most introspection requests per window
   * whose client authentication fails (#750): an address past it has every
   * introspection request refused (429) before its credentials are checked.
   * A request that authenticates counts against its client's budget
   * ({@link INTROSPECT_CLIENT_RATE_LIMIT}) instead. Also the limit of every
   * revocation request per client address and realm.
   */
  INTROSPECT_RATE_LIMIT: z.coerce.number().int().min(1).default(30),

  /**
   * The introspection budget of one authenticated client per window (#750):
   * a resource server's calls count against its own client, never against
   * another's or its address. Sized for a resource server that introspects
   * each distinct token once a minute. A client's own `introspection_rate_limit`
   * (the admin API's `introspectionRateLimit`) replaces it for that client.
   */
  INTROSPECT_CLIENT_RATE_LIMIT: z.coerce.number().int().min(1).default(600),

  /**
   * The window, in seconds, of both introspection limits and of the
   * revocation limit (default: 60 = 1 minute).
   */
  INTROSPECT_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Per client address and realm, the most device authorization requests
   * (`POST /oauth/device_authorization`, RFC 8628 §3.1, #659) per window.
   */
  DEVICE_AUTHORIZATION_RATE_LIMIT: z.coerce.number().int().min(1).default(30),

  /**
   * Per confidential client and realm, the most device authorization
   * requests per window (#659), whatever address they come from: one
   * client's devices never spend another client's codes. A public client is
   * counted per address alone: anyone may send its `client_id`, so a count of
   * its own would let anyone shut its devices out.
   */
  DEVICE_AUTHORIZATION_CLIENT_RATE_LIMIT: z.coerce.number().int().min(1).default(60),

  /** The window, in seconds, of both device authorization limits (default: 60). */
  DEVICE_AUTHORIZATION_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Per client address and realm, the most CIMD validations
   * (`POST /developer/v1-rc.0/cimd/validate`, #604) per window. Each one
   * fetches a URL the caller names, through the egress client.
   */
  CIMD_VALIDATE_RATE_LIMIT: z.coerce.number().int().min(1).default(30),

  /**
   * Per signed-in developer and realm, the most CIMD validations per window
   * (#604), whatever address they come from: a developer's validations never
   * spend another's, and many addresses do not buy one developer more.
   */
  CIMD_VALIDATE_USER_RATE_LIMIT: z.coerce.number().int().min(1).default(10),

  /** The window, in seconds, of both CIMD validation limits (default: 60). */
  CIMD_VALIDATE_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Per caller and realm, the most tokens inspected per window (#607): an
   * admin at the admin API's `tokens.inspect`, a signed-in developer at the
   * developer API's `developer.tokens.inspect`. Each call verifies a pasted
   * token against every key of the realm its header names.
   */
  TOKEN_INSPECT_RATE_LIMIT: z.coerce.number().int().min(1).default(30),

  /** The window, in seconds, of `TOKEN_INSPECT_RATE_LIMIT` (default: 60). */
  TOKEN_INSPECT_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * How long a device code and its user code live, in seconds (RFC 8628
   * §3.2 `expires_in`, ADR-020 §3, #659). Default 300 (5 minutes), at least
   * 60, at most 1800: a short-lived user code is a control against a code
   * passed on to someone else (RFC 8628 §5.4).
   */
  DEVICE_CODE_LIFETIME: z.coerce.number().int().min(60).max(1800).default(300),

  /**
   * The polling interval a device authorization response names, in seconds
   * (RFC 8628 §3.2 `interval`, #659): the least time a device waits between
   * two token requests. Default 5, the RFC's own default; at most 60.
   */
  DEVICE_CODE_INTERVAL: z.coerce.number().int().min(1).max(60).default(5),

  /**
   * The offline database the device code-entry page reads the approximate
   * location of a requesting device's address from (#660, ADR-020 §3): a
   * MaxMind DB file (`.mmdb`) in the City or Country layout (`country.iso_code`,
   * `subdivisions[0].names.en`), such as DB-IP's IP to City Lite or IP to
   * Country Lite. Read once, from disk; no lookup leaves the server. Unset or
   * unreadable, the page says the location is unknown.
   */
  DEVICE_LOCATION_DB_PATH: z.preprocess(
    (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
    z.string().optional()
  ),

  /**
   * The offline database the device code-entry page reads the network of a
   * requesting device's address from (#660): a MaxMind DB file in the ASN
   * layout (`autonomous_system_number`, `autonomous_system_organization`),
   * such as DB-IP's IP to ASN Lite. Unset or unreadable, no network is shown.
   */
  DEVICE_NETWORK_DB_PATH: z.preprocess(
    (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
    z.string().optional()
  ),
  /**
   * Maximum userinfo requests per window
   */
  USERINFO_RATE_LIMIT: z.coerce.number().int().min(1).default(60),
  /**
   * Userinfo rate limit window in seconds (default: 60 = 1 minute)
   */
  USERINFO_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * The session cookie secret of a deployment from before the realm key
   * store, at least 32 characters. The cookies are signed with the realm's
   * `cookie_hmac` key from the signer (#493); this value is read only by the
   * key boot step, which imports it into the default realm's store, or
   * replaces the stored cookie key with it when the two differ. Optional:
   * without it the store keeps, or generates, its own key. Blank is unset,
   * as `docker-compose.yml` forwards it in the `${VAR:-}` form. The auth
   * server refuses {@link DEV_SESSION_COOKIE_SECRET_DEFAULT} in production.
   */
  SESSION_COOKIE_SECRET: z.preprocess(
    (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
    z.string().min(32, 'SESSION_COOKIE_SECRET must be at least 32 characters').optional()
  ),

  /**
   * Browser session lifetime in seconds (default 86400 = 24 hours, per issue
   * #150). Absolute, counted from sign-in, for a realm that sets no maximum
   * lifespan: the server refuses an older session, so using the hosted pages
   * does not extend it, and the cookie's `Max-Age` counts down to the
   * session's end (#493).
   */
  SESSION_COOKIE_TTL: z.coerce
    .number()
    .int()
    .min(60)
    .default(24 * 60 * 60),

  /**
   * How often, at most, a browser session's `last_seen_at` is written, in
   * seconds (ADR-019 Decision 3, issue #469). Default 60, as ADR-019 decides.
   * The session service judges the realm's idle limit from the stored value,
   * so the idle time it sees may lag by up to this long; a realm whose idle
   * limit is shorter than twice this interval gets half its idle limit
   * instead. A longer interval means fewer writes. At most a day.
   */
  SESSION_LAST_SEEN_INTERVAL: z.coerce
    .number()
    .int()
    .min(1)
    .max(24 * 60 * 60)
    .default(60),

  /**
   * How long an interaction of the Interaction API lives, in seconds (#592,
   * ADR-019 Decision 6): the record of one browser ceremony and the flow
   * cookie that binds it to the browser that started it. Absolute, counted
   * from the request that starts the ceremony; an answer never extends it.
   * Default 1800 (30 minutes). At least a minute and at most two hours. The
   * record is written before anyone signs in, so an interaction nobody
   * answers lives only ten minutes of it (`INTERACTION_UNANSWERED_TTL_MS` in
   * the auth server); the first processed answer lets it run to this expiry,
   * which never moves.
   */
  INTERACTION_TTL: z.coerce
    .number()
    .int()
    .min(60)
    .max(2 * 60 * 60)
    .default(30 * 60),

  /**
   * Whether `/oauth/authorize` starts an interaction of the Interaction API
   * where a person must act (#628, ADR-019 Decision 6): it redirects to the
   * ceremony page with the interaction id only, and issues the code once the
   * interaction finishes. Off (the default), it keeps the server-rendered
   * `/ui/login` and `/ui/consent` pages and the pending-authorization stash.
   * Temporary: the cut-over to the ceremony app (CER-12) removes the switch
   * along with the old pages. Parsed by {@link strictBoolean}.
   */
  INTERACTION_UI_ENABLED: strictBoolean(false),

  /**
   * The operator's word that a ceremony app serves the ceremony page
   * `/ui/interaction/{id}` on every realm host (operate/reverse-proxy.md).
   * `INTERACTION_UI_ENABLED` sends every browser sign-in there, and the auth
   * server does not serve it; it cannot see whether a reverse proxy routes it
   * to one, so the boot refuses the switch without this. It only lifts that
   * refusal: the auth server goes on serving its own `/ui` pages (the account,
   * passkey, TOTP and recovery-code pages) until the cut-over. Temporary,
   * with the switch. Parsed by {@link strictBoolean}.
   */
  CEREMONY_APP_DEPLOYED: strictBoolean(false),

  /**
   * Whether `/oauth/authorize` answers `prompt=select_account`, while
   * `INTERACTION_UI_ENABLED` is on, with the account chooser: the Interaction
   * API's `select_account` step (#657, ADR-019 Decision 3), which discovery's
   * `prompt_values_supported` then lists. Off (the default), the prompt
   * starts the request's sign-in, as before the chooser: the bundled ceremony
   * app has no screen for that step yet (#658) and would show its error page
   * at it. Temporary: the ceremony app's chooser removes the switch. Parsed
   * by {@link strictBoolean}.
   */
  ACCOUNT_CHOOSER_ENABLED: strictBoolean(false),

  /**
   * Seeds a new realm's `ceremonyApp.errorPage` (#1118, ADR-019 Decision 7):
   * the path on the realm origin, under `/ui/`, of the ceremony app's page
   * for the endings that leave no interaction to show. The auth server reads
   * each realm's own policy from the realm row. Unset and blank mean none
   * (`null`), which keeps the auth server's own pages; blank because
   * `docker-compose.yml` forwards it as `${CEREMONY_APP_ERROR_PAGE:-}`.
   *
   * Taken as written, never trimmed: the policy's own rule
   * (`CEREMONY_APP_PAGE_PATTERN` of `@qauth-labs/server-realm-policy`, which
   * this library cannot import) judges it when the boot reads the realm
   * policy seeds, and a value it refuses stops the boot, naming this key.
   * The rule is not copied here, where it could drift from the policy's.
   */
  CEREMONY_APP_ERROR_PAGE: z.preprocess(
    (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
    z.string().optional()
  ),

  /**
   * How long, in days, a browser session row is kept once it has ended or
   * expired (ADR-019 Decision 3, issue #550). The session purge job deletes
   * a row whose revocation or absolute end is older than this; until then
   * the account and admin session lists show it as ended. Default 30. At
   * least a day and at most ten years.
   */
  SESSION_RETENTION_DAYS: z.coerce.number().int().min(1).max(3650).default(30),

  /**
   * Whether to set the Secure attribute on the session cookie. Defaults true;
   * tests and local dev can set false to use plain HTTP. Production MUST
   * keep this true — the __Host- prefix will reject the cookie otherwise.
   */
  SESSION_COOKIE_SECURE: z
    .enum(['true', 'false'])
    .default('true')
    .transform((v) => v === 'true'),

  /**
   * Whether to emit the `Strict-Transport-Security` (HSTS) response header
   * (issue #113). Defaults true (strict-by-default, mirroring the
   * `SESSION_COOKIE_SECURE` pattern); local dev over plain HTTP can set false
   * so a browser does not pin the dev host to HTTPS for a year. Production
   * MUST keep this true. HSTS is only honoured by browsers over HTTPS, so
   * leaving it on is harmless behind a TLS-terminating reverse proxy.
   */
  SECURITY_HSTS_ENABLED: z
    .enum(['true', 'false'])
    .default('true')
    .transform((v) => v === 'true'),

  /**
   * `max-age` (seconds) for the HSTS header (issue #113). Defaults to one
   * year (31536000), the value required for HSTS preload-list inclusion.
   */
  SECURITY_HSTS_MAX_AGE: z.coerce
    .number()
    .int()
    .min(0)
    .default(365 * 24 * 60 * 60),

  /**
   * Window (in days) after dynamic registration during which the consent
   * screen shows the "Newly registered" phishing-defense badge. Zero
   * disables the badge.
   */
  DYNAMIC_CLIENT_BADGE_DAYS: z.coerce.number().int().min(0).default(30),

  /**
   * Maximum Dynamic Client Registration attempts per window per-IP
   * (RFC 7591). Matches /oauth/token's default (30) as a conservative
   * starting point — registration is higher-impact than a token exchange,
   * so this should never be looser than the token endpoint.
   */
  REGISTER_CLIENT_RATE_LIMIT: z.coerce.number().int().min(1).default(30),
  /**
   * Dynamic Client Registration rate limit window in seconds.
   */
  REGISTER_CLIENT_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Most OAuth clients one developer account may own: those it created through
   * `POST /api/clients` and those it registered through `POST /oauth/register`
   * with its access token. An anonymous dynamic registration belongs to no
   * developer and is not counted.
   *
   * `GET /api/clients` returns every client of the caller in one response, and
   * registration is open, so without a ceiling one self-registered account
   * could store enough rows that a few concurrent list requests run the
   * process out of heap, again after every restart. The rate limit above is
   * per address and per window, not per account, so it is no substitute.
   * At least 1; there is no "unlimited" value.
   */
  MAX_CLIENTS_PER_DEVELOPER: z.coerce.number().int().min(1).default(100),

  /**
   * Maximum OID4VP `direct_post` response submissions per window per-IP
   * (`POST /oid4vp/response`, OID4VP 1.0 §8.1, issue #233).
   *
   * The endpoint is unauthenticated BY CONSTRUCTION — a wallet holds no client
   * credentials and there is nothing to authenticate it with — so an IP-scoped
   * cap is the only thing bounding how fast an anonymous caller can burn
   * candidate `state` values against it. Matches /oauth/token and
   * /oauth/register (30) rather than the far tighter login caps: a legitimate
   * wallet posts exactly once per presentation request, so the default already
   * sits well above real usage while keeping guessing bounded.
   */
  OID4VP_RESPONSE_RATE_LIMIT: z.coerce.number().int().min(1).default(30),
  /**
   * OID4VP `direct_post` response endpoint rate limit window in seconds.
   */
  OID4VP_RESPONSE_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Maximum OID4VP request-object fetches per window per-IP
   * (`GET /oid4vp/request/:handle`, RFC 9101 / HAIP §5.1, issue #377).
   *
   * A SEPARATE budget from the response endpoint above, not a shared one. The
   * two are unauthenticated for the same reason and capped for the same reason,
   * but they are opposite halves of the exchange — a wallet fetches once before
   * it shows the user anything, and posts once after the user consents — so an
   * operator tuning one has no reason to be tuning the other, and a shared
   * variable would make a slow-wallet retry budget also a state-guessing budget.
   *
   * Same default (30) and same reasoning: a legitimate wallet fetches exactly
   * once per presentation request, occasionally twice on a retry, so the default
   * sits well above real usage while bounding how fast an anonymous caller can
   * throw candidate handles at a store of signed bytes.
   */
  OID4VP_REQUEST_OBJECT_RATE_LIMIT: z.coerce.number().int().min(1).default(30),
  /**
   * OID4VP request-object endpoint rate limit window in seconds.
   */
  OID4VP_REQUEST_OBJECT_RATE_WINDOW: z.coerce.number().int().min(1).default(60),

  /**
   * Scopes, separated by spaces or commas, that seed a realm's dynamic
   * registration allowlist (`registration.dynamicRegistrationAllowedScopes`,
   * #516): a new realm stores them, and the first boot after the upgrade
   * stores them for a realm whose row holds no scope. Once the realm has its
   * policies, `/oauth/register` and the clients API cap a client's scopes
   * with the realm row's list, never with this key, so a later change leaves
   * every such realm as it is. A realm with none yet (counter 0, such as one a
   * node of the previous release created during a rolling upgrade) reads an
   * empty list in its row as this node's key until a boot fills it.
   *
   * Intentionally tight: only OIDC core scopes. Admin / tenant-scoped
   * grants (e.g. `example:admin`, `tenant-a:*`) MUST be added explicitly by
   * an operator and MUST NOT live in this default.
   *
   * Boot refuses a scope in the reserved `qauth:` namespace, in any case
   * (#507, ADR-019 Decision 7): QAuth's own scopes, the admin API's among
   * them, are never obtained through dynamic registration, so the list may
   * not name one.
   */
  DEFAULT_DYNAMIC_REGISTRATION_SCOPES: z
    .string()
    .default('openid profile email offline_access')
    .transform((s, ctx) => {
      const scopes = s
        .split(/[\s,]+/)
        .map((x) => x.trim())
        .filter((x) => x.length > 0);
      const reserved = reservedQauthScopesIn(scopes);
      if (reserved.length > 0) {
        ctx.addIssue({
          code: 'custom',
          message: `DEFAULT_DYNAMIC_REGISTRATION_SCOPES lists ${reserved.map((scope) => `"${scope}"`).join(', ')}: the "qauth:" scope namespace is reserved for QAuth's own scopes, and a dynamically registered client never holds one.`,
        });
        return z.NEVER;
      }
      return scopes;
    }),

  /**
   * Bare custom schemes a redirect URI may use (#774), separated by spaces or
   * commas, such as `cursor`. A redirect URI is otherwise limited to `https`,
   * `http` to a loopback host, and an RFC 8252 §7.1 private-use scheme written
   * as a reverse domain name (`com.example.app`). Some native apps call back on
   * a scheme without a period (`cursor://…`); listing it accepts it at
   * registration (dynamic registration, the management API, CIMD documents)
   * and at authorization. Matching stays exact.
   *
   * Empty by default: which apps a deployment trusts on its users' devices is
   * the operator's choice. PKCE, required for every client, is what protects
   * the code at a custom scheme (RFC 8252 §8.1), whether or not the scheme is
   * a reverse domain name. Boot refuses an entry that is not a scheme name and
   * one a browser or the OS acts on itself (`javascript`, `data`, `file`, …).
   */
  REDIRECT_URI_CUSTOM_SCHEMES: z.string().default('').transform(parseRedirectUriCustomSchemes),

  // ------------------------------------------------------------------
  // Client ID Metadata Documents (CIMD) — draft-ietf-oauth-client-id-
  // metadata-document-00 / MCP Authorization rev 2025-11-25. When a
  // `client_id` is an HTTPS URL, the AS fetches the metadata document on
  // demand instead of consulting a persisted registration record.
  // ------------------------------------------------------------------

  /**
   * Master switch for CIMD. When false, URL-formatted `client_id`s are
   * treated like any other (unknown) client_id and rejected with
   * `invalid_client`. Defaults to enabled per the MCP-first positioning
   * (ADR-007 §1) — CIMD is the recommended client-registration mechanism.
   */
  CIMD_ENABLED: z
    .enum(['true', 'false'])
    .default('true')
    .transform((v) => v === 'true'),

  /**
   * Domain trust policy applied to a CIMD `client_id` URL host after the
   * SSRF / structural checks pass (CIMD §6 leaves this to deployment
   * policy):
   *   - `accept-any-https` — any https URL whose document validates is
   *     accepted (most permissive; appropriate for open MCP servers).
   *   - `allowlist` — only hosts in `CIMD_TRUSTED_DOMAINS` are accepted.
   *     Any other host → `invalid_client`. Use for locked-down installs.
   */
  CIMD_TRUST_POLICY: z.enum(['accept-any-https', 'allowlist']).default('accept-any-https'),

  /**
   * Comma/space-separated host allowlist consulted when
   * `CIMD_TRUST_POLICY=allowlist`. A leading `*.` permits subdomains
   * (e.g. `*.example.com` matches `app.example.com` but not
   * `example.com`). Empty + allowlist policy means "trust nothing".
   */
  CIMD_TRUSTED_DOMAINS: z
    .string()
    .default('')
    .transform((s) =>
      s
        .split(/[\s,]+/)
        .map((x) => x.trim().toLowerCase())
        .filter((x) => x.length > 0)
    ),

  /**
   * Default TTL (seconds) for a cached CIMD document when the upstream
   * response carries no usable `Cache-Control: max-age` / `Expires`
   * header. Bounds how long a stale document can be served.
   */
  CIMD_CACHE_DEFAULT_TTL: z.coerce
    .number()
    .int()
    .min(0)
    .default(5 * 60),

  /**
   * Hard upper bound (seconds) on how long a CIMD document is served from
   * the cache, regardless of the upstream `max-age`. Prevents a misbehaving
   * client document from pinning a registration in cache indefinitely. The
   * last valid copy is kept this much longer, read only while a refetch
   * fails transiently (#1178).
   */
  CIMD_CACHE_MAX_TTL: z.coerce
    .number()
    .int()
    .min(1)
    .default(60 * 60),

  /**
   * Maximum CIMD document size in bytes. Bounds memory + abuse surface
   * (CIMD documents are small JSON blobs).
   */
  CIMD_MAX_DOCUMENT_BYTES: z.coerce
    .number()
    .int()
    .min(256)
    .default(64 * 1024),

  /**
   * Per-fetch timeout (milliseconds) for retrieving a CIMD document: a
   * deadline for the whole fetch, from name resolution to the last byte, not
   * an idle timeout.
   */
  CIMD_FETCH_TIMEOUT_MS: z.coerce.number().int().min(100).default(5000),

  // ------------------------------------------------------------------
  // Identity Assertion Authorization Grant (ID-JAG) — the Enterprise-Managed
  // Agents (EMA) cross-domain grant, ADR-011. QAuth implements BOTH sides:
  //   - CONSUME: `urn:ietf:params:oauth:grant-type:jwt-bearer` at /oauth/token,
  //     validating an ID-JAG minted by a trusted enterprise IdP and issuing an
  //     access token audience-restricted to the assertion's `resource`.
  //   - MINT: RFC 8693 token exchange with
  //     `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`, with
  //     QAuth acting as the enterprise IdP for a third-party MCP server's AS.
  //
  // TRUST MODEL — operator config allowlist, and nothing else. Signing keys are
  // resolved by running OIDC discovery against an issuer that is ALREADY on
  // `ID_JAG_TRUSTED_ISSUERS`, then fetching that document's `jwks_uri`. Never
  // against an unlisted issuer, and never from any URL carried in the assertion
  // itself. Trust is never self-asserted by a client nor derived from assertion
  // content. Default-off + empty allowlist ⇒ the feature is inert until an
  // operator explicitly opts in, matching WALLET_FEDERATION_ENABLED and
  // `max_agent_mode`.
  // ------------------------------------------------------------------

  /**
   * Master switch for ID-JAG (both the consume and the mint side).
   * Defaults to FALSE — this is a cross-domain trust feature and must be an
   * explicit operator decision. When false the jwt-bearer grant is rejected
   * with `unsupported_grant_type` and a token-exchange request asking for an
   * ID-JAG is rejected with `invalid_request`; neither is advertised in
   * discovery metadata.
   */
  ID_JAG_ENABLED: z
    .enum(['true', 'false'])
    .default('false')
    .transform((v) => v === 'true'),

  /**
   * Comma/space-separated allowlist of trusted enterprise IdP **issuer
   * identifiers** (the exact `iss` string, e.g.
   * `https://idp.example.com`). An assertion whose `iss` is not byte-equal to
   * a listed value — after the same trailing-slash-only canonicalisation the
   * AS applies to its own issuer — is rejected without any network call.
   *
   * EMPTY BY DEFAULT, which means EVERY ID-JAG assertion is rejected. This is
   * the fail-closed posture, not an oversight: `ID_JAG_ENABLED=true` with an
   * empty allowlist still accepts nothing. Wildcards are deliberately NOT
   * supported — an issuer identifier is an exact-match trust anchor.
   */
  ID_JAG_TRUSTED_ISSUERS: z
    .string()
    .default('')
    .transform((s) =>
      s
        .split(/[\s,]+/)
        .map((x) => x.trim())
        .filter((x) => x.length > 0)
    ),

  /**
   * Per-fetch timeout (milliseconds) applied to BOTH outbound requests in the
   * key-resolution chain: the trusted issuer's OIDC discovery document and the
   * `jwks_uri` it names. A deadline for each whole fetch, not an idle timeout.
   */
  ID_JAG_FETCH_TIMEOUT_MS: z.coerce.number().int().min(100).default(5000),

  /**
   * TTL (seconds) for a cached trusted-issuer OIDC discovery document and its
   * JWK Set. Bounds how long a rotated-away key stays usable; an unknown `kid`
   * forces a refresh rather than waiting out the TTL, at most once per
   * `ID_JAG_JWKS_REFRESH_COOLDOWN`. Default 5 minutes.
   *
   * Hard ceiling of 1 hour, as `CIMD_CACHE_MAX_TTL` is for CIMD. A larger value
   * fails validation rather than being clamped: it would keep a key the issuer
   * has withdrawn usable for that long, and an operator should learn that at
   * boot, not after a compromise.
   *
   * `0` turns the cache off. Every assertion then fetches both documents on its
   * own, so the refresh cooldown bounds nothing and only the negative cache
   * still limits how often the issuer is dialled.
   */
  ID_JAG_JWKS_CACHE_TTL: z.coerce
    .number()
    .int()
    .min(0)
    .max(60 * 60)
    .default(5 * 60),

  /**
   * Per-issuer cooldown (seconds) on the refresh an unknown `kid` forces. The
   * refresh runs before the assertion's signature is checked, so any client
   * holding the `jwt-bearer` grant could otherwise make every request cost the
   * issuer two fetches by sending a random `kid`. Inside the cooldown a `kid`
   * miss fails closed without a fetch; the marker is a Redis `SET NX EX`, so the
   * bound holds across every auth-server process. A rotated key is picked up at
   * the latest one cooldown after it is first presented. Default 30 seconds,
   * 1 to 300.
   */
  ID_JAG_JWKS_REFRESH_COOLDOWN: z.coerce.number().int().min(1).max(300).default(30),

  /**
   * How long (seconds) a failed fetch of a trusted issuer's discovery document
   * or JWK Set is remembered. Inside that window no fetch is made for the
   * issuer and resolution fails closed, so an issuer outage costs one attempt
   * per window instead of two fetches, each up to `ID_JAG_FETCH_TIMEOUT_MS`, on
   * every token request. A key already in the cache keeps working. Default
   * 30 seconds, 1 to 300.
   */
  ID_JAG_JWKS_NEGATIVE_CACHE_TTL: z.coerce.number().int().min(1).max(300).default(30),

  /**
   * Maximum size in bytes accepted for a fetched OIDC discovery document or
   * JWK Set. Bounds memory + abuse surface; both are small JSON blobs.
   */
  ID_JAG_MAX_DOCUMENT_BYTES: z.coerce
    .number()
    .int()
    .min(256)
    .default(64 * 1024),

  /**
   * Clock-skew leeway (seconds) applied when validating an inbound assertion's
   * `exp` / `nbf` / `iat`. Bounded hard at 300s: a larger window is a replay
   * window, and the assertion is a bearer credential for a cross-domain grant.
   * Default 60s.
   */
  ID_JAG_CLOCK_SKEW_LEEWAY: z.coerce.number().int().min(0).max(300).default(60),

  /**
   * Maximum accepted lifetime (seconds) of an INBOUND assertion, measured
   * `exp - iat`. An assertion whose window is longer is rejected outright.
   * This is what makes `jti` replay prevention bounded and affordable: the
   * replay cache only needs to retain a `jti` for this long (plus twice the
   * skew leeway), so it cannot grow without limit. Default 5 minutes, hard cap
   * 1 hour.
   */
  ID_JAG_MAX_ASSERTION_LIFETIME: z.coerce
    .number()
    .int()
    .min(1)
    .max(60 * 60)
    .default(5 * 60),

  /**
   * Lifetime (seconds) of an ID-JAG that QAuth MINTS via token exchange. Kept
   * short — an ID-JAG is a single-use hand-off credential presented once to
   * the target resource's AS, not a session token. Default 5 minutes.
   */
  ID_JAG_ISSUED_LIFETIME: z.coerce
    .number()
    .int()
    .min(1)
    .max(60 * 60)
    .default(5 * 60),
});

/**
 * Auth environment configuration type
 */
export type AuthEnv = z.infer<typeof authEnvSchema>;
