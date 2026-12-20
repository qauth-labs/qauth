import type { ServiceRole } from '../../schemas/service-roles';
import type { ConfigKeyInput, KeyDigestClass } from '../types';
import { defineKeys } from '../types';

/**
 * The roles whose processes serve the routes a route's own limit counts:
 * the public listener's `web` and `api`, and `admin`. A `signer` or
 * `delivery` process serves none of them, so the configuration digest
 * (#499) compares those limits only between nodes that hold one of these.
 */
const ROUTE_LIMIT_ROLES: readonly ServiceRole[] = ['web', 'api', 'admin'];

/**
 * The limits every node applies whatever its roles, compared between every
 * node: the switch, the default limit of a route with none of its own, and
 * the ceremony app's addresses.
 */
const EVERY_NODE_LIMITS: ReadonlySet<string> = new Set([
  'RATE_LIMIT_ENABLED',
  'RATE_LIMIT_MAX',
  'RATE_LIMIT_WINDOW',
  'CEREMONY_APP_PEERS',
]);

/** A shared limit of the routes some roles serve, scoped to those roles. */
function scopedToRouteRoles(key: ConfigKeyInput): ConfigKeyInput {
  return key.digest === 'shared' && !EVERY_NODE_LIMITS.has(key.name)
    ? { ...key, digestRoles: ROUTE_LIMIT_ROLES }
    : key;
}

/**
 * A rate-limit pair: the most requests per window, and the window in seconds.
 * Every rate-limit key is advanced and seeds nothing. A pair is `shared` in
 * the configuration digest (#499), since every node counts against the same
 * Redis counters, unless it counts in the process's own memory.
 */
function rateLimit(
  limitName: string,
  windowName: string,
  what: string,
  limit: string,
  window: string,
  digest: KeyDigestClass = 'shared'
): ConfigKeyInput[] {
  return [
    {
      name: limitName,
      tier: 'advanced',
      role: 'deployment',
      digest,
      owner: 'rate-limits',
      default: limit,
      since: '0.1.0',
      docs: `The most ${what} allowed per window.`,
    },
    {
      name: windowName,
      tier: 'advanced',
      role: 'deployment',
      digest,
      owner: 'rate-limits',
      default: window,
      since: '0.1.0',
      docs: `The window, in seconds, of \`${limitName}\`.`,
    },
  ];
}

/** Rate limits: the keys of `rateLimitEnvSchema` and the limits of `authEnvSchema`. */
const RATE_LIMIT_ENTRIES: readonly ConfigKeyInput[] = [
  {
    name: 'RATE_LIMIT_ENABLED',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: 'true',
    since: '0.1.0',
    docs: 'Apply the rate limits at all; only a development or test stack turns them off.',
  },
  ...rateLimit(
    'RATE_LIMIT_MAX',
    'RATE_LIMIT_WINDOW',
    'requests to a route with no limit of its own',
    '100',
    '3600'
  ),
  ...rateLimit(
    'HEALTH_RATE_LIMIT_MAX',
    'HEALTH_RATE_LIMIT_WINDOW',
    "requests per client address to each of `/health` and `/ready`, counted in the process's memory",
    '1000',
    '60',
    'node'
  ),
  ...rateLimit(
    'REGISTRATION_RATE_LIMIT',
    'REGISTRATION_RATE_WINDOW',
    'account registrations',
    '3',
    '3600'
  ),
  ...rateLimit(
    'VERIFICATION_RATE_LIMIT',
    'VERIFICATION_RATE_WINDOW',
    'email verification attempts',
    '10',
    '900'
  ),
  ...rateLimit(
    'RESEND_VERIFICATION_RATE_LIMIT',
    'RESEND_VERIFICATION_RATE_WINDOW',
    'verification mail resends per client address',
    '100',
    '60'
  ),
  ...rateLimit(
    'RESEND_VERIFICATION_EMAIL_LIMIT',
    'RESEND_VERIFICATION_EMAIL_WINDOW',
    'verification mail resends per email address',
    '3',
    '3600'
  ),
  {
    name: 'RESEND_VERIFICATION_MIN_INTERVAL',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '60',
    since: '0.1.0',
    docs: 'The shortest time, in seconds, between two verification mail resends to one address.',
  },
  ...rateLimit('LOGIN_RATE_LIMIT', 'LOGIN_RATE_WINDOW', 'login attempts', '5', '900'),
  ...rateLimit('REFRESH_RATE_LIMIT', 'REFRESH_RATE_WINDOW', 'refresh token requests', '10', '60'),
  ...rateLimit('LOGOUT_RATE_LIMIT', 'LOGOUT_RATE_WINDOW', 'logout requests', '20', '60'),
  {
    name: 'CEREMONY_APP_PEERS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '',
    since: '0.2.0',
    docs: "The ceremony app server's egress addresses, as IP addresses and CIDR ranges, whose step reads of the Interaction API count per interaction under `CEREMONY_APP_PEER_RATE_LIMIT` instead of per address; empty by default, so a deployment whose ceremony app reads the step from its server must list that server here, or everyone signing in shares its one address bucket.",
  },
  {
    name: 'CEREMONY_APP_PEER_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: null,
    since: '0.2.0',
    docs: 'The step reads of the Interaction API a peer listed in `CEREMONY_APP_PEERS` may make of one interaction per minute, set together with that list; a boot that sets one of the two without the other is refused.',
  },
  {
    name: 'AUTHORIZE_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '60',
    since: '0.1.0',
    docs: 'The most authorization requests allowed per window for a `production` realm, the strict tier.',
  },
  {
    name: 'AUTHORIZE_RATE_LIMIT_LENIENT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '600',
    since: '0.1.0',
    docs: 'The most authorization requests allowed per window for a `development` or `staging` realm, the lenient tier.',
  },
  {
    name: 'AUTHORIZE_RATE_WINDOW',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '60',
    since: '0.1.0',
    docs: 'The window, in seconds, of both authorization request limits.',
  },
  {
    name: 'TOKEN_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '30',
    since: '0.1.0',
    docs: 'The most token requests allowed per window for a `production` realm, the strict tier.',
  },
  {
    name: 'TOKEN_RATE_LIMIT_LENIENT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '300',
    since: '0.1.0',
    docs: 'The most token requests allowed per window for a `development` or `staging` realm, the lenient tier.',
  },
  {
    name: 'TOKEN_RATE_WINDOW',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '60',
    since: '0.1.0',
    docs: 'The window, in seconds, of both token request limits.',
  },
  {
    name: 'INTROSPECT_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '30',
    since: '0.1.0',
    docs: 'Per client address, the most introspection requests per window whose client authentication fails, past which the address has every introspection request refused before its credentials are checked; and the most revocation requests per client address and window.',
  },
  {
    name: 'INTROSPECT_CLIENT_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '600',
    since: '0.2.11',
    docs: "The most introspection requests one authenticated client may make per window, unless the client has a budget of its own (`introspectionRateLimit` in the admin API): a resource server's calls count against its own client only.",
  },
  {
    name: 'INTROSPECT_RATE_WINDOW',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '60',
    since: '0.1.0',
    docs: 'The window, in seconds, of `INTROSPECT_RATE_LIMIT` and `INTROSPECT_CLIENT_RATE_LIMIT`.',
  },
  {
    name: 'DEVICE_AUTHORIZATION_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '30',
    since: '0.3.2',
    docs: 'Per client address, the most device authorization requests (`POST /oauth/device_authorization`, RFC 8628) per window.',
  },
  {
    name: 'DEVICE_AUTHORIZATION_CLIENT_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '60',
    since: '0.3.2',
    docs: 'The most device authorization requests one confidential client may make per window, whatever address they come from; a public client, whose `client_id` anyone may send, is counted per address alone.',
  },
  {
    name: 'DEVICE_AUTHORIZATION_RATE_WINDOW',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '60',
    since: '0.3.2',
    docs: 'The window, in seconds, of `DEVICE_AUTHORIZATION_RATE_LIMIT` and `DEVICE_AUTHORIZATION_CLIENT_RATE_LIMIT`.',
  },
  {
    name: 'CIMD_VALIDATE_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '30',
    since: '0.3.2',
    docs: 'Per client address, the most CIMD validations (`POST /developer/v1-rc.0/cimd/validate`) per window, each of which fetches the URL its caller names through the egress client.',
  },
  {
    name: 'CIMD_VALIDATE_USER_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '10',
    since: '0.3.2',
    docs: 'The most CIMD validations one signed-in developer may make per window, whatever address they come from.',
  },
  {
    name: 'CIMD_VALIDATE_RATE_WINDOW',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '60',
    since: '0.3.2',
    docs: 'The window, in seconds, of `CIMD_VALIDATE_RATE_LIMIT` and `CIMD_VALIDATE_USER_RATE_LIMIT`.',
  },
  {
    name: 'TOKEN_INSPECT_RATE_LIMIT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '30',
    since: '0.3.2',
    docs: 'The most tokens one caller may inspect per window: one admin at `POST /admin/v1-rc.0/realms/{realmId}/tokens/inspect`, or one signed-in developer at `POST /developer/v1-rc.0/tokens/inspect`.',
  },
  {
    name: 'TOKEN_INSPECT_RATE_WINDOW',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'rate-limits',
    default: '60',
    since: '0.3.2',
    docs: 'The window, in seconds, of `TOKEN_INSPECT_RATE_LIMIT`.',
  },
  ...rateLimit('USERINFO_RATE_LIMIT', 'USERINFO_RATE_WINDOW', 'userinfo requests', '60', '60'),
  ...rateLimit(
    'REGISTER_CLIENT_RATE_LIMIT',
    'REGISTER_CLIENT_RATE_WINDOW',
    'dynamic client registrations per client address',
    '30',
    '60'
  ),
  ...rateLimit(
    'OID4VP_RESPONSE_RATE_LIMIT',
    'OID4VP_RESPONSE_RATE_WINDOW',
    'wallet responses to `POST /oid4vp/response` per client address',
    '30',
    '60'
  ),
  ...rateLimit(
    'OID4VP_REQUEST_OBJECT_RATE_LIMIT',
    'OID4VP_REQUEST_OBJECT_RATE_WINDOW',
    'request object fetches from `GET /oid4vp/request/:handle` per client address',
    '30',
    '60'
  ),
];

export const RATE_LIMIT_KEYS = defineKeys(RATE_LIMIT_ENTRIES.map(scopedToRouteRoles));
