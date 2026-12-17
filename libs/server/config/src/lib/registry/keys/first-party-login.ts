import { defineKeys } from '../types';

/**
 * First-party login (ADR-017, ADR-018 §4, issue #646): the keys of
 * `firstPartyLoginEnvSchema`.
 *
 * All four are `experimental`. `FIRST_PARTY_LOGIN_ENABLED` is the switch of
 * the experimental item `fipa-challenge-endpoint`, which warns at boot while
 * it is on; the backend peers, their cap and the `auth_session` lifetime
 * (#647) act only while it is on, so they may change with it.
 */
export const FIRST_PARTY_LOGIN_KEYS = defineKeys([
  {
    name: 'FIRST_PARTY_LOGIN_ENABLED',
    tier: 'experimental',
    role: 'deployment',
    digest: 'shared',
    // The api role serves the endpoint and the discovery documents; the admin
    // role lists the experimental items that are on.
    digestRoles: ['api', 'admin'],
    owner: 'accounts',
    default: 'false',
    since: '0.3.2',
    docs: 'Serve the experimental authorization challenge endpoint of OAuth 2.0 for First-Party Applications, `POST /oauth/authorize-challenge`, for an operator-flagged `native_backend` client, and list it in discovery as `authorization_challenge_endpoint`; until the endpoint drives the sign-in engine it answers every valid request with `redirect_to_web`, and the boot refuses the switch unless `NODE_ENV` is `test`.',
  },
  {
    name: 'FIRST_PARTY_BACKEND_PEERS',
    tier: 'experimental',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['api'],
    owner: 'rate-limits',
    default: '',
    since: '0.3.2',
    docs: "The first-party backends' egress addresses, as IP addresses and CIDR ranges, which count against `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT` per minute at the authorization challenge endpoint, `/oauth/token` and `/oauth/revoke` instead of each route's own cap, while `FIRST_PARTY_LOGIN_ENABLED` is on; the address is the request's client address as `TRUST_PROXY` resolves it, and no other forwarded header is read for it.",
  },
  {
    name: 'FIRST_PARTY_BACKEND_PEER_RATE_LIMIT',
    tier: 'experimental',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['api'],
    owner: 'rate-limits',
    default: null,
    since: '0.3.2',
    docs: 'The requests per minute an address listed in `FIRST_PARTY_BACKEND_PEERS` may make to each of the authorization challenge endpoint, `/oauth/token` and `/oauth/revoke`, set together with that list; a boot that sets one of the two without the other is refused.',
  },
  {
    name: 'FIRST_PARTY_AUTH_SESSION_TTL',
    tier: 'experimental',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['api'],
    owner: 'sessions',
    default: '600',
    since: '0.3.2',
    docs: 'How long, in seconds, one `auth_session` transaction of the authorization challenge endpoint lives, counted from its first round; a later round never extends it; from 60 to 900.',
  },
]);
