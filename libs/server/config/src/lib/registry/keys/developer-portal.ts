import { defineKeys } from '../types';

/**
 * The keys the developer portal reads from `process.env`
 * (`apps/developer-portal/src`). The portal is a separate process, so these
 * are set on its container, not the auth server's. It also reads the server's
 * `HSTS_KEYS` (`keys/index.ts`), whose entries are in `keys/server.ts`.
 *
 * The portal signs developers in through `/oauth/authorize` as the system
 * client and keeps their tokens on its server (#710; ADR-017 phase F0,
 * ADR-019 Decision 3).
 */
export const DEVELOPER_PORTAL_KEYS = defineKeys([
  {
    name: 'AUTH_SERVER_URL',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'developer-portal',
    default: { required: true },
    since: '0.1.0',
    docs: "The base URL the developer portal's server uses to reach the auth server.",
  },
  {
    name: 'PORTAL_ISSUER',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'developer-portal',
    default: null,
    since: '0.3.1',
    docs: 'The issuer of the realm the developer portal signs developers in to, exactly as its discovery document names it, an `https` URL or `http` on a loopback host; set it with `PORTAL_CLIENT_KEY_FILE` and `PORTAL_URL`, or none of the three, and without them the portal signs nobody in and its sign-in page says so.',
  },
  {
    name: 'PORTAL_CLIENT_ID',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'developer-portal',
    default: 'system',
    since: '0.3.1',
    docs: "The `client_id` the developer portal signs in as: the system client, so the same value as the auth server's `SYSTEM_CLIENT_ID`.",
  },
  {
    name: 'PORTAL_CLIENT_KEY_FILE',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'key-custody',
    default: null,
    since: '0.3.1',
    docs: "The file that holds the developer portal's client key, the private JWK with its `alg` whose public half the system client's row names, which signs the portal's client assertions (`private_key_jwt`) at the token and revocation endpoints; the file is a secret, its path is not.",
  },
  {
    name: 'PORTAL_URL',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'developer-portal',
    default: null,
    since: '0.3.1',
    docs: "The developer portal's public origin, such as `https://portal.example.com`, with no path: its callback is `<origin>/auth/callback` and a sign-out returns to `<origin>/login`, both of which the system client's row must list.",
  },
  {
    name: 'PORTAL_TWIN_URL',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'developer-portal',
    default: null,
    since: '0.4.0',
    docs: "The public origin of the developer portal of the other realm of this portal's realm pair (ADR-019 Decision 11), such as `https://sandbox-portal.example.com`, with no path: the paired sandbox's portal on a live realm's portal and the live realm's on the sandbox's, which the flow test console's Sandbox/Live switch links to, and unset, the switch names the other realm without a link.",
  },
  {
    name: 'PORTAL_TRUST_PROXY',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'developer-portal',
    default: null,
    since: '0.1.0',
    docs: 'The proxies in front of the developer portal, as comma-separated IP addresses, whose forwarded client address, protocol and host it believes.',
  },
]);
