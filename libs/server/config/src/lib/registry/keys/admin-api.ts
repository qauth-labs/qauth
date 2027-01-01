import { defineKeys } from '../types';

/**
 * The admin API's internal listener (ADR-019 Decisions 7 and 8, issues #511,
 * #520 and #1931): the keys of `adminApiEnvSchema`. Deployment wiring, like `HOST`
 * and `PORT`.
 */
export const ADMIN_LISTENER_KEYS = defineKeys([
  {
    name: 'ADMIN_API_BASE_URL',
    tier: 'stable',
    role: 'deployment',
    digest: 'shared',
    // Read only where the admin listener runs.
    digestRoles: ['admin'],
    owner: 'server',
    default: null,
    since: '0.2.0',
    docs: "The URL clients call the admin API's listener at, such as `https://admin.auth.example.com`, with a path when a proxy serves the listener under one and strips it; every admin call carries a DPoP proof whose `htu` must be this URL followed by the request's path, never a URL taken from the request, and a process that runs the listener refuses to start without it; in production it must be `https` (terminate TLS in front of the listener), unless both it and `ADMIN_API_HOST` name loopback.",
  },
  {
    name: 'ADMIN_API_ENABLED',
    tier: 'stable',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['admin'],
    owner: 'server',
    default: 'false',
    since: '0.2.0',
    docs: 'Run the admin API on its own internal listener, on a process whose `SERVICE_ROLES` holds `admin`, off by default; it needs `DPOP_ENABLED` and `ADMIN_API_BASE_URL`, since every admin call carries a DPoP-bound admin token; `false` serves no admin API on this process, and the public listener never serves it.',
  },
  {
    name: 'ADMIN_API_HOST',
    tier: 'stable',
    role: 'deployment',
    digest: 'node',
    owner: 'server',
    default: '127.0.0.1',
    since: '0.2.0',
    docs: "The address the admin API's listener binds to, loopback by default; the listener grants nothing for a caller's network position, so every call but the one for its OpenAPI document needs a DPoP-bound admin token and a proof made with its key.",
  },
  {
    name: 'ADMIN_API_PORT',
    tier: 'stable',
    role: 'deployment',
    digest: 'node',
    owner: 'server',
    default: '3002',
    since: '0.2.0',
    docs: "The TCP port the admin API's listener binds to; it must differ from `PORT`.",
  },
  {
    name: 'ADMIN_API_TRUST_PROXY',
    tier: 'stable',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['admin'],
    owner: 'server',
    default: 'false',
    since: '0.4.1',
    docs: "The proxies in front of the admin API's listener whose `X-Forwarded-For` hops set the client address, which its limits count and its admin events record, as a comma-separated list of addresses, CIDR ranges or `loopback`, `linklocal` and `uniquelocal`; name the proxy's own address alone, since whoever connects from a listed one can choose the client address; unset, the address is the one that connects, whatever `TRUST_PROXY` lists; `true` and a hop count are refused.",
  },
]);
