import type { ConfigKey } from '../types';
import { ACCOUNT_KEYS } from './accounts';
import { ADMIN_LISTENER_KEYS } from './admin-api';
import { AUTH_SERVER_KEYS } from './auth-server';
import { AUTHORITY_TREE_KEYS } from './authority-tree';
import { DEPLOYMENT_NODE_KEYS } from './deployment-nodes';
import { DEVELOPER_PORTAL_KEYS } from './developer-portal';
import { DPOP_KEYS } from './dpop';
import { EGRESS_KEYS } from './egress';
import { EVENT_DELIVERY_KEYS } from './event-delivery';
import { EVENT_RETENTION_KEYS } from './event-retention';
import { EVENT_TELEMETRY_KEYS } from './event-telemetry';
import { FEDERATION_KEYS } from './federation';
import { FIRST_PARTY_LOGIN_KEYS } from './first-party-login';
import { INTERNAL_LISTENER_KEYS } from './internal-listener';
import { KEK_KEYS } from './kek';
import { KEY_ROTATION_KEYS } from './key-rotation';
import { PASSKEY_KEYS } from './passkeys';
import { PLUGIN_KEYS } from './plugins';
import { RATE_LIMIT_KEYS } from './rate-limits';
import { REGISTRATION_KEYS } from './registration';
import { SERVER_KEYS } from './server';
import { SERVICE_ROLE_KEYS } from './service-roles';
import { SSF_KEYS } from './ssf';
import { STORAGE_KEYS } from './storage';
import { TOKEN_KEYS } from './tokens';

export { AUTH_SERVER_KEYS, DEVELOPER_PORTAL_KEYS };

/**
 * The keys this library's env schemas define (`src/lib/schemas/*.ts`). The
 * registry test checks both directions against those schemas.
 */
export const SERVER_CONFIG_KEYS: readonly ConfigKey[] = [
  ...SERVER_KEYS,
  ...SERVICE_ROLE_KEYS,
  ...DEPLOYMENT_NODE_KEYS,
  ...INTERNAL_LISTENER_KEYS,
  ...ADMIN_LISTENER_KEYS,
  ...EGRESS_KEYS,
  ...EVENT_TELEMETRY_KEYS,
  ...EVENT_DELIVERY_KEYS,
  ...EVENT_RETENTION_KEYS,
  ...SSF_KEYS,
  ...STORAGE_KEYS,
  ...TOKEN_KEYS,
  ...DPOP_KEYS,
  ...AUTHORITY_TREE_KEYS,
  ...KEK_KEYS,
  ...KEY_ROTATION_KEYS,
  ...ACCOUNT_KEYS,
  ...REGISTRATION_KEYS,
  ...RATE_LIMIT_KEYS,
  ...FIRST_PARTY_LOGIN_KEYS,
  ...FEDERATION_KEYS,
  ...PASSKEY_KEYS,
  ...PLUGIN_KEYS,
];

/**
 * The server's keys that the account console, the admin console and the
 * developer portal read too, each from its own environment, with the same
 * defaults and the same checks (#1855). They have one entry, the server's.
 */
export const HSTS_KEYS: readonly ConfigKey[] = SERVER_KEYS.filter((key) =>
  ['SECURITY_HSTS_ENABLED', 'SECURITY_HSTS_MAX_AGE'].includes(key.name)
);

/**
 * Every configuration key QAuth reads, with its tier, role, default and
 * meaning (ADR-018 §5).
 *
 * A pull request that adds, renames or removes a key changes this registry in
 * the same pull request: the key goes into the file for its area, and
 * `pnpm nx test docs-checks -- -u` regenerates the configuration page.
 */
export const CONFIG_KEY_REGISTRY: readonly ConfigKey[] = [
  ...SERVER_CONFIG_KEYS,
  ...AUTH_SERVER_KEYS,
  ...DEVELOPER_PORTAL_KEYS,
];
