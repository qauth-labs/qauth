import { isIP } from 'node:net';

import { hostFamily } from '@qauth-labs/fastify-plugin-egress';
import type { FastifyInstance } from 'fastify';

import { REDIS_KEYS } from '../constants';
import { CimdTransientFailure } from './cimd';
import type { CimdPolicy } from './cimd-policy';

/**
 * How many new CIMD clients one registrable domain may add to a realm in an
 * hour. A client is new until the realm has a row for it; one that has is
 * never counted, so the clients of a domain that is past the bound keep
 * working.
 */
export const NEW_CIMD_CLIENTS_PER_DOMAIN = 50;

/**
 * How many documents of CIMD clients that never obtained a token a realm has
 * cached in an hour, whatever their domains. Past it such a client still
 * resolves, from a fetch at each use until the hour ends. A client in use is
 * not counted.
 */
export const UNUSED_CIMD_DOCUMENTS_CACHED_PER_REALM = 1_000;

/** The hour both bounds count in. */
const WINDOW_SECONDS = 3_600;

/** A new CIMD client past its domain's bound: it can be tried again later. */
export class CimdNewClientLimitError extends CimdTransientFailure {
  constructor(domain: string) {
    super(`too many new clients of ${domain} within an hour`);
    this.name = 'CimdNewClientLimitError';
    Object.setPrototypeOf(this, CimdNewClientLimitError.prototype);
  }
}

/** The domain a new client counts under; every IP address is one. */
function domainOf(clientId: string): string {
  const host = new URL(clientId).hostname.replace(/\.$/, '');
  if (host.startsWith('[') || isIP(host) !== 0) return 'ip';
  return hostFamily(host, 0);
}

/** Count one more under `key`, which its own hour names, and return the count. */
async function count(fastify: FastifyInstance, key: string): Promise<number> {
  const total = await fastify.redis.incr(key);
  if (total === 1) await fastify.redis.expire(key, WINDOW_SECONDS);
  return total;
}

/** The hour a count belongs to, in hours since the epoch. */
function currentHour(): number {
  return Math.floor(Date.now() / (WINDOW_SECONDS * 1_000));
}

/**
 * Count a CIMD client the realm has no row for yet, whose document is valid,
 * against its domain.
 *
 * A realm on the `allowlist` trust policy counts none: its admin named the
 * domains. Nothing is counted when Redis cannot be reached.
 *
 * @throws CimdNewClientLimitError past {@link NEW_CIMD_CLIENTS_PER_DOMAIN}
 */
export async function admitNewCimdClient(
  fastify: FastifyInstance,
  realmId: string,
  clientId: string,
  policy: CimdPolicy
): Promise<void> {
  if (policy.trustPolicy === 'allowlist') return;
  const domain = domainOf(clientId);
  let clients: number;
  try {
    clients = await count(
      fastify,
      REDIS_KEYS.CIMD_NEW_CLIENTS_OF_DOMAIN(realmId, domain, currentHour())
    );
  } catch {
    return;
  }
  if (clients > NEW_CIMD_CLIENTS_PER_DOMAIN)
    throw new CimdNewClientLimitError(domain);
}

/**
 * Whether the document of a client that never obtained a token may be cached,
 * counting it against {@link UNUSED_CIMD_DOCUMENTS_CACHED_PER_REALM}. Always
 * so under the `allowlist` trust policy.
 */
export async function mayCacheUnusedCimdDocument(
  fastify: FastifyInstance,
  realmId: string,
  policy: CimdPolicy
): Promise<boolean> {
  if (policy.trustPolicy === 'allowlist') return true;
  try {
    const documents = await count(
      fastify,
      REDIS_KEYS.CIMD_UNUSED_DOCUMENTS_CACHED(realmId, currentHour())
    );
    return documents <= UNUSED_CIMD_DOCUMENTS_CACHED_PER_REALM;
  } catch {
    // Redis cannot be reached: nothing is cached either way.
    return true;
  }
}
