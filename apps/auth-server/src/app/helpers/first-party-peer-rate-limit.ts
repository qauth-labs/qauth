import { normalizeIP, type RateLimitOptions } from '@fastify/rate-limit';
import type { FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import {
  createPeerAddressList,
  type PeerAddressList,
} from './peer-address-list';

/**
 * THE FIRST-PARTY BACKEND PEER CAP (ADR-017 Decision 7, #646).
 *
 * Every user of a `native_backend` client reaches QAuth from the backend's
 * few egress addresses, so the per-address caps of the authorization
 * challenge endpoint, `/oauth/token` and `/oauth/revoke`, sized for one
 * person or one server each, would throttle the whole app. The operator lists
 * those addresses in `FIRST_PARTY_BACKEND_PEERS`, and a request from a listed
 * address counts in a bucket of its own, under
 * `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT` requests per minute, at each of the
 * three routes. Every other request keeps the route's cap.
 *
 * The list changes only that cap. The client, `auth_session`, end-user
 * address and account limits of the sign-in engine still apply, and the list
 * acts only while `FIRST_PARTY_LOGIN_ENABLED` is on.
 */

/** The window of `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT`, which counts per minute. */
export const FIRST_PARTY_BACKEND_PEER_WINDOW_MS = 60_000;

/** The listed backends and their cap, while the switch is on. */
export interface FirstPartyBackendPeers {
  readonly list: PeerAddressList;
  /** `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT`: requests per minute from one listed address. */
  readonly max: number;
}

/** The settings {@link firstPartyBackendPeers} reads. */
export type FirstPartyBackendPeerConfig = Pick<
  typeof env,
  | 'FIRST_PARTY_LOGIN_ENABLED'
  | 'FIRST_PARTY_BACKEND_PEERS'
  | 'FIRST_PARTY_BACKEND_PEER_RATE_LIMIT'
>;

/**
 * The listed backends and their cap, or `undefined` when no request gets the
 * cap: the switch is off, or no address is listed. The boot refuses a list
 * without a cap, so a list here always has one.
 */
export function firstPartyBackendPeers(
  config: FirstPartyBackendPeerConfig = env
): FirstPartyBackendPeers | undefined {
  if (!config.FIRST_PARTY_LOGIN_ENABLED) return undefined;
  const max = config.FIRST_PARTY_BACKEND_PEER_RATE_LIMIT;
  if (config.FIRST_PARTY_BACKEND_PEERS.length === 0 || max === undefined)
    return undefined;
  return { list: createPeerAddressList(config.FIRST_PARTY_BACKEND_PEERS), max };
}

/**
 * The parts of a route's `rateLimit` the cap replaces for a listed address:
 * its key function, its cap and its window, in milliseconds.
 */
export type RouteRateLimit = Required<
  Pick<RateLimitOptions, 'keyGenerator'>
> & {
  readonly max: number | ((request: FastifyRequest, key: string) => number);
  readonly timeWindow: number;
};

/**
 * Whether a request comes from a listed backend: its client address,
 * `request.ip`, is in `FIRST_PARTY_BACKEND_PEERS`. `request.ip` is the TCP
 * peer, or behind QAuth's own proxy the address `TRUST_PROXY` resolves, so
 * the backend's own address and never the proxy's; no other forwarded header
 * is read for it.
 */
export function isFirstPartyBackendPeer(
  request: Pick<FastifyRequest, 'ip'>,
  peers: FirstPartyBackendPeers | undefined
): boolean {
  return peers !== undefined && peers.list.has(request.ip);
}

/**
 * The bucket key of a listed backend's request: the request's realm and the
 * backend's exact address, so each listed address has its own bucket, apart
 * from the per-address bucket of the route's own cap.
 */
export function firstPartyBackendPeerKey(
  request: Pick<FastifyRequest, 'ip'> & {
    readonly realm?: { readonly id: string } | null;
  }
): string {
  return `${request.realm?.id ?? ''}:first-party-backend:${normalizeIP(request.ip, 128)}`;
}

/**
 * A route's `rateLimit` with the first-party backend peer cap: a request
 * from a listed backend counts in its own bucket
 * ({@link firstPartyBackendPeerKey}) under the peer cap, per minute; every
 * other request keeps `route`'s key, cap and window. With no listed backend
 * (the switch off, or no address listed), it is `route` itself.
 */
export function withFirstPartyBackendPeerCap(
  route: RouteRateLimit,
  peers: FirstPartyBackendPeers | undefined = firstPartyBackendPeers()
): RateLimitOptions {
  if (peers === undefined) return route;
  const routeMax = route.max;
  const routeKey = route.keyGenerator;
  /** A listed backend's own bucket, or the route's key for any other request. */
  const firstPartyBackendPeerAwareKey = (request: FastifyRequest) =>
    isFirstPartyBackendPeer(request, peers)
      ? firstPartyBackendPeerKey(request)
      : routeKey(request);
  return {
    keyGenerator: firstPartyBackendPeerAwareKey,
    max: (request: FastifyRequest, key: string): number => {
      if (isFirstPartyBackendPeer(request, peers)) return peers.max;
      return typeof routeMax === 'number' ? routeMax : routeMax(request, key);
    },
    timeWindow: (request: FastifyRequest): number =>
      isFirstPartyBackendPeer(request, peers)
        ? FIRST_PARTY_BACKEND_PEER_WINDOW_MS
        : route.timeWindow,
  };
}
