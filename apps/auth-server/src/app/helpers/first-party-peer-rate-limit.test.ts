import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: {
    FIRST_PARTY_LOGIN_ENABLED: false,
    FIRST_PARTY_BACKEND_PEERS: [],
    FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: undefined,
  },
}));

import {
  FIRST_PARTY_BACKEND_PEER_WINDOW_MS,
  firstPartyBackendPeerKey,
  firstPartyBackendPeers,
  type RouteRateLimit,
  withFirstPartyBackendPeerCap,
} from './first-party-peer-rate-limit';

const ROUTE: RouteRateLimit = {
  max: 20,
  timeWindow: 60_000,
  keyGenerator: (request) => `route:${request.ip}`,
};

function requestFrom(ip: string): FastifyRequest {
  return { ip, realm: { id: 'realm-1' } } as unknown as FastifyRequest;
}

const LISTED = {
  FIRST_PARTY_LOGIN_ENABLED: true,
  FIRST_PARTY_BACKEND_PEERS: ['198.51.100.7', '10.0.4.0/28'],
  FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: 600,
};

describe('firstPartyBackendPeers (ADR-017 Decision 7, #646)', () => {
  it('gives no listed backend while the switch is off, whatever is listed', () => {
    expect(
      firstPartyBackendPeers({ ...LISTED, FIRST_PARTY_LOGIN_ENABLED: false })
    ).toBeUndefined();
  });

  it('gives no listed backend when no address is listed', () => {
    expect(
      firstPartyBackendPeers({
        FIRST_PARTY_LOGIN_ENABLED: true,
        FIRST_PARTY_BACKEND_PEERS: [],
        FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: undefined,
      })
    ).toBeUndefined();
  });

  it('reads the deployment by default: off, so nothing is listed', () => {
    expect(firstPartyBackendPeers()).toBeUndefined();
  });
});

describe('withFirstPartyBackendPeerCap', () => {
  it('is the route cap itself when no backend is listed', () => {
    expect(withFirstPartyBackendPeerCap(ROUTE, undefined)).toBe(ROUTE);
  });

  // The acceptance criterion of #646: a listed peer gets its own cap, and an
  // unlisted peer keeps the route's.
  it('gives a listed backend its own bucket, cap and per-minute window', async () => {
    const limit = withFirstPartyBackendPeerCap(
      ROUTE,
      firstPartyBackendPeers(LISTED)
    );
    const keyGenerator = limit.keyGenerator as (
      request: FastifyRequest
    ) => string;
    const max = limit.max as (request: FastifyRequest, key: string) => number;
    const timeWindow = limit.timeWindow as (
      request: FastifyRequest,
      key: string
    ) => number;

    for (const ip of ['198.51.100.7', '10.0.4.3', '::ffff:10.0.4.3']) {
      const request = requestFrom(ip);
      const key = keyGenerator(request);
      expect(key).toBe(firstPartyBackendPeerKey(request));
      expect(key).not.toBe(ROUTE.keyGenerator(request));
      expect(max(request, key)).toBe(600);
      expect(timeWindow(request, key)).toBe(FIRST_PARTY_BACKEND_PEER_WINDOW_MS);
    }
  });

  it('keeps the route key, cap and window for an address that is not listed', () => {
    const limit = withFirstPartyBackendPeerCap(
      ROUTE,
      firstPartyBackendPeers(LISTED)
    );
    const keyGenerator = limit.keyGenerator as (
      request: FastifyRequest
    ) => string;
    const max = limit.max as (request: FastifyRequest, key: string) => number;
    const timeWindow = limit.timeWindow as (
      request: FastifyRequest,
      key: string
    ) => number;

    const request = requestFrom('203.0.113.9');
    const key = keyGenerator(request);
    expect(key).toBe('route:203.0.113.9');
    expect(max(request, key)).toBe(20);
    expect(timeWindow(request, key)).toBe(60_000);
  });

  it("calls a route's own cap function for an address that is not listed", () => {
    const routeMax = vi.fn(() => 7);
    const limit = withFirstPartyBackendPeerCap(
      { ...ROUTE, max: routeMax },
      firstPartyBackendPeers(LISTED)
    );
    const max = limit.max as (request: FastifyRequest, key: string) => number;

    expect(max(requestFrom('203.0.113.9'), 'k')).toBe(7);
    expect(max(requestFrom('198.51.100.7'), 'k')).toBe(600);
    expect(routeMax).toHaveBeenCalledTimes(1);
  });

  it('keys each listed address apart, per realm', () => {
    const a = firstPartyBackendPeerKey({ ip: '10.0.4.3', realm: { id: 'r1' } });
    const b = firstPartyBackendPeerKey({ ip: '10.0.4.4', realm: { id: 'r1' } });
    const c = firstPartyBackendPeerKey({ ip: '10.0.4.3', realm: { id: 'r2' } });
    expect(new Set([a, b, c]).size).toBe(3);
    expect(
      firstPartyBackendPeerKey({ ip: '::ffff:10.0.4.3', realm: { id: 'r1' } })
    ).toBe(a);
  });
});
