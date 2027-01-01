import { isIP } from 'node:net';

import { clientAddressKey, type ClientAddressSource } from './client-address';
import {
  ENVIRONMENT_PROFILES,
  parseEnvironment,
  type RateLimitTierConfig,
  resolveRateLimitMax,
} from './environment-policy';

/** The parts of a Fastify request {@link realmRateLimitKey} reads. */
export interface RealmRateLimitSource extends ClientAddressSource {
  /** The resolved realm (`request.realm`); `null` on a `none` route. */
  readonly realm?: { readonly id: string } | null;
}

/**
 * The bucket key of every rate limit of the app (issue #487): the id of the
 * realm the request resolved to, then the client address key
 * (`clientAddressKey`, an IPv6 client by its /64).
 *
 * With the realm in the key, one address has a bucket per realm. Two realms
 * are separate tenants on their own hosts, each with its own cap (see
 * {@link resolveRealmRateLimitMax}): one realm's traffic from a shared address
 * (a NAT, a proxy, a CI runner) must not use up another realm's limit. A
 * request with no realm, which only a `none` route such as `/health` serves,
 * keys by its address alone.
 *
 * Typed structurally so it can be passed straight to `keyGenerator`.
 */
export function realmRateLimitKey(request: RealmRateLimitSource): string {
  const address = clientAddressKey(request);
  return request.realm ? `${request.realm.id}:${address}` : address;
}

/** The window of {@link PUBLIC_DOCUMENT_RATE_LIMIT} and {@link PQC_SIGNATURE_RATE_LIMIT}: a minute. */
const PUBLIC_READ_WINDOW_MS = 60_000;

/**
 * The rate limit of each public document a resource server or a client
 * refreshes: the discovery documents and the key sets. 300 requests a minute
 * for each realm and client address, counted for each route apart, so one
 * document's reads spend neither another's count nor the general one.
 */
export const PUBLIC_DOCUMENT_RATE_LIMIT = {
  max: 300,
  timeWindow: PUBLIC_READ_WINDOW_MS,
  keyGenerator: realmRateLimitKey,
};

/**
 * The rate limit of the post-quantum signatures' endpoint (ADR-022 §2): 600
 * requests a minute for each realm and client address, in a count of its own.
 * A resource server asks once for each new token, for all its callers, from
 * one address.
 */
export const PQC_SIGNATURE_RATE_LIMIT = {
  max: 600,
  timeWindow: PUBLIC_READ_WINDOW_MS,
  keyGenerator: realmRateLimitKey,
};

/**
 * Resolve the per-window request cap for a rate-limited route from its realm's
 * environment ceiling (ADR-008 §5, issue #209), for `max` of
 * `@fastify/rate-limit`: `max: (request) => resolveRealmRateLimitMax(request.realm, …)`.
 *
 * `@fastify/rate-limit` evaluates `max` BEFORE the route handler runs, so
 * before the specific client is authenticated, and a per-client policy is not
 * available here. The honest seam is the realm: a `production` realm forces
 * the strict cap regardless of any client, while a `development` / `staging`
 * realm ceiling permits the lenient cap (e.g. for load testing).
 *
 * The realm is the request's (`request.realm`, #487), whose row the realm
 * resolver read at most its cache time ago (30 seconds by default), so an
 * operator's ceiling change applies within that time and no request reads the
 * database for it.
 *
 * Fail-safe: no realm, or a ceiling that is unset or not an environment, gives
 * the strict cap, so a misconfiguration never relaxes the limit.
 */
export function resolveRealmRateLimitMax(
  realm: { readonly maxEnvironmentLaxity?: string | null } | null | undefined,
  config: RateLimitTierConfig
): number {
  if (!realm) return config.strictMax;
  const environment = parseEnvironment(realm.maxEnvironmentLaxity);
  return resolveRateLimitMax(
    ENVIRONMENT_PROFILES[environment].rateLimitTier,
    config
  );
}

/**
 * The address part of the admin listener's keys: the client address key, or
 * the TCP peer's where the proxy ADMIN_API_TRUST_PROXY names forwarded what is
 * no address (#1931), such as one with its port. Such a value is new for each
 * connection, so a key made of it would never reach a ceiling; the peer's is
 * the one count all callers of the proxy share.
 */
function adminAddressKey({ ip, socket }: ClientAddressSource): string {
  return isIP(ip ?? '') === 0
    ? clientAddressKey({ socket })
    : clientAddressKey({ ip, socket });
}

/**
 * The bucket key of the admin listener's per-address ceilings (#511), of the
 * calls its token guard refuses and of the calls to its OpenAPI document: the
 * address key alone, as the listener has no host and so no realm
 * before the token guard runs.
 */
export function adminAddressRateLimitKey(request: ClientAddressSource): string {
  return `admin:address:${adminAddressKey(request)}`;
}

/**
 * The bucket key of the admin listener's second per-address ceiling (#1867),
 * of the refused calls that present a DPoP token: a bucket of its own, since
 * such a call counts in {@link adminAddressRateLimitKey}'s too.
 */
export function adminAddressTokenRefusalRateLimitKey(
  request: ClientAddressSource
): string {
  return `admin:address-token:${adminAddressKey(request)}`;
}

/** The parts of a Fastify request {@link adminSubjectRateLimitKey} reads. */
export interface AdminSubjectRateLimitSource {
  /** The claims of the token the admin token guard verified. */
  readonly jwtPayload?: { readonly iss?: string; readonly sub?: string };
}

/**
 * The bucket key of the admin listener's per-subject ceiling (#511): the
 * issuer and subject of the token the guard verified, so one account has one
 * bucket whatever address it calls from.
 *
 * @throws {Error} before the token guard, which sets the claims
 */
export function adminSubjectRateLimitKey(
  request: AdminSubjectRateLimitSource
): string {
  const issuer = request.jwtPayload?.iss;
  const subject = request.jwtPayload?.sub;
  if (issuer === undefined || subject === undefined) {
    throw new Error('The per-subject ceiling runs after the admin token guard');
  }
  return `admin:subject:${issuer}:${subject}`;
}

/**
 * The bucket key of one admin's token inspections (#607): the per-subject key
 * in a bucket of its own, so inspecting never spends the listener's ceiling,
 * nor the ceiling the inspections' own.
 *
 * @throws {Error} before the token guard, which sets the claims
 */
export function adminTokenInspectRateLimitKey(
  request: AdminSubjectRateLimitSource
): string {
  return `token-inspect:${adminSubjectRateLimitKey(request)}`;
}
