import { BlockList, isIP } from 'node:net';

import { normalizeIP } from '@fastify/rate-limit';

import type { Environment } from './environment-policy';

/**
 * THE END-USER ADDRESS a first-party backend asserts (ADR-017 Decision 7,
 * #646).
 *
 * Every user of a `native_backend` client reaches QAuth from the backend's
 * addresses, so the backend puts the address its app connected from in the
 * signed, single-use client assertion of each request, as the claim
 * `qauth_end_user_ip`. The signature proves who asserted the value, not that
 * it is right: the backend derives it from its peer address or a proxy chain
 * it operates (RFC 9700 §4.13), and QAuth records it as asserted, beside the
 * TCP peer. No IETF standard carries this value, so the claim is QAuth's own.
 */

/** The client assertion claim that carries the end-user address. */
export const END_USER_IP_CLAIM = 'qauth_end_user_ip';

/** The longest address literal accepted: an IPv4-mapped IPv6 address in full is 45 characters. */
export const END_USER_IP_MAX_LENGTH = 45;

/** Why an asserted end-user address is refused. */
export type EndUserIpRefusal =
  /** The assertion carries no `qauth_end_user_ip`. */
  | 'end_user_ip_missing'
  /** The claim is not an IPv4 or IPv6 literal of at most 45 characters, or has a zone id. */
  | 'end_user_ip_malformed'
  /** Outside `development`, the address is not one a person on the internet connects from. */
  | 'end_user_ip_not_public';

/** An asserted end-user address read from a verified client assertion. */
export type EndUserIpResult =
  | { readonly ip: string; readonly refusal?: undefined }
  | { readonly ip?: undefined; readonly refusal: EndUserIpRefusal };

/**
 * The address ranges no end user connects to QAuth from across the internet,
 * refused outside `development` (ADR-017 Decision 7): private, loopback,
 * link-local, unique-local, shared, unspecified and multicast. One list per
 * family, so no IPv6 range is ever matched against an IPv4 address.
 */
const REFUSED_IPV4 = new BlockList();
// Unspecified: 0.0.0.0, with the rest of "this network" (RFC 6890 §2.2.2).
REFUSED_IPV4.addSubnet('0.0.0.0', 8, 'ipv4');
// Private (RFC 1918).
REFUSED_IPV4.addSubnet('10.0.0.0', 8, 'ipv4');
REFUSED_IPV4.addSubnet('172.16.0.0', 12, 'ipv4');
REFUSED_IPV4.addSubnet('192.168.0.0', 16, 'ipv4');
// Shared address space (RFC 6598).
REFUSED_IPV4.addSubnet('100.64.0.0', 10, 'ipv4');
// Loopback (RFC 1122).
REFUSED_IPV4.addSubnet('127.0.0.0', 8, 'ipv4');
// Link-local (RFC 3927).
REFUSED_IPV4.addSubnet('169.254.0.0', 16, 'ipv4');
// Multicast (RFC 5771).
REFUSED_IPV4.addSubnet('224.0.0.0', 4, 'ipv4');

const REFUSED_IPV6 = new BlockList();
// Unspecified and loopback (RFC 4291 §2.5.2, §2.5.3).
REFUSED_IPV6.addAddress('::', 'ipv6');
REFUSED_IPV6.addAddress('::1', 'ipv6');
// Unique-local (RFC 4193).
REFUSED_IPV6.addSubnet('fc00::', 7, 'ipv6');
// Link-local (RFC 4291 §2.5.6).
REFUSED_IPV6.addSubnet('fe80::', 10, 'ipv6');
// Multicast (RFC 4291 §2.7).
REFUSED_IPV6.addSubnet('ff00::', 8, 'ipv6');

/**
 * The canonical form of an asserted end-user address, or `undefined` when the
 * value is not an IPv4 or IPv6 literal of at most
 * {@link END_USER_IP_MAX_LENGTH} characters. An IPv4-mapped IPv6 address
 * (`::ffff:192.0.2.1`) becomes its IPv4 address, and an IPv6 address its
 * compressed lower-case form, before any check or key (ADR-017 Decision 7),
 * so one client never has two forms. A zone id (`fe80::1%eth0`) is refused:
 * it names an interface of the backend, not an address of the user.
 */
export function canonicalEndUserIp(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  if (value.length === 0 || value.length > END_USER_IP_MAX_LENGTH)
    return undefined;
  if (value.includes('%') || isIP(value) === 0) return undefined;
  return normalizeIP(value, 128);
}

/**
 * Whether a canonical address ({@link canonicalEndUserIp}) is in a range no
 * end user connects from across the internet: private, loopback, link-local,
 * unique-local, shared (100.64.0.0/10), unspecified or multicast.
 */
export function isNonPublicEndUserIp(canonical: string): boolean {
  const family = isIP(canonical);
  if (family === 4) return REFUSED_IPV4.check(canonical, 'ipv4');
  if (family === 6) return REFUSED_IPV6.check(canonical, 'ipv6');
  return true;
}

/**
 * Read the end-user address from the claims of a client assertion whose
 * signature verified (ADR-017 Decisions 2 and 7): the canonical address, or
 * why it is refused. Outside `development`, the effective environment of the
 * client in its realm (ADR-008 §5), a private, loopback, link-local,
 * unique-local, shared, unspecified or multicast address is refused;
 * `development` takes any address, so a backend on a developer's machine can
 * sign in.
 */
export function readEndUserIp(
  claims: Readonly<Record<string, unknown>>,
  environment: Environment
): EndUserIpResult {
  if (!Object.hasOwn(claims, END_USER_IP_CLAIM))
    return { refusal: 'end_user_ip_missing' };
  const ip = canonicalEndUserIp(claims[END_USER_IP_CLAIM]);
  if (ip === undefined) return { refusal: 'end_user_ip_malformed' };
  if (environment !== 'development' && isNonPublicEndUserIp(ip)) {
    return { refusal: 'end_user_ip_not_public' };
  }
  return { ip };
}
