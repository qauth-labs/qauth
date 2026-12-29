import { canonicalAddress } from './ip-address';

/**
 * Parse `CEREMONY_TRUST_PROXY` into srvx's `trustProxy` option: the proxies in
 * front of the ceremony app that may report the browser's address
 * (`X-Forwarded-For`) and the public protocol and host (`X-Forwarded-Proto`,
 * `X-Forwarded-Host`). The reference proxy overwrites all three at the first
 * hop (`deploy/reference/proxy/qauth/proxy-headers.conf`).
 *
 * - unset, empty or `false` (default) → `false`: no proxy is trusted. The
 *   client address is the TCP peer and the request URL is the one received.
 * - a comma-separated list of IP addresses → that list, normalized.
 *
 * The rules are the developer portal's `PORTAL_TRUST_PROXY`
 * (`apps/developer-portal/src/server/trust-proxy.ts`): `true` is refused,
 * because it trusts every hop, and so is a hop count, which cannot tell a
 * proxy from a direct client. Every entry is a single address: srvx compares
 * the list with the peer address exactly, so a CIDR range or a named range
 * would never match.
 *
 * @throws Error naming the problem; `node-entry.ts` then stops before listening.
 */
export function parseCeremonyTrustProxy(
  raw: string | undefined
): false | string[] {
  const value = raw?.trim() ?? '';
  if (value === '' || value === 'false') return false;
  if (value === 'true') {
    throw new Error(
      'CEREMONY_TRUST_PROXY=true would trust every X-Forwarded-For hop, letting any caller pick its own client address. List the proxy addresses (e.g. 10.0.4.12) instead.'
    );
  }
  if (/^\d+$/.test(value)) {
    throw new Error(
      'CEREMONY_TRUST_PROXY takes the proxy addresses (e.g. 10.0.4.12), not a hop count: a count cannot tell a proxy from a direct client.'
    );
  }
  const addresses: string[] = [];
  const invalid: string[] = [];
  for (const entry of value.split(',').map((part) => part.trim())) {
    if (entry.length === 0) continue;
    // Canonical, and an IPv4-mapped entry as IPv4: the form srvx compares
    // against the peer address, which it matches a mapped peer in.
    const address = canonicalAddress(entry);
    if (address === undefined) invalid.push(entry);
    else addresses.push(address);
  }
  if (invalid.length > 0) {
    throw new Error(
      `CEREMONY_TRUST_PROXY entries must be single IP addresses (no CIDR ranges or named ranges); invalid: ${invalid.join(', ')}`
    );
  }
  return addresses.length > 0 ? addresses : false;
}
