import { isIP } from 'node:net';

/**
 * The account console's settings, read from the environment by
 * `node-entry.ts` before the server listens. There are two, and one secret:
 * the console's own session secret. It holds no signing key, no client secret
 * and no key of the realm (ADR-019 Decision 5, ADR-020 §1);
 * `src/environment.test.ts` keeps it so.
 */

/** The console's own session secret. */
export const SESSION_SECRET_VARIABLE = 'ACCOUNT_CONSOLE_SESSION_SECRET';

/** The proxies in front of the console whose `X-Forwarded-*` headers srvx believes. */
export const TRUST_PROXY_VARIABLE = 'ACCOUNT_CONSOLE_TRUST_PROXY';

/** The shortest session secret accepted: 32 characters, such as `openssl rand -base64 48` gives 64. */
export const MIN_SESSION_SECRET_LENGTH = 32;

/**
 * Check `ACCOUNT_CONSOLE_SESSION_SECRET`: set, and 32 characters or more.
 *
 * The secret will protect the console's session cookie, which is to carry an
 * opaque session id while the tokens stay on the server (ADR-019 Decision 3).
 * Sign-in and that session store come with the sessions area, and nothing
 * reads the secret yet; it is required now so that no deployment of the
 * console runs without one. An error names the problem, never the value.
 *
 * @throws Error naming the problem; `node-entry.ts` then stops before listening.
 */
export function checkSessionSecret(raw: string | undefined): void {
  if (raw === undefined || raw.trim() === '') {
    throw new Error(
      `${SESSION_SECRET_VARIABLE} is not set: the console needs its own session secret, 32 characters or more (e.g. openssl rand -base64 48).`
    );
  }
  if (raw.length < MIN_SESSION_SECRET_LENGTH) {
    throw new Error(
      `${SESSION_SECRET_VARIABLE} is too short: it must be ${MIN_SESSION_SECRET_LENGTH} characters or more (e.g. openssl rand -base64 48).`
    );
  }
}

/** An IPv4-mapped address as canonical IPv6 writes it (`::ffff:7f00:1`). */
const IPV4_MAPPED_HEX = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/;

/**
 * One `ACCOUNT_CONSOLE_TRUST_PROXY` entry in the form srvx compares against
 * the peer address, or `undefined` when the entry is not a single IP address.
 * IPv6 is written in canonical form, the form Node reports a socket's peer in,
 * and an IPv4-mapped address becomes plain IPv4, as srvx matches a mapped peer
 * against its IPv4 form. A zone id (`fe80::1%eth0`) is not accepted.
 */
function normalizeProxyAddress(entry: string): string | undefined {
  const family = isIP(entry);
  if (family === 4) return entry;
  if (family !== 6) return undefined;
  let canonical: string;
  try {
    canonical = new URL(`http://[${entry}]/`).hostname.slice(1, -1);
  } catch {
    return undefined;
  }
  const mapped = IPV4_MAPPED_HEX.exec(canonical);
  if (!mapped) return canonical;
  const high = parseInt(mapped[1] ?? '', 16);
  const low = parseInt(mapped[2] ?? '', 16);
  return [high >> 8, high & 255, low >> 8, low & 255].join('.');
}

/**
 * Parse `ACCOUNT_CONSOLE_TRUST_PROXY` into srvx's `trustProxy` option: the
 * proxies in front of the console that may report the browser's address
 * (`X-Forwarded-For`) and the public protocol and host (`X-Forwarded-Proto`,
 * `X-Forwarded-Host`).
 *
 * - unset, empty or `false` (default) → `false`: no proxy is trusted. The
 *   client address is the TCP peer and the request URL is the one received.
 * - a comma-separated list of IP addresses → that list, normalized.
 *
 * The rules are the developer portal's `PORTAL_TRUST_PROXY` and the ceremony
 * app's `CEREMONY_TRUST_PROXY`: `true` is refused, because it trusts every
 * hop, and so is a hop count, which cannot tell a proxy from a direct client.
 * Every entry is a single address: srvx compares the list with the peer
 * address exactly, so a range would never match.
 *
 * @throws Error naming the problem; `node-entry.ts` then stops before listening.
 */
export function parseTrustProxy(raw: string | undefined): false | string[] {
  const value = raw?.trim() ?? '';
  if (value === '' || value === 'false') return false;
  if (value === 'true') {
    throw new Error(
      `${TRUST_PROXY_VARIABLE}=true would trust every X-Forwarded-For hop, letting any caller pick its own client address. List the proxy addresses (e.g. 10.0.4.12) instead.`
    );
  }
  if (/^\d+$/.test(value)) {
    throw new Error(
      `${TRUST_PROXY_VARIABLE} takes the proxy addresses (e.g. 10.0.4.12), not a hop count: a count cannot tell a proxy from a direct client.`
    );
  }
  const addresses: string[] = [];
  const invalid: string[] = [];
  for (const entry of value.split(',').map((part) => part.trim())) {
    if (entry.length === 0) continue;
    const address = normalizeProxyAddress(entry);
    if (address === undefined) invalid.push(entry);
    else addresses.push(address);
  }
  if (invalid.length > 0) {
    throw new Error(
      `${TRUST_PROXY_VARIABLE} entries must be single IP addresses (no CIDR ranges or named ranges); invalid: ${invalid.join(', ')}`
    );
  }
  return addresses.length > 0 ? addresses : false;
}
