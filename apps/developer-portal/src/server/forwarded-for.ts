import { isIP } from 'node:net';

import type { FetchLike } from '@qauth-labs/node';
import { getRequestIP } from '@tanstack/react-start/server';

/** An IPv4 address in IPv6 form (`::ffff:a.b.c.d`), as a dual-stack socket reports it. */
const IPV4_MAPPED = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i;

/**
 * The `X-Forwarded-For` value to send upstream, or `undefined` when there is
 * no request being served (tests, build) or its client address is not a
 * single IP address.
 *
 * The portal calls the auth-server server-to-server, so without this every
 * developer reaches it from the portal's address: one shared bucket for the
 * per-IP login, registration and resend limits and the `ip:` failed-login
 * lockout, which one caller could fill to lock everyone out. The auth-server
 * reads the header only when its `TRUST_PROXY` lists the portal's address;
 * otherwise it keys every request on the portal's own address.
 *
 * The portal sends exactly one address: the TCP peer of this connection, or,
 * when that peer is a proxy listed in `PORTAL_TRUST_PROXY`, the client address
 * that proxy reports. `getRequestIP()` with no options is the srvx request's
 * `ip`, which srvx resolves from the peer and the listed proxies only (see
 * `node-entry.ts` and `trust-proxy.ts`); the request's own `X-Forwarded-For`
 * is never sent on. An IPv4-mapped address is sent in plain IPv4 form, so a
 * client has the same address whichever way it reaches the auth-server.
 * Anything that is not an IP address (for example `host:port`) is not sent:
 * the auth-server then keys the request on the portal's own address.
 */
export function forwardedFor(): string | undefined {
  try {
    const client = getRequestIP();
    if (!client) return undefined;
    const address = IPV4_MAPPED.exec(client)?.[1] ?? client;
    return isIP(address) === 0 ? undefined : address;
  } catch {
    return undefined;
  }
}

/**
 * `send` with {@link forwardedFor} in `X-Forwarded-For`: for the requests the
 * SDK and the flow test make to the realm (the code, refresh, revocation and
 * token requests), which count per address there too.
 */
export function withForwardedFor(
  send: FetchLike = (input, init) => globalThis.fetch(input, init)
): FetchLike {
  return (input, init) => {
    const address = forwardedFor();
    if (address === undefined) return send(input, init);
    const headers = new Headers(init?.headers);
    headers.set('x-forwarded-for', address);
    return send(input, { ...init, headers });
  };
}
