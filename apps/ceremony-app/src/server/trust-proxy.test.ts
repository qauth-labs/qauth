import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';

import { serve } from 'srvx';
import { describe, expect, it } from 'vitest';

import { parseCeremonyTrustProxy } from './trust-proxy';

/**
 * CEREMONY_TRUST_PROXY decides which proxies in front of the ceremony app may
 * report the browser's address and the public host. Unset must mean "no
 * proxy"; `true` and hop counts must never be accepted, because they let any
 * caller pick its own address. The rules are the developer portal's.
 */
describe('parseCeremonyTrustProxy', () => {
  it('defaults to trusting no proxy', () => {
    for (const value of [undefined, '', '  ', 'false', ' , ']) {
      expect(parseCeremonyTrustProxy(value), String(value)).toBe(false);
    }
  });

  it('refuses true and a hop count', () => {
    expect(() => parseCeremonyTrustProxy('true')).toThrow(
      /CEREMONY_TRUST_PROXY=true/
    );
    expect(() => parseCeremonyTrustProxy('1')).toThrow(/not a hop count/);
  });

  it('takes single addresses, in the form srvx compares', () => {
    expect(
      parseCeremonyTrustProxy(
        '10.0.4.12, ::1,2001:DB8:0:0::7, ::ffff:192.0.2.5'
      )
    ).toEqual(['10.0.4.12', '::1', '2001:db8::7', '192.0.2.5']);
    expect(parseCeremonyTrustProxy('::ffff:7f00:1')).toEqual(['127.0.0.1']);
  });

  it('refuses ranges, names and malformed entries', () => {
    for (const value of [
      '10.0.0.0/8',
      'loopback',
      'proxy.internal',
      '10.0.0.256',
      'fe80::1%eth0',
      '*',
    ]) {
      expect(() => parseCeremonyTrustProxy(value), value).toThrow(/invalid/);
    }
  });
});

/** What srvx makes of a request from 127.0.0.1 with `headers`, under `trustProxy`. */
async function seenThroughSrvx(
  trustProxy: string | undefined,
  headers: Record<string, string>
): Promise<{ ip: string | undefined; url: string }> {
  let seen: { ip: string | undefined; url: string } | undefined;
  const server = serve({
    port: 0,
    hostname: '127.0.0.1',
    silent: true,
    gracefulShutdown: false,
    trustProxy: parseCeremonyTrustProxy(trustProxy),
    fetch: (request) => {
      seen = { ip: request.ip, url: request.url };
      return new Response('ok');
    },
  });
  await server.ready();
  try {
    const address = server.node?.server?.address() as AddressInfo | undefined;
    if (!address) throw new Error('the server is not listening');
    await new Promise<void>((resolve, reject) => {
      const req = httpRequest(
        { host: '127.0.0.1', port: address.port, path: '/ui/error', headers },
        (res) => {
          res.resume();
          res.on('end', resolve);
        }
      );
      req.on('error', reject);
      req.end();
    });
  } finally {
    await server.close(true);
  }
  if (!seen) throw new Error('the request did not reach the handler');
  return seen;
}

describe('the client address and URL through srvx', () => {
  const forwarded = {
    'x-forwarded-for': '203.0.113.9',
    'x-forwarded-host': 'attacker.example',
    'x-forwarded-proto': 'https',
  };

  it('unset: the peer, and the URL as received', async () => {
    const seen = await seenThroughSrvx(undefined, forwarded);
    expect(seen.ip).toBe('127.0.0.1');
    expect(new URL(seen.url).host).not.toBe('attacker.example');
  });

  it('another proxy listed: the same', async () => {
    const seen = await seenThroughSrvx('10.0.4.12', forwarded);
    expect(seen.ip).toBe('127.0.0.1');
    expect(new URL(seen.url).host).not.toBe('attacker.example');
  });

  it('the peer listed: the address and host it reports', async () => {
    const seen = await seenThroughSrvx('127.0.0.1', forwarded);
    expect(seen.ip).toBe('203.0.113.9');
    expect(new URL(seen.url).host).toBe('attacker.example');
  });
});
