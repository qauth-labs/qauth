import { isIP, SocketAddress } from 'node:net';

import { describe, expect, it } from 'vitest';

import { type EndUser, endUserIp } from './end-user';
import { type EndUserProblem, FirstPartyError } from './errors';

/**
 * The end user's address (#717, ADR-017 Decision 7). The shared vectors
 * (`first-party/end-user-ip`) hold the derivation; these tests hold the
 * parser against Node's own, and the runtime refusals.
 */

const refusal = (endUser: unknown): EndUserProblem | undefined => {
  try {
    endUserIp(endUser as EndUser);
  } catch (error) {
    expect(error).toBeInstanceOf(FirstPartyError);
    expect((error as FirstPartyError).code).toBe('invalid_end_user');
    return (error as FirstPartyError).reason;
  }
  throw new Error('it was not refused');
};

describe('endUserIp', () => {
  it('reads and writes addresses as node:net does', () => {
    const addresses = [
      '0.0.0.0',
      '203.0.113.7',
      '255.255.255.255',
      '256.1.1.1',
      '1.2.3',
      '01.2.3.4',
      '1.2.3.4.5',
      '::',
      '::1',
      '1::',
      '2001:db8::1',
      '2001:DB8:0:0:1:0:0:1',
      '2001:db8:0:0:0:0:2:1',
      '2001:db8:0:1:1:1:1:1',
      '1:2:3:4:5:6:7:8',
      '1:2:3:4:5:6:7::',
      '::2:3:4:5:6:7:8',
      '1:2:3:4:5:6:7',
      '1:2:3:4:5:6:7:8:9',
      '1::2::3',
      ':1:2:3:4:5:6:7',
      '1:2:3:4:5:6:1.2.3.4',
      '64:ff9b::192.0.2.33',
      '::1.2.3.4:5',
      '12345::',
      'g::',
      '',
      'localhost',
      '203.0.113.7:443',
      '[::1]',
    ];
    for (const address of addresses) {
      const family = isIP(address);
      if (family === 0) {
        expect(refusal({ peerAddress: address }), address).toBe('peer_address');
      } else {
        const canonical = new SocketAddress({
          address,
          family: family === 4 ? 'ipv4' : 'ipv6',
        }).address;
        // node:net writes the last 32 bits of some IPv6 addresses as dotted decimal.
        const expected =
          canonical.includes('.') && family === 6 ? undefined : canonical;
        if (expected !== undefined) {
          expect(endUserIp({ peerAddress: address }), address).toBe(expected);
        }
        expect(isIP(endUserIp({ peerAddress: address })), address).not.toBe(0);
      }
    }
  });

  it('writes an IPv4-mapped address as its IPv4 address, however it is spelled', () => {
    for (const address of [
      '::ffff:203.0.113.7',
      '::FFFF:cb00:7107',
      '0:0:0:0:0:ffff:cb00:7107',
    ]) {
      expect(endUserIp({ peerAddress: address })).toBe('203.0.113.7');
    }
  });

  it('matches a proxy given as IPv4 against a peer in IPv4-mapped form, and the reverse', () => {
    const forwardedFor = '203.0.113.7';
    expect(
      endUserIp({
        peerAddress: '::ffff:10.0.0.2',
        forwardedFor,
        trustedProxies: ['10.0.0.0/8'],
      })
    ).toBe('203.0.113.7');
    expect(
      endUserIp({
        peerAddress: '10.0.0.2',
        forwardedFor,
        trustedProxies: ['::ffff:10.0.0.0/104'],
      })
    ).toBe('203.0.113.7');
  });

  it('refuses what gives no address', () => {
    for (const endUser of [undefined, null, '203.0.113.7', ['203.0.113.7']]) {
      expect(refusal(endUser)).toBe('missing');
    }
    expect(refusal({})).toBe('peer_address');
    expect(refusal({ peerAddress: undefined })).toBe('peer_address');
    expect(refusal({ peerAddress: 'fe80::1%eth0' })).toBe('peer_address');
    const trusted = { peerAddress: '10.0.0.2', trustedProxies: ['10.0.0.0/8'] };
    expect(refusal(trusted)).toBe('forwarded_for');
    expect(refusal({ ...trusted, forwardedFor: 7 })).toBe('forwarded_for');
    expect(refusal({ ...trusted, forwardedFor: 'unknown' })).toBe(
      'forwarded_for'
    );
  });

  it('refuses a proxy list that is wrong, or that trusts every address', () => {
    for (const trustedProxies of [
      '10.0.0.0/8',
      ['0.0.0.0/0'],
      ['::/0'],
      ['::ffff:0.0.0.0/96'],
      ['10.0.0.0/33'],
      ['10.0.0.0/8/8'],
      ['10.0.0.0/'],
      ['proxy.example.com'],
      [7],
    ]) {
      expect(refusal({ peerAddress: '203.0.113.7', trustedProxies })).toBe(
        'trusted_proxies'
      );
    }
  });

  it('never puts an address in an error', () => {
    try {
      endUserIp({ peerAddress: '203.0.113.7:443' });
      expect.unreachable();
    } catch (error) {
      expect(String(error)).not.toContain('203.0.113');
    }
  });
});
