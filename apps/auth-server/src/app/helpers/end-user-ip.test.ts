import { describe, expect, it } from 'vitest';

import {
  canonicalEndUserIp,
  END_USER_IP_CLAIM,
  isNonPublicEndUserIp,
  readEndUserIp,
} from './end-user-ip';

describe('canonicalEndUserIp (ADR-017 Decision 7, #646)', () => {
  it('keeps an IPv4 address and writes an IPv6 address in its compressed lower-case form', () => {
    expect(canonicalEndUserIp('203.0.113.9')).toBe('203.0.113.9');
    expect(canonicalEndUserIp('2001:DB8:0:0:0:0:0:1')).toBe('2001:db8::1');
  });

  it('turns an IPv4-mapped IPv6 address into its IPv4 address, in either form', () => {
    expect(canonicalEndUserIp('::ffff:203.0.113.9')).toBe('203.0.113.9');
    expect(canonicalEndUserIp('::FFFF:cb00:7109')).toBe('203.0.113.9');
  });

  it.each([
    ['a host name', 'example.com'],
    ['an empty value', ''],
    ['an IPv4 address with a leading zero', '203.0.113.09'],
    ['a range', '203.0.113.0/24'],
    ['a zone id', 'fe80::1%eth0'],
    ['a value over 45 characters', `${'0:'.repeat(23)}1`],
  ])('refuses %s', (_case, value) => {
    expect(canonicalEndUserIp(value)).toBeUndefined();
  });

  it('refuses a value that is not a string', () => {
    expect(canonicalEndUserIp(3405803785)).toBeUndefined();
    expect(canonicalEndUserIp(['203.0.113.9'])).toBeUndefined();
    expect(canonicalEndUserIp(null)).toBeUndefined();
  });
});

describe('isNonPublicEndUserIp', () => {
  it.each([
    ['private 10/8', '10.1.2.3'],
    ['private 172.16/12', '172.31.255.255'],
    ['private 192.168/16', '192.168.0.1'],
    ['loopback', '127.0.0.1'],
    ['link-local', '169.254.10.1'],
    ['shared 100.64/10', '100.64.0.1'],
    ['shared 100.64/10, its last address', '100.127.255.255'],
    ['unspecified', '0.0.0.0'],
    ['multicast', '224.0.0.1'],
    ['IPv6 loopback', '::1'],
    ['IPv6 unspecified', '::'],
    ['unique-local', 'fd12:3456::1'],
    ['IPv6 link-local', 'fe80::1'],
    ['IPv6 multicast', 'ff02::1'],
  ])('refuses %s', (_case, address) => {
    expect(isNonPublicEndUserIp(address)).toBe(true);
  });

  it.each([
    ['a public IPv4 address', '203.0.113.9'],
    ['the address just below the shared range', '100.63.255.255'],
    ['the address just above the shared range', '100.128.0.0'],
    ['a public IPv6 address', '2001:db8::1'],
  ])('accepts %s', (_case, address) => {
    expect(isNonPublicEndUserIp(address)).toBe(false);
  });
});

describe('readEndUserIp', () => {
  const claims = (value: unknown) => ({
    iss: 'client',
    [END_USER_IP_CLAIM]: value,
  });

  it('refuses an assertion that carries no end-user address', () => {
    expect(readEndUserIp({ iss: 'client' }, 'production')).toEqual({
      refusal: 'end_user_ip_missing',
    });
  });

  it('refuses a value that is not an IP address', () => {
    expect(readEndUserIp(claims('not-an-ip'), 'development')).toEqual({
      refusal: 'end_user_ip_malformed',
    });
  });

  // The acceptance criterion of #646: a private address is refused outside
  // development.
  it.each(['production', 'staging'] as const)(
    'refuses a private address in %s, and its IPv4-mapped form',
    (environment) => {
      expect(readEndUserIp(claims('10.0.0.8'), environment)).toEqual({
        refusal: 'end_user_ip_not_public',
      });
      expect(readEndUserIp(claims('::ffff:10.0.0.8'), environment)).toEqual({
        refusal: 'end_user_ip_not_public',
      });
    }
  );

  it('takes a private address in development', () => {
    expect(readEndUserIp(claims('10.0.0.8'), 'development')).toEqual({
      ip: '10.0.0.8',
    });
  });

  it('gives a public address in its canonical form', () => {
    expect(readEndUserIp(claims('::ffff:203.0.113.9'), 'production')).toEqual({
      ip: '203.0.113.9',
    });
  });
});
