import { describe, expect, it } from 'vitest';

import { adminApiEnvSchema } from './admin-api';

/** The admin API's listener (issues #511, #520, #1931). */

describe('adminApiEnvSchema', () => {
  it('is off by default, on loopback port 3002, unset and blank alike', () => {
    for (const env of [
      {},
      { ADMIN_API_ENABLED: '', ADMIN_API_HOST: ' ', ADMIN_API_PORT: '' },
    ] as Record<string, string>[]) {
      expect(
        adminApiEnvSchema.parse({ ...env, ADMIN_API_BASE_URL: '' })
      ).toEqual({
        ADMIN_API_ENABLED: false,
        ADMIN_API_HOST: '127.0.0.1',
        ADMIN_API_PORT: 3002,
        ADMIN_API_BASE_URL: undefined,
        ADMIN_API_TRUST_PROXY: false,
      });
    }
  });

  it('takes a switch, an address and a port', () => {
    expect(
      adminApiEnvSchema.parse({
        ADMIN_API_ENABLED: 'true',
        ADMIN_API_HOST: '10.0.4.12',
        ADMIN_API_PORT: '9443',
      })
    ).toEqual({
      ADMIN_API_ENABLED: true,
      ADMIN_API_HOST: '10.0.4.12',
      ADMIN_API_PORT: 9443,
      ADMIN_API_TRUST_PROXY: false,
    });
  });

  it('refuses a switch that is not true or false', () => {
    for (const value of ['yes', 'TRUE', '1']) {
      expect(
        adminApiEnvSchema.safeParse({ ADMIN_API_ENABLED: value }).success
      ).toBe(false);
    }
  });

  it('refuses a port outside 1 to 65535, or not a whole number', () => {
    for (const value of ['0', '65536', '30.5', 'admin']) {
      expect(
        adminApiEnvSchema.safeParse({ ADMIN_API_PORT: value }).success
      ).toBe(false);
    }
  });

  it('takes the base URL the listener is called at, a path included, without trailing slashes', () => {
    for (const [value, parsed] of [
      ['https://admin.auth.example.com', 'https://admin.auth.example.com'],
      ['https://admin.auth.example.com/', 'https://admin.auth.example.com'],
      ['http://127.0.0.1:3002', 'http://127.0.0.1:3002'],
      [
        ' https://ops.example.com/qauth-admin// ',
        'https://ops.example.com/qauth-admin',
      ],
    ]) {
      expect(
        adminApiEnvSchema.parse({ ADMIN_API_BASE_URL: value })
          .ADMIN_API_BASE_URL
      ).toBe(parsed);
    }
  });

  it.each([
    ['a relative URL', '/admin', 'an absolute http or https URL'],
    [
      'another scheme',
      'ftp://admin.example.com',
      'an absolute http or https URL',
    ],
    [
      'a user name',
      'https://admin@admin.example.com',
      'a user name or a password',
    ],
    ['a query', 'https://admin.example.com/?realm=a', 'a query or a fragment'],
    ['a fragment', 'https://admin.example.com/#top', 'a query or a fragment'],
  ])('refuses a base URL with %s', (_what, value, message) => {
    const result = adminApiEnvSchema.safeParse({ ADMIN_API_BASE_URL: value });
    expect(result.success).toBe(false);
    expect(result.error?.issues[0]?.message).toContain(message);
  });
});

/** The proxies in front of the admin listener (#1931), read as `TRUST_PROXY` is. */
describe('adminApiEnvSchema ADMIN_API_TRUST_PROXY', () => {
  const trustProxy = (env: Record<string, string>) =>
    adminApiEnvSchema.parse(env).ADMIN_API_TRUST_PROXY;

  it('trusts no proxy unless it is set, whatever TRUST_PROXY lists', () => {
    for (const env of [
      {},
      { ADMIN_API_TRUST_PROXY: ' ' },
      { ADMIN_API_TRUST_PROXY: 'false' },
      { TRUST_PROXY: '10.0.4.12' },
      { TRUST_PROXY: '10.0.4.12', ADMIN_API_TRUST_PROXY: '' },
    ] as Record<string, string>[]) {
      expect(trustProxy(env), JSON.stringify(env)).toBe(false);
    }
  });

  it('takes addresses, CIDR ranges and the named ranges', () => {
    expect(
      trustProxy({
        ADMIN_API_TRUST_PROXY: '10.0.4.12, 172.16.0.0/12, fd00::7, loopback',
      })
    ).toEqual(['10.0.4.12', '172.16.0.0/12', 'fd00::7', 'loopback']);
  });

  it.each([
    ['true', 'ADMIN_API_TRUST_PROXY=true would trust every'],
    ['1', 'ADMIN_API_TRUST_PROXY takes the proxy addresses/CIDRs'],
    ['proxy.internal', 'ADMIN_API_TRUST_PROXY entries must be IP addresses'],
    ['10.0.4.12, *', 'invalid: *'],
    ['10.0.0.0/33', 'invalid: 10.0.0.0/33'],
  ])('refuses %s, and names the setting', (value, message) => {
    const issues = adminApiEnvSchema.safeParse({ ADMIN_API_TRUST_PROXY: value })
      .error?.issues;
    expect(issues).toHaveLength(1);
    expect(issues?.[0]?.path).toEqual(['ADMIN_API_TRUST_PROXY']);
    expect(issues?.[0]?.message).toContain(message);
    expect(issues?.[0]?.message).toMatch(/^ADMIN_API_TRUST_PROXY\b/);
  });
});
