import { describe, expect, it } from 'vitest';

import {
  accountConsoleClientColumns,
  accountConsoleClientConfigFromEnv,
  accountConsoleClientSpecSchema,
  DEFAULT_ACCOUNT_CONSOLE_REASON,
  describeAccountConsoleClientResult,
} from './account-console-client';

const JWKS = {
  keys: [
    {
      kty: 'OKP',
      crv: 'Ed25519',
      x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
    },
  ],
};
const CONSOLE = 'https://account.example.com';

describe('accountConsoleClientSpecSchema (#684)', () => {
  it('defaults the client id and the written reason', () => {
    expect(
      accountConsoleClientSpecSchema.parse({ url: CONSOLE, jwks: JWKS })
    ).toEqual({
      client_id: 'account-console',
      url: CONSOLE,
      jwks: JWKS,
      first_party_reason: DEFAULT_ACCOUNT_CONSOLE_REASON,
    });
  });

  it("needs exactly one of the console's key forms, and public keys only", () => {
    for (const spec of [
      { url: CONSOLE },
      { url: CONSOLE, jwks: JWKS, jwks_uri: `${CONSOLE}/jwks.json` },
      { url: CONSOLE, jwks: { keys: [{ ...JWKS.keys[0], d: 'private' }] } },
      { url: CONSOLE, jwks: { keys: [] } },
      { url: CONSOLE, jwks_uri: 'http://account.example.com/jwks.json' },
    ]) {
      expect(
        accountConsoleClientSpecSchema.safeParse(spec).success,
        JSON.stringify(spec)
      ).toBe(false);
    }
    expect(
      accountConsoleClientSpecSchema.safeParse({
        url: CONSOLE,
        jwks_uri: `${CONSOLE}/jwks.json`,
      }).success
    ).toBe(true);
  });

  it('takes the console’s origin, on https or on a loopback address, and nothing else', () => {
    for (const url of [
      CONSOLE,
      `${CONSOLE}/`,
      'http://localhost:3003',
      'http://127.0.0.1:3003',
    ]) {
      expect(
        accountConsoleClientSpecSchema.safeParse({ url, jwks: JWKS }).success,
        url
      ).toBe(true);
    }
    for (const url of [
      'http://account.example.com',
      `${CONSOLE}/account`,
      `${CONSOLE}?tab=1`,
      `${CONSOLE}#top`,
      'https://user:pass@account.example.com',
      'https://bad_host.example.com',
      'not a url',
    ]) {
      expect(
        accountConsoleClientSpecSchema.safeParse({ url, jwks: JWKS }).success,
        url
      ).toBe(false);
    }
  });

  it('refuses an unknown member', () => {
    expect(
      accountConsoleClientSpecSchema.safeParse({
        url: CONSOLE,
        jwks: JWKS,
        scopes: ['x'],
      }).success
    ).toBe(false);
  });
});

describe('accountConsoleClientColumns (#684)', () => {
  it('writes the console’s callback and signed-out page, and the account API’s audience and scopes', () => {
    expect(
      accountConsoleClientColumns(
        accountConsoleClientSpecSchema.parse({ url: `${CONSOLE}/`, jwks: JWKS })
      )
    ).toEqual({
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: JWKS,
      jwksUri: null,
      redirectUris: [`${CONSOLE}/auth/callback`],
      postLogoutRedirectUris: [`${CONSOLE}/signed-out`],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      requirePkce: true,
      firstPartyProfile: 'web_redirect',
      firstPartyPolicy: null,
      firstPartyReason: DEFAULT_ACCOUNT_CONSOLE_REASON,
      provisionedByOperator: true,
      audience: ['urn:qauth:aud:account:v1-rc.1'],
      scopes: ['openid', 'qauth:account:read', 'qauth:account:write'],
    });
  });
});

describe('accountConsoleClientConfigFromEnv (#684)', () => {
  it('leaves the console’s client alone without its keys, whatever else the console reads', () => {
    expect(accountConsoleClientConfigFromEnv({})).toEqual({
      configured: false,
    });
    expect(
      accountConsoleClientConfigFromEnv({
        ACCOUNT_CONSOLE_URL: CONSOLE,
        ACCOUNT_CONSOLE_CLIENT_ID: 'console',
        ACCOUNT_CONSOLE_REALM: 'acme',
        ACCOUNT_CONSOLE_CLIENT_JWKS: ' ',
      })
    ).toEqual({ configured: false });
  });

  it('reads the keys, the URL, the client id and the realm', () => {
    expect(
      accountConsoleClientConfigFromEnv({
        ACCOUNT_CONSOLE_CLIENT_JWKS: JSON.stringify(JWKS),
        ACCOUNT_CONSOLE_URL: CONSOLE,
        ACCOUNT_CONSOLE_CLIENT_ID: 'console',
        ACCOUNT_CONSOLE_REALM: 'acme',
        DEFAULT_REALM_NAME: 'other',
      })
    ).toEqual({
      configured: true,
      realm: 'acme',
      spec: {
        client_id: 'console',
        url: CONSOLE,
        jwks: JWKS,
        first_party_reason: DEFAULT_ACCOUNT_CONSOLE_REASON,
      },
    });
    const fallback = (env: Record<string, string>) => {
      const config = accountConsoleClientConfigFromEnv({
        ACCOUNT_CONSOLE_CLIENT_JWKS_URI: `${CONSOLE}/jwks.json`,
        ACCOUNT_CONSOLE_URL: CONSOLE,
        ...env,
      });
      return config.configured === true
        ? [config.realm, config.spec.client_id]
        : config;
    };
    expect(fallback({})).toEqual(['master', 'account-console']);
    expect(fallback({ DEFAULT_REALM_NAME: 'acme' })).toEqual([
      'acme',
      'account-console',
    ]);
  });

  it('refuses a half-written configuration, naming the variable', () => {
    const problems = (env: Record<string, string>) => {
      const config = accountConsoleClientConfigFromEnv(env);
      expect(config.configured, JSON.stringify(env)).toBe('invalid');
      return config.configured === 'invalid' ? config.problems.join('\n') : '';
    };
    expect(
      problems({ ACCOUNT_CONSOLE_CLIENT_JWKS: JSON.stringify(JWKS) })
    ).toContain('ACCOUNT_CONSOLE_URL');
    expect(
      problems({
        ACCOUNT_CONSOLE_URL: CONSOLE,
        ACCOUNT_CONSOLE_CLIENT_JWKS: JSON.stringify(JWKS),
        ACCOUNT_CONSOLE_CLIENT_JWKS_URI: `${CONSOLE}/jwks.json`,
      })
    ).toContain('ACCOUNT_CONSOLE_CLIENT_JWKS');
    expect(
      problems({
        ACCOUNT_CONSOLE_URL: CONSOLE,
        ACCOUNT_CONSOLE_CLIENT_JWKS: '{keys',
      })
    ).toContain('ACCOUNT_CONSOLE_CLIENT_JWKS is not JSON');
    expect(
      problems({
        ACCOUNT_CONSOLE_URL: 'http://account.example.com',
        ACCOUNT_CONSOLE_CLIENT_JWKS: JSON.stringify(JWKS),
      })
    ).toContain('ACCOUNT_CONSOLE_URL');
    expect(
      problems({
        ACCOUNT_CONSOLE_URL: CONSOLE,
        ACCOUNT_CONSOLE_CLIENT_JWKS: JSON.stringify({
          keys: [{ ...JWKS.keys[0], d: 'x' }],
        }),
      })
    ).toContain('PUBLIC keys only');
  });
});

describe('describeAccountConsoleClientResult (#684)', () => {
  it('names the realm that does not exist yet', () => {
    expect(
      describeAccountConsoleClientResult({
        status: 'realm_not_found',
        realm: 'acme',
      })
    ).toContain('realm "acme" does not exist yet');
  });

  it('names the row it refused and why, and the variable to change', () => {
    const line = describeAccountConsoleClientResult({
      status: 'refused',
      realm: 'master',
      clientId: 'account-console',
      reason: 'agent',
    });
    expect(line).toContain(`"account-console" in realm "master" is an agent`);
    expect(line).toContain('ACCOUNT_CONSOLE_CLIENT_ID');
  });
});
