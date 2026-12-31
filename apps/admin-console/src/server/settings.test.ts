import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';

import { serve } from 'srvx';
import { describe, expect, it } from 'vitest';

import {
  checkSessionSecret,
  MIN_SESSION_SECRET_LENGTH,
  parseClientKey,
  parseHstsMaxAge,
  parseTrustProxy,
  type RawConsoleSettings,
  readConsoleSettings,
} from './settings';

describe('checkSessionSecret', () => {
  it('takes a secret of 32 characters or more', () => {
    expect(() =>
      checkSessionSecret('s'.repeat(MIN_SESSION_SECRET_LENGTH))
    ).not.toThrow();
    expect(() => checkSessionSecret('a'.repeat(64))).not.toThrow();
  });

  it('refuses a missing, blank or short secret, and never names its value', () => {
    expect(() => checkSessionSecret(undefined)).toThrow(
      /ADMIN_CONSOLE_SESSION_SECRET is not set/
    );
    expect(() => checkSessionSecret('   ')).toThrow(/is not set/);
    const short = 'short-secret-value';
    expect(() => checkSessionSecret(short)).toThrow(/is too short/);
    try {
      checkSessionSecret(short);
    } catch (error) {
      expect((error as Error).message).not.toContain(short);
    }
  });
});

/**
 * ADMIN_CONSOLE_TRUST_PROXY decides which proxies in front of the console
 * may report the browser's address and the public host. Unset must mean "no
 * proxy"; `true` and hop counts must never be accepted, because they let any
 * caller pick its own address. The rules are the developer portal's.
 */
const KEY = {
  kty: 'EC',
  crv: 'P-256',
  x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  d: 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
  alg: 'ES256',
};

const RAW: RawConsoleSettings = {
  sessionSecret: 's'.repeat(MIN_SESSION_SECRET_LENGTH),
  issuer: 'https://operator.example',
  clientId: undefined,
  clientKeyFile: '/run/secrets/admin-console-key.json',
  realmId: '0B9C4F6E-6C3E-4C84-9D0E-5F3B7D2A1C01',
  publicUrl: 'https://admin.example',
  hstsEnabled: undefined,
  hstsMaxAge: undefined,
  adminApiUrl: 'https://admin-api.example/',
};

const read = (
  changes: Partial<RawConsoleSettings> = {},
  file = JSON.stringify(KEY)
) => {
  const settings = readConsoleSettings({ ...RAW, ...changes }, () => file);
  if (settings === undefined) throw new Error('sign-in is not set up');
  return settings;
};

describe('readConsoleSettings', () => {
  it('reads every setting, the client key from its file', () => {
    const files: string[] = [];
    const settings = readConsoleSettings(RAW, (path) => {
      files.push(path);
      return JSON.stringify(KEY);
    });
    expect(files).toEqual(['/run/secrets/admin-console-key.json']);
    expect(settings).toEqual({
      sessionSecret: RAW.sessionSecret,
      issuer: 'https://operator.example',
      clientId: 'admin-console',
      clientKey: KEY,
      realmId: '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01',
      publicOrigin: 'https://admin.example',
      hstsMaxAge: 31_536_000,
      adminApiUrl: 'https://admin-api.example',
    });
    expect(read({ clientId: 'console-2' }).clientId).toBe('console-2');
  });

  it('leaves sign-in not set up when none of its settings is given', () => {
    const none = {
      sessionSecret: RAW.sessionSecret,
      issuer: undefined,
      clientId: undefined,
      clientKeyFile: undefined,
      realmId: ' ',
      publicUrl: '',
      hstsEnabled: undefined,
      hstsMaxAge: undefined,
      adminApiUrl: undefined,
    };
    expect(
      readConsoleSettings(none, () => {
        throw new Error('no file is read');
      })
    ).toBeUndefined();
    // The session secret is checked first, sign-in or not.
    expect(() =>
      readConsoleSettings({ ...none, sessionSecret: undefined }, () => '')
    ).toThrow(/ADMIN_CONSOLE_SESSION_SECRET is not set/);
    // So are the HSTS settings.
    expect(() =>
      readConsoleSettings({ ...none, hstsMaxAge: 'a year' }, () => '')
    ).toThrow(/SECURITY_HSTS_MAX_AGE must be a whole number of seconds/);
    // Some of them without the others is a mistake.
    expect(() =>
      readConsoleSettings({ ...none, issuer: RAW.issuer }, () => '')
    ).toThrow(/ADMIN_CONSOLE_URL is not set/);
  });

  it('sends the HSTS rule for an https public URL, of no name of this machine', () => {
    expect(read().hstsMaxAge).toBe(31_536_000);
    expect(read({ hstsMaxAge: '300' }).hstsMaxAge).toBe(300);
    expect(read({ hstsMaxAge: '0' }).hstsMaxAge).toBe(0);
    // A name that only looks like one of this machine's.
    for (const publicUrl of [
      'https://admin.example:8443',
      'https://localhost.example',
      'https://127.0.0.1.example',
    ]) {
      expect(read({ publicUrl }).hstsMaxAge, publicUrl).toBe(31_536_000);
    }
    for (const publicUrl of [
      'http://localhost',
      'http://127.0.0.1',
      'https://localhost',
      'https://localhost:8443',
      'https://localhost.',
      'https://admin.localhost',
      'https://127.0.0.1',
      'https://127.0.0.2',
      'https://[::1]',
    ]) {
      expect(read({ publicUrl }).hstsMaxAge, publicUrl).toBeUndefined();
    }
    expect(read({ hstsEnabled: 'false' }).hstsMaxAge).toBeUndefined();
  });

  it('takes plain http on this machine alone', () => {
    expect(
      read({
        issuer: 'http://127.0.0.1:4451',
        publicUrl: 'http://localhost:4450',
      })
    ).toMatchObject({
      issuer: 'http://127.0.0.1:4451',
      publicOrigin: 'http://localhost:4450',
    });
    expect(() => read({ issuer: 'http://operator.example' })).toThrow(
      /must use https/
    );
    expect(() => read({ adminApiUrl: 'http://10.0.0.5:8081' })).toThrow(
      /must use https/
    );
  });

  it('refuses a missing or malformed setting, naming it', () => {
    expect(() => read({ issuer: undefined })).toThrow(
      /ADMIN_CONSOLE_ISSUER is not set/
    );
    expect(() => read({ issuer: 'operator.example' })).toThrow(
      /ADMIN_CONSOLE_ISSUER is not a URL/
    );
    expect(() =>
      read({ issuer: 'https://user:pass@operator.example' })
    ).toThrow(/no user/);
    expect(() => read({ publicUrl: 'https://admin.example/console' })).toThrow(
      /with no path/
    );
    expect(() => read({ realmId: 'operator' })).toThrow(
      /ADMIN_CONSOLE_REALM_ID/
    );
    expect(() => read({ clientKeyFile: ' ' })).toThrow(
      /ADMIN_CONSOLE_CLIENT_KEY_FILE is not set/
    );
    expect(() => read({ sessionSecret: 'short' })).toThrow(/is too short/);
  });

  it('says a key file it cannot read, without its content', () => {
    expect(() =>
      readConsoleSettings(RAW, () => {
        throw new Error('EACCES: the content of /run/secrets');
      })
    ).toThrow(
      /^ADMIN_CONSOLE_CLIENT_KEY_FILE names a file the console cannot read\.$/
    );
  });
});

describe('parseClientKey', () => {
  it('takes one private JWK of an asymmetric key', () => {
    expect(parseClientKey(JSON.stringify(KEY))).toEqual(KEY);
  });

  it('refuses anything else, and never quotes the key', () => {
    const publicKey: Record<string, string> = { ...KEY };
    delete publicKey['d'];
    for (const [text, problem] of [
      ['not json', /not JSON/],
      ['[]', /holds no JWK/],
      [
        JSON.stringify({ kty: 'oct', k: 'c2VjcmV0' }),
        /not an EC, OKP or RSA key/,
      ],
      [JSON.stringify(publicKey), /no private part/],
      [JSON.stringify({ ...KEY, alg: undefined }), /no alg/],
      [
        JSON.stringify({ ...KEY, alg: 'HS256' }),
        /no alg, or one a client assertion/,
      ],
    ] as const) {
      expect(() => parseClientKey(text)).toThrow(problem);
      try {
        parseClientKey(text);
      } catch (error) {
        expect((error as Error).message).not.toContain(KEY.d);
        expect((error as Error).message).not.toContain('c2VjcmV0');
      }
    }
  });
});

describe('parseTrustProxy', () => {
  it('defaults to trusting no proxy', () => {
    for (const value of [undefined, '', '  ', 'false', ' , ']) {
      expect(parseTrustProxy(value), String(value)).toBe(false);
    }
  });

  it('refuses true and a hop count', () => {
    expect(() => parseTrustProxy('true')).toThrow(
      /ADMIN_CONSOLE_TRUST_PROXY=true/
    );
    expect(() => parseTrustProxy('1')).toThrow(/not a hop count/);
  });

  it('takes single addresses, in the form srvx compares', () => {
    expect(
      parseTrustProxy('10.0.4.12, ::1,2001:DB8:0:0::7, ::ffff:192.0.2.5')
    ).toEqual(['10.0.4.12', '::1', '2001:db8::7', '192.0.2.5']);
    expect(parseTrustProxy('::ffff:7f00:1')).toEqual(['127.0.0.1']);
  });

  it('refuses ranges, names and malformed entries', () => {
    for (const value of [
      '10.0.0.0/8',
      'loopback',
      'proxy.internal',
      '10.0.0.256',
      'fe80::1%eth0',
    ]) {
      expect(() => parseTrustProxy(value), value).toThrow(/invalid/);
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
    trustProxy: parseTrustProxy(trustProxy),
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
        { host: '127.0.0.1', port: address.port, path: '/signed-out', headers },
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

/**
 * SECURITY_HSTS_ENABLED and SECURITY_HSTS_MAX_AGE are the auth server's own
 * settings (#1855): what its schema takes and refuses
 * (`libs/server/config/src/lib/schemas/auth.ts`), these take and refuse too.
 */
describe('parseHstsMaxAge', () => {
  it('is a year when neither setting is given', () => {
    expect(parseHstsMaxAge(undefined, undefined)).toBe(31_536_000);
    expect(parseHstsMaxAge('true', undefined)).toBe(31_536_000);
  });

  it.each([
    ['300', 300],
    ['0', 0],
    [' 60 ', 60],
    // The auth server reads a blank as 0 too, and one .env gives it to both.
    ['', 0],
  ])('takes %j seconds', (raw, seconds) => {
    expect(parseHstsMaxAge(undefined, raw)).toBe(seconds);
  });

  it.each(['1.5', '-1', '1y', 'one year', 'Infinity', '9007199254740992'])(
    'refuses %j, naming the setting, with the header on or off',
    (raw) => {
      for (const enabled of [undefined, 'true', 'false']) {
        expect(() => parseHstsMaxAge(enabled, raw)).toThrow(
          /^SECURITY_HSTS_MAX_AGE must be a whole number of seconds/
        );
      }
    }
  );

  it('is none when the header is turned off, with true and false alone', () => {
    expect(parseHstsMaxAge('false', undefined)).toBeUndefined();
    expect(parseHstsMaxAge('false', '300')).toBeUndefined();
    for (const raw of ['', 'FALSE', '0', 'no']) {
      expect(() => parseHstsMaxAge(raw, undefined)).toThrow(
        /^SECURITY_HSTS_ENABLED must be true or false/
      );
    }
  });
});
