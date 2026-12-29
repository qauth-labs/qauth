import { describe, expect, it, vi } from 'vitest';

import {
  CLIENT_KEY_ALGORITHMS,
  parseClientKey,
  type RawPortalSettings,
  rawPortalSettings,
  readPortalSettings,
  refuseRemovedPortalSettings,
} from './settings';

const PRIVATE_KEY = {
  kty: 'EC',
  crv: 'P-256',
  x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  d: 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
  alg: 'ES256',
};
const KEY_TEXT = JSON.stringify(PRIVATE_KEY);
const SIGN_IN: RawPortalSettings = {
  issuer: 'https://auth.example.com',
  clientId: undefined,
  clientKeyFile: '/run/secrets/portal-client-key.json',
  publicUrl: 'https://portal.example.com',
};
const readKey = () => KEY_TEXT;

/** The message `readPortalSettings` throws for `raw`. */
function problemOf(
  raw: Partial<RawPortalSettings>,
  readFile = readKey
): string {
  try {
    readPortalSettings({ ...SIGN_IN, ...raw }, readFile);
  } catch (error) {
    return (error as Error).message;
  }
  throw new Error('no problem');
}

describe('readPortalSettings (#710)', () => {
  it('reads the sign-in settings, with the system client id by default', () => {
    expect(readPortalSettings(SIGN_IN, readKey)).toEqual({
      issuer: 'https://auth.example.com',
      clientId: 'system',
      clientKey: PRIVATE_KEY,
      publicOrigin: 'https://portal.example.com',
    });
    expect(
      readPortalSettings({ ...SIGN_IN, clientId: 'portal' }, readKey)?.clientId
    ).toBe('portal');
  });

  it('reads them from the variables the deployment sets', () => {
    vi.stubEnv('PORTAL_ISSUER', 'https://auth.example.com');
    vi.stubEnv('PORTAL_CLIENT_KEY_FILE', '/key.json');
    vi.stubEnv('PORTAL_URL', 'https://portal.example.com');
    vi.stubEnv('PORTAL_CLIENT_ID', 'portal');
    try {
      expect(rawPortalSettings()).toEqual({
        issuer: 'https://auth.example.com',
        clientKeyFile: '/key.json',
        publicUrl: 'https://portal.example.com',
        clientId: 'portal',
      });
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('is not set up when none of the three is given', () => {
    expect(
      readPortalSettings(
        {
          issuer: undefined,
          clientId: 'system',
          clientKeyFile: ' ',
          publicUrl: '',
        },
        readKey
      )
    ).toBeUndefined();
  });

  it('refuses some of the three without the others', () => {
    expect(problemOf({ issuer: undefined })).toBe('PORTAL_ISSUER is not set.');
    expect(problemOf({ publicUrl: undefined })).toBe('PORTAL_URL is not set.');
    expect(problemOf({ clientKeyFile: undefined })).toContain(
      'PORTAL_CLIENT_KEY_FILE is not set'
    );
  });

  it('takes https, or plain http on a loopback host only', () => {
    expect(problemOf({ issuer: 'http://auth.example.com' })).toContain(
      'must use https'
    );
    expect(problemOf({ publicUrl: 'http://portal.example.com' })).toContain(
      'must use https'
    );
    expect(
      readPortalSettings(
        {
          ...SIGN_IN,
          issuer: 'http://localhost:3000',
          publicUrl: 'http://127.0.0.1:3001',
        },
        readKey
      )?.publicOrigin
    ).toBe('http://127.0.0.1:3001');
  });

  it('refuses a URL with a user, a query or a fragment, and a portal URL with a path', () => {
    expect(problemOf({ issuer: 'https://user:pw@auth.example.com' })).toContain(
      'no user'
    );
    expect(
      problemOf({ issuer: 'https://auth.example.com/?realm=x' })
    ).toContain('no user');
    expect(
      problemOf({ publicUrl: 'https://portal.example.com/portal' })
    ).toContain('no path');
    expect(problemOf({ issuer: 'not a url' })).toBe(
      'PORTAL_ISSUER is not a URL.'
    );
  });

  it("reads the other realm's portal as an origin, and refuses one with a path (#715)", () => {
    expect(readPortalSettings(SIGN_IN, readKey)?.twinOrigin).toBeUndefined();
    expect(
      readPortalSettings({ ...SIGN_IN, twinUrl: ' ' }, readKey)?.twinOrigin
    ).toBeUndefined();
    expect(
      readPortalSettings(
        { ...SIGN_IN, twinUrl: 'https://sandbox-portal.example.com' },
        readKey
      )?.twinOrigin
    ).toBe('https://sandbox-portal.example.com');
    expect(
      problemOf({ twinUrl: 'https://sandbox-portal.example.com/x' })
    ).toContain('no path');
    expect(
      problemOf({ twinUrl: 'http://sandbox-portal.example.com' })
    ).toContain('must use https');
  });

  it('names a key file it cannot read, and never prints the key', () => {
    expect(
      problemOf({}, () => {
        throw new Error('ENOENT');
      })
    ).toBe('PORTAL_CLIENT_KEY_FILE names a file the portal cannot read.');
    const message = problemOf({}, () =>
      JSON.stringify({ ...PRIVATE_KEY, alg: 'HS256' })
    );
    expect(message).not.toContain(PRIVATE_KEY.d);
  });
});

describe('refuseRemovedPortalSettings (#710)', () => {
  it.each(['PORTAL_SESSION_SECRET', 'PORTAL_SESSION_TTL'])(
    'refuses %s, naming what replaces it',
    (name) => {
      const refuse = () => refuseRemovedPortalSettings({ [name]: '900' });
      expect(refuse).toThrow(`${name} was removed in 0.3.1 and is set.`);
      expect(refuse).toThrow(`Unset ${name}.`);
    }
  );

  it('names both at once, and treats a blank value as unset', () => {
    expect(() =>
      refuseRemovedPortalSettings({
        PORTAL_SESSION_SECRET: 's',
        PORTAL_SESSION_TTL: '900',
      })
    ).toThrow(
      /PORTAL_SESSION_SECRET was removed[\s\S]*PORTAL_SESSION_TTL was removed/
    );
    expect(() =>
      refuseRemovedPortalSettings({
        PORTAL_SESSION_SECRET: '',
        PORTAL_SESSION_TTL: ' ',
      })
    ).not.toThrow();
    expect(() => refuseRemovedPortalSettings({})).not.toThrow();
  });
});

describe('parseClientKey (#710)', () => {
  it('takes a private EC, OKP or RSA JWK with the alg its assertion is signed with', () => {
    expect(parseClientKey(KEY_TEXT)).toEqual(PRIVATE_KEY);
    expect(CLIENT_KEY_ALGORITHMS).toContain('EdDSA');
  });

  it('refuses what is no private asymmetric JWK', () => {
    expect(() => parseClientKey('not json')).toThrow('is not JSON');
    expect(() => parseClientKey('[]')).toThrow('holds no JWK');
    expect(() =>
      parseClientKey(
        JSON.stringify({ kty: 'oct', k: 'c2VjcmV0', alg: 'HS256' })
      )
    ).toThrow('not an EC, OKP or RSA key');
    expect(() =>
      parseClientKey(JSON.stringify({ ...PRIVATE_KEY, d: undefined }))
    ).toThrow('no private part');
    expect(() =>
      parseClientKey(JSON.stringify({ ...PRIVATE_KEY, alg: undefined }))
    ).toThrow('no alg');
    expect(() =>
      parseClientKey(JSON.stringify({ ...PRIVATE_KEY, alg: 'none' }))
    ).toThrow('no alg');
  });
});
