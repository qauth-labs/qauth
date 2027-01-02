import { JWTExpiredError, JWTInvalidError } from '@qauth-labs/shared-errors';
import { decodeJwt, jwtVerify, SignJWT } from 'jose';
import { assert, describe, expect, it } from 'vitest';

import {
  signAccessToken,
  signIdToken,
  UPSTREAM_CLAIM,
  verifyAccessToken,
} from './jwt-service';
import {
  generateEdDSAKeyPair,
  importPrivateKey,
  importPublicKey,
} from './key-management';

describe('signAccessToken', () => {
  it('should sign a token with valid payload', async () => {
    const { privateKey } = await generateEdDSAKeyPair();
    const payload = {
      sub: 'user-123',
      email: 'user@example.com',
      email_verified: true,
      clientId: 'client-123',
    };

    const token = await signAccessToken(
      payload,
      privateKey,
      'https://auth.example.com',
      900
    );

    expect(token).toBeDefined();
    expect(typeof token).toBe('string');
    // JWT tokens have three parts separated by dots
    expect(token.split('.').length).toBe(3);
  });

  it('should include all claims in the token', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const payload = {
      sub: 'user-456',
      email: 'test@example.com',
      email_verified: false,
      clientId: 'client-456',
    };

    const token = await signAccessToken(
      payload,
      privateKey,
      'https://auth.example.com',
      900
    );

    const decoded = await verifyAccessToken(token, publicKey);
    expect(decoded.sub).toBe(payload.sub);
    expect(decoded.email).toBe(payload.email);
    expect(decoded.email_verified).toBe(payload.email_verified);
    expect(decoded.clientId).toBe(payload.clientId);
    expect(decoded.iss).toBe('https://auth.example.com');
    expect(decoded.iat).toBeDefined();
    expect(decoded.exp).toBeDefined();
    // Token-use marker is always stamped (token-confusion defence).
    expect(decoded.token_use).toBe('access');
  });

  it('should set expiration time correctly', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const expiresIn = 3600; // 1 hour
    const payload = {
      sub: 'user-789',
      email: 'expire@example.com',
      email_verified: true,
      clientId: 'client-789',
    };

    const token = await signAccessToken(
      payload,
      privateKey,
      'https://auth.example.com',
      expiresIn
    );

    const decoded = await verifyAccessToken(token, publicKey);
    expect(decoded.exp).toBeDefined();
    expect(decoded.iat).toBeDefined();

    if (decoded.iat && decoded.exp) {
      const actualExpiration = decoded.exp - decoded.iat;
      // Allow 1 second tolerance
      expect(actualExpiration).toBeGreaterThanOrEqual(expiresIn - 1);
      expect(actualExpiration).toBeLessThanOrEqual(expiresIn + 1);
    }
  });

  it('emits and round-trips a nested RFC 8693 act claim when provided', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const payload = {
      sub: 'user-deleg',
      clientId: 'agent-client',
      act: { sub: 'agent-client', act: { sub: 'prior-agent' } },
    };

    const token = await signAccessToken(
      payload,
      privateKey,
      'https://auth.example.com',
      900
    );
    const decoded = await verifyAccessToken(token, publicKey);

    expect(decoded.sub).toBe('user-deleg');
    expect(decoded.act).toEqual({
      sub: 'agent-client',
      act: { sub: 'prior-agent' },
    });
  });

  it('omits the act claim when not provided (non-delegated token)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const payload = { sub: 'user-plain', clientId: 'app-client' };

    const token = await signAccessToken(
      payload,
      privateKey,
      'https://auth.example.com',
      900
    );
    const decoded = await verifyAccessToken(token, publicKey);

    expect(decoded.act).toBeUndefined();
  });

  it('emits and round-trips an RFC 9449 cnf.jkt claim on a DPoP-bound token (#480)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const jkt = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';
    const token = await signAccessToken(
      // A member beside `jkt` is not copied: the claim names one key only.
      {
        sub: 'user-bound',
        clientId: 'app-client',
        cnf: { jkt, x5t: 'other' } as { jkt: string },
      },
      privateKey,
      'https://auth.example.com',
      900
    );

    const decoded = await verifyAccessToken(token, publicKey);
    expect(decoded.cnf).toEqual({ jkt });
    expect(decodeJwt(token)['cnf']).toEqual({ jkt });
  });

  it('omits cnf on a Bearer token', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const token = await signAccessToken(
      { sub: 'user-plain', clientId: 'app-client' },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect('cnf' in (await verifyAccessToken(token, publicKey))).toBe(false);
    expect('cnf' in decodeJwt(token)).toBe(false);
  });

  it('emits auth_time in epoch seconds and amr, and round-trips both (RFC 9068 §2.2.1, #662)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    // A non-round millisecond value proves the floor to seconds.
    const authTimeMs = 1_700_000_123_456;
    const token = await signAccessToken(
      {
        sub: 'user-signed-in',
        clientId: 'app-client',
        authTime: authTimeMs,
        amr: ['pwd'],
      },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect(decodeJwt(token)).toMatchObject({
      auth_time: 1_700_000_123,
      amr: ['pwd'],
    });
    const decoded = await verifyAccessToken(token, publicKey);
    expect(decoded.authTime).toBe(1_700_000_123_000);
    expect(decoded.amr).toEqual(['pwd']);
  });

  it('omits auth_time and amr when no sign-in backs the token, and amr when it is empty', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const none = await signAccessToken(
      { sub: 'service-client', clientId: 'service-client' },
      privateKey,
      'https://auth.example.com',
      900
    );
    const noMethods = await signAccessToken(
      {
        sub: 'user-old-session',
        clientId: 'app-client',
        authTime: 1_700_000_000_000,
        amr: [],
      },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect('auth_time' in decodeJwt(none)).toBe(false);
    expect('amr' in decodeJwt(none)).toBe(false);
    const decoded = await verifyAccessToken(none, publicKey);
    expect('authTime' in decoded).toBe(false);
    expect('amr' in decoded).toBe(false);
    expect(decodeJwt(noMethods)['auth_time']).toBe(1_700_000_000);
    expect('amr' in decodeJwt(noMethods)).toBe(false);
  });

  it('names the upstream provider of the sign-in in qauth_upstream, beside an unchanged amr (#1176)', async () => {
    const { privateKey } = await generateEdDSAKeyPair();
    const sign = (claims: { amr?: readonly string[]; upstream?: string }) =>
      signAccessToken(
        {
          sub: 'user-upstream',
          clientId: 'app-client',
          authTime: 1_700_000_000_000,
          ...claims,
        },
        privateKey,
        'https://auth.example.com',
        900
      );

    const upstreamOnly = decodeJwt(
      await sign({ amr: [], upstream: 'oidc_corp' })
    );
    expect(upstreamOnly[UPSTREAM_CLAIM]).toBe('oidc_corp');
    expect('amr' in upstreamOnly).toBe(false);
    const withPasskey = decodeJwt(
      await sign({ amr: ['pop', 'mfa'], upstream: 'oidc_corp' })
    );
    expect(withPasskey).toMatchObject({
      amr: ['pop', 'mfa'],
      qauth_upstream: 'oidc_corp',
    });
    // Every other sign-in names none; an empty value names none either.
    expect(UPSTREAM_CLAIM in decodeJwt(await sign({ amr: ['pwd'] }))).toBe(
      false
    );
    expect(
      UPSTREAM_CLAIM in decodeJwt(await sign({ amr: ['pwd'], upstream: '' }))
    ).toBe(false);
  });

  it('carries the browser session as sid when the caller passes one, and round-trips it (#663)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const sid = '0199f9a1-0000-7000-8000-0000000000ab';
    const token = await signAccessToken(
      {
        sub: 'user-account',
        clientId: 'account-console',
        authTime: 1_700_000_000_000,
        sid,
      },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect(decodeJwt(token)['sid']).toBe(sid);
    expect((await verifyAccessToken(token, publicKey)).sid).toBe(sid);
  });

  it.each([
    ['no session id', {}],
    ['an empty session id', { sid: '' }],
  ])('omits sid for %s (#663)', async (_case, extra) => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const token = await signAccessToken(
      { sub: 'user-plain', clientId: 'app-client', ...extra },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect(Object.hasOwn(decodeJwt(token), 'sid')).toBe(false);
    expect(
      Object.hasOwn(await verifyAccessToken(token, publicKey), 'sid')
    ).toBe(false);
  });

  it('carries the Authority Tree as tree_id when the caller passes one, and round-trips it (#1679)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const treeId = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
    const token = await signAccessToken(
      { sub: 'user-1', clientId: 'root-agent', treeId },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect(decodeJwt(token)['tree_id']).toBe(treeId);
    expect((await verifyAccessToken(token, publicKey)).treeId).toBe(treeId);
  });

  it('leaves tree_id out of a token in no tree (#1679)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const token = await signAccessToken(
      { sub: 'user-1', clientId: 'app-client' },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect(Object.hasOwn(decodeJwt(token), 'tree_id')).toBe(false);
    expect(
      Object.hasOwn(await verifyAccessToken(token, publicKey), 'treeId')
    ).toBe(false);
  });

  it.each([
    ['no UUID', 'a-tree'],
    ['an empty string', ''],
    ['a UUID with more after it', '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b '],
    ['a list of UUIDs', ['6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b']],
    ['null', null],
  ])(
    'refuses a signed access token whose tree_id is %s (#1679)',
    async (_case, treeId) => {
      const { privateKey, publicKey } = await generateEdDSAKeyPair();
      const token = await signAccessToken(
        {
          sub: 'user-1',
          clientId: 'root-agent',
          treeId: treeId as unknown as string,
        },
        privateKey,
        'https://auth.example.com',
        900
      );

      expect(decodeJwt(token)['tree_id']).toEqual(treeId);
      await expect(verifyAccessToken(token, publicKey)).rejects.toThrow(
        'malformed claims'
      );
    }
  );

  describe('the authorization_details of an agent’s token (#1695)', () => {
    const DETAILS = [
      {
        type: 'https://schemas.qauth.dev/agent-task/v1-rc.0' as const,
        purpose: 'Open the release PR',
        locations: ['https://git.example.com/acme/widgets'],
        actions: ['contents:read'],
      },
    ];
    async function signAndVerify(authorizationDetails?: unknown) {
      const { privateKey, publicKey } = await generateEdDSAKeyPair();
      const token = await signAccessToken(
        {
          sub: 'user-1',
          clientId: 'root-agent',
          authorizationDetails: authorizationDetails as typeof DETAILS,
        },
        privateKey,
        'https://auth.example.com',
        900
      );
      return {
        claims: decodeJwt(token),
        verified: verifyAccessToken(token, publicKey),
      };
    }

    it('are carried as they are, in a top-level claim, and read back (RFC 9396 §9.1)', async () => {
      const { claims, verified } = await signAndVerify(DETAILS);
      expect(JSON.stringify(claims['authorization_details'])).toBe(
        JSON.stringify(DETAILS)
      );
      expect((await verified).authorizationDetails).toEqual(DETAILS);
    });

    it('are left out when there are none', async () => {
      const { claims, verified } = await signAndVerify();
      expect(claims).not.toHaveProperty('authorization_details');
      expect(await verified).not.toHaveProperty('authorizationDetails');
    });

    it.each([
      ['another type', [{ type: 'payment_initiation' }]],
      [
        'one list of rights alone',
        [{ type: DETAILS[0]?.type, actions: ['a'] }],
      ],
      ['no object', []],
      ['a string', 'all'],
    ])('refuse the token when they hold %s', async (_case, value) => {
      const { verified } = await signAndVerify(value);
      await expect(verified).rejects.toThrow('malformed claims');
    });
  });

  it('carries the client’s declared name as client_name beside client_id, and round-trips it (#1148)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const token = await signAccessToken(
      { sub: 'user-1', clientId: 'b1f3…-uuid', clientName: 'Notes Agent' },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect(decodeJwt(token)).toMatchObject({
      client_id: 'b1f3…-uuid',
      client_name: 'Notes Agent',
    });
    expect((await verifyAccessToken(token, publicKey)).clientName).toBe(
      'Notes Agent'
    );
  });

  it.each([
    ['no name', {}],
    ['an empty name', { clientName: '' }],
  ])('omits client_name for %s (#1148)', async (_case, extra) => {
    const { privateKey } = await generateEdDSAKeyPair();
    const token = await signAccessToken(
      { sub: 'user-1', clientId: 'app-client', ...extra },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect(Object.hasOwn(decodeJwt(token), 'client_name')).toBe(false);
  });
});

describe('signIdToken', () => {
  it('signs an EdDSA ID token with the required OIDC claims', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const token = await signIdToken(
      {
        sub: 'user-oidc-1',
        audience: 'client-oidc-1',
        email: 'oidc@example.com',
        email_verified: true,
        name: 'Ada Lovelace',
        nonce: 'n-0S6_WzA2Mj',
      },
      privateKey,
      'https://auth.example.com',
      900
    );

    expect(token.split('.').length).toBe(3);

    const { payload, protectedHeader } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(protectedHeader.alg).toBe('EdDSA');
    expect(payload.sub).toBe('user-oidc-1');
    expect(payload.aud).toBe('client-oidc-1');
    expect(payload.iss).toBe('https://auth.example.com');
    expect(payload['email']).toBe('oidc@example.com');
    expect(payload['email_verified']).toBe(true);
    expect(payload['name']).toBe('Ada Lovelace');
    expect(payload['nonce']).toBe('n-0S6_WzA2Mj');
    expect(payload.iat).toBeDefined();
    expect(payload.exp).toBeDefined();
    // Token-use marker distinguishes the ID token from an access token.
    expect(payload['token_use']).toBe('id');
  });

  it('emits auth_time in epoch SECONDS (floored) when authTime (epoch ms) is supplied', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    // A non-round millisecond value proves the floor-to-seconds conversion.
    const authTimeMs = 1_700_000_123_456;

    const token = await signIdToken(
      { sub: 'user-oidc-at', audience: 'client-oidc-at', authTime: authTimeMs },
      privateKey,
      'https://auth.example.com',
      900
    );

    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
    });
    // OIDC Core §2: auth_time is epoch SECONDS.
    expect(payload['auth_time']).toBe(Math.floor(authTimeMs / 1000));
  });

  it('omits auth_time when authTime is not supplied (backward-compatible)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const token = await signIdToken(
      { sub: 'user-oidc-noat', audience: 'client-oidc-noat' },
      privateKey,
      'https://auth.example.com',
      900
    );

    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(payload['auth_time']).toBeUndefined();
  });

  it('emits amr when the sign-in proved methods, and omits it when none is known (#662)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const sign = (amr?: readonly string[]) =>
      signIdToken(
        {
          sub: 'user-oidc-amr',
          audience: 'client-oidc-amr',
          ...(amr ? { amr } : {}),
        },
        privateKey,
        'https://auth.example.com',
        900
      );

    const proved = await jwtVerify(
      await sign(['pwd', 'otp', 'mfa']),
      publicKey
    );
    expect(proved.payload['amr']).toEqual(['pwd', 'otp', 'mfa']);
    expect('amr' in (await jwtVerify(await sign([]), publicKey)).payload).toBe(
      false
    );
    expect('amr' in (await jwtVerify(await sign(), publicKey)).payload).toBe(
      false
    );
  });

  it('emits qauth_upstream when the sign-in went through an upstream provider, and omits it otherwise (#1176)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const sign = (upstream?: string) =>
      signIdToken(
        {
          sub: 'user-oidc-upstream',
          audience: 'client-oidc-upstream',
          ...(upstream === undefined ? {} : { upstream }),
        },
        privateKey,
        'https://auth.example.com',
        900
      );

    const through = await jwtVerify(await sign('oidc_corp'), publicKey);
    expect(through.payload[UPSTREAM_CLAIM]).toBe('oidc_corp');
    expect('amr' in through.payload).toBe(false);
    expect(
      UPSTREAM_CLAIM in (await jwtVerify(await sign(), publicKey)).payload
    ).toBe(false);
    expect(
      UPSTREAM_CLAIM in (await jwtVerify(await sign(''), publicKey)).payload
    ).toBe(false);
  });

  it('emits acr verbatim when an assurance level was established (#237)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const token = await signIdToken(
      {
        sub: 'user-oidc-acr',
        audience: 'client-oidc-acr',
        acr: 'http://eidas.europa.eu/LoA/high',
      },
      privateKey,
      'https://auth.example.com',
      900
    );

    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
    });
    // Verbatim: the eIDAS LoA → acr vocabulary is decided in the federation
    // layer, and the signer must not reshape a value an RP compares literally.
    expect(payload['acr']).toBe('http://eidas.europa.eu/LoA/high');
  });

  it('omits acr entirely when no assurance level was established (#237, password logins)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const token = await signIdToken(
      { sub: 'user-oidc-noacr', audience: 'client-oidc-noacr' },
      privateKey,
      'https://auth.example.com',
      900
    );

    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
    });
    // ADR-003/ADR-004: `'low'` carries no `acr`. The ABSENCE is the signal an
    // RP gates on, so a placeholder value here would be a security regression,
    // not a cosmetic one.
    expect(payload['acr']).toBeUndefined();
    expect(Object.hasOwn(payload, 'acr')).toBe(false);
  });

  it('treats an empty acr as absent rather than asserting an empty context', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const token = await signIdToken(
      { sub: 'user-oidc-emptyacr', audience: 'client-oidc-emptyacr', acr: '' },
      privateKey,
      'https://auth.example.com',
      900
    );

    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(Object.hasOwn(payload, 'acr')).toBe(false);
  });

  it('carries the browser session as sid when one backs the token (#549)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const sid = '0199f9a1-0000-7000-8000-0000000000aa';

    const token = await signIdToken(
      { sub: 'user-oidc-sid', audience: 'client-oidc-sid', sid },
      privateKey,
      'https://auth.example.com',
      900
    );

    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(payload['sid']).toBe(sid);
  });

  it.each([
    ['no session', {}],
    ['an empty session id', { sid: '' }],
  ])(
    'omits sid entirely for %s (#549, the legacy Bearer path)',
    async (_case, extra) => {
      const { privateKey, publicKey } = await generateEdDSAKeyPair();

      const token = await signIdToken(
        { sub: 'user-oidc-nosid', audience: 'client-oidc-nosid', ...extra },
        privateKey,
        'https://auth.example.com',
        900
      );

      const { payload } = await jwtVerify(token, publicKey, {
        algorithms: ['EdDSA'],
      });
      expect(Object.hasOwn(payload, 'sid')).toBe(false);
    }
  );

  it('omits nonce and name when not supplied', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const token = await signIdToken(
      { sub: 'user-oidc-2', audience: 'client-oidc-2' },
      privateKey,
      'https://auth.example.com',
      900
    );

    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(payload['nonce']).toBeUndefined();
    expect(payload['name']).toBeUndefined();
    expect(payload['email']).toBeUndefined();
    expect(payload.sub).toBe('user-oidc-2');
    expect(payload.aud).toBe('client-oidc-2');
  });

  it('is rejected as an access token by the token-confusion guard (typ + token_use=id)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const idToken = await signIdToken(
      { sub: 'user-oidc-3', audience: 'client-oidc-3' },
      privateKey,
      'https://auth.example.com',
      900
    );

    // The ID token verifies cryptographically — same key, same JWKS entry — but
    // since #283 the SIGNED protected header says `typ: JWT`, so the access-token
    // verifier refuses it outright rather than handing back claims a consumer
    // has to remember to inspect. The payload-level `token_use: 'id'` marker is
    // still there underneath as defence in depth.
    await expect(verifyAccessToken(idToken, publicKey)).rejects.toThrow(
      JWTInvalidError
    );

    const { payload, protectedHeader } = await jwtVerify(idToken, publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(protectedHeader['typ']).toBe('JWT');
    expect(payload['token_use']).toBe('id');
  });
});

describe('verifyAccessToken', () => {
  it('should verify a valid token', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const payload = {
      sub: 'user-123',
      email: 'user@example.com',
      email_verified: true,
      clientId: 'client-123',
    };

    const token = await signAccessToken(
      payload,
      privateKey,
      'https://auth.example.com',
      900
    );

    const decoded = await verifyAccessToken(token, publicKey);
    expect(decoded.sub).toBe(payload.sub);
    expect(decoded.email).toBe(payload.email);
    expect(decoded.email_verified).toBe(payload.email_verified);
  });

  it('should throw JWTExpiredError for expired tokens', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const payload = {
      sub: 'user-123',
      email: 'user@example.com',
      email_verified: true,
      clientId: 'client-123',
    };

    // Sign with very short expiration (1 second)
    const token = await signAccessToken(
      payload,
      privateKey,
      'https://auth.example.com',
      1
    );

    // Wait for token to expire
    await new Promise((resolve) => setTimeout(resolve, 1100));

    await expect(verifyAccessToken(token, publicKey)).rejects.toThrow(
      JWTExpiredError
    );
  }, 10000);

  it('should throw JWTInvalidError for invalid token format', async () => {
    const { publicKey } = await generateEdDSAKeyPair();
    const invalidToken = 'invalid.token.format';

    await expect(verifyAccessToken(invalidToken, publicKey)).rejects.toThrow(
      JWTInvalidError
    );
  });

  it('should throw JWTInvalidError for token signed with different key', async () => {
    const { privateKey: privateKey1 } = await generateEdDSAKeyPair();
    const { publicKey: publicKey2 } = await generateEdDSAKeyPair();

    const payload = {
      sub: 'user-123',
      email: 'user@example.com',
      email_verified: true,
      clientId: 'client-123',
    };

    const token = await signAccessToken(
      payload,
      privateKey1,
      'https://auth.example.com',
      900
    );

    // Try to verify with different public key
    await expect(verifyAccessToken(token, publicKey2)).rejects.toThrow(
      JWTInvalidError
    );
  });

  it('should work with imported keys', async () => {
    const { privateKey: originalPrivateKey, publicKey: originalPublicKey } =
      await generateEdDSAKeyPair(true);
    const { exportPKCS8, exportSPKI } = await import('jose');

    const privateKeyPEM = await exportPKCS8(originalPrivateKey);
    const publicKeyPEM = await exportSPKI(originalPublicKey);

    const importedPrivateKey = await importPrivateKey(privateKeyPEM);
    const importedPublicKey = await importPublicKey(publicKeyPEM);

    const payload = {
      sub: 'user-imported',
      email: 'imported@example.com',
      email_verified: true,
      clientId: 'client-imported',
    };

    const token = await signAccessToken(
      payload,
      importedPrivateKey,
      'https://auth.example.com',
      900
    );

    const decoded = await verifyAccessToken(token, importedPublicKey);
    expect(decoded.sub).toBe(payload.sub);
    expect(decoded.email).toBe(payload.email);
  });

  it('rejects a token whose issuer does not match the expected issuer', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const token = await signAccessToken(
      {
        sub: 'user-iss',
        email: 'iss@example.com',
        email_verified: true,
        clientId: 'client-iss',
      },
      privateKey,
      'https://attacker.example.com',
      900
    );

    // RFC 9700 mix-up defence: a valid signature is NOT sufficient — the issuer
    // must also match. A token from a different AS (even under the same key) is
    // rejected when the expected issuer is supplied.
    await expect(
      verifyAccessToken(token, publicKey, {
        issuer: 'https://auth.example.com',
      })
    ).rejects.toThrow(JWTInvalidError);
  });

  it('accepts a token whose issuer matches the expected issuer', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const token = await signAccessToken(
      {
        sub: 'user-iss-ok',
        email: 'ok@example.com',
        email_verified: true,
        clientId: 'client-ok',
      },
      privateKey,
      'https://auth.example.com',
      900
    );

    const decoded = await verifyAccessToken(token, publicKey, {
      issuer: 'https://auth.example.com',
    });
    expect(decoded.sub).toBe('user-iss-ok');
    expect(decoded.iss).toBe('https://auth.example.com');
  });
});

describe('verifyAccessToken runtime claim-shape validation (F-10)', () => {
  /**
   * Mint a JWT directly via jose (bypassing signAccessToken) so we can forge an
   * arbitrary — including malformed — claim set that is still correctly SIGNED.
   * This models a token whose signature verifies but whose claim shape is wrong.
   */
  async function signRawClaims(
    claims: Record<string, unknown>,
    privateKey: Parameters<typeof signAccessToken>[1]
  ): Promise<string> {
    return new SignJWT(claims)
      .setProtectedHeader({ alg: 'EdDSA' })
      .setIssuedAt()
      .setExpirationTime('900s')
      .setIssuer('https://auth.example.com')
      .setAudience('client-mal')
      .sign(privateKey);
  }

  it('rejects a correctly-signed token whose sub is not a string', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    // `sub` is numeric — jose verifies the signature, but the claim shape is
    // invalid, so the previous `as string` cast would have silently mis-typed it.
    const token = await signRawClaims(
      { sub: 12345, client_id: 'client-mal' },
      privateKey
    );

    await expect(verifyAccessToken(token, publicKey)).rejects.toThrow(
      JWTInvalidError
    );
  });

  it('keeps every actor as the token has it, with the members it does not know and in their order (#523, #1700)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const act = {
      later: { more: ['members'] },
      sub_profile: 'ai_agent',
      sub: 'agent',
      iss: 'https://auth.example.com',
      act: {
        extra: 'kept',
        sub: 'admin-1',
        iss: 'https://operator.example.com',
        client_id: 'admin-console',
      },
    };
    const token = await signRawClaims(
      { sub: 'user-1', client_id: 'admin-console', act },
      privateKey
    );

    const payload = await verifyAccessToken(token, publicKey);
    expect(JSON.stringify(payload.act)).toBe(JSON.stringify(act));
  });

  it.each([
    ['an issuer that is not a string', { sub: 'admin-1', iss: 42 }],
    ['a profile that is not a string', { sub: 'a', sub_profile: ['ai_agent'] }],
    ['no sub', { iss: 'https://auth.example.com' }],
    ['a prior actor without a sub', { sub: 'a', act: { iss: 'x' } }],
  ])(
    'rejects a correctly-signed token whose actor has %s',
    async (_what, act) => {
      const { privateKey, publicKey } = await generateEdDSAKeyPair();
      const token = await signRawClaims(
        { sub: 'user-1', client_id: 'c', act },
        privateKey
      );

      await expect(verifyAccessToken(token, publicKey)).rejects.toThrow(
        JWTInvalidError
      );
    }
  );

  it.each(['not-an-email', 'jürgen@example.com'])(
    'rejects a correctly-signed token whose email is not a valid email: %s',
    async (email) => {
      const { privateKey, publicKey } = await generateEdDSAKeyPair();
      const token = await signRawClaims(
        { sub: 'user-mal', client_id: 'client-mal', email },
        privateKey
      );

      await expect(verifyAccessToken(token, publicKey)).rejects.toThrow(
        JWTInvalidError
      );
    }
  );

  it.each([
    ['a string', 'bound'],
    ['no jkt', {}],
    ['a jkt that is not a thumbprint', { jkt: 'short' }],
    ['a padded jkt', { jkt: '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4=' }],
  ])(
    'rejects a correctly-signed token whose cnf is %s, never reading it as unbound (#480)',
    async (_name, cnf) => {
      const { privateKey, publicKey } = await generateEdDSAKeyPair();
      const token = await signRawClaims(
        { sub: 'user-mal', client_id: 'client-mal', cnf },
        privateKey
      );

      await expect(verifyAccessToken(token, publicKey)).rejects.toThrow(
        JWTInvalidError
      );
    }
  );

  it.each([
    ['an amr that is not a list', { amr: 'pwd' }],
    ['an amr with a value that is not a string', { amr: ['pwd', 1] }],
    ['an auth_time that is not a number', { auth_time: '1700000000' }],
    ['an auth_time that is not whole seconds', { auth_time: 1_700_000_000.5 }],
  ])(
    'rejects a correctly-signed token with %s, never reading it as no sign-in (#662)',
    async (_name, claims) => {
      const { privateKey, publicKey } = await generateEdDSAKeyPair();
      const token = await signRawClaims(
        { sub: 'user-mal', client_id: 'client-mal', ...claims },
        privateKey
      );

      await expect(verifyAccessToken(token, publicKey)).rejects.toThrow(
        JWTInvalidError
      );
    }
  );

  it('rejects a correctly-signed token whose email_verified is not a boolean', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const token = await signRawClaims(
      { sub: 'user-mal', client_id: 'client-mal', email_verified: 'yes' },
      privateKey
    );

    await expect(verifyAccessToken(token, publicKey)).rejects.toThrow(
      JWTInvalidError
    );
  });

  it('accepts a well-formed client_credentials token without email claims', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const token = await signAccessToken(
      { sub: 'service-client', clientId: 'service-client' },
      privateKey,
      'https://auth.example.com',
      900
    );

    const decoded = await verifyAccessToken(token, publicKey);
    expect(decoded.sub).toBe('service-client');
    expect(decoded.email).toBeUndefined();
    expect(decoded.email_verified).toBeUndefined();
  });
});

describe('access token jti claim (RFC 7009 revocation support)', () => {
  it('stamps a unique jti on every access token and surfaces it on verify', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const payload = {
      sub: 'user-jti',
      email: 'jti@example.com',
      email_verified: true,
      clientId: 'client-jti',
    };

    const tokenA = await signAccessToken(
      payload,
      privateKey,
      'https://auth.example.com',
      900
    );
    const tokenB = await signAccessToken(
      payload,
      privateKey,
      'https://auth.example.com',
      900
    );

    const decodedA = await verifyAccessToken(tokenA, publicKey);
    const decodedB = await verifyAccessToken(tokenB, publicKey);

    expect(decodedA.jti).toBeDefined();
    expect(decodedB.jti).toBeDefined();
    // Each token gets its own id so a single token can be revoked individually.
    expect(decodedA.jti).not.toBe(decodedB.jti);
  });
});

describe('RFC 9068 typ enforcement (#283)', () => {
  const ISSUER = 'https://auth.example.com';
  /**
   * The resource an access token is bound to (RFC 8707). Used as the `aud` of
   * BOTH tokens below so the audience check can never be the thing that rejects.
   */
  const RESOURCE = 'https://mcp.example.com';

  /** Decode a compact JWS protected header without verifying (test-only). */
  function decodeHeader(token: string): Record<string, unknown> {
    const [encodedHeader] = token.split('.');
    assert.isDefined(encodedHeader);
    return JSON.parse(
      Buffer.from(encodedHeader, 'base64url').toString('utf-8')
    ) as Record<string, unknown>;
  }

  it('stamps typ: at+jwt on access tokens (RFC 9068 §2.1)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const token = await signAccessToken(
      { sub: 'user-1', clientId: 'client-1' },
      privateKey,
      ISSUER,
      900
    );

    // Assert on the SIGNATURE-PROTECTED header, not the raw decode, so this
    // pins what a verifier actually authenticates.
    const { protectedHeader } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(protectedHeader['typ']).toBe('at+jwt');
  });

  it('stamps typ: JWT on ID tokens, distinct from at+jwt', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const idToken = await signIdToken(
      { sub: 'user-1', audience: 'client-1' },
      privateKey,
      ISSUER,
      900
    );

    const { protectedHeader } = await jwtVerify(idToken, publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(protectedHeader['typ']).toBe('JWT');
    expect(protectedHeader['typ']).not.toBe('at+jwt');
  });

  it('checks typ before reporting an expiry, so an expired ID token is never an expired access token', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();
    const now = Math.floor(Date.now() / 1000);
    const expired = (typ: string | undefined) => {
      const jwt = new SignJWT({
        sub: 'user-1',
        client_id: 'client-1',
        jti: 'jti-1',
      })
        .setProtectedHeader({
          alg: 'EdDSA',
          ...(typ === undefined ? {} : { typ }),
        })
        .setIssuer(ISSUER)
        .setIssuedAt(now - 3600)
        .setExpirationTime(now - 1800);
      return jwt.sign(privateKey);
    };

    // A caller that accepts an expired access token (logout) learns it is one.
    await expect(
      verifyAccessToken(await expired('at+jwt'), publicKey)
    ).rejects.toThrow(JWTExpiredError);
    // An expired ID token or ID-JAG signed by the same key is not an access token.
    for (const typ of ['JWT', 'oauth-id-jag+jwt']) {
      const token = await expired(typ);
      await expect(verifyAccessToken(token, publicKey)).rejects.toThrow(
        JWTInvalidError
      );
      await expect(verifyAccessToken(token, publicKey)).rejects.not.toThrow(
        JWTExpiredError
      );
    }
    // A typ-less legacy token follows the rollout switch, as an unexpired one does.
    await expect(
      verifyAccessToken(await expired(undefined), publicKey)
    ).rejects.toThrow(JWTExpiredError);
    await expect(
      verifyAccessToken(await expired(undefined), publicKey, {
        requireTyp: true,
      })
    ).rejects.toThrow('missing typ header');
  });

  it('rejects an ID token presented as an access token on typ grounds ALONE', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    // The whole point of issue #283's acceptance criterion. The ID token is
    // minted with `aud` = the RESOURCE, not a client_id, so the RFC 8707
    // audience binding — QAuth's existing, unrelated defence — PASSES. The only
    // control left standing is the protected-header `typ`.
    const idToken = await signIdToken(
      { sub: 'user-1', audience: RESOURCE },
      privateKey,
      ISSUER,
      900
    );

    // Prove the audience check is genuinely satisfied before asserting the
    // rejection, otherwise this test could pass for the wrong reason forever.
    const { payload } = await jwtVerify(idToken, publicKey, {
      algorithms: ['EdDSA'],
      issuer: ISSUER,
      audience: RESOURCE,
    });
    expect(payload.aud).toBe(RESOURCE);

    await expect(
      verifyAccessToken(idToken, publicKey, {
        issuer: ISSUER,
        audience: RESOURCE,
      })
    ).rejects.toThrow(/typ is not at\+jwt/);
  });

  it('accepts a legitimate access token for the same issuer/audience (control)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    // Identical constraints to the case above; only the token type differs. This
    // is what proves the rejection is attributable to `typ` and not to the
    // issuer/audience pins.
    const accessToken = await signAccessToken(
      { sub: 'user-1', clientId: 'client-1', aud: RESOURCE },
      privateKey,
      ISSUER,
      900
    );

    await expect(
      verifyAccessToken(accessToken, publicKey, {
        issuer: ISSUER,
        audience: RESOURCE,
      })
    ).resolves.toMatchObject({ sub: 'user-1' });
  });

  it('accepts a legacy typ-less token by default (rollout phase 1)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    // A token minted by the build BEFORE #283: valid in every way, no `typ`.
    // Rejecting it by default would invalidate every live token at deploy time.
    const legacy = await new SignJWT({
      sub: 'user-1',
      client_id: 'client-1',
      token_use: 'access',
    })
      .setProtectedHeader({ alg: 'EdDSA' })
      .setIssuedAt()
      .setExpirationTime('900s')
      .setIssuer(ISSUER)
      .setAudience(RESOURCE)
      .sign(privateKey);

    await expect(
      verifyAccessToken(legacy, publicKey, {
        issuer: ISSUER,
        audience: RESOURCE,
      })
    ).resolves.toMatchObject({ sub: 'user-1' });
  });

  it('rejects a legacy typ-less token under requireTyp (rollout phase 2)', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const legacy = await new SignJWT({
      sub: 'user-1',
      client_id: 'client-1',
      token_use: 'access',
    })
      .setProtectedHeader({ alg: 'EdDSA' })
      .setIssuedAt()
      .setExpirationTime('900s')
      .setIssuer(ISSUER)
      .setAudience(RESOURCE)
      .sign(privateKey);

    await expect(
      verifyAccessToken(legacy, publicKey, {
        issuer: ISSUER,
        audience: RESOURCE,
        requireTyp: true,
      })
    ).rejects.toThrow(/missing typ header/);
  });

  it('rejects a WRONG typ even with requireTyp off — the flag never weakens this', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const idToken = await signIdToken(
      { sub: 'user-1', audience: RESOURCE },
      privateKey,
      ISSUER,
      900
    );

    await expect(
      verifyAccessToken(idToken, publicKey, {
        issuer: ISSUER,
        audience: RESOURCE,
        requireTyp: false,
      })
    ).rejects.toThrow(/typ is not at\+jwt/);
  });

  it('reads typ from the signed header, so rewriting it cannot smuggle a token through', async () => {
    const { privateKey, publicKey } = await generateEdDSAKeyPair();

    const idToken = await signIdToken(
      { sub: 'user-1', audience: RESOURCE },
      privateKey,
      ISSUER,
      900
    );
    const [, payload, signature] = idToken.split('.');

    // Splice a forged `typ: at+jwt` header onto the genuine payload+signature.
    // Because the header is part of the JWS signing input, this must fail at the
    // SIGNATURE, never reach the typ check, and certainly never be accepted.
    const forgedHeader = Buffer.from(
      JSON.stringify({ alg: 'EdDSA', typ: 'at+jwt' })
    ).toString('base64url');
    const forged = `${forgedHeader}.${payload}.${signature}`;
    expect(decodeHeader(forged)['typ']).toBe('at+jwt');

    await expect(
      verifyAccessToken(forged, publicKey, {
        issuer: ISSUER,
        audience: RESOURCE,
      })
    ).rejects.toThrow(JWTInvalidError);
  });
});
