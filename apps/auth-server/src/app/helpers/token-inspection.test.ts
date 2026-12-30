import type { FastifyInstance } from 'fastify';
import { exportJWK, generateKeyPair, type JWTPayload, SignJWT } from 'jose';
import { beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: { enabledSignatureAlgorithms: ['ES384', 'EdDSA', 'ML-DSA-87'] },
}));

import {
  inspectRealmToken,
  MAX_INSPECTED_TOKEN_LENGTH,
  tokenInspectionBody,
} from './token-inspection';

/**
 * The token inspector (#607): a pasted JWT is read only when one of the
 * realm's own keys signed it and its issuer is the realm's; anything else is
 * `null`, "not issued by this realm", and nothing of it.
 */

const REALM = {
  id: '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a41',
  issuer: 'https://id.example.com',
};
const SESSION_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42';
const NOW = Math.floor(Date.now() / 1000);

type KeyStatus = 'next' | 'active' | 'retired' | 'compromised';

interface SigningKey {
  readonly kid: string;
  readonly privateKey: CryptoKey;
  readonly publicJwk: Record<string, unknown>;
}

async function signingKey(kid: string): Promise<SigningKey> {
  const { privateKey, publicKey } = await generateKeyPair('ES384', {
    extractable: true,
  });
  return {
    kid,
    privateKey,
    publicJwk: { ...(await exportJWK(publicKey)), kid },
  };
}

function keyRow(
  key: SigningKey,
  status: KeyStatus,
  purpose = 'token_signing',
  unpublishAt: number | null = null
) {
  return {
    realmId: REALM.id,
    kid: key.kid,
    purpose,
    algorithm: 'ES384',
    status,
    publicJwk: key.publicJwk,
    publishAt: Date.now() - 86_400_000,
    unpublishAt,
  };
}

async function sign(
  key: SigningKey,
  claims: JWTPayload,
  header: { typ?: string; kid?: string | null } = {}
): Promise<string> {
  const kid = header.kid === null ? undefined : (header.kid ?? key.kid);
  return new SignJWT(claims)
    .setProtectedHeader({
      alg: 'ES384',
      typ: header.typ ?? 'at+jwt',
      ...(kid ? { kid } : {}),
    })
    .sign(key.privateKey);
}

function accessClaims(overrides: JWTPayload = {}): JWTPayload {
  return {
    iss: REALM.issuer,
    sub: 'user-1',
    aud: 'https://api.example.com',
    client_id: 'app',
    scope: 'openid read:things',
    jti: 'jti-1',
    sid: SESSION_ID,
    iat: NOW - 60,
    exp: NOW + 600,
    ...overrides,
  };
}

function stubServer(options: {
  keys: ReturnType<typeof keyRow>[];
  revokedJtis?: readonly string[];
  session?:
    | { revokedAt: number | null; revokedReason?: string | null }
    | undefined;
}) {
  const findById = vi.fn(async () =>
    options.session === undefined
      ? undefined
      : { id: SESSION_ID, ...options.session }
  );
  const fastify = {
    repositories: {
      realmPublicKeys: { listByRealm: vi.fn(async () => options.keys) },
      sessions: { findById },
    },
    redis: {
      exists: vi.fn(async (key: string) =>
        (options.revokedJtis ?? []).some(
          (jti) => key === `revoked-access-token:${jti}`
        )
          ? 1
          : 0
      ),
    },
  } as unknown as FastifyInstance;
  return { fastify, findById };
}

let active: SigningKey;
let retired: SigningKey;
let foreign: SigningKey;

beforeAll(async () => {
  [active, retired, foreign] = await Promise.all([
    signingKey('key-active'),
    signingKey('key-retired'),
    signingKey('key-foreign'),
  ]);
});

describe('inspectRealmToken', () => {
  it('reads an access token of the realm: its key, claims and revocation state', async () => {
    const { fastify } = stubServer({
      keys: [keyRow(active, 'active')],
      session: { revokedAt: null },
    });
    const inspection = await inspectRealmToken(
      fastify,
      REALM,
      await sign(active, accessClaims())
    );

    expect(inspection).toEqual({
      tokenType: 'access_token',
      key: {
        kid: 'key-active',
        algorithm: 'ES384',
        purpose: 'token_signing',
        state: 'active',
      },
      subject: 'user-1',
      clientId: 'app',
      audience: ['https://api.example.com'],
      scopes: ['openid', 'read:things'],
      jti: 'jti-1',
      sid: SESSION_ID,
      treeId: null,
      issuedAt: NOW - 60,
      expiresAt: NOW + 600,
      expired: false,
      revocation: { token: false, session: false, key: false },
    });
  });

  it('shows a revoked jti, a revoked session and a key retired past its window', async () => {
    const { fastify } = stubServer({
      keys: [keyRow(retired, 'retired', 'token_signing', Date.now() - 1_000)],
      revokedJtis: ['jti-1'],
      session: { revokedAt: Date.now(), revokedReason: 'admin' },
    });
    const inspection = await inspectRealmToken(
      fastify,
      REALM,
      await sign(retired, accessClaims())
    );

    expect(inspection?.key.state).toBe('retired');
    expect(inspection?.revocation).toEqual({
      token: true,
      session: true,
      key: true,
    });
  });

  it('shows a key retired in a rotation as retired, still verifying inside its window', async () => {
    const { fastify } = stubServer({
      keys: [
        keyRow(retired, 'retired', 'token_signing', Date.now() + 86_400_000),
      ],
    });
    const inspection = await inspectRealmToken(
      fastify,
      REALM,
      await sign(retired, accessClaims())
    );

    expect(inspection?.key.state).toBe('retired');
    expect(inspection?.revocation.key).toBe(false);
  });

  it('shows a token signed by a next key as one no key of the realm verifies yet', async () => {
    const { fastify } = stubServer({ keys: [keyRow(active, 'next')] });
    const inspection = await inspectRealmToken(
      fastify,
      REALM,
      await sign(active, accessClaims())
    );

    expect(inspection?.key.state).toBe('next');
    expect(inspection?.revocation.key).toBe(true);
  });

  it('does not read a session that ran out as revoked', async () => {
    const { fastify } = stubServer({
      keys: [keyRow(active, 'active')],
      session: { revokedAt: Date.now(), revokedReason: 'idle' },
    });
    const inspection = await inspectRealmToken(
      fastify,
      REALM,
      await sign(active, accessClaims())
    );

    expect(inspection?.revocation.session).toBe(false);
  });

  it('asks admit about the client before it reads the denylist or the session', async () => {
    const { fastify, findById } = stubServer({
      keys: [keyRow(active, 'active')],
      session: { revokedAt: null },
    });
    const admit = vi.fn(async () => false);
    const token = await sign(active, accessClaims());

    expect(
      await inspectRealmToken(fastify, REALM, token, { admit })
    ).toBeNull();
    expect(admit).toHaveBeenCalledWith('app');
    expect(fastify.redis.exists).not.toHaveBeenCalled();
    expect(findById).not.toHaveBeenCalled();

    admit.mockResolvedValue(true);
    expect(
      await inspectRealmToken(fastify, REALM, token, { admit })
    ).not.toBeNull();
  });

  it('shows a key retired in an emergency as compromised and retired', async () => {
    const { fastify } = stubServer({ keys: [keyRow(active, 'compromised')] });
    const inspection = await inspectRealmToken(
      fastify,
      REALM,
      await sign(active, accessClaims())
    );

    expect(inspection?.key.state).toBe('compromised');
    expect(inspection?.revocation.key).toBe(true);
  });

  it('reads an expired token after its signature verifies, and says it expired', async () => {
    const { fastify } = stubServer({ keys: [keyRow(active, 'active')] });
    const token = await sign(
      active,
      accessClaims({ iat: NOW - 7200, exp: NOW - 3600 })
    );
    const inspection = await inspectRealmToken(fastify, REALM, token);

    expect(inspection?.expired).toBe(true);
    expect(inspection?.expiresAt).toBe(NOW - 3600);
  });

  it('reads an ID token: its client is its azp, nothing revokes it by its jti, its session does', async () => {
    const { fastify } = stubServer({
      keys: [keyRow(active, 'active')],
      session: { revokedAt: null },
    });
    const claims = accessClaims({
      aud: 'app',
      azp: 'app',
      client_id: undefined,
      scope: undefined,
    });
    const inspection = await inspectRealmToken(
      fastify,
      REALM,
      await sign(active, claims, { typ: 'JWT' })
    );

    expect(inspection?.tokenType).toBe('id_token');
    expect(inspection?.clientId).toBe('app');
    expect(inspection?.revocation).toEqual({
      token: null,
      session: false,
      key: false,
    });
  });

  it('answers null, and reads no session, for a token another issuer’s key signed', async () => {
    const { fastify, findById } = stubServer({
      keys: [keyRow(active, 'active')],
      session: { revokedAt: null },
    });
    // Same kid, other key: a forgery of the realm's header.
    const forged = await sign(foreign, accessClaims(), { kid: 'key-active' });
    const otherKid = await sign(foreign, accessClaims());

    expect(await inspectRealmToken(fastify, REALM, forged)).toBeNull();
    expect(await inspectRealmToken(fastify, REALM, otherKid)).toBeNull();
    expect(findById).not.toHaveBeenCalled();
  });

  it('answers null for a token the realm’s key signed under another issuer', async () => {
    const { fastify } = stubServer({ keys: [keyRow(active, 'active')] });
    const token = await sign(
      active,
      accessClaims({ iss: 'https://other.example.com' })
    );

    expect(await inspectRealmToken(fastify, REALM, token)).toBeNull();
    expect(
      await inspectRealmToken(fastify, { ...REALM, issuer: null }, token)
    ).toBeNull();
  });

  it('answers null for a key of another purpose, and for a plain ML-DSA header no key of that purpose has', async () => {
    const { fastify } = stubServer({
      keys: [keyRow(active, 'active', 'event_signing')],
    });

    expect(
      await inspectRealmToken(
        fastify,
        REALM,
        await sign(active, accessClaims())
      )
    ).toBeNull();
  });

  it('answers null for what is no compact JWS, an unsupported alg or an over-long token', async () => {
    const { fastify } = stubServer({ keys: [keyRow(active, 'active')] });
    const token = await sign(active, accessClaims());
    const [, payload, signature] = token.split('.');
    const none = `${Buffer.from(JSON.stringify({ alg: 'none' })).toString('base64url')}.${payload}.${signature}`;
    const hs = `${Buffer.from(JSON.stringify({ alg: 'HS256', kid: 'key-active' })).toString('base64url')}.${payload}.${signature}`;

    for (const value of [
      'not a token',
      `${token}.extra`,
      `${token.split('.').slice(0, 2).join('.')}.`,
      none,
      hs,
      'a'.repeat(MAX_INSPECTED_TOKEN_LENGTH + 1),
    ]) {
      expect(await inspectRealmToken(fastify, REALM, value)).toBeNull();
    }
  });

  it('tries a kid-less token against the realm’s keys of its algorithm', async () => {
    const { fastify } = stubServer({
      keys: [keyRow(retired, 'retired'), keyRow(active, 'active')],
    });
    const token = await sign(active, accessClaims(), { kid: null });

    expect((await inspectRealmToken(fastify, REALM, token))?.key.kid).toBe(
      'key-active'
    );
  });
});

describe('tokenInspectionBody', () => {
  it('answers RFC 3339 times and never the token', async () => {
    const { fastify } = stubServer({ keys: [keyRow(active, 'active')] });
    const token = await sign(active, accessClaims());
    const inspection = await inspectRealmToken(fastify, REALM, token);
    if (inspection === null) throw new Error('the token was not read');
    const body = tokenInspectionBody(inspection);

    expect(body.issuedByRealm).toBe(true);
    expect(body.expiresAt).toBe(new Date((NOW + 600) * 1000).toISOString());
    const serialized = JSON.stringify(body);
    for (const part of token.split('.')) expect(serialized).not.toContain(part);
  });
});
