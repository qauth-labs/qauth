import { createHash, generateKeyPairSync, sign as nodeSign } from 'node:crypto';

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import Fastify from 'fastify';
import {
  base64url,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';

import type { FetchLike, ResourceGuardConfig } from '../types';
import { ResourceGuard } from './core';
import { InvalidTokenError, ResourceGuardConfigError } from './errors';
import { resourceGuardPlugin } from './fastify-plugin';
import {
  KEY_EMERGENCY_RETIRED_EVENT,
  SecurityEventError,
} from './security-events';

/**
 * Receiving QAuth's key-retirement Security Event Token (#668): a SET whose
 * signature verifies with the transmitter's JWKS, from the AS, for this
 * receiver, denies the `kid` it names at once; a forged one changes nothing.
 */

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com';
const RECEIVER = 'notes-mcp';
const TOKEN_JWKS = `${ISSUER}/.well-known/jwks.json`;
const SSF_JWKS = `${ISSUER}/ssf/jwks.json`;
const SECRET = 'Bearer a-long-random-receiver-secret-0123456789';
const VERIFICATION_EVENT =
  'https://schemas.openid.net/secevent/ssf/event-type/verification';

interface SigningKey {
  readonly kid: string;
  readonly alg: 'EdDSA' | 'ES384';
  readonly privateKey: CryptoKey;
  readonly jwk: JWK;
}

async function signingKey(
  kid: string,
  alg: SigningKey['alg'] = 'EdDSA'
): Promise<SigningKey> {
  const pair = await generateKeyPair(alg, { extractable: true });
  return {
    kid,
    alg,
    privateKey: pair.privateKey,
    jwk: { ...(await exportJWK(pair.publicKey)), kid, alg, use: 'sig' },
  };
}

let tokenKey: SigningKey;
let eventKey: SigningKey;
let attackerKey: SigningKey;

beforeAll(async () => {
  tokenKey = await signingKey('token-key-1');
  eventKey = await signingKey('event-key-1');
  // Claims the event key's kid, but is not the event key.
  attackerKey = await signingKey('event-key-1');
});

/**
 * Serves the token JWKS and the transmitter's JWKS by URL, and counts each
 * one's fetches. The realm's keys are `tokenKey` and `eventKey` unless `keys`
 * names others.
 */
function authorizationServer(
  keys: { token?: SigningKey; event?: SigningKey } = {}
) {
  const as = {
    fetches: { [TOKEN_JWKS]: 0, [SSF_JWKS]: 0 } as Record<string, number>,
    ssfDown: false,
    fetch: (async (url) => {
      const href = String(url);
      as.fetches[href] = (as.fetches[href] ?? 0) + 1;
      if (href === SSF_JWKS && as.ssfDown) throw new TypeError('fetch failed');
      const published =
        href === TOKEN_JWKS
          ? [(keys.token ?? tokenKey).jwk]
          : href === SSF_JWKS
            ? [(keys.event ?? eventKey).jwk]
            : [];
      const body = { keys: published };
      return {
        ok: true,
        status: 200,
        json: async () => body,
        text: async () => JSON.stringify(body),
      };
    }) as FetchLike,
  };
  return as;
}

function guardFor(
  as: ReturnType<typeof authorizationServer>,
  config: Partial<ResourceGuardConfig> = {}
): ResourceGuard {
  return new ResourceGuard({
    resource: RESOURCE,
    authorizationServer: ISSUER,
    fetch: as.fetch,
    securityEvents: { audience: RECEIVER, authorizationHeader: SECRET },
    ...config,
  });
}

async function accessToken(key = tokenKey): Promise<string> {
  return new SignJWT({
    sub: 'user-1',
    client_id: 'client-1',
    scope: 'mcp:read',
  })
    .setProtectedHeader({ alg: key.alg, typ: 'at+jwt', kid: key.kid })
    .setIssuer(ISSUER)
    .setAudience(RESOURCE)
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(key.privateKey);
}

interface SetOptions {
  readonly key?: SigningKey;
  readonly typ?: string;
  readonly iss?: string;
  readonly aud?: string;
  readonly exp?: number;
  readonly events?: Record<string, unknown>;
  /** Protected-header members added to the SET's. */
  readonly header?: Record<string, unknown>;
}

/** A SET as QAuth's transmitter signs it, retiring `kid` unless `events` says otherwise. */
async function securityEventToken(
  kid: string,
  options: SetOptions = {}
): Promise<string> {
  const key = options.key ?? eventKey;
  return new SignJWT({
    jti: '0199f2b4-2b3c-7d4e-9f5a-6b7c8d9e0f1a',
    sub_id: { format: 'opaque', id: kid },
    events: options.events ?? {
      [KEY_EMERGENCY_RETIRED_EVENT]: {
        event_timestamp: Math.floor(Date.now() / 1000),
        kid,
        purpose: 'token_signing',
        initiating_entity: 'admin',
      },
    },
    ...(options.exp === undefined ? {} : { exp: options.exp }),
  })
    .setProtectedHeader({
      alg: key.alg,
      kid: key.kid,
      typ: options.typ ?? 'secevent+jwt',
      ...options.header,
    })
    .setIssuer(options.iss ?? ISSUER)
    .setAudience(options.aud ?? RECEIVER)
    .setIssuedAt()
    .sign(key.privateKey);
}

async function refusalOf(
  promise: Promise<unknown>
): Promise<SecurityEventError> {
  const error = await promise.then(
    () => undefined,
    (caught: unknown) => caught
  );
  expect(error).toBeInstanceOf(SecurityEventError);
  return error as SecurityEventError;
}

describe('a realm that signs with ES384 (#1245)', () => {
  it('verifies its tokens and its security events with the default algorithms', async () => {
    const token = await signingKey('ec-token-1', 'ES384');
    const event = await signingKey('ec-event-1', 'ES384');
    const guard = guardFor(authorizationServer({ token, event }));
    const accessed = await accessToken(token);
    await expect(
      guard.authenticate(`Bearer ${accessed}`)
    ).resolves.toMatchObject({
      sub: 'user-1',
    });

    const received = await guard.receiveSecurityEvent(
      await securityEventToken(token.kid, { key: event })
    );

    expect(received.retiredKids).toEqual([token.kid]);
    expect(guard.isKidDenied(token.kid)).toBe(true);
  });

  it('refuses its security events when the operator pinned the algorithms of before', async () => {
    const event = await signingKey('ec-event-1', 'ES384');
    const guard = guardFor(authorizationServer({ event }), {
      securityEvents: {
        audience: RECEIVER,
        authorizationHeader: SECRET,
        allowedAlgorithms: ['EdDSA', 'RS256'],
      },
    });

    await refusalOf(
      guard.receiveSecurityEvent(
        await securityEventToken(tokenKey.kid, { key: event })
      )
    );
    expect(guard.deniedKids()).toEqual([]);
  });
});

describe('a key-retirement security event', () => {
  it('with a valid signature denies the kid at once', async () => {
    const as = authorizationServer();
    const guard = guardFor(as);
    const token = await accessToken();
    await guard.authenticate(`Bearer ${token}`);

    const received = await guard.receiveSecurityEvent(
      await securityEventToken(tokenKey.kid)
    );
    expect(received).toEqual({
      jti: '0199f2b4-2b3c-7d4e-9f5a-6b7c8d9e0f1a',
      events: [KEY_EMERGENCY_RETIRED_EVENT],
      retiredKids: [tokenKey.kid],
    });
    expect(guard.isKidDenied(tokenKey.kid)).toBe(true);

    // Refused at once, though the cached JWKS still lists the key: no refetch.
    const refused = await guard
      .authenticate(`Bearer ${token}`)
      .catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(InvalidTokenError);
    expect((refused as InvalidTokenError).reason).toBe('signing key is denied');
    expect(as.fetches[TOKEN_JWKS]).toBe(1);
  });

  it('is ignored when forged: signed by a key the transmitter did not publish', async () => {
    const as = authorizationServer();
    const guard = guardFor(as);
    const token = await accessToken();

    const error = await refusalOf(
      guard.receiveSecurityEvent(
        await securityEventToken(tokenKey.kid, { key: attackerKey })
      )
    );
    expect(error.err).toBe('invalid_key');
    expect(guard.deniedKids()).toEqual([]);
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      sub: 'user-1',
    });
  });

  it('is ignored when signed with a token key, as a token minted at the AS would be', async () => {
    const guard = guardFor(authorizationServer());
    const error = await refusalOf(
      guard.receiveSecurityEvent(
        await securityEventToken(tokenKey.kid, { key: tokenKey })
      )
    );
    expect(error.err).toBe('invalid_key');
    expect(guard.deniedKids()).toEqual([]);
  });

  it.each([
    ['another issuer', { iss: 'https://evil.example.com' }, 'invalid_issuer'],
    ['another receiver', { aud: 'another-receiver' }, 'invalid_audience'],
    ['a typ that is not secevent+jwt', { typ: 'at+jwt' }, 'invalid_request'],
    [
      'an expired SET',
      { exp: Math.floor(Date.now() / 1000) - 60 },
      'invalid_request',
    ],
  ] as const)(
    'is refused from %s, and denies nothing',
    async (_case, options, err) => {
      const guard = guardFor(authorizationServer());
      const error = await refusalOf(
        guard.receiveSecurityEvent(
          await securityEventToken(tokenKey.kid, options)
        )
      );
      expect(error.err).toBe(err);
      expect(guard.deniedKids()).toEqual([]);
    }
  );

  it('is refused when it names no kid', async () => {
    const guard = guardFor(authorizationServer());
    const set = await securityEventToken(tokenKey.kid, {
      events: {
        [KEY_EMERGENCY_RETIRED_EVENT]: {
          event_timestamp: 1,
          purpose: 'token_signing',
        },
      },
    });
    expect((await refusalOf(guard.receiveSecurityEvent(set))).err).toBe(
      'invalid_request'
    );
    expect(guard.deniedKids()).toEqual([]);
  });

  it('accepts and ignores an event the guard does not act on', async () => {
    const guard = guardFor(authorizationServer());
    const set = await securityEventToken('stream-1', {
      events: { [VERIFICATION_EVENT]: { state: 'check-1' } },
    });
    await expect(guard.receiveSecurityEvent(set)).resolves.toMatchObject({
      events: [VERIFICATION_EVENT],
      retiredKids: [],
    });
    expect(guard.deniedKids()).toEqual([]);
  });

  it('is refused when it is not a SET at all', async () => {
    const guard = guardFor(authorizationServer());
    for (const body of ['', 'not-a-jws', 'a.b.c']) {
      expect((await refusalOf(guard.receiveSecurityEvent(body))).err).toBe(
        'invalid_request'
      );
    }
  });
});

describe('the push handler (RFC 8935)', () => {
  async function push(
    guard: ResourceGuard,
    set: string,
    headers: Record<string, string> = {}
  ) {
    return guard.handleSecurityEventPush({
      body: set,
      contentType: 'application/secevent+jwt',
      authorization: SECRET,
      ...headers,
    });
  }

  it('answers 202 and denies the kid', async () => {
    const guard = guardFor(authorizationServer());
    expect(await push(guard, await securityEventToken(tokenKey.kid))).toEqual({
      statusCode: 202,
    });
    expect(guard.deniedKids()).toEqual([tokenKey.kid]);
  });

  it('refuses a push without the configured Authorization header before reading the SET', async () => {
    const as = authorizationServer();
    const guard = guardFor(as);
    const set = await securityEventToken(tokenKey.kid);
    for (const authorization of ['Bearer wrong', `${SECRET}x`, '']) {
      expect(await push(guard, set, { authorization })).toEqual({
        statusCode: 400,
        contentType: 'application/json',
        body: { err: 'authentication_failed', description: expect.any(String) },
      });
    }
    expect(
      await guard.handleSecurityEventPush({
        body: set,
        contentType: 'application/secevent+jwt',
      })
    ).toMatchObject({
      statusCode: 400,
      body: { err: 'authentication_failed' },
    });
    expect(as.fetches[SSF_JWKS]).toBe(0);
    expect(guard.deniedKids()).toEqual([]);
  });

  it('refuses another media type', async () => {
    const guard = guardFor(authorizationServer());
    const answer = await push(guard, await securityEventToken(tokenKey.kid), {
      contentType: 'application/json',
    });
    expect(answer).toMatchObject({
      statusCode: 400,
      body: { err: 'invalid_request' },
    });
  });

  it('answers 503 when the transmitter JWKS is out of reach, so the AS retries', async () => {
    const as = authorizationServer();
    as.ssfDown = true;
    const guard = guardFor(as);
    expect(await push(guard, await securityEventToken(tokenKey.kid))).toEqual({
      statusCode: 503,
    });
    expect(guard.deniedKids()).toEqual([]);
  });

  it('needs no Authorization header when none is configured', async () => {
    const guard = guardFor(authorizationServer(), {
      securityEvents: { audience: RECEIVER },
    });
    const answer = await guard.handleSecurityEventPush({
      body: await securityEventToken(tokenKey.kid),
      contentType: 'application/secevent+jwt; charset=utf-8',
    });
    expect(answer).toEqual({ statusCode: 202 });
  });
});

describe("a SET's post-quantum half (ADR-022 §4, #1234)", () => {
  const REFERENCE = `${ISSUER}/pqc/signature`;
  const ML_KID = 'event-mldsa-1';
  const mlDsa = ml_dsa65.keygen(new Uint8Array(32).fill(5));
  const eventAkp: JWK = {
    kty: 'AKP',
    alg: 'ML-DSA-65',
    kid: ML_KID,
    use: 'sig',
    pub: base64url.encode(mlDsa.publicKey),
  };
  const HYBRID_HEADER = {
    pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.0',
    pqc_alg: 'ML-DSA-65',
    pqc_kid: ML_KID,
  };
  const SLH_KID = 'event-slhdsa-1';
  const slh = generateKeyPairSync('slh-dsa-sha2-128f');
  const eventSlh: JWK = {
    kty: 'AKP',
    alg: 'SLH-DSA-SHA2-128f',
    kid: SLH_KID,
    use: 'sig',
    pub: (slh.publicKey.export({ format: 'jwk' }) as { pub: string }).pub,
  };

  function signingInputOf(jws: string): string {
    return jws.slice(0, jws.lastIndexOf('.'));
  }

  /** The detached ML-DSA-65 signature of a SET, as the transmitter keeps it. */
  function detachedSignature(set: string): string {
    return base64url.encode(
      ml_dsa65.sign(
        new TextEncoder().encode(signingInputOf(set)),
        mlDsa.secretKey
      )
    );
  }

  /** The detached SLH-DSA-SHA2-128f signature of a SET, as the transmitter keeps it (#1249). */
  function hashBasedSignature(set: string): string {
    return nodeSign(
      null,
      Buffer.from(signingInputOf(set), 'ascii'),
      slh.privateKey
    ).toString('base64url');
  }

  /**
   * A transmitter whose JWKS publishes an ML-DSA key beside its event key
   * (unless `akp` is false), and whose reference endpoint hands out the
   * signatures it keeps, by the digest of the SET's signing input.
   */
  function transmitter(
    options: { akp?: boolean; slh?: boolean; referenceStatus?: number } = {}
  ) {
    const signatures = new Map<string, string>();
    const hbsSignatures = new Map<string, string>();
    const calls: string[] = [];
    const fetch: FetchLike = async (url) => {
      const href = String(url);
      calls.push(href);
      let status = 200;
      let body: unknown;
      if (href === TOKEN_JWKS) {
        body = { keys: [tokenKey.jwk] };
      } else if (href === SSF_JWKS) {
        body = {
          keys:
            options.akp === false
              ? [eventKey.jwk]
              : [
                  eventKey.jwk,
                  eventAkp,
                  ...(options.slh === true ? [eventSlh] : []),
                ],
        };
      } else if (href.startsWith(`${REFERENCE}?`)) {
        const digest = new URL(href).searchParams.get('digest');
        const set = [...signatures.keys()].find(
          (candidate) =>
            createHash('sha256')
              .update(signingInputOf(candidate), 'ascii')
              .digest('base64url') === digest
        );
        const signature = set === undefined ? undefined : signatures.get(set);
        const hbsSignature =
          set === undefined ? undefined : hbsSignatures.get(set);
        status =
          options.referenceStatus ?? (signature === undefined ? 404 : 200);
        body =
          signature === undefined
            ? {}
            : {
                pqc_signature: signature,
                pqc_alg: 'ML-DSA-65',
                ...(hbsSignature === undefined
                  ? {}
                  : {
                      pqc_hbs_signature: hbsSignature,
                      pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
                    }),
              };
      } else {
        status = 404;
        body = {};
      }
      return {
        ok: status === 200,
        status,
        json: async () => structuredClone(body),
        text: async () => JSON.stringify(body),
      };
    };
    return {
      fetch,
      signatures,
      hbsSignatures,
      references: () =>
        calls.filter((href) => href.startsWith(`${REFERENCE}?`)).length,
    };
  }

  function receiver(
    as: { fetch: FetchLike },
    config: Partial<ResourceGuardConfig> = {}
  ) {
    return new ResourceGuard({
      resource: RESOURCE,
      authorizationServer: ISSUER,
      fetch: as.fetch,
      securityEvents: { audience: RECEIVER },
      ...config,
    });
  }

  async function push(guard: ResourceGuard, set: string) {
    return guard.handleSecurityEventPush({
      body: set,
      contentType: 'application/secevent+jwt',
    });
  }

  it('accepts a SET whose signature verifies by reference, and acts on it', async () => {
    const as = transmitter();
    const set = await securityEventToken(tokenKey.kid, {
      header: HYBRID_HEADER,
    });
    as.signatures.set(set, detachedSignature(set));
    const guard = receiver(as);
    expect(await push(guard, set)).toEqual({ statusCode: 202 });
    expect(guard.deniedKids()).toEqual([tokenKey.kid]);
    expect(as.references()).toBe(1);
  });

  it('refuses a SET whose signature is missing, and denies nothing', async () => {
    const as = transmitter();
    const guard = receiver(as);
    const set = await securityEventToken(tokenKey.kid, {
      header: HYBRID_HEADER,
    });
    expect(await push(guard, set)).toEqual({
      statusCode: 400,
      contentType: 'application/json',
      body: {
        err: 'invalid_key',
        description:
          'the SET post-quantum signature is refused: post-quantum signature unavailable',
      },
    });
    expect(guard.deniedKids()).toEqual([]);
  });

  it('refuses a SET whose signature does not verify', async () => {
    const as = transmitter();
    const set = await securityEventToken(tokenKey.kid, {
      header: HYBRID_HEADER,
    });
    const other = await securityEventToken('another-kid', {
      header: HYBRID_HEADER,
    });
    as.signatures.set(set, detachedSignature(other));
    const guard = receiver(as);
    expect(await push(guard, set)).toMatchObject({
      statusCode: 400,
      body: {
        err: 'invalid_key',
        description:
          'the SET post-quantum signature is refused: post-quantum signature verification failed',
      },
    });
    expect(guard.deniedKids()).toEqual([]);
  });

  it("refuses a classical SET once the transmitter's JWKS publishes an ML-DSA key, whatever pqc says", async () => {
    for (const pqc of [undefined, 'off', 'accept'] as const) {
      const as = transmitter();
      const guard = receiver(as, { pqc });
      expect(
        await push(guard, await securityEventToken(tokenKey.kid))
      ).toMatchObject({
        statusCode: 400,
        body: { err: 'invalid_key' },
      });
      expect(guard.deniedKids()).toEqual([]);
      expect(as.references()).toBe(0);
    }
  });

  it('checks no post-quantum half while the transmitter JWKS publishes no ML-DSA key', async () => {
    const as = transmitter({ akp: false });
    const guard = receiver(as);
    expect(await push(guard, await securityEventToken(tokenKey.kid))).toEqual({
      statusCode: 202,
    });
    expect(
      await push(
        guard,
        await securityEventToken('k2', { header: HYBRID_HEADER })
      )
    ).toEqual({
      statusCode: 202,
    });
    expect(as.references()).toBe(0);
  });

  describe('its hash-based signature (#1249)', () => {
    const HBS_HEADER = {
      ...HYBRID_HEADER,
      pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.1',
      pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
      pqc_hbs_kid: SLH_KID,
    };

    it('accepts a SET whose three signatures verify, both detached ones by reference', async () => {
      const as = transmitter({ slh: true });
      const set = await securityEventToken(tokenKey.kid, {
        header: HBS_HEADER,
      });
      as.signatures.set(set, detachedSignature(set));
      as.hbsSignatures.set(set, hashBasedSignature(set));
      const guard = receiver(as);
      expect(await push(guard, set)).toEqual({ statusCode: 202 });
      expect(guard.deniedKids()).toEqual([tokenKey.kid]);
      expect(as.references()).toBe(1);
    });

    it('refuses a SET whose hash-based signature is missing or does not verify', async () => {
      const as = transmitter({ slh: true });
      const missing = await securityEventToken(tokenKey.kid, {
        header: HBS_HEADER,
      });
      as.signatures.set(missing, detachedSignature(missing));
      const wrong = await securityEventToken('k2', { header: HBS_HEADER });
      as.signatures.set(wrong, detachedSignature(wrong));
      as.hbsSignatures.set(wrong, hashBasedSignature(missing));
      const guard = receiver(as);
      expect(await push(guard, missing)).toMatchObject({
        statusCode: 400,
        body: {
          err: 'invalid_key',
          description:
            'the SET post-quantum signature is refused: hash-based signature unavailable',
        },
      });
      expect(await push(guard, wrong)).toMatchObject({
        statusCode: 400,
        body: {
          err: 'invalid_key',
          description:
            'the SET post-quantum signature is refused: hash-based signature verification failed',
        },
      });
      expect(guard.deniedKids()).toEqual([]);
    });

    it("refuses a SET without it once the transmitter's JWKS publishes an SLH-DSA key, whatever pqc says", async () => {
      for (const pqc of [undefined, 'off', 'accept'] as const) {
        const as = transmitter({ slh: true });
        const set = await securityEventToken(tokenKey.kid, {
          header: HYBRID_HEADER,
        });
        as.signatures.set(set, detachedSignature(set));
        const guard = receiver(as, { pqc });
        expect(await push(guard, set)).toMatchObject({
          statusCode: 400,
          body: {
            err: 'invalid_key',
            description:
              'the SET post-quantum signature is refused: token carries no hash-based signature, which this resource requires',
          },
        });
        expect(guard.deniedKids()).toEqual([]);
      }
    });

    it('accepts a v1-rc.0 SET while the transmitter publishes no SLH-DSA key', async () => {
      const as = transmitter();
      const set = await securityEventToken(tokenKey.kid, {
        header: HYBRID_HEADER,
      });
      as.signatures.set(set, detachedSignature(set));
      expect(await push(receiver(as), set)).toEqual({ statusCode: 202 });
    });
  });

  it('answers 503 when the reference endpoint is out of reach, so the AS retries', async () => {
    const as = transmitter({ referenceStatus: 503 });
    const set = await securityEventToken(tokenKey.kid, {
      header: HYBRID_HEADER,
    });
    as.signatures.set(set, detachedSignature(set));
    const guard = receiver(as);
    expect(await push(guard, set)).toEqual({ statusCode: 503 });
    expect(guard.deniedKids()).toEqual([]);
    const refused = await guard
      .receiveSecurityEvent(set)
      .catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(SecurityEventError);
    expect((refused as SecurityEventError).message).toBe(
      'the SET post-quantum signature is unavailable'
    );
  });
});

describe('the security-event configuration', () => {
  it('is off unless configured', async () => {
    const guard = new ResourceGuard({
      resource: RESOURCE,
      authorizationServer: ISSUER,
    });
    expect(guard.acceptsSecurityEvents).toBe(false);
    expect(() => guard.receiveSecurityEvent('a.b.c')).toThrow(
      ResourceGuardConfigError
    );
  });

  it('requires the receiver’s client_id as the audience', () => {
    expect(
      () =>
        new ResourceGuard({
          resource: RESOURCE,
          authorizationServer: ISSUER,
          securityEvents: { audience: '' },
        })
    ).toThrow(/securityEvents\.audience/);
  });

  it('reads the transmitter JWKS at the AS’s /ssf/jwks.json by default', async () => {
    const as = authorizationServer();
    const guard = guardFor(as);
    await guard.receiveSecurityEvent(await securityEventToken(tokenKey.kid));
    expect(as.fetches[SSF_JWKS]).toBe(1);
    expect(as.fetches[TOKEN_JWKS]).toBe(0);
  });
});

describe('the Fastify route', () => {
  async function app(config: Partial<ResourceGuardConfig> = {}) {
    const as = authorizationServer();
    const fastify = Fastify();
    await fastify.register(resourceGuardPlugin, {
      resource: RESOURCE,
      authorizationServer: ISSUER,
      fetch: as.fetch,
      securityEvents: { audience: RECEIVER, authorizationHeader: SECRET },
      securityEventsPath: '/ssf/events',
      ...config,
    });
    fastify.get('/notes', { preHandler: fastify.requireBearer }, async () => ({
      ok: true,
    }));
    fastify.post('/echo', async (request) => ({ body: request.body }));
    await fastify.ready();
    return fastify;
  }

  it('takes a pushed retirement event, and the retired key is refused at once', async () => {
    const fastify = await app();
    const token = await accessToken();
    const before = await fastify.inject({
      method: 'GET',
      url: '/notes',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(before.statusCode).toBe(200);

    const pushed = await fastify.inject({
      method: 'POST',
      url: '/ssf/events',
      headers: {
        'content-type': 'application/secevent+jwt',
        authorization: SECRET,
      },
      payload: await securityEventToken(tokenKey.kid),
    });
    expect(pushed.statusCode).toBe(202);
    expect(pushed.body).toBe('');

    const after = await fastify.inject({
      method: 'GET',
      url: '/notes',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(after.statusCode).toBe(401);
    expect(after.headers['www-authenticate']).toContain(
      'error="invalid_token"'
    );
    await fastify.close();
  });

  it('answers a forged event 400 with an RFC 8935 error object, and keeps the key', async () => {
    const fastify = await app();
    const pushed = await fastify.inject({
      method: 'POST',
      url: '/ssf/events',
      headers: {
        'content-type': 'application/secevent+jwt',
        authorization: SECRET,
      },
      payload: await securityEventToken(tokenKey.kid, { key: attackerKey }),
    });
    expect(pushed.statusCode).toBe(400);
    expect(pushed.headers['content-type']).toMatch(/^application\/json/);
    expect(pushed.json()).toEqual({
      err: 'invalid_key',
      description: expect.any(String),
    });
    expect(fastify.resourceGuard.deniedKids()).toEqual([]);
    await fastify.close();
  });

  it('keeps its media type to its own route', async () => {
    const fastify = await app();
    const echoed = await fastify.inject({
      method: 'POST',
      url: '/echo',
      headers: { 'content-type': 'application/secevent+jwt' },
      payload: 'a.b.c',
    });
    expect(echoed.statusCode).toBe(415);
    await fastify.close();
  });

  it('needs securityEvents', async () => {
    const fastify = Fastify();
    await expect(
      fastify
        .register(resourceGuardPlugin, {
          resource: RESOURCE,
          authorizationServer: ISSUER,
          securityEventsPath: '/ssf/events',
        })
        .ready()
    ).rejects.toThrow(ResourceGuardConfigError);
  });
});
