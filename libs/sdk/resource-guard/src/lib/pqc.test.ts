import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import Fastify from 'fastify';
import { base64url, type CryptoKey, exportJWK, generateKeyPair, type JWK, SignJWT } from 'jose';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import type { FetchLike, PqcMode, ResourceGuardConfig, ValidatedToken } from '../types';
import { ResourceGuard } from './core';
import { IntrospectionError, InvalidTokenError, ResourceGuardConfigError } from './errors';
import { resourceGuardPlugin } from './fastify-plugin';
import { IntrospectionValidator } from './introspection-validator';
import { JwtValidator } from './jwt-validator';
import { DETACHED_SIGNATURE_CACHE_SIZE, DetachedSignatureCache } from './pqc';

/**
 * The post-quantum check of a hybrid token (#741): the `pqc` option, the
 * detached ML-DSA signature fetched over introspection, the ML-DSA key
 * taken from the JWKS by `pqc_kid`, and the classical path left as it was.
 */

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com';
const JWKS_URI = `${ISSUER}/.well-known/jwks.json`;
const INTROSPECT = `${ISSUER}/oauth/introspect`;
const CLIENT = { clientId: 'rs', clientSecret: 'rs-secret' };
const HYBRID_ID = 'urn:qauth:jws:parallel-hybrid:v1-rc.0';
const ED_KID = 'ed-1';
const ML_KID = 'mldsa-1';
const SILENT = { warn: () => undefined, error: () => undefined };

const mlDsa = ml_dsa65.keygen(new Uint8Array(32).fill(7));
const otherMlDsa = ml_dsa65.keygen(new Uint8Array(32).fill(9));
/** The ML-DSA-87 key of an issuer whose pair has an ML-DSA-87 partner (#1198). */
const mlDsa87 = ml_dsa87.keygen(new Uint8Array(32).fill(11));
const ML87_KID = 'mldsa87-1';

let edPrivateKey: CryptoKey;
let edJwk: JWK;

function akpJwk(publicKey: Uint8Array, kid: string | undefined, alg = 'ML-DSA-65'): JWK {
  return {
    kty: 'AKP',
    alg,
    pub: base64url.encode(publicKey),
    use: 'sig',
    ...(kid === undefined ? {} : { kid }),
  };
}

/** The JWKS of a classical issuer, and of one that signs hybrid. */
const classicalJwks = (): { keys: JWK[] } => ({ keys: [edJwk] });
const hybridJwks = (): { keys: JWK[] } => ({ keys: [edJwk, akpJwk(mlDsa.publicKey, ML_KID)] });

beforeAll(async () => {
  const pair = await generateKeyPair('EdDSA', { extractable: true });
  edPrivateKey = pair.privateKey;
  edJwk = { ...(await exportJWK(pair.publicKey)), alg: 'EdDSA', kid: ED_KID, use: 'sig' };
});

afterEach(() => {
  vi.useRealTimers();
});

const CLAIMS = { sub: 'user-1', client_id: 'client-1', scope: 'mcp:read' };

/** An access token signed with Ed25519 alone, its header extended by `header`. */
async function classicalToken(header: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT(CLAIMS)
    .setProtectedHeader({ alg: 'EdDSA', kid: ED_KID, typ: 'at+jwt', ...header })
    .setIssuedAt()
    .setIssuer(ISSUER)
    .setAudience(RESOURCE)
    .setExpirationTime('300s')
    .sign(edPrivateKey);
}

/** A detached ML-DSA-65 signature over `token`'s signing input. */
function detachedSignature(token: string, secretKey: Uint8Array = mlDsa.secretKey): string {
  const signingInput = new TextEncoder().encode(token.slice(0, token.lastIndexOf('.')));
  return base64url.encode(ml_dsa65.sign(signingInput, secretKey));
}

/** A hybrid token as QAuth issues it, and its detached signature. */
async function hybridToken(
  header: Record<string, unknown> = {}
): Promise<{ token: string; signature: string }> {
  const token = await classicalToken({
    pqc_ver: HYBRID_ID,
    pqc_alg: 'ML-DSA-65',
    pqc_kid: ML_KID,
    ...header,
  });
  return { token, signature: detachedSignature(token) };
}

/** Flip one bit of a base64url signature, keeping it valid base64url. */
function tampered(signature: string): string {
  const bytes = base64url.decode(signature);
  bytes[100] = (bytes[100] ?? 0) ^ 0x01;
  return base64url.encode(bytes);
}

/** A request the guard made, as sent, its abort signal aside. */
interface Call {
  readonly url: string;
  readonly method: string;
  readonly headers?: Record<string, string>;
  readonly body?: string;
  readonly redirect?: string;
}

/**
 * An authorization server: its JWKS, and an introspection endpoint that
 * answers `active` for every token and hands out the detached signature
 * registered for it, as QAuth's does.
 */
function authorizationServer(options: {
  /** The JWKS served; throwing makes the fetch fail, as an outage does. */
  jwks: () => { keys: JWK[] };
  signatures?: Map<string, string>;
  active?: boolean;
  pqcAlg?: string;
  introspectionStatus?: number;
}) {
  const calls: Call[] = [];
  const fetch: FetchLike = async (input, init) => {
    const url = String(input);
    calls.push({
      url,
      method: init?.method ?? 'GET',
      ...(init?.headers === undefined ? {} : { headers: init.headers }),
      ...(init?.body === undefined ? {} : { body: init.body }),
      ...(init?.redirect === undefined ? {} : { redirect: init.redirect }),
    });
    let body: unknown;
    let status = 200;
    if (url === JWKS_URI) {
      body = options.jwks();
    } else if (url === INTROSPECT) {
      status = options.introspectionStatus ?? 200;
      const token = new URLSearchParams(init?.body ?? '').get('token') ?? '';
      const signature = options.signatures?.get(token);
      body =
        options.active === false
          ? { active: false }
          : {
              active: true,
              ...CLAIMS,
              iss: ISSUER,
              aud: RESOURCE,
              token_type: 'Bearer',
              ...(signature === undefined
                ? {}
                : { pqc_signature: signature, pqc_alg: options.pqcAlg ?? 'ML-DSA-65' }),
            };
    } else {
      throw new Error(`unexpected fetch of ${url}`);
    }
    const copy = structuredClone(body);
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => copy,
      text: async () => JSON.stringify(copy),
    };
  };
  return {
    fetch,
    calls,
    introspections: () => calls.filter((call) => call.url === INTROSPECT).length,
    jwksFetches: () => calls.filter((call) => call.url === JWKS_URI).length,
  };
}

function guardFor(
  as: { fetch: FetchLike },
  config: Partial<ResourceGuardConfig> = {}
): ResourceGuard {
  return new ResourceGuard({
    resource: RESOURCE,
    authorizationServer: ISSUER,
    introspectionClient: CLIENT,
    logger: SILENT,
    fetch: as.fetch,
    ...config,
  });
}

/** What a validation came to: the token, or the refusal as its observable parts. */
async function outcome(validation: Promise<ValidatedToken>): Promise<unknown> {
  try {
    return { token: await validation };
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    return {
      error: {
        name: error.name,
        message: error.message,
        ...(error instanceof InvalidTokenError
          ? { reason: error.reason, jwksUnavailable: error.jwksUnavailable }
          : {}),
      },
    };
  }
}

async function refusalReason(guard: ResourceGuard, token: string): Promise<string | undefined> {
  try {
    await guard.authenticate(`Bearer ${token}`);
    return undefined;
  } catch (error) {
    if (error instanceof InvalidTokenError) return error.reason;
    throw error;
  }
}

/**
 * Tokens the classical path takes as it always did: a classical one, and
 * hybrid ones whose post-quantum half is broken in every way the check
 * refuses. Without the check they are all just Ed25519 tokens.
 */
async function classicalPathTokens(): Promise<{
  tokens: Record<string, string>;
  signatures: Map<string, string>;
}> {
  const signatures = new Map<string, string>();
  const valid = await hybridToken();
  signatures.set(valid.token, valid.signature);
  const tamperedSignature = await hybridToken();
  signatures.set(tamperedSignature.token, tampered(tamperedSignature.signature));
  const unknownVersion = await hybridToken({ pqc_ver: 'urn:example:unknown' });
  signatures.set(unknownVersion.token, unknownVersion.signature);
  const unknownKid = await hybridToken({ pqc_kid: 'mldsa-unknown' });
  signatures.set(unknownKid.token, unknownKid.signature);
  const stripped = await hybridToken();
  return {
    tokens: {
      classical: await classicalToken(),
      hybrid: valid.token,
      tamperedSignature: tamperedSignature.token,
      unknownVersion: unknownVersion.token,
      unknownKid: unknownKid.token,
      strippedSignature: stripped.token,
      wrongAudience: await new SignJWT(CLAIMS)
        .setProtectedHeader({ alg: 'EdDSA', kid: ED_KID, typ: 'at+jwt' })
        .setIssuedAt()
        .setIssuer(ISSUER)
        .setAudience('https://other.example.com')
        .setExpirationTime('300s')
        .sign(edPrivateKey),
    },
    signatures,
  };
}

/**
 * Each token's outcome and the requests made, through a guard and through
 * the classical validators on their own, which #741 did not change.
 */
async function compareWithClassical(
  jwks: () => { keys: JWK[] },
  config: Partial<ResourceGuardConfig>
): Promise<void> {
  const { tokens, signatures } = await classicalPathTokens();
  for (const [name, token] of Object.entries(tokens)) {
    const guardAs = authorizationServer({ jwks, signatures });
    const guard = guardFor(guardAs, config);
    const referenceAs = authorizationServer({ jwks, signatures });
    const local = new JwtValidator({
      jwksUri: JWKS_URI,
      issuer: ISSUER,
      audience: RESOURCE,
      fetch: referenceAs.fetch,
    });
    const introspection = new IntrospectionValidator({
      endpoint: INTROSPECT,
      audience: RESOURCE,
      client: CLIENT,
      fetch: referenceAs.fetch,
    });
    const guarded = await outcome(guard.authenticate(`Bearer ${token}`));
    const reference = await outcome(
      config.validationMode === 'introspection'
        ? local.validate(token).then(() => introspection.validate(token))
        : local.validate(token)
    );

    expect(guarded, name).toEqual(reference);
    expect(guardAs.calls, name).toEqual(referenceAs.calls);
  }
}

describe("pqc: 'off'", () => {
  it('validates every token exactly as the classical validator, against a hybrid JWKS (jwt mode)', async () => {
    await compareWithClassical(hybridJwks, { pqc: 'off' });
  });

  it('validates every token exactly as before, against a hybrid JWKS (introspection mode)', async () => {
    await compareWithClassical(hybridJwks, { pqc: 'off', validationMode: 'introspection' });
  });

  it('marks no token pqcVerified, and fetches no signature', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    const validated = await guardFor(as, { pqc: 'off' }).authenticate(`Bearer ${token}`);
    expect(validated.pqcVerified).toBe(false);
    expect(as.introspections()).toBe(0);
  });
});

describe('pqc unset: the issuer decides', () => {
  it('validates every token exactly as before against a JWKS without an AKP key (jwt mode)', async () => {
    await compareWithClassical(classicalJwks, {});
  });

  it('validates every token exactly as before against a JWKS without an AKP key (introspection mode)', async () => {
    await compareWithClassical(classicalJwks, { validationMode: 'introspection' });
  });

  it('validates exactly as before without introspection credentials and an AKP-less JWKS', async () => {
    const token = await classicalToken();
    const as = authorizationServer({ jwks: classicalJwks });
    const reference = authorizationServer({ jwks: classicalJwks });
    const guard = guardFor(as, { introspectionClient: undefined });
    const local = new JwtValidator({
      jwksUri: JWKS_URI,
      issuer: ISSUER,
      audience: RESOURCE,
      fetch: reference.fetch,
    });
    expect(await outcome(guard.authenticate(`Bearer ${token}`))).toEqual(
      await outcome(local.validate(token))
    );
    expect(as.calls).toEqual(reference.calls);
  });

  it('refuses a classical-only token against a JWKS with an AKP key', async () => {
    const as = authorizationServer({ jwks: hybridJwks });
    const guard = guardFor(as);
    expect(await refusalReason(guard, await classicalToken())).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
    // Refused on its header: no introspection call is spent on it.
    expect(as.introspections()).toBe(0);
  });

  it('refuses a classical-only token against a JWKS with an AKP key, in introspection mode', async () => {
    const as = authorizationServer({ jwks: hybridJwks });
    const guard = guardFor(as, { validationMode: 'introspection' });
    expect(await refusalReason(guard, await classicalToken())).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
    expect(as.introspections()).toBe(0);
  });

  it('accepts a hybrid token whose detached signature verifies, and marks it pqcVerified', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    const validated = await guardFor(as).authenticate(`Bearer ${token}`);
    expect(validated.pqcVerified).toBe(true);
    expect(validated.sub).toBe(CLAIMS.sub);
    expect(as.introspections()).toBe(1);
  });

  it('follows the issuer when it starts publishing an ML-DSA key', async () => {
    let jwks = classicalJwks();
    const as = authorizationServer({ jwks: () => jwks });
    const guard = guardFor(as, { jwksCacheTtlMs: 1_000 });
    const token = await classicalToken();
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now());
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: false,
    });
    jwks = hybridJwks();
    vi.setSystemTime(Date.now() + 1_000);
    expect(await refusalReason(guard, token)).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
    expect(as.jwksFetches()).toBe(2);
  });

  it('refuses every token without introspection credentials against an AKP JWKS, and says why once', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    const logger = { warn: vi.fn(), error: vi.fn() };
    const guard = guardFor(as, { introspectionClient: undefined, logger });
    expect(await refusalReason(guard, token)).toBe('post-quantum signature unavailable');
    expect(await refusalReason(guard, await classicalToken())).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
    expect(logger.error).toHaveBeenCalledTimes(1);
    expect(logger.error.mock.calls[0]?.[0]).toContain('no introspectionClient');
    expect(logger.warn).not.toHaveBeenCalled();
    expect(as.introspections()).toBe(0);
  });

  it('refuses a token when the JWKS cannot be fetched after it published an ML-DSA key (introspection mode)', async () => {
    let up = true;
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: () => {
        if (!up) throw new Error('connection refused');
        return hybridJwks();
      },
      signatures: new Map([[token, signature]]),
    });
    const guard = guardFor(as, { validationMode: 'introspection', jwksCacheTtlMs: 1_000 });
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now());
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    up = false;
    vi.setSystemTime(Date.now() + 1_000);
    expect(await outcome(guard.authenticate(`Bearer ${token}`))).toMatchObject({
      error: { name: 'InvalidTokenError', jwksUnavailable: true },
    });
    // Refused on the outage: the token was not introspected a second time.
    expect(as.introspections()).toBe(1);
  });

  it('still falls through to introspection on an outage before the issuer is known (introspection mode)', async () => {
    const token = await classicalToken();
    const as = authorizationServer({
      jwks: () => {
        throw new Error('connection refused');
      },
    });
    const validated = await guardFor(as, { validationMode: 'introspection' }).authenticate(
      `Bearer ${token}`
    );
    expect(validated.pqcVerified).toBe(false);
    expect(as.introspections()).toBe(1);
  });
});

describe("pqc: 'accept'", () => {
  it('logs the choice once, at start', async () => {
    const logger = { warn: vi.fn(), error: vi.fn() };
    const as = authorizationServer({ jwks: hybridJwks });
    const guard = guardFor(as, { pqc: 'accept', logger });
    expect(logger.warn).toHaveBeenCalledTimes(1);
    expect(logger.warn.mock.calls[0]?.[0]).toContain('downgrade');
    await guard.authenticate(`Bearer ${await classicalToken()}`);
    await guard.authenticate(`Bearer ${await classicalToken()}`);
    expect(logger.warn).toHaveBeenCalledTimes(1);
    expect(logger.error).not.toHaveBeenCalled();
  });

  it('accepts a classical-only token from a hybrid issuer, without checking a signature', async () => {
    const as = authorizationServer({ jwks: hybridJwks });
    const validated = await guardFor(as, { pqc: 'accept' }).authenticate(
      `Bearer ${await classicalToken()}`
    );
    expect(validated.pqcVerified).toBe(false);
    expect(as.introspections()).toBe(0);
  });

  it('verifies the detached signature of a hybrid token', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    const validated = await guardFor(as, { pqc: 'accept' }).authenticate(`Bearer ${token}`);
    expect(validated.pqcVerified).toBe(true);
  });

  it('refuses a tampered detached signature', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, tampered(signature)]]),
    });
    expect(await refusalReason(guardFor(as, { pqc: 'accept' }), token)).toBe(
      'post-quantum signature verification failed'
    );
  });

  it('refuses a tampered detached signature in introspection mode', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, tampered(signature)]]),
    });
    expect(
      await refusalReason(guardFor(as, { pqc: 'accept', validationMode: 'introspection' }), token)
    ).toBe('post-quantum signature verification failed');
  });

  it('refuses a hybrid token whose signature the AS does not deliver', async () => {
    const { token } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks });
    expect(await refusalReason(guardFor(as, { pqc: 'accept' }), token)).toBe(
      'post-quantum signature unavailable'
    );
  });

  it('refuses a signature made with another ML-DSA key', async () => {
    const { token } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, detachedSignature(token, otherMlDsa.secretKey)]]),
    });
    expect(await refusalReason(guardFor(as, { pqc: 'accept' }), token)).toBe(
      'post-quantum signature verification failed'
    );
  });
});

describe("pqc: 'required'", () => {
  it('refuses a classical-only token', async () => {
    const as = authorizationServer({ jwks: hybridJwks });
    expect(await refusalReason(guardFor(as, { pqc: 'required' }), await classicalToken())).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
  });

  it('refuses a classical-only token even from an issuer that publishes no ML-DSA key', async () => {
    const as = authorizationServer({ jwks: classicalJwks });
    expect(await refusalReason(guardFor(as, { pqc: 'required' }), await classicalToken())).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
  });

  it('accepts a hybrid token, with the claims of the JWT in jwt mode', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    const validated = await guardFor(as, { pqc: 'required' }).authenticate(`Bearer ${token}`);
    expect(validated).toMatchObject({ pqcVerified: true, sub: CLAIMS.sub, issuer: ISSUER });
    expect(validated.raw['pqc_signature']).toBeUndefined();
  });

  it('accepts a hybrid token, with the claims of introspection in introspection mode', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    const validated = await guardFor(as, {
      pqc: 'required',
      validationMode: 'introspection',
    }).authenticate(`Bearer ${token}`);
    expect(validated.pqcVerified).toBe(true);
    expect(validated.raw['pqc_signature']).toBe(signature);
    expect(as.introspections()).toBe(1);
  });

  it('refuses a pqc_kid the JWKS does not publish, refetching it at most once a minute', async () => {
    const unknown = await hybridToken({ pqc_kid: 'mldsa-unknown' });
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[unknown.token, unknown.signature]]),
    });
    const guard = guardFor(as, { pqc: 'required' });
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = Date.now();
    vi.setSystemTime(start);
    expect(await refusalReason(guard, unknown.token)).toBe('no matching post-quantum key');
    expect(as.jwksFetches()).toBe(1);
    vi.setSystemTime(start + 30_000);
    expect(await refusalReason(guard, unknown.token)).toBe('no matching post-quantum key');
    expect(as.jwksFetches()).toBe(1);
    vi.setSystemTime(start + 61_000);
    expect(await refusalReason(guard, unknown.token)).toBe('no matching post-quantum key');
    expect(as.jwksFetches()).toBe(2);
  });

  it('picks up a rotated ML-DSA key on the unknown-kid refetch', async () => {
    let jwks = hybridJwks();
    const signatures = new Map<string, string>();
    const as = authorizationServer({ jwks: () => jwks, signatures });
    const guard = guardFor(as, { pqc: 'required' });
    const current = await hybridToken();
    signatures.set(current.token, current.signature);
    const rotated = await hybridToken({ pqc_kid: 'mldsa-2' });
    signatures.set(rotated.token, detachedSignature(rotated.token, otherMlDsa.secretKey));
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = Date.now();
    vi.setSystemTime(start);
    await expect(guard.authenticate(`Bearer ${current.token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    jwks = { keys: [...hybridJwks().keys, akpJwk(otherMlDsa.publicKey, 'mldsa-2')] };
    // Within the cache lifetime: only the unknown `pqc_kid` fetches the set again.
    vi.setSystemTime(start + 61_000);
    await expect(guard.authenticate(`Bearer ${rotated.token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    expect(as.jwksFetches()).toBe(2);
  });

  it('refuses a token whose pqc_kid is denied, before any fetch', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    const guard = guardFor(as, { pqc: 'required', deniedKids: [ML_KID] });
    expect(await refusalReason(guard, token)).toBe('signing key is denied');
    expect(as.calls).toEqual([]);
  });

  it('uses the only ML-DSA key of the set for a token without pqc_kid, and refuses with two', async () => {
    const { token, signature } = await hybridToken({ pqc_kid: undefined });
    const signatures = new Map([[token, signature]]);
    const one = authorizationServer({
      jwks: () => ({ keys: [edJwk, akpJwk(mlDsa.publicKey, undefined)] }),
      signatures,
    });
    await expect(
      guardFor(one, { pqc: 'required' }).authenticate(`Bearer ${token}`)
    ).resolves.toMatchObject({ pqcVerified: true });
    const two = authorizationServer({
      jwks: () => ({
        keys: [edJwk, akpJwk(mlDsa.publicKey, 'a'), akpJwk(otherMlDsa.publicKey, 'b')],
      }),
      signatures,
    });
    expect(await refusalReason(guardFor(two, { pqc: 'required' }), token)).toBe(
      'no matching post-quantum key'
    );
  });

  it('refuses an ML-DSA key that carries private material', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: () => ({
        keys: [edJwk, { ...akpJwk(mlDsa.publicKey, ML_KID), priv: 'AAAA' }],
      }),
      signatures: new Map([[token, signature]]),
    });
    expect(await refusalReason(guardFor(as, { pqc: 'required' }), token)).toBe(
      'no matching post-quantum key'
    );
  });

  it('refuses a token whose transport pqc_alg differs from the signed one', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
      pqcAlg: 'ML-DSA-87',
    });
    expect(await refusalReason(guardFor(as, { pqc: 'required' }), token)).toBe(
      'post-quantum algorithm reported by introspection does not match the token'
    );
  });

  it('refuses an unknown carrier version and algorithm before any introspection call', async () => {
    const as = authorizationServer({ jwks: hybridJwks });
    const guard = guardFor(as, { pqc: 'required' });
    const version = await hybridToken({ pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.1' });
    expect(await refusalReason(guard, version.token)).toBe(
      'unsupported post-quantum carrier version'
    );
    for (const pqcAlg of ['ML-DSA-44', 'ml-dsa-87', 87]) {
      const algorithm = await hybridToken({ pqc_alg: pqcAlg });
      expect(await refusalReason(guard, algorithm.token)).toBe(
        'unsupported post-quantum algorithm'
      );
    }
    expect(as.introspections()).toBe(0);
  });

  /** A JWKS with the Ed25519 key and an ML-DSA-65 and an ML-DSA-87 key, as during a switch. */
  const bothSetsJwks = (): { keys: JWK[] } => ({
    keys: [...hybridJwks().keys, akpJwk(mlDsa87.publicKey, ML87_KID, 'ML-DSA-87')],
  });

  /** A token whose header is extended by `header`, its half signed by the ML-DSA-87 key. */
  async function hybrid87Token(header: Record<string, unknown> = {}) {
    const token = await classicalToken({
      pqc_ver: HYBRID_ID,
      pqc_alg: 'ML-DSA-87',
      pqc_kid: ML87_KID,
      ...header,
    });
    const signingInput = new TextEncoder().encode(token.slice(0, token.lastIndexOf('.')));
    return { token, signature: base64url.encode(ml_dsa87.sign(signingInput, mlDsa87.secretKey)) };
  }

  it('accepts a hybrid token whose half is ML-DSA-87, in both modes (#1198)', async () => {
    const { token, signature } = await hybrid87Token();
    expect(base64url.decode(signature)).toHaveLength(4627);
    for (const validationMode of ['jwt', 'introspection'] as const) {
      const as = authorizationServer({
        jwks: bothSetsJwks,
        signatures: new Map([[token, signature]]),
        pqcAlg: 'ML-DSA-87',
      });
      await expect(
        guardFor(as, { pqc: 'required', validationMode }).authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({ pqcVerified: true, sub: CLAIMS.sub });
    }
  });

  it('refuses a token whose signed pqc_alg is ML-DSA-65 while its pqc_kid names the ML-DSA-87 key (#1198)', async () => {
    const { token, signature } = await hybrid87Token({ pqc_alg: 'ML-DSA-65' });
    const as = authorizationServer({
      jwks: bothSetsJwks,
      signatures: new Map([[token, signature]]),
    });
    expect(await refusalReason(guardFor(as, { pqc: 'required' }), token)).toBe(
      'no matching post-quantum key'
    );
  });

  it('refuses an ML-DSA-87 token whose transport reports ML-DSA-65 (#1198)', async () => {
    const { token, signature } = await hybrid87Token();
    const as = authorizationServer({
      jwks: bothSetsJwks,
      signatures: new Map([[token, signature]]),
    });
    expect(await refusalReason(guardFor(as, { pqc: 'required' }), token)).toBe(
      'post-quantum algorithm reported by introspection does not match the token'
    );
  });

  it('refuses an ML-DSA-65 signature presented for an ML-DSA-87 half (#1198)', async () => {
    const { token } = await hybrid87Token();
    const as = authorizationServer({
      jwks: bothSetsJwks,
      signatures: new Map([[token, detachedSignature(token)]]),
      pqcAlg: 'ML-DSA-87',
    });
    expect(await refusalReason(guardFor(as, { pqc: 'required' }), token)).toBe(
      'post-quantum signature verification failed'
    );
  });

  it('refuses a signature that is not base64url, or too long', async () => {
    const { token, signature } = await hybridToken();
    for (const bad of [`${signature.slice(1)}+`, `${signature}AAAA`]) {
      const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, bad]]) });
      expect(await refusalReason(guardFor(as, { pqc: 'required' }), token)).toBe(
        'post-quantum signature verification failed'
      );
    }
  });

  it('refuses a token the introspection reports inactive', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
      active: false,
    });
    expect(await refusalReason(guardFor(as, { pqc: 'required' }), token)).toBe(
      'token is not active'
    );
  });

  it('surfaces a failed introspection call as an IntrospectionError, not a bad token', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
      introspectionStatus: 503,
    });
    await expect(
      guardFor(as, { pqc: 'required' }).authenticate(`Bearer ${token}`)
    ).rejects.toBeInstanceOf(IntrospectionError);
  });

  it('refuses a token when the JWKS cannot be fetched, in introspection mode', async () => {
    const { token } = await hybridToken();
    const guard = guardFor(
      {
        fetch: async () => {
          throw new Error('connection refused');
        },
      },
      { pqc: 'required', validationMode: 'introspection' }
    );
    expect(await outcome(guard.authenticate(`Bearer ${token}`))).toMatchObject({
      error: { name: 'InvalidTokenError', jwksUnavailable: true },
    });
  });
});

describe('the detached signature in jwt mode', () => {
  it('introspects a hybrid token once, and verifies its kept signature on every request', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    const guard = guardFor(as, { pqc: 'required' });
    for (let request = 0; request < 3; request += 1) {
      await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
        pqcVerified: true,
      });
    }
    expect(as.introspections()).toBe(1);
  });

  it('checks a kept signature against the key of the moment: a replaced ML-DSA key refuses it', async () => {
    const { token, signature } = await hybridToken();
    let jwks = hybridJwks();
    const as = authorizationServer({ jwks: () => jwks, signatures: new Map([[token, signature]]) });
    const guard = guardFor(as, { pqc: 'required', jwksCacheTtlMs: 60_000 });
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = Date.now();
    vi.setSystemTime(start);
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    jwks = { keys: [edJwk, akpJwk(otherMlDsa.publicKey, ML_KID)] };
    vi.setSystemTime(start + 61_000);
    expect(await refusalReason(guard, token)).toBe('post-quantum signature verification failed');
    expect(as.introspections()).toBe(1);
    expect(as.jwksFetches()).toBe(2);
  });

  it('keeps no signature that did not verify', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, tampered(signature)]]),
    });
    const guard = guardFor(as, { pqc: 'accept' });
    expect(await refusalReason(guard, token)).toBe('post-quantum signature verification failed');
    expect(await refusalReason(guard, token)).toBe('post-quantum signature verification failed');
    expect(as.introspections()).toBe(2);
  });

  it('keeps nothing in introspection mode, which introspects every request', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    const guard = guardFor(as, { pqc: 'required', validationMode: 'introspection' });
    await guard.authenticate(`Bearer ${token}`);
    await guard.authenticate(`Bearer ${token}`);
    expect(as.introspections()).toBe(2);
  });

  it('shares one introspection call among concurrent requests with a new token', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks, signatures: new Map([[token, signature]]) });
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const guard = guardFor(
      {
        fetch: async (input, init) => {
          if (String(input) === INTROSPECT) await gate;
          return as.fetch(input, init);
        },
      },
      { pqc: 'required' }
    );
    const requests = [0, 1, 2].map(() => guard.authenticate(`Bearer ${token}`));
    await new Promise((resolve) => setTimeout(resolve, 50));
    release();
    for (const validated of await Promise.all(requests)) {
      expect(validated.pqcVerified).toBe(true);
    }
    expect(as.introspections()).toBe(1);
  });

  it('tries again after a failed introspection call, keeping nothing from it', async () => {
    const { token, signature } = await hybridToken();
    const options: Parameters<typeof authorizationServer>[0] = {
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
      introspectionStatus: 503,
    };
    const as = authorizationServer(options);
    const guard = guardFor(as, { pqc: 'required' });
    await expect(guard.authenticate(`Bearer ${token}`)).rejects.toBeInstanceOf(IntrospectionError);
    delete options.introspectionStatus;
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    expect(as.introspections()).toBe(2);
  });

  it('gives every introspection call a deadline, and answers a timeout as an IntrospectionError', async () => {
    const timeout = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
    const signals: (AbortSignal | undefined)[] = [];
    const validator = (fetch: FetchLike) =>
      new IntrospectionValidator({
        endpoint: INTROSPECT,
        audience: RESOURCE,
        client: CLIENT,
        fetch,
      });
    const stalled = validator(async (_input, init) => {
      signals.push(init?.signal);
      throw timeout;
    });
    await expect(stalled.validate('opaque')).rejects.toThrow(
      new IntrospectionError('introspection request timed out')
    );
    const stalledBody = validator(async () => ({
      ok: true,
      status: 200,
      json: async () => {
        throw timeout;
      },
      text: async () => '',
    }));
    await expect(stalledBody.validate('opaque')).rejects.toThrow(
      new IntrospectionError('introspection request timed out')
    );
    expect(signals[0]).toBeInstanceOf(AbortSignal);
    expect(signals[0]?.aborted).toBe(false);
  });

  describe('DetachedSignatureCache', () => {
    const transport = { pqc_signature: 'c2ln', pqc_alg: 'ML-DSA-65', active: true, sub: 'x' };
    const later = (): number => Math.floor(Date.now() / 1000) + 300;

    it('keeps a signature under the digest of its token, never the token itself', async () => {
      const cache = new DetachedSignatureCache();
      const key = await cache.keyOf('header.payload.signature');
      expect(key).toBe(await cache.keyOf('header.payload.signature'));
      expect(key).not.toContain('payload');
      expect(key).toMatch(/^[A-Za-z0-9_-]{43}$/);
      cache.set(key, transport, later());
      // Only the signature and its algorithm are kept, not the rest of the response.
      expect(cache.get(key)).toEqual({ pqc_signature: 'c2ln', pqc_alg: 'ML-DSA-65' });
    });

    it('keeps nothing for a token without exp, or a transport without a signature', () => {
      const cache = new DetachedSignatureCache();
      cache.set('a', transport, undefined);
      cache.set('b', { pqc_alg: 'ML-DSA-65' }, later());
      expect(cache.size).toBe(0);
    });

    it('forgets a signature once its token expires', () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      const cache = new DetachedSignatureCache();
      const now = Date.now();
      vi.setSystemTime(now);
      cache.set('a', transport, Math.floor(now / 1000) + 10);
      expect(cache.get('a')).toBeDefined();
      vi.setSystemTime(now + 11_000);
      expect(cache.get('a')).toBeUndefined();
      expect(cache.size).toBe(0);
    });

    it('forgets a shared fetch once it settles, failed or not', async () => {
      const cache = new DetachedSignatureCache();
      const calls: string[] = [];
      const failing = () => {
        calls.push('fail');
        return Promise.reject(new Error('down'));
      };
      await expect(
        Promise.all([cache.fetchOnce('a', failing), cache.fetchOnce('a', failing)])
      ).rejects.toThrow('down');
      expect(calls).toEqual(['fail']);
      await expect(cache.fetchOnce('a', async () => transport)).resolves.toBe(transport);
    });

    it('holds at most its bound, dropping the signature kept longest', () => {
      expect(DETACHED_SIGNATURE_CACHE_SIZE).toBe(1_000);
      const cache = new DetachedSignatureCache(2);
      cache.set('a', transport, later());
      cache.set('b', transport, later());
      cache.set('c', transport, later());
      expect(cache.size).toBe(2);
      expect(cache.get('a')).toBeUndefined();
      expect(cache.get('b')).toBeDefined();
      expect(cache.get('c')).toBeDefined();
    });
  });
});

describe('pqc configuration', () => {
  const as = authorizationServer({ jwks: hybridJwks });

  it('refuses a value that is not a mode', () => {
    expect(() => guardFor(as, { pqc: 'on' as PqcMode })).toThrow(ResourceGuardConfigError);
  });

  it.each(['accept', 'required'] as const)(
    "refuses pqc: '%s' in jwt mode without introspection credentials",
    (pqc) => {
      expect(() => guardFor(as, { pqc, introspectionClient: undefined })).toThrow(
        /introspectionClient/
      );
    }
  );

  it.each(['accept', 'required'] as const)(
    "refuses pqc: '%s' with introspectionLocalCheck: false",
    (pqc) => {
      expect(() =>
        guardFor(as, { pqc, validationMode: 'introspection', introspectionLocalCheck: false })
      ).toThrow(/introspectionLocalCheck/);
    }
  );

  it("starts with pqc: 'off', or unset, and no introspection credentials", () => {
    expect(() => guardFor(as, { pqc: 'off', introspectionClient: undefined })).not.toThrow();
    expect(() => guardFor(as, { introspectionClient: undefined })).not.toThrow();
  });

  it("logs the pqc: 'accept' choice through the Fastify plugin's logger", async () => {
    const lines: string[] = [];
    const app = Fastify({
      logger: { level: 'warn', stream: { write: (line: string) => lines.push(line) } },
    });
    await app.register(resourceGuardPlugin, {
      resource: RESOURCE,
      authorizationServer: ISSUER,
      introspectionClient: CLIENT,
      pqc: 'accept',
      fetch: as.fetch,
    });
    await app.ready();
    await app.close();
    expect(lines.filter((line) => line.includes("pqc is 'accept'"))).toHaveLength(1);
  });
});
