import {
  createHash,
  generateKeyPairSync,
  type KeyObject,
  sign as nodeSign,
} from 'node:crypto';

import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import Fastify from 'fastify';
import {
  base64url,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import type {
  FetchLike,
  PqcMode,
  ResourceGuardConfig,
  ValidatedToken,
} from '../types';
import { ResourceGuard } from './core';
import {
  IntrospectionError,
  InvalidTokenError,
  MissingTokenError,
  ResourceGuardConfigError,
} from './errors';
import { resourceGuardPlugin } from './fastify-plugin';
import { IntrospectionValidator } from './introspection-validator';
import { JwtValidator } from './jwt-validator';
import {
  type CheckedKey,
  SIGNATURE_CHECK_CACHE_SIZE,
  SignatureCheckCache,
  type SignatureOutcome,
} from './pqc';
import { slhDsaVerifier } from './slh-dsa';

/**
 * The post-quantum check of a hybrid token (#741): the `pqc` option, the
 * detached ML-DSA signature and where it comes from (the `PQC-Signature`
 * field, the guard's cache, introspection, the reference endpoint: ADR-022
 * §4, #1234), the ML-DSA key taken from the JWKS by `pqc_kid`, and the
 * classical path left as it was.
 */

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com';
const JWKS_URI = `${ISSUER}/.well-known/jwks.json`;
const INTROSPECT = `${ISSUER}/oauth/introspect`;
const METADATA = `${ISSUER}/.well-known/oauth-authorization-server`;
const REFERENCE = `${ISSUER}/pqc/signature`;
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

function akpJwk(
  publicKey: Uint8Array,
  kid: string | undefined,
  alg = 'ML-DSA-65'
): JWK {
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
const hybridJwks = (): { keys: JWK[] } => ({
  keys: [edJwk, akpJwk(mlDsa.publicKey, ML_KID)],
});

beforeAll(async () => {
  const pair = await generateKeyPair('EdDSA', { extractable: true });
  edPrivateKey = pair.privateKey;
  edJwk = {
    ...(await exportJWK(pair.publicKey)),
    alg: 'EdDSA',
    kid: ED_KID,
    use: 'sig',
  };
});

afterEach(() => {
  vi.useRealTimers();
});

const CLAIMS = { sub: 'user-1', client_id: 'client-1', scope: 'mcp:read' };

/** An access token signed with Ed25519 alone, its header extended by `header`. */
async function classicalToken(
  header: Record<string, unknown> = {}
): Promise<string> {
  return new SignJWT(CLAIMS)
    .setProtectedHeader({ alg: 'EdDSA', kid: ED_KID, typ: 'at+jwt', ...header })
    .setIssuedAt()
    .setIssuer(ISSUER)
    .setAudience(RESOURCE)
    .setExpirationTime('300s')
    .sign(edPrivateKey);
}

/** A detached ML-DSA-65 signature over `token`'s signing input. */
function detachedSignature(
  token: string,
  secretKey: Uint8Array = mlDsa.secretKey
): string {
  const signingInput = new TextEncoder().encode(
    token.slice(0, token.lastIndexOf('.'))
  );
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

/** The base64url SHA-256 digest of a token's JWS Signing Input, computed apart from the guard. */
function digestOf(token: string): string {
  return createHash('sha256')
    .update(token.slice(0, token.lastIndexOf('.')), 'ascii')
    .digest('base64url');
}

/** `signature` (base64url) as a `PQC-Signature` field value: an RFC 9651 Byte Sequence. */
function field(signature: string): string {
  return `:${Buffer.from(signature, 'base64url').toString('base64')}:`;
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
 * An authorization server: its JWKS, an introspection endpoint that answers
 * `active` for every token and hands out the detached signature registered
 * for it, and the reference endpoint that hands out the same signature by the
 * digest of the token's signing input, `404` for one it does not have, as
 * QAuth's do. Its RFC 8414 metadata is `404` unless `metadata` gives one.
 */
function authorizationServer(options: {
  /** The JWKS served; throwing makes the fetch fail, as an outage does. */
  jwks: () => { keys: JWK[] };
  signatures?: Map<string, string>;
  active?: boolean;
  pqcAlg?: string;
  introspectionStatus?: number;
  /** Whether introspection hands out the signature; the reference endpoint always does. */
  introspectionDelivers?: boolean;
  /** The hash-based signature of each token that has one (#1249), handed out beside the ML-DSA one. */
  hbsSignatures?: Map<string, string>;
  /** The algorithm reported with the hash-based signature. */
  hbsAlg?: string;
  /** Whether introspection hands out the hash-based signature; the reference endpoint always does. */
  introspectionDeliversHbs?: boolean;
  /** The metadata document served at the RFC 8414 path. */
  metadata?: Record<string, unknown>;
  /** Where the reference endpoint is served. */
  referenceUrl?: string;
  /** A status the reference endpoint answers with instead of its own. */
  referenceStatus?: number;
  /** The reference endpoint cannot be reached. */
  referenceDown?: boolean;
  /** Members an active introspection answer carries besides its own. */
  introspectionMembers?: Record<string, unknown>;
}) {
  const calls: Call[] = [];
  /** The hash-based members of an answer for `token`, when the AS keeps its signature. */
  const hashBasedMembers = (
    token: string | undefined
  ): Record<string, unknown> => {
    const signature =
      token === undefined ? undefined : options.hbsSignatures?.get(token);
    return signature === undefined
      ? {}
      : {
          pqc_hbs_signature: signature,
          pqc_hbs_alg: options.hbsAlg ?? 'SLH-DSA-SHA2-128f',
        };
  };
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
    const referenceUrl = options.referenceUrl ?? REFERENCE;
    if (url === JWKS_URI) {
      body = options.jwks();
    } else if (url === METADATA) {
      status = options.metadata === undefined ? 404 : 200;
      body = options.metadata ?? { title: 'Not Found' };
    } else if (url.startsWith(`${referenceUrl}?`)) {
      if (options.referenceDown === true) throw new TypeError('fetch failed');
      const digest = new URL(url).searchParams.get('digest');
      const token = [...(options.signatures?.keys() ?? [])].find(
        (candidate) => digestOf(candidate) === digest
      );
      const signature =
        token === undefined ? undefined : options.signatures?.get(token);
      status = options.referenceStatus ?? (signature === undefined ? 404 : 200);
      body =
        status === 200 && signature !== undefined
          ? {
              pqc_signature: signature,
              pqc_alg: options.pqcAlg ?? 'ML-DSA-65',
              ...hashBasedMembers(token),
            }
          : { title: 'Not Found' };
    } else if (url === INTROSPECT) {
      status = options.introspectionStatus ?? 200;
      const token = new URLSearchParams(init?.body ?? '').get('token') ?? '';
      const signature =
        options.introspectionDelivers === false
          ? undefined
          : options.signatures?.get(token);
      body =
        options.active === false
          ? { active: false }
          : {
              active: true,
              ...CLAIMS,
              iss: ISSUER,
              aud: RESOURCE,
              token_type: 'Bearer',
              ...options.introspectionMembers,
              ...(signature === undefined
                ? {}
                : {
                    pqc_signature: signature,
                    pqc_alg: options.pqcAlg ?? 'ML-DSA-65',
                  }),
              ...(options.introspectionDelivers === false ||
              options.introspectionDeliversHbs === false
                ? {}
                : hashBasedMembers(token)),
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
    introspections: () =>
      calls.filter((call) => call.url === INTROSPECT).length,
    jwksFetches: () => calls.filter((call) => call.url === JWKS_URI).length,
    metadataReads: () => calls.filter((call) => call.url === METADATA).length,
    references: () =>
      calls.filter((call) =>
        call.url.startsWith(`${options.referenceUrl ?? REFERENCE}?`)
      ).length,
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

async function refusalReason(
  guard: ResourceGuard,
  token: string,
  pqcSignature?: string | string[]
): Promise<string | undefined> {
  try {
    await guard.authenticate(`Bearer ${token}`, [], { pqcSignature });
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
  signatures.set(
    tamperedSignature.token,
    tampered(tamperedSignature.signature)
  );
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
    await compareWithClassical(hybridJwks, {
      pqc: 'off',
      validationMode: 'introspection',
    });
  });

  it('marks no token pqcVerified, and fetches no signature', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
    });
    const validated = await guardFor(as, { pqc: 'off' }).authenticate(
      `Bearer ${token}`
    );
    expect(validated.pqcVerified).toBe(false);
    expect(as.introspections()).toBe(0);
  });
});

describe('pqc unset: the issuer decides', () => {
  it('validates every token exactly as before against a JWKS without an AKP key (jwt mode)', async () => {
    await compareWithClassical(classicalJwks, {});
  });

  it('validates every token exactly as before against a JWKS without an AKP key (introspection mode)', async () => {
    await compareWithClassical(classicalJwks, {
      validationMode: 'introspection',
    });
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
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
    });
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

  it('verifies a hybrid token by reference without introspection credentials, and logs nothing', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
    });
    const logger = { warn: vi.fn(), error: vi.fn() };
    const guard = guardFor(as, { introspectionClient: undefined, logger });
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    expect(await refusalReason(guard, await classicalToken())).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
    expect(logger.error).not.toHaveBeenCalled();
    expect(logger.warn).not.toHaveBeenCalled();
    expect(as.introspections()).toBe(0);
    expect(as.references()).toBe(1);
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
    const guard = guardFor(as, {
      validationMode: 'introspection',
      jwksCacheTtlMs: 1_000,
    });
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
    const validated = await guardFor(as, {
      validationMode: 'introspection',
    }).authenticate(`Bearer ${token}`);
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
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
    });
    const validated = await guardFor(as, { pqc: 'accept' }).authenticate(
      `Bearer ${token}`
    );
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
      await refusalReason(
        guardFor(as, { pqc: 'accept', validationMode: 'introspection' }),
        token
      )
    ).toBe('post-quantum signature verification failed');
  });

  it('refuses a hybrid token whose signature neither introspection nor the endpoint delivers', async () => {
    const { token } = await hybridToken();
    const as = authorizationServer({ jwks: hybridJwks });
    const guard = guardFor(as, { pqc: 'accept' });
    expect(await refusalReason(guard, token)).toBe(
      'post-quantum signature unavailable'
    );
    // Kept as missing until the token expires: refused again without asking.
    expect(await refusalReason(guard, token)).toBe(
      'post-quantum signature unavailable'
    );
    expect(as.introspections()).toBe(1);
    expect(as.references()).toBe(1);
  });

  it('refuses a signature made with another ML-DSA key', async () => {
    const { token } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([
        [token, detachedSignature(token, otherMlDsa.secretKey)],
      ]),
    });
    expect(await refusalReason(guardFor(as, { pqc: 'accept' }), token)).toBe(
      'post-quantum signature verification failed'
    );
  });
});

describe("pqc: 'required'", () => {
  it('refuses a classical-only token', async () => {
    const as = authorizationServer({ jwks: hybridJwks });
    expect(
      await refusalReason(
        guardFor(as, { pqc: 'required' }),
        await classicalToken()
      )
    ).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
  });

  it('refuses a classical-only token even from an issuer that publishes no ML-DSA key', async () => {
    const as = authorizationServer({ jwks: classicalJwks });
    expect(
      await refusalReason(
        guardFor(as, { pqc: 'required' }),
        await classicalToken()
      )
    ).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
  });

  it('accepts a hybrid token, with the claims of the JWT in jwt mode', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
    });
    const validated = await guardFor(as, { pqc: 'required' }).authenticate(
      `Bearer ${token}`
    );
    expect(validated).toMatchObject({
      pqcVerified: true,
      sub: CLAIMS.sub,
      issuer: ISSUER,
    });
    expect(validated.raw['pqc_signature']).toBeUndefined();
  });

  it('accepts a hybrid token, with the claims of introspection in introspection mode', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
    });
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
    expect(await refusalReason(guard, unknown.token)).toBe(
      'no matching post-quantum key'
    );
    expect(as.jwksFetches()).toBe(1);
    vi.setSystemTime(start + 30_000);
    expect(await refusalReason(guard, unknown.token)).toBe(
      'no matching post-quantum key'
    );
    expect(as.jwksFetches()).toBe(1);
    vi.setSystemTime(start + 61_000);
    expect(await refusalReason(guard, unknown.token)).toBe(
      'no matching post-quantum key'
    );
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
    signatures.set(
      rotated.token,
      detachedSignature(rotated.token, otherMlDsa.secretKey)
    );
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = Date.now();
    vi.setSystemTime(start);
    await expect(
      guard.authenticate(`Bearer ${current.token}`)
    ).resolves.toMatchObject({
      pqcVerified: true,
    });
    jwks = {
      keys: [...hybridJwks().keys, akpJwk(otherMlDsa.publicKey, 'mldsa-2')],
    };
    // Within the cache lifetime: only the unknown `pqc_kid` fetches the set again.
    vi.setSystemTime(start + 61_000);
    await expect(
      guard.authenticate(`Bearer ${rotated.token}`)
    ).resolves.toMatchObject({
      pqcVerified: true,
    });
    expect(as.jwksFetches()).toBe(2);
  });

  it('refuses a token whose pqc_kid is denied, before any fetch', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
    });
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
        keys: [
          edJwk,
          akpJwk(mlDsa.publicKey, 'a'),
          akpJwk(otherMlDsa.publicKey, 'b'),
        ],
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
      'post-quantum algorithm reported with the signature does not match the token'
    );
  });

  it('refuses an unknown carrier version and algorithm before any introspection call', async () => {
    const as = authorizationServer({ jwks: hybridJwks });
    const guard = guardFor(as, { pqc: 'required' });
    for (const header of [
      { pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.2' },
      { pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1' },
      // v1-rc.0 has no hash-based signature (#1249).
      { pqc_hbs_alg: 'SLH-DSA-SHA2-128f', pqc_hbs_kid: 'slhdsa-1' },
      { pqc_hbs_kid: 'slhdsa-1' },
    ]) {
      const version = await hybridToken(header);
      expect(
        await refusalReason(guard, version.token),
        JSON.stringify(header)
      ).toBe('unsupported post-quantum carrier version');
    }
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
    keys: [
      ...hybridJwks().keys,
      akpJwk(mlDsa87.publicKey, ML87_KID, 'ML-DSA-87'),
    ],
  });

  /** A token whose header is extended by `header`, its half signed by the ML-DSA-87 key. */
  async function hybrid87Token(header: Record<string, unknown> = {}) {
    const token = await classicalToken({
      pqc_ver: HYBRID_ID,
      pqc_alg: 'ML-DSA-87',
      pqc_kid: ML87_KID,
      ...header,
    });
    const signingInput = new TextEncoder().encode(
      token.slice(0, token.lastIndexOf('.'))
    );
    return {
      token,
      signature: base64url.encode(
        ml_dsa87.sign(signingInput, mlDsa87.secretKey)
      ),
    };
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
        guardFor(as, { pqc: 'required', validationMode }).authenticate(
          `Bearer ${token}`
        )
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
      'post-quantum algorithm reported with the signature does not match the token'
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
      const as = authorizationServer({
        jwks: hybridJwks,
        signatures: new Map([[token, bad]]),
      });
      expect(
        await refusalReason(guardFor(as, { pqc: 'required' }), token)
      ).toBe('post-quantum signature verification failed');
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
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
    });
    const guard = guardFor(as, { pqc: 'required' });
    for (let request = 0; request < 3; request += 1) {
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
    }
    expect(as.introspections()).toBe(1);
  });

  it('checks a kept signature against the key of the moment: a replaced ML-DSA key refuses it', async () => {
    const { token, signature } = await hybridToken();
    let jwks = hybridJwks();
    const as = authorizationServer({
      jwks: () => jwks,
      signatures: new Map([[token, signature]]),
    });
    const guard = guardFor(as, { pqc: 'required', jwksCacheTtlMs: 60_000 });
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = Date.now();
    vi.setSystemTime(start);
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    jwks = { keys: [edJwk, akpJwk(otherMlDsa.publicKey, ML_KID)] };
    vi.setSystemTime(start + 61_000);
    expect(await refusalReason(guard, token)).toBe(
      'post-quantum signature verification failed'
    );
    expect(as.introspections()).toBe(1);
    expect(as.jwksFetches()).toBe(2);
  });

  it('keeps a signature that did not verify, so the token is refused without asking again', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, tampered(signature)]]),
    });
    const guard = guardFor(as, { pqc: 'accept' });
    expect(await refusalReason(guard, token)).toBe(
      'post-quantum signature verification failed'
    );
    expect(await refusalReason(guard, token)).toBe(
      'post-quantum signature verification failed'
    );
    expect(as.introspections()).toBe(1);
    // A PQC-Signature field that verifies still replaces it.
    await expect(
      guard.authenticate(`Bearer ${token}`, [], {
        pqcSignature: field(signature),
      })
    ).resolves.toMatchObject({ pqcVerified: true });
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    expect(as.introspections()).toBe(1);
  });

  it('checks the signature once in introspection mode, which introspects every request', async () => {
    const { token, signature } = await hybridToken();
    const signatures = new Map([[token, signature]]);
    const as = authorizationServer({ jwks: hybridJwks, signatures });
    const guard = guardFor(as, {
      pqc: 'required',
      validationMode: 'introspection',
    });
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    // The outcome is kept, not verified again from the next answer (#1249).
    signatures.set(token, tampered(signature));
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    expect(as.introspections()).toBe(2);
  });

  it('keeps nothing from an introspection answer without the signature, so the next answer decides', async () => {
    const { token, signature } = await hybridToken();
    const signatures = new Map<string, string>();
    const as = authorizationServer({ jwks: hybridJwks, signatures });
    const guard = guardFor(as, {
      pqc: 'required',
      validationMode: 'introspection',
    });
    // The AS's signature store did not answer: active, without the signature.
    expect(await refusalReason(guard, token)).toBe(
      'post-quantum signature unavailable'
    );
    signatures.set(token, signature);
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
  });

  it('shares one introspection call among concurrent requests with a new token', async () => {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
    });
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
    await expect(guard.authenticate(`Bearer ${token}`)).rejects.toBeInstanceOf(
      IntrospectionError
    );
    delete options.introspectionStatus;
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    expect(as.introspections()).toBe(2);
  });

  it('gives every introspection call a deadline, and answers a timeout as an IntrospectionError', async () => {
    const timeout = new DOMException(
      'The operation was aborted due to timeout',
      'TimeoutError'
    );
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

  describe('SignatureCheckCache', () => {
    const key: CheckedKey = {
      alg: 'ML-DSA-65',
      kid: ML_KID,
      digest: 'pub-digest',
    };
    const verified: SignatureOutcome = { verified: true, key };
    const refused: SignatureOutcome = {
      verified: false,
      reason: 'post-quantum signature unavailable',
    };
    const later = (): number => Math.floor(Date.now() / 1000) + 300;

    it('keeps outcomes under the digest of their token, never the token or a signature', async () => {
      const cache = new SignatureCheckCache();
      const digest = await cache.keyOf('header.payload.signature');
      expect(digest).toBe(await cache.keyOf('header.payload.signature'));
      expect(digest).not.toContain('payload');
      expect(digest).toMatch(/^[A-Za-z0-9_-]{43}$/);
      cache.keep(digest, { mlDsa: verified, hashBased: refused }, later());
      expect(cache.get(digest)).toMatchObject({
        mlDsa: verified,
        hashBased: refused,
      });
    });

    it('keeps nothing for a token without exp', () => {
      const cache = new SignatureCheckCache();
      cache.keep('a', { mlDsa: verified, hashBased: undefined }, undefined);
      cache.keepPresented('b', verified, undefined);
      expect(cache.size).toBe(0);
    });

    it('forgets an outcome once its token expires, or when told to', () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      const cache = new SignatureCheckCache();
      const now = Date.now();
      vi.setSystemTime(now);
      cache.keep(
        'a',
        { mlDsa: verified, hashBased: undefined },
        Math.floor(now / 1000) + 10
      );
      cache.keep(
        'b',
        { mlDsa: verified, hashBased: undefined },
        Math.floor(now / 1000) + 60
      );
      expect(cache.get('a')).toBeDefined();
      vi.setSystemTime(now + 11_000);
      expect(cache.get('a')).toBeUndefined();
      cache.forget('b');
      expect(cache.get('b')).toBeUndefined();
      expect(cache.size).toBe(0);
    });

    it('forgets a shared check once it settles, failed or not', async () => {
      const cache = new SignatureCheckCache();
      const calls: string[] = [];
      const failing = () => {
        calls.push('fail');
        return Promise.reject(new Error('down'));
      };
      await expect(
        Promise.all([
          cache.checkOnce('a', failing),
          cache.checkOnce('a', failing),
        ])
      ).rejects.toThrow('down');
      expect(calls).toEqual(['fail']);
      const checks = { mlDsa: verified, hashBased: undefined };
      await expect(cache.checkOnce('a', async () => checks)).resolves.toBe(
        checks
      );
    });

    it("fills only what is not kept: a source's outcome replaces nothing, a field's replaces the ML-DSA one", () => {
      const cache = new SignatureCheckCache();
      cache.keepPresented('a', verified, later());
      cache.keep('a', { mlDsa: refused, hashBased: refused }, later());
      expect(cache.get('a')).toMatchObject({
        mlDsa: verified,
        hashBased: refused,
      });
      cache.keep('b', { mlDsa: refused, hashBased: undefined }, later());
      cache.keep('b', { mlDsa: verified, hashBased: undefined }, later());
      expect(cache.get('b')).toMatchObject({ mlDsa: refused });
      cache.keepPresented('b', verified, later());
      expect(cache.get('b')).toMatchObject({ mlDsa: verified });
    });

    it('holds at most its bound, dropping the outcome kept longest', () => {
      expect(SIGNATURE_CHECK_CACHE_SIZE).toBe(1_000);
      const cache = new SignatureCheckCache(2);
      for (const name of ['a', 'b', 'c']) {
        cache.keep(name, { mlDsa: verified, hashBased: undefined }, later());
      }
      expect(cache.size).toBe(2);
      expect(cache.get('a')).toBeUndefined();
      expect(cache.get('b')).toBeDefined();
      expect(cache.get('c')).toBeDefined();
    });
  });
});

describe('where the detached signature comes from (ADR-022 §4, #1234)', () => {
  /** A hybrid token whose signature the AS keeps, and an AS that serves it. */
  async function served(
    options: Partial<Parameters<typeof authorizationServer>[0]> = {}
  ): Promise<{
    token: string;
    signature: string;
    as: ReturnType<typeof authorizationServer>;
  }> {
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: hybridJwks,
      signatures: new Map([[token, signature]]),
      ...options,
    });
    return { token, signature, as };
  }

  describe('1. the PQC-Signature field', () => {
    it('verifies the signature it carries, asking no source', async () => {
      const { token, signature, as } = await served();
      for (const introspectionClient of [CLIENT, undefined]) {
        const guard = guardFor(as, { pqc: 'required', introspectionClient });
        await expect(
          guard.authenticate(`Bearer ${token}`, [], {
            pqcSignature: field(signature),
          })
        ).resolves.toMatchObject({ pqcVerified: true });
      }
      expect(as.introspections()).toBe(0);
      expect(as.references()).toBe(0);
      expect(as.metadataReads()).toBe(0);
    });

    it('takes the Byte Sequence without padding, and with spaces around it', async () => {
      const { token, signature, as } = await served();
      const guard = guardFor(as, { pqc: 'required' });
      const unpadded = `  ${field(signature).replace(/=+:$/, ':')} `;
      await expect(
        guard.authenticate(`Bearer ${token}`, [], { pqcSignature: unpadded })
      ).resolves.toMatchObject({ pqcVerified: true });
      // A field given as the list of its lines, one line long.
      await expect(
        guardFor(as, { pqc: 'required' }).authenticate(`Bearer ${token}`, [], {
          pqcSignature: [field(signature)],
        })
      ).resolves.toMatchObject({ pqcVerified: true });
      expect(as.introspections() + as.references()).toBe(0);
    });

    it('refuses a field that does not verify, even when introspection and the endpoint would answer', async () => {
      const { token, signature, as } = await served();
      for (const introspectionClient of [CLIENT, undefined]) {
        const guard = guardFor(as, { pqc: 'required', introspectionClient });
        expect(
          await refusalReason(guard, token, field(tampered(signature)))
        ).toBe('post-quantum signature verification failed');
        // A signature of another token, or made with another key.
        const other = await hybridToken({ jti: 'another-token' });
        expect(await refusalReason(guard, token, field(other.signature))).toBe(
          'post-quantum signature verification failed'
        );
        expect(
          await refusalReason(
            guard,
            token,
            field(detachedSignature(token, otherMlDsa.secretKey))
          )
        ).toBe('post-quantum signature verification failed');
      }
      expect(as.introspections()).toBe(0);
      expect(as.references()).toBe(0);
    });

    it('refuses a field that does not verify even when the guard keeps a good signature', async () => {
      const { token, signature, as } = await served();
      const guard = guardFor(as, {
        pqc: 'required',
        introspectionClient: undefined,
      });
      await guard.authenticate(`Bearer ${token}`);
      expect(
        await refusalReason(guard, token, field(tampered(signature)))
      ).toBe('post-quantum signature verification failed');
      // The kept signature still serves a request without the field.
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
      expect(as.references()).toBe(1);
    });

    it('refuses a field that does not parse, asking no source', async () => {
      const { token, signature, as } = await served();
      const guard = guardFor(as, { pqc: 'required' });
      const base64 = Buffer.from(signature, 'base64url').toString('base64');
      const malformed: (string | string[])[] = [
        '',
        base64,
        // The base64url alphabet is not base64's.
        `:${base64.slice(0, 8)}-_${base64.slice(10)}:`,
        `:${base64}`,
        `${base64}:`,
        `"${base64}"`,
        `:${base64}:;alg=ML-DSA-65`,
        `:${base64}:, :${base64}:`,
        [field(signature), field(signature)],
        `:${base64.replace(/=+$/, '')}A=:`,
        ':A:',
        '::',
        `:${base64}:\tx`,
        `:${'A'.repeat(20_000)}:`,
      ];
      for (const value of malformed) {
        expect(
          await refusalReason(guard, token, value),
          JSON.stringify(value).slice(0, 40)
        ).toBe('PQC-Signature field is not a byte sequence');
      }
      expect(as.introspections()).toBe(0);
      expect(as.references()).toBe(0);
    });

    it('refuses a field longer than the asserted algorithm signs, before verifying it', async () => {
      const { token, signature, as } = await served();
      const guard = guardFor(as, { pqc: 'required' });
      const longer = Buffer.concat([
        Buffer.from(signature, 'base64url'),
        Buffer.alloc(3),
      ]);
      expect(
        await refusalReason(guard, token, `:${longer.toString('base64')}:`)
      ).toBe('post-quantum signature verification failed');
      expect(as.references()).toBe(0);
    });

    it('reaches the guard from the Fastify plugin, in requireBearer and requireScopes', async () => {
      const { token, signature, as } = await served();
      const app = Fastify();
      await app.register(resourceGuardPlugin, {
        resource: RESOURCE,
        authorizationServer: ISSUER,
        pqc: 'required',
        logger: SILENT,
        fetch: as.fetch,
      });
      app.get('/bearer', { preHandler: app.requireBearer }, async () => ({
        ok: true,
      }));
      app.get(
        '/scoped',
        { preHandler: app.requireScopes('mcp:read') },
        async () => ({ ok: true })
      );
      for (const url of ['/bearer', '/scoped']) {
        const accepted = await app.inject({
          method: 'GET',
          url,
          headers: {
            authorization: `Bearer ${token}`,
            'pqc-signature': field(signature),
          },
        });
        expect(accepted.statusCode, url).toBe(200);
        const refused = await app.inject({
          method: 'GET',
          url,
          headers: {
            authorization: `Bearer ${token}`,
            'pqc-signature': field(tampered(signature)),
          },
        });
        expect(refused.statusCode, url).toBe(401);
        expect(refused.json(), url).toEqual({
          error: 'invalid_token',
          error_description: 'post-quantum signature verification failed',
        });
      }
      expect(as.introspections() + as.references()).toBe(0);
      await app.close();
    });

    it('keeps a field that verified for the requests that follow without it', async () => {
      const { token, signature, as } = await served();
      const guard = guardFor(as, { pqc: 'required' });
      await guard.authenticate(`Bearer ${token}`, [], {
        pqcSignature: field(signature),
      });
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
      expect(as.introspections()).toBe(0);
      expect(as.references()).toBe(0);
    });

    it('is not read in introspection mode', async () => {
      const { token, as } = await served();
      const guard = guardFor(as, {
        pqc: 'required',
        validationMode: 'introspection',
      });
      await expect(
        guard.authenticate(`Bearer ${token}`, [], {
          pqcSignature: 'not a byte sequence',
        })
      ).resolves.toMatchObject({ pqcVerified: true });
      expect(as.introspections()).toBe(1);
      expect(as.references()).toBe(0);
    });

    it('is not read without an access token in Authorization', async () => {
      const { token, signature, as } = await served();
      const guard = guardFor(as, { pqc: 'required' });
      for (const authorization of [
        undefined,
        '',
        'Basic abc',
        `DPoP ${token}`,
      ]) {
        for (const pqcSignature of ['not a byte sequence', field(signature)]) {
          await expect(
            guard.authenticate(authorization, [], { pqcSignature })
          ).rejects.toBeInstanceOf(MissingTokenError);
        }
      }
      expect(as.calls).toEqual([]);
    });

    it('is not read for a token that asserts no post-quantum signature, or with pqc off', async () => {
      const { token, as } = await served();
      const classical = await classicalToken();
      await expect(
        guardFor(as, { pqc: 'accept' }).authenticate(
          `Bearer ${classical}`,
          [],
          {
            pqcSignature: 'not a byte sequence',
          }
        )
      ).resolves.toMatchObject({ pqcVerified: false });
      await expect(
        guardFor(as, { pqc: 'off' }).authenticate(`Bearer ${token}`, [], {
          pqcSignature: 'not a byte sequence',
        })
      ).resolves.toMatchObject({ pqcVerified: false });
      expect(as.introspections() + as.references()).toBe(0);
    });
  });

  describe('2. the kept signature, 3. introspection, 4. the reference endpoint', () => {
    it('asks introspection before the endpoint when it has credentials', async () => {
      const { token, as } = await served();
      const guard = guardFor(as, { pqc: 'required' });
      await guard.authenticate(`Bearer ${token}`);
      await guard.authenticate(`Bearer ${token}`);
      expect(as.introspections()).toBe(1);
      expect(as.references()).toBe(0);
    });

    it('asks the endpoint when introspection answers without a signature', async () => {
      const { token, as } = await served({ introspectionDelivers: false });
      const guard = guardFor(as, { pqc: 'required' });
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
      await guard.authenticate(`Bearer ${token}`);
      expect(as.introspections()).toBe(1);
      expect(as.references()).toBe(1);
    });

    it('refuses a token introspection reports bound, as it did before #667', async () => {
      for (const members of [
        { token_type: 'DPoP' },
        { cnf: { jkt: 'A'.repeat(43) } },
        { token_type: 'DPoP', cnf: { jkt: 'A'.repeat(43) } },
      ]) {
        const { token, as } = await served({ introspectionMembers: members });
        const refused = await refusalReason(
          guardFor(as, { pqc: 'required' }),
          token
        );
        expect(refused).toBeDefined();
        expect(as.references()).toBe(0);
      }
    });

    it('asks no endpoint for a token introspection reports inactive', async () => {
      const { token, as } = await served({ active: false });
      expect(
        await refusalReason(guardFor(as, { pqc: 'required' }), token)
      ).toBe('token is not active');
      expect(as.references()).toBe(0);
    });

    it('verifies a hybrid token by reference with no credentials, once per token', async () => {
      const { token, as } = await served();
      const guard = guardFor(as, { introspectionClient: undefined });
      for (let request = 0; request < 3; request += 1) {
        await expect(
          guard.authenticate(`Bearer ${token}`)
        ).resolves.toMatchObject({
          pqcVerified: true,
          sub: 'user-1',
        });
      }
      expect(as.references()).toBe(1);
      expect(as.metadataReads()).toBe(1);
      expect(as.introspections()).toBe(0);
      const reference = as.calls.find((call) =>
        call.url.startsWith(`${REFERENCE}?`)
      );
      // Keyed by the SHA-256 digest of the JWS Signing Input, never the token.
      expect(reference?.url).toBe(`${REFERENCE}?digest=${digestOf(token)}`);
      expect(reference?.method).toBe('GET');
      expect(reference?.headers).not.toHaveProperty('authorization');
      expect(JSON.stringify(as.calls)).not.toContain(
        token.slice(token.lastIndexOf('.') + 1)
      );
    });

    it('shares one call to the endpoint among concurrent requests with a new token', async () => {
      const { token, as } = await served();
      let release: () => void = () => undefined;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const guard = guardFor(
        {
          fetch: async (input, init) => {
            if (String(input).startsWith(`${REFERENCE}?`)) await gate;
            return as.fetch(input, init);
          },
        },
        { pqc: 'required', introspectionClient: undefined }
      );
      const requests = [0, 1, 2].map(() =>
        guard.authenticate(`Bearer ${token}`)
      );
      await new Promise((resolve) => setTimeout(resolve, 50));
      release();
      for (const validated of await Promise.all(requests)) {
        expect(validated.pqcVerified).toBe(true);
      }
      expect(as.references()).toBe(1);
      expect(as.metadataReads()).toBe(1);
    });

    it('refuses a token the endpoint answers 404 for as missing its signature, without asking again', async () => {
      const { token } = await hybridToken();
      const as = authorizationServer({ jwks: hybridJwks });
      const guard = guardFor(as, {
        pqc: 'required',
        introspectionClient: undefined,
      });
      expect(await refusalReason(guard, token)).toBe(
        'post-quantum signature unavailable'
      );
      expect(await refusalReason(guard, token)).toBe(
        'post-quantum signature unavailable'
      );
      expect(as.references()).toBe(1);
    });

    it('refuses a signature from the endpoint that does not verify, or under another algorithm', async () => {
      const { token, signature } = await hybridToken();
      const tamperedAs = authorizationServer({
        jwks: hybridJwks,
        signatures: new Map([[token, tampered(signature)]]),
      });
      expect(
        await refusalReason(
          guardFor(tamperedAs, { introspectionClient: undefined }),
          token
        )
      ).toBe('post-quantum signature verification failed');
      const otherAlgAs = authorizationServer({
        jwks: hybridJwks,
        signatures: new Map([[token, signature]]),
        pqcAlg: 'ML-DSA-87',
      });
      expect(
        await refusalReason(
          guardFor(otherAlgAs, { introspectionClient: undefined }),
          token
        )
      ).toBe(
        'post-quantum algorithm reported with the signature does not match the token'
      );
    });

    it.each([
      [
        'cannot be reached',
        { referenceDown: true },
        /post-quantum signature endpoint unreachable/,
      ],
      ['answers 503', { referenceStatus: 503 }, /failed with status 503/],
      ['answers 500', { referenceStatus: 500 }, /failed with status 500/],
      ['redirects', { referenceStatus: 302 }, /failed with status 302/],
      ['answers 429', { referenceStatus: 429 }, /failed with status 429/],
    ] as const)(
      'answers an endpoint that %s as an outage, keeping nothing',
      async (_case, failure, message) => {
        const { token, signature } = await hybridToken();
        const options: Parameters<typeof authorizationServer>[0] = {
          jwks: hybridJwks,
          signatures: new Map([[token, signature]]),
          ...failure,
        };
        const as = authorizationServer(options);
        const guard = guardFor(as, {
          pqc: 'required',
          introspectionClient: undefined,
        });
        const refused = await guard
          .authenticate(`Bearer ${token}`)
          .catch((error: unknown) => error);
        expect(refused).toBeInstanceOf(IntrospectionError);
        expect((refused as Error).message).toMatch(message);
        delete options.referenceDown;
        delete options.referenceStatus;
        await expect(
          guard.authenticate(`Bearer ${token}`)
        ).resolves.toMatchObject({
          pqcVerified: true,
        });
        expect(as.references()).toBe(2);
      }
    );

    it('answers a malformed answer and a timeout as an outage', async () => {
      const { token } = await hybridToken();
      const as = authorizationServer({ jwks: hybridJwks });
      const timeout = new DOMException(
        'The operation was aborted due to timeout',
        'TimeoutError'
      );
      const signals: (AbortSignal | undefined)[] = [];
      const answers: Record<
        string,
        () => Promise<Awaited<ReturnType<FetchLike>>>
      > = {
        'not JSON': async () => ({
          ok: true,
          status: 200,
          json: async () => {
            throw new SyntaxError('Unexpected token');
          },
          text: async () => '<html>',
        }),
        'a JSON array': async () => ({
          ok: true,
          status: 200,
          json: async () => [],
          text: async () => '[]',
        }),
        'an object without a signature': async () => ({
          ok: true,
          status: 200,
          json: async () => ({}),
          text: async () => '{}',
        }),
        'a signature that is not a string': async () => ({
          ok: true,
          status: 200,
          json: async () => ({ pqc_signature: 42, pqc_alg: 'ML-DSA-65' }),
          text: async () => '',
        }),
        'a timeout': async () => {
          throw timeout;
        },
      };
      const expected: Record<string, string> = {
        'not JSON': 'malformed post-quantum signature response',
        'a JSON array': 'malformed post-quantum signature response',
        'an object without a signature':
          'malformed post-quantum signature response',
        'a signature that is not a string':
          'malformed post-quantum signature response',
        'a timeout': 'post-quantum signature request timed out',
      };
      for (const [name, answer] of Object.entries(answers)) {
        const guard = guardFor(
          {
            fetch: async (input, init) => {
              if (!String(input).startsWith(`${REFERENCE}?`))
                return as.fetch(input, init);
              signals.push(init?.signal);
              return answer();
            },
          },
          { pqc: 'required', introspectionClient: undefined }
        );
        await expect(
          guard.authenticate(`Bearer ${token}`),
          name
        ).rejects.toThrow(new IntrospectionError(expected[name] as string));
      }
      expect(signals[0]).toBeInstanceOf(AbortSignal);
    });

    it('keeps no 404 over a signature a concurrent request verified in its field', async () => {
      const { token, signature } = await hybridToken();
      const as = authorizationServer({ jwks: hybridJwks });
      let release: () => void = () => undefined;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const guard = guardFor(
        {
          fetch: async (input, init) => {
            if (String(input).startsWith(`${REFERENCE}?`)) await gate;
            return as.fetch(input, init);
          },
        },
        { pqc: 'required', introspectionClient: undefined }
      );
      const withoutField = refusalReason(guard, token);
      await new Promise((resolve) => setTimeout(resolve, 50));
      await expect(
        guard.authenticate(`Bearer ${token}`, [], {
          pqcSignature: field(signature),
        })
      ).resolves.toMatchObject({ pqcVerified: true });
      release();
      expect(await withoutField).toBe('post-quantum signature unavailable');
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
      expect(as.references()).toBe(1);
    });

    it('surfaces an outage through the Fastify plugin as a 503, not a 401', async () => {
      const { token, signature } = await hybridToken();
      const as = authorizationServer({
        jwks: hybridJwks,
        signatures: new Map([[token, signature]]),
        referenceStatus: 503,
      });
      const app = Fastify();
      await app.register(resourceGuardPlugin, {
        resource: RESOURCE,
        authorizationServer: ISSUER,
        pqc: 'required',
        logger: SILENT,
        fetch: as.fetch,
      });
      app.get('/r', { preHandler: app.requireBearer }, async () => ({
        ok: true,
      }));
      const answer = await app.inject({
        method: 'GET',
        url: '/r',
        headers: { authorization: `Bearer ${token}` },
      });
      expect(answer.statusCode).toBe(503);
      expect(answer.headers['www-authenticate']).toBeUndefined();
      await app.close();
    });
  });

  describe("the endpoint named in the issuer's metadata", () => {
    it('is used when the metadata names it', async () => {
      const elsewhere = 'https://signatures.example.com/v/pqc';
      const { token, as } = await served({
        metadata: { issuer: ISSUER, pqc_signature_endpoint: elsewhere },
        referenceUrl: elsewhere,
      });
      const guard = guardFor(as, { introspectionClient: undefined });
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
      expect(as.references()).toBe(1);
      expect(
        as.calls.some((call) => call.url.startsWith(`${REFERENCE}?`))
      ).toBe(false);
    });

    it.each([
      ['has no pqc_signature_endpoint', { issuer: ISSUER }],
      [
        'names another issuer',
        {
          issuer: 'https://other.example.com',
          pqc_signature_endpoint: 'https://x.example.com/s',
        },
      ],
      [
        'names a plain http endpoint',
        { issuer: ISSUER, pqc_signature_endpoint: 'http://x.example.com/s' },
      ],
      [
        'names something that is not a URL',
        { issuer: ISSUER, pqc_signature_endpoint: 'not a url' },
      ],
      ['names a non-string', { issuer: ISSUER, pqc_signature_endpoint: 42 }],
      ['is not served', undefined],
    ] as const)(
      'falls back to <issuer>/pqc/signature when the metadata %s',
      async (_case, metadata) => {
        const { token, as } = await served(
          metadata === undefined ? {} : { metadata: { ...metadata } }
        );
        const guard = guardFor(as, { introspectionClient: undefined });
        await expect(
          guard.authenticate(`Bearer ${token}`)
        ).resolves.toMatchObject({
          pqcVerified: true,
        });
        expect(as.references()).toBe(1);
      }
    );

    it('may be plain http for an http issuer with dangerouslyAllowPlainHttp alone (#1857)', async () => {
      const issuer = 'http://auth.internal:3000';
      const elsewhere = 'http://signatures.internal/v/pqc';
      const token = await new SignJWT(CLAIMS)
        .setProtectedHeader({
          alg: 'EdDSA',
          kid: ED_KID,
          typ: 'at+jwt',
          pqc_ver: HYBRID_ID,
          pqc_alg: 'ML-DSA-65',
          pqc_kid: ML_KID,
        })
        .setIssuedAt()
        .setIssuer(issuer)
        .setAudience(RESOURCE)
        .setExpirationTime('300s')
        .sign(edPrivateKey);
      const as = authorizationServer({
        jwks: hybridJwks,
        signatures: new Map([[token, detachedSignature(token)]]),
        metadata: { issuer, pqc_signature_endpoint: elsewhere },
        referenceUrl: elsewhere,
      });
      const guardWith = (dangerouslyAllowPlainHttp: boolean) =>
        guardFor(
          {
            fetch: async (input, init) => {
              const url = String(input).replace(issuer, ISSUER);
              return url.startsWith(`${REFERENCE}?`)
                ? {
                    ok: false,
                    status: 404,
                    json: async () => ({}),
                    text: async () => '',
                  }
                : as.fetch(url, init);
            },
          },
          {
            authorizationServer: issuer,
            introspectionClient: undefined,
            dangerouslyAllowPlainHttp,
          }
        );

      expect(await refusalReason(guardWith(false), token)).toBe(
        'post-quantum signature unavailable'
      );
      expect(as.references()).toBe(0);
      await expect(
        guardWith(true).authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({ pqcVerified: true });
      expect(as.references()).toBe(1);
    });

    it('refuses a 404 from the fallback while the metadata cannot be read, but does not keep it', async () => {
      const elsewhere = 'https://signatures.example.com/v/pqc';
      const { token, as } = await served({
        metadata: { issuer: ISSUER, pqc_signature_endpoint: elsewhere },
        referenceUrl: elsewhere,
      });
      let metadataDown = true;
      let fallbackAsked = 0;
      const notServed = (status: number) => ({
        ok: false,
        status,
        json: async () => ({}),
        text: async () => '',
      });
      vi.useFakeTimers({ toFake: ['Date'] });
      const start = Date.now();
      vi.setSystemTime(start);
      const guard = guardFor(
        {
          fetch: async (input, init) => {
            const url = String(input);
            if (url === METADATA && metadataDown) return notServed(503);
            if (url.startsWith(`${REFERENCE}?`)) {
              fallbackAsked += 1;
              return notServed(404);
            }
            return as.fetch(input, init);
          },
        },
        { pqc: 'required', introspectionClient: undefined }
      );
      expect(await refusalReason(guard, token)).toBe(
        'post-quantum signature unavailable'
      );
      vi.setSystemTime(start + 30_000);
      expect(await refusalReason(guard, token)).toBe(
        'post-quantum signature unavailable'
      );
      expect(fallbackAsked).toBe(2);
      // The metadata reads again after a minute and names the endpoint that has it.
      metadataDown = false;
      vi.setSystemTime(start + 61_000);
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
      expect(as.references()).toBe(1);
      expect(fallbackAsked).toBe(2);
    });

    it('is read again once the JWKS would be, and after a failed read once a minute', async () => {
      const first = await hybridToken();
      const second = await hybridToken({ pqc_kid: ML_KID, jti: 'second' });
      const third = await hybridToken({ pqc_kid: ML_KID, jti: 'third' });
      const as = authorizationServer({
        jwks: hybridJwks,
        signatures: new Map([
          [first.token, first.signature],
          [second.token, second.signature],
          [third.token, third.signature],
        ]),
      });
      vi.useFakeTimers({ toFake: ['Date'] });
      const start = Date.now();
      vi.setSystemTime(start);
      const guard = guardFor(as, { introspectionClient: undefined });
      await guard.authenticate(`Bearer ${first.token}`);
      // Not served: the fallback, read again after the unknown-kid cooldown.
      vi.setSystemTime(start + 30_000);
      await guard.authenticate(`Bearer ${second.token}`);
      expect(as.metadataReads()).toBe(1);
      vi.setSystemTime(start + 61_000);
      await guard.authenticate(`Bearer ${third.token}`);
      expect(as.metadataReads()).toBe(2);
    });
  });
});

describe('pqc configuration', () => {
  const as = authorizationServer({ jwks: hybridJwks });

  it('refuses a value that is not a mode', () => {
    expect(() => guardFor(as, { pqc: 'on' as PqcMode })).toThrow(
      ResourceGuardConfigError
    );
  });

  it.each(['accept', 'required'] as const)(
    "starts with pqc: '%s' in jwt mode and no introspection credentials",
    (pqc) => {
      expect(() =>
        guardFor(as, { pqc, introspectionClient: undefined })
      ).not.toThrow();
    }
  );

  it.each(['accept', 'required'] as const)(
    "refuses pqc: '%s' with introspectionLocalCheck: false",
    (pqc) => {
      expect(() =>
        guardFor(as, {
          pqc,
          validationMode: 'introspection',
          introspectionLocalCheck: false,
        })
      ).toThrow(/introspectionLocalCheck/);
    }
  );

  it("starts with pqc: 'off', or unset, and no introspection credentials", () => {
    expect(() =>
      guardFor(as, { pqc: 'off', introspectionClient: undefined })
    ).not.toThrow();
    expect(() =>
      guardFor(as, { introspectionClient: undefined })
    ).not.toThrow();
  });

  it("logs the pqc: 'accept' choice through the Fastify plugin's logger", async () => {
    const lines: string[] = [];
    const app = Fastify({
      logger: {
        level: 'warn',
        stream: { write: (line: string) => lines.push(line) },
      },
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
    expect(
      lines.filter((line) => line.includes("pqc is 'accept'"))
    ).toHaveLength(1);
  });
});

describe('the hash-based signature (#1249, ADR-022, the 2026-12-05 amendment)', () => {
  const HBS_ID = 'urn:qauth:jws:parallel-hybrid:v1-rc.1';
  const SLH_ALG = 'SLH-DSA-SHA2-128f';
  const SLH_KID = 'slhdsa-1';
  const slhDsa = generateKeyPairSync('slh-dsa-sha2-128f');
  const otherSlhDsa = generateKeyPairSync('slh-dsa-sha2-128f');

  function slhJwk(pair: { publicKey: KeyObject } = slhDsa, kid = SLH_KID): JWK {
    const { pub } = pair.publicKey.export({ format: 'jwk' }) as { pub: string };
    return { kty: 'AKP', alg: SLH_ALG, pub, use: 'sig', kid };
  }

  /** The JWKS of an issuer whose key set has an SLH-DSA key (#1248). */
  const hbsJwks = (): { keys: JWK[] } => ({
    keys: [...hybridJwks().keys, slhJwk()],
  });

  /** A detached SLH-DSA-SHA2-128f signature over `token`'s signing input. */
  function hashBasedSignature(
    token: string,
    privateKey: KeyObject = slhDsa.privateKey
  ): string {
    const signingInput = Buffer.from(
      token.slice(0, token.lastIndexOf('.')),
      'ascii'
    );
    return nodeSign(null, signingInput, privateKey).toString('base64url');
  }

  /** Flip one bit of a base64url signature, keeping its length. */
  function flipped(signature: string): string {
    const bytes = Buffer.from(signature, 'base64url');
    bytes[200] = (bytes[200] ?? 0) ^ 0x01;
    return bytes.toString('base64url');
  }

  /** A `v1-rc.1` token as QAuth issues it with an SLH-DSA key set, and its two detached signatures. */
  async function hbsToken(
    header: Record<string, unknown> = {}
  ): Promise<{ token: string; signature: string; hbsSignature: string }> {
    const token = await classicalToken({
      pqc_ver: HBS_ID,
      pqc_alg: 'ML-DSA-65',
      pqc_kid: ML_KID,
      pqc_hbs_alg: SLH_ALG,
      pqc_hbs_kid: SLH_KID,
      ...header,
    });
    return {
      token,
      signature: detachedSignature(token),
      hbsSignature: hashBasedSignature(token),
    };
  }

  /** A `v1-rc.1` token and an AS that keeps both its signatures, unless `options` says otherwise. */
  async function served(
    options: Partial<Parameters<typeof authorizationServer>[0]> = {},
    header: Record<string, unknown> = {}
  ) {
    const issued = await hbsToken(header);
    const as = authorizationServer({
      jwks: hbsJwks,
      signatures: new Map([[issued.token, issued.signature]]),
      hbsSignatures: new Map([[issued.token, issued.hbsSignature]]),
      ...options,
    });
    return { ...issued, as };
  }

  /** The three ways a guard with default options gets the signatures. */
  const DEFAULT_GUARDS: Record<string, Partial<ResourceGuardConfig>> = {
    'jwt mode, by reference': { introspectionClient: undefined },
    'jwt mode, with introspection credentials': {},
    'introspection mode': { validationMode: 'introspection' },
  };

  describe('with default options, at an issuer whose JWKS publishes an SLH-DSA key', () => {
    it('accepts a v1-rc.1 token whose three signatures verify', async () => {
      for (const [name, config] of Object.entries(DEFAULT_GUARDS)) {
        const { token, as } = await served();
        await expect(
          guardFor(as, config).authenticate(`Bearer ${token}`),
          name
        ).resolves.toMatchObject({ pqcVerified: true, sub: 'user-1' });
      }
    });

    it('refuses it when the hash-based signature is missing', async () => {
      for (const [name, config] of Object.entries(DEFAULT_GUARDS)) {
        const { token, as } = await served({ hbsSignatures: new Map() });
        expect(await refusalReason(guardFor(as, config), token), name).toBe(
          'hash-based signature unavailable'
        );
      }
    });

    it('refuses it when the hash-based signature is wrong', async () => {
      const { token, signature, hbsSignature } = await hbsToken();
      // Another token: a signature over its signing input, not this one's.
      const other = await hbsToken({ cty: 'other' });
      const wrongSignatures = {
        'one bit flipped': flipped(hbsSignature),
        'signed by another SLH-DSA key': hashBasedSignature(
          token,
          otherSlhDsa.privateKey
        ),
        "another token's": other.hbsSignature,
        'four characters short': hbsSignature.slice(0, -4),
      };
      for (const [name, config] of Object.entries(DEFAULT_GUARDS)) {
        for (const [wrong, hbs] of Object.entries(wrongSignatures)) {
          const as = authorizationServer({
            jwks: hbsJwks,
            signatures: new Map([[token, signature]]),
            hbsSignatures: new Map([[token, hbs]]),
          });
          expect(
            await refusalReason(guardFor(as, config), token),
            `${name}, ${wrong}`
          ).toBe('hash-based signature verification failed');
        }
      }
      // Twelve guards and their checks: more than the default 5 s on a loaded runner.
    }, 30_000);

    it('refuses a token whose header omits pqc_hbs_alg', async () => {
      const guardOf = (as: ReturnType<typeof authorizationServer>) =>
        guardFor(as, { introspectionClient: undefined });
      // A v1-rc.0 token, and a v1-rc.1 token without the members: the ML-DSA
      // signature verifies, and the hash-based one is required.
      for (const issued of [
        await hybridToken(),
        await hbsToken({ pqc_hbs_alg: undefined, pqc_hbs_kid: undefined }),
      ]) {
        const as = authorizationServer({
          jwks: hbsJwks,
          signatures: new Map([[issued.token, issued.signature]]),
          hbsSignatures: new Map([
            [issued.token, hashBasedSignature(issued.token)],
          ]),
        });
        expect(await refusalReason(guardOf(as), issued.token)).toBe(
          'token carries no hash-based signature, which this resource requires'
        );
      }
      // Only pqc_hbs_kid: the header asserts the signature, but names no algorithm.
      const { token, as } = await served({}, { pqc_hbs_alg: undefined });
      expect(await refusalReason(guardOf(as), token)).toBe(
        'unsupported hash-based algorithm'
      );
      const sha2128s = await served({}, { pqc_hbs_alg: 'SLH-DSA-SHA2-128s' });
      expect(await refusalReason(guardOf(sha2128s.as), sha2128s.token)).toBe(
        'unsupported hash-based algorithm'
      );
    });

    it('refuses a transport that reports another algorithm, and a key of another set', async () => {
      const reported = await served({ hbsAlg: 'SLH-DSA-SHAKE-128f' });
      expect(
        await refusalReason(
          guardFor(reported.as, { introspectionClient: undefined }),
          reported.token
        )
      ).toBe(
        'hash-based algorithm reported with the signature does not match the token'
      );
      const unknownKid = await served({}, { pqc_hbs_kid: 'slhdsa-unknown' });
      expect(
        await refusalReason(
          guardFor(unknownKid.as, { introspectionClient: undefined }),
          unknownKid.token
        )
      ).toBe('no matching hash-based key');
      const mlDsaKid = await served({}, { pqc_hbs_kid: ML_KID });
      expect(
        await refusalReason(
          guardFor(mlDsaKid.as, { introspectionClient: undefined }),
          mlDsaKid.token
        )
      ).toBe('no matching hash-based key');
    });
  });

  it('gets the hash-based signature by reference without introspection credentials, once per token', async () => {
    const { token, as } = await served();
    const guard = guardFor(as, { introspectionClient: undefined });
    for (let request = 0; request < 3; request += 1) {
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
    }
    expect(as.references()).toBe(1);
    expect(as.introspections()).toBe(0);
  });

  it('fetches the hash-based signature once for a client that sends the ML-DSA one in PQC-Signature', async () => {
    const { token, signature, as } = await served();
    const guard = guardFor(as, { introspectionClient: undefined });
    for (let request = 0; request < 3; request += 1) {
      await expect(
        guard.authenticate(`Bearer ${token}`, [], {
          pqcSignature: field(signature),
        })
      ).resolves.toMatchObject({ pqcVerified: true });
    }
    expect(as.references()).toBe(1);
    // The field still decides the ML-DSA signature alone.
    expect(await refusalReason(guard, token, field(tampered(signature)))).toBe(
      'post-quantum signature verification failed'
    );
  });

  it('asks the reference endpoint for what introspection does not hand out', async () => {
    const { token, as } = await served({ introspectionDeliversHbs: false });
    const guard = guardFor(as);
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    await guard.authenticate(`Bearer ${token}`);
    expect(as.introspections()).toBe(1);
    expect(as.references()).toBe(1);
  });

  it('keeps verifying v1-rc.0 tokens as before at an issuer that publishes no SLH-DSA key', async () => {
    for (const [name, config] of Object.entries(DEFAULT_GUARDS)) {
      const { token, signature } = await hybridToken();
      const as = authorizationServer({
        jwks: hybridJwks,
        signatures: new Map([[token, signature]]),
      });
      await expect(
        guardFor(as, config).authenticate(`Bearer ${token}`),
        name
      ).resolves.toMatchObject({ pqcVerified: true });
    }
  });

  it("requires it under pqc: 'required' only while the JWKS publishes an SLH-DSA key, and never under 'accept'", async () => {
    const { token, signature } = await hybridToken();
    const signatures = new Map([[token, signature]]);
    const classical = authorizationServer({ jwks: hybridJwks, signatures });
    await expect(
      guardFor(classical, { pqc: 'required' }).authenticate(`Bearer ${token}`)
    ).resolves.toMatchObject({ pqcVerified: true });
    const withSlhDsa = authorizationServer({ jwks: hbsJwks, signatures });
    expect(
      await refusalReason(guardFor(withSlhDsa, { pqc: 'required' }), token)
    ).toBe(
      'token carries no hash-based signature, which this resource requires'
    );
    await expect(
      guardFor(withSlhDsa, { pqc: 'accept' }).authenticate(`Bearer ${token}`)
    ).resolves.toMatchObject({ pqcVerified: true });
    // A header that names it binds under 'accept' too.
    const { token: named, as } = await served({ hbsSignatures: new Map() });
    expect(await refusalReason(guardFor(as, { pqc: 'accept' }), named)).toBe(
      'hash-based signature unavailable'
    );
  });

  it('follows the issuer when it starts publishing an SLH-DSA key', async () => {
    let jwks = hybridJwks();
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks: () => jwks,
      signatures: new Map([[token, signature]]),
    });
    const guard = guardFor(as, { jwksCacheTtlMs: 60_000 });
    vi.useFakeTimers({ toFake: ['Date'] });
    const start = Date.now();
    vi.setSystemTime(start);
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      pqcVerified: true,
    });
    jwks = hbsJwks();
    vi.setSystemTime(start + 61_000);
    expect(await refusalReason(guard, token)).toBe(
      'token carries no hash-based signature, which this resource requires'
    );
  });

  it('refuses a v1-rc.0 header that names a hash-based signature before asking any source', async () => {
    const { token, as } = await served({}, { pqc_ver: HYBRID_ID });
    expect(await refusalReason(guardFor(as), token)).toBe(
      'unsupported post-quantum carrier version'
    );
    expect(as.introspections() + as.references()).toBe(0);
  });

  describe('what the guard keeps: the outcome and its keys, not the signatures', () => {
    it('refuses a kept outcome at once when the issuer retires the SLH-DSA key or it is denied', async () => {
      let jwks = hbsJwks();
      const { token, as } = await served({ jwks: () => jwks });
      const guard = guardFor(as, {
        introspectionClient: undefined,
        jwksCacheTtlMs: 60_000,
      });
      vi.useFakeTimers({ toFake: ['Date'] });
      const start = Date.now();
      vi.setSystemTime(start);
      await guard.authenticate(`Bearer ${token}`);
      jwks = hybridJwks();
      vi.setSystemTime(start + 61_000);
      expect(await refusalReason(guard, token)).toBe(
        'no matching hash-based key'
      );
      jwks = hbsJwks();
      vi.setSystemTime(start + 122_000);
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
      guard.denyKid(SLH_KID);
      expect(await refusalReason(guard, token)).toBe('signing key is denied');
      expect(as.references()).toBe(1);
    });

    it('refuses a kept outcome once another SLH-DSA key takes its kid', async () => {
      let jwks = hbsJwks();
      const { token, as } = await served({ jwks: () => jwks });
      const guard = guardFor(as, {
        introspectionClient: undefined,
        jwksCacheTtlMs: 60_000,
      });
      vi.useFakeTimers({ toFake: ['Date'] });
      const start = Date.now();
      vi.setSystemTime(start);
      await guard.authenticate(`Bearer ${token}`);
      jwks = { keys: [...hybridJwks().keys, slhJwk(otherSlhDsa)] };
      vi.setSystemTime(start + 61_000);
      expect(await refusalReason(guard, token)).toBe(
        'hash-based signature verification failed'
      );
      expect(as.references()).toBe(1);
    });

    it('asks again once the JWKS publishes the key a kept refusal waited for', async () => {
      let jwks = hbsJwks();
      const { token, signature } = await hbsToken({ pqc_hbs_kid: 'slhdsa-2' });
      const as = authorizationServer({
        jwks: () => jwks,
        signatures: new Map([[token, signature]]),
        hbsSignatures: new Map([
          [token, hashBasedSignature(token, otherSlhDsa.privateKey)],
        ]),
      });
      const guard = guardFor(as, { introspectionClient: undefined });
      vi.useFakeTimers({ toFake: ['Date'] });
      const start = Date.now();
      vi.setSystemTime(start);
      expect(await refusalReason(guard, token)).toBe(
        'no matching hash-based key'
      );
      vi.setSystemTime(start + 30_000);
      expect(await refusalReason(guard, token)).toBe(
        'no matching hash-based key'
      );
      expect(as.references()).toBe(1);
      expect(as.jwksFetches()).toBe(1);
      jwks = { keys: [...hbsJwks().keys, slhJwk(otherSlhDsa, 'slhdsa-2')] };
      vi.setSystemTime(start + 61_000);
      await expect(
        guard.authenticate(`Bearer ${token}`)
      ).resolves.toMatchObject({
        pqcVerified: true,
      });
      expect(as.references()).toBe(2);
      expect(as.jwksFetches()).toBe(2);
    });

    it('keeps a refusal, so a token whose signature is missing is refused without asking again', async () => {
      const { token, as } = await served({ hbsSignatures: new Map() });
      const guard = guardFor(as, { introspectionClient: undefined });
      expect(await refusalReason(guard, token)).toBe(
        'hash-based signature unavailable'
      );
      expect(await refusalReason(guard, token)).toBe(
        'hash-based signature unavailable'
      );
      expect(as.references()).toBe(1);
    });

    it('shares one fetch and one check among concurrent requests with a new token', async () => {
      const { token, as } = await served();
      let release: () => void = () => undefined;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const guard = guardFor(
        {
          fetch: async (input, init) => {
            if (String(input).startsWith(`${REFERENCE}?`)) await gate;
            return as.fetch(input, init);
          },
        },
        { introspectionClient: undefined }
      );
      const requests = [0, 1, 2].map(() =>
        guard.authenticate(`Bearer ${token}`)
      );
      await new Promise((resolve) => setTimeout(resolve, 50));
      release();
      for (const validated of await Promise.all(requests)) {
        expect(validated.pqcVerified).toBe(true);
      }
      expect(as.references()).toBe(1);
    });
  });

  describe('on a runtime whose node:crypto has no SLH-DSA', () => {
    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('verifies with @noble/post-quantum, to the same outcome', async () => {
      const builtin = process.getBuiltinModule.bind(process);
      vi.spyOn(process, 'getBuiltinModule').mockImplementation(((id: string) =>
        id === 'node:crypto'
          ? undefined
          : builtin(id)) as typeof process.getBuiltinModule);
      expect(slhDsaVerifier()).toBe('@noble/post-quantum');
      const { token, as } = await served();
      await expect(
        guardFor(as, { introspectionClient: undefined }).authenticate(
          `Bearer ${token}`
        )
      ).resolves.toMatchObject({ pqcVerified: true });
      const { token: other, signature } = await hbsToken();
      const forged = authorizationServer({
        jwks: hbsJwks,
        signatures: new Map([[other, signature]]),
        hbsSignatures: new Map([[other, flipped(hashBasedSignature(other))]]),
      });
      expect(
        await refusalReason(
          guardFor(forged, { introspectionClient: undefined }),
          other
        )
      ).toBe('hash-based signature verification failed');
    });
  });
});

// #1195: an issuer names, on each classical key, the post-quantum algorithms
// its hybrid set signs with (`pqc_algs`). A guard left unset holds a token to
// the set of the key that signed it, as the server holds its own (ADR-022):
// a realm that moves to a new set keeps its older tokens, and a token of a
// set never goes without its post-quantum signatures.
describe('the signatures of the set of the token’s key (#1195)', () => {
  const marked = (algorithms: unknown): JWK =>
    ({ ...edJwk, pqc_algs: algorithms }) as JWK;
  const slhJwk = (): JWK =>
    akpJwk(new Uint8Array(32).fill(3), 'slh-other', 'SLH-DSA-SHA2-128f');

  it('accepts a classical token of a key outside a set while the issuer publishes post-quantum keys', async () => {
    const jwks = () => ({
      keys: [marked([]), akpJwk(mlDsa87.publicKey, ML87_KID, 'ML-DSA-87')],
    });
    const token = await classicalToken();
    expect(
      await refusalReason(guardFor(authorizationServer({ jwks })), token)
    ).toBeUndefined();
    // Without the member, the whole set decides, as before.
    const unmarked = () => ({
      keys: [edJwk, akpJwk(mlDsa87.publicKey, ML87_KID, 'ML-DSA-87')],
    });
    expect(
      await refusalReason(
        guardFor(authorizationServer({ jwks: unmarked })),
        token
      )
    ).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
  });

  it("refuses a token of a set's key without its post-quantum signature, and accepts it with it", async () => {
    const jwks = () => ({
      keys: [marked(['ML-DSA-65']), akpJwk(mlDsa.publicKey, ML_KID)],
    });
    const { token, signature } = await hybridToken();
    const as = authorizationServer({
      jwks,
      signatures: new Map([[token, signature]]),
    });
    expect(await refusalReason(guardFor(as), await classicalToken())).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
    expect(await refusalReason(guardFor(as), token)).toBeUndefined();
  });

  it('asks the hash-based signature only of a token whose set has an SLH-DSA key', async () => {
    const { token, signature } = await hybridToken();
    const signatures = new Map([[token, signature]]);
    // An older pair, while the new set's SLH-DSA key is already published.
    const older = () => ({
      keys: [marked(['ML-DSA-65']), akpJwk(mlDsa.publicKey, ML_KID), slhJwk()],
    });
    expect(
      await refusalReason(
        guardFor(authorizationServer({ jwks: older, signatures })),
        token
      )
    ).toBeUndefined();
    // The whole-set rule refuses it.
    const unmarked = () => ({
      keys: [edJwk, akpJwk(mlDsa.publicKey, ML_KID), slhJwk()],
    });
    expect(
      await refusalReason(
        guardFor(authorizationServer({ jwks: unmarked, signatures })),
        token
      )
    ).not.toBeUndefined();
    // A set with an SLH-DSA key requires its signature, wherever the key is.
    const withHbs = () => ({
      keys: [
        marked(['ML-DSA-65', 'SLH-DSA-SHA2-128f']),
        akpJwk(mlDsa.publicKey, ML_KID),
      ],
    });
    expect(
      await refusalReason(
        guardFor(authorizationServer({ jwks: withHbs, signatures })),
        token
      )
    ).not.toBeUndefined();
  });

  it("keeps an explicit 'required' strict, and reads a malformed member as no member", async () => {
    const lone = () => ({
      keys: [marked([]), akpJwk(mlDsa.publicKey, ML_KID)],
    });
    const token = await classicalToken();
    expect(
      await refusalReason(
        guardFor(authorizationServer({ jwks: lone }), { pqc: 'required' }),
        token
      )
    ).toBe(
      'token carries no post-quantum signature, which this resource requires'
    );
    for (const malformed of [
      'ML-DSA-65',
      [7],
      { 0: 'x' },
      Array.from({ length: 9 }, () => 'x'),
    ]) {
      const jwks = () => ({
        keys: [marked(malformed), akpJwk(mlDsa.publicKey, ML_KID)],
      });
      expect(
        await refusalReason(guardFor(authorizationServer({ jwks })), token)
      ).toBe(
        'token carries no post-quantum signature, which this resource requires'
      );
    }
  });
});
