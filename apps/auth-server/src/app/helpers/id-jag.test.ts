import { generateKeyPairSync, randomUUID } from 'node:crypto';

import { importPublicSigningKey } from '@qauth-labs/core-crypto';
import { jwtPlugin } from '@qauth-labs/fastify-plugin-jwt';
import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import Fastify from 'fastify';
import {
  createLocalJWKSet,
  type CryptoKey,
  decodeJwt,
  decodeProtectedHeader,
  importJWK,
  importPKCS8,
  type JWK,
  jwtVerify,
  SignJWT,
} from 'jose';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

/** A fresh Ed25519 pair in the PKCS#8 / SPKI PEM form the config carries. */
function generateEd25519Pem(): { privateKeyPem: string; publicKeyPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  return { privateKeyPem: privateKey, publicKeyPem: publicKey };
}

const { ENV } = vi.hoisted(() => ({
  ENV: {
    ID_JAG_ENABLED: true,
    ID_JAG_TRUSTED_ISSUERS: [] as string[],
    ID_JAG_CLOCK_SKEW_LEEWAY: 60,
    ID_JAG_MAX_ASSERTION_LIFETIME: 300,
    ID_JAG_ISSUED_LIFETIME: 300,
  },
}));

vi.mock('../../config/env', () => ({ env: ENV }));

import { defined } from '@qauth-labs/shared-testing/defined';

import {
  ID_JAG_TYP,
  idJagCredentialProviderType,
  IdJagValidationError,
  mintIdJag,
  validateIdJagAssertion,
} from './id-jag';
import type { IdJagIssuerKeyResolver } from './id-jag-issuer-keys';

const AS_ISSUER = 'https://auth.example.com';
/** The realm the request was resolved to: its issuer is this server's issuer (#490). */
const REALM = { id: randomUUID(), issuer: AS_ISSUER };
/** Another realm of the same server, on its own issuer and keys. */
const REALM_B = { id: randomUUID(), issuer: 'https://b.example.com' };

/**
 * The real in-process signer over both realms' keys (#491): a minted ID-JAG
 * carries a genuine signature by the realm's EdDSA `token_signing` key.
 */
const SIGNER = createTestSigner();

beforeAll(async () => {
  await SIGNER.addRealm(REALM);
  await SIGNER.addRealm(REALM_B);
});

/** The realm's JWKS, as `/.well-known/jwks.json` of the realm serves it. */
async function realmJwks(realm: {
  readonly id: string;
}): Promise<{ keys: JWK[] }> {
  const jwks = await SIGNER.signer.getJwks('local', realm.id);
  return { keys: [...jwks.keys] };
}

/** The `kid` of the realm's active EdDSA `token_signing` key, as the signer lists it. */
async function realmEdDsaKid(realm: { readonly id: string }): Promise<string> {
  const keys = await SIGNER.signer.getVerificationKeys(
    'local',
    realm.id,
    'token_signing'
  );
  const active = keys.filter(
    (key) => key.algorithm === 'EdDSA' && key.status === 'active'
  );
  expect(active).toHaveLength(1);
  return defined(active[0]).kid;
}
const IDP_ISSUER = 'https://idp.example.com';
const CLIENT_ID = 'mcp-client-1';
const MCP_SERVER = 'https://mcp.example.com/';

/** The enterprise IdP's signing key pair, used to mint fixture assertions. */
const IDP_KEYS = generateEd25519Pem();
let idpPrivateKey: CryptoKey;
let idpPublicKey: Awaited<ReturnType<typeof importPublicSigningKey>>;

/** A resolver that answers with the IdP's key for the allowlisted issuer only. */
function trustedResolver(overrides?: {
  identifier?: string;
  key?: Awaited<ReturnType<typeof importPublicSigningKey>>;
}): IdJagIssuerKeyResolver {
  return vi.fn(async (request) => {
    if (request.issuer !== IDP_ISSUER && request.issuer !== `${IDP_ISSUER}/`)
      return undefined;
    return {
      key: overrides?.key ?? idpPublicKey,
      identifier: overrides?.identifier ?? IDP_ISSUER,
    };
  });
}

/** A resolver that trusts nothing — the empty-allowlist / unknown-issuer shape. */
const untrustedResolver: IdJagIssuerKeyResolver = vi.fn(async () => undefined);

interface AssertionOverrides {
  readonly typ?: string;
  readonly alg?: string;
  readonly iss?: string;
  readonly sub?: string;
  readonly aud?: string | string[];
  readonly resource?: unknown;
  readonly clientId?: unknown;
  readonly jti?: string;
  readonly scope?: string;
  readonly iat?: number;
  readonly exp?: number;
  readonly key?: CryptoKey;
  /** Extra top-level claims, for asserting on members the schema would strip. */
  readonly extraClaims?: Record<string, unknown>;
}

let jtiCounter = 0;

async function makeAssertion(
  overrides: AssertionOverrides = {}
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const iat = overrides.iat ?? now;
  const exp = overrides.exp ?? iat + 120;
  const payload: Record<string, unknown> = {
    jti: overrides.jti ?? `jti-${++jtiCounter}`,
    iss: overrides.iss ?? IDP_ISSUER,
    sub: overrides.sub ?? 'U019488227',
    aud: overrides.aud ?? AS_ISSUER,
    client_id: overrides.clientId ?? CLIENT_ID,
    iat,
    exp,
  };
  if (overrides.resource !== null) {
    payload['resource'] = overrides.resource ?? MCP_SERVER;
  }
  if (overrides.scope !== undefined) payload['scope'] = overrides.scope;
  if (overrides.extraClaims) Object.assign(payload, overrides.extraClaims);

  return new SignJWT(payload)
    .setProtectedHeader({
      alg: overrides.alg ?? 'EdDSA',
      typ: overrides.typ ?? ID_JAG_TYP,
    })
    .sign(overrides.key ?? idpPrivateKey);
}

/** Minimal `fastify` stand-in: a SET-NX-capable redis and a logger. */
function fastifyStub() {
  const store = new Map<string, string>();
  const redis = {
    set: vi.fn(
      async (
        key: string,
        value: string,
        _ex?: string,
        _ttl?: number,
        nx?: string
      ) => {
        if (nx === 'NX' && store.has(key)) return null;
        store.set(key, value);
        return 'OK';
      }
    ),
    get: vi.fn(async (key: string) => store.get(key) ?? null),
  };
  return {
    store,
    redis,
    fastify: {
      redis,
      signer: SIGNER.signer,
      // Classical: the hybrid ID-JAG (#1235) is covered by the token route's tests.
      jwtUtils: { isHybridSigningEnabled: () => false },
      log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any,
  };
}

beforeEach(async () => {
  idpPrivateKey = (await importPKCS8(
    IDP_KEYS.privateKeyPem,
    'EdDSA'
  )) as CryptoKey;
  idpPublicKey = await importPublicSigningKey(IDP_KEYS.publicKeyPem, 'EdDSA');
  ENV.ID_JAG_ENABLED = true;
  ENV.ID_JAG_TRUSTED_ISSUERS = [IDP_ISSUER];
  ENV.ID_JAG_CLOCK_SKEW_LEEWAY = 60;
  ENV.ID_JAG_MAX_ASSERTION_LIFETIME = 300;
  ENV.ID_JAG_ISSUED_LIFETIME = 300;
});

async function expectRejection(
  promise: Promise<unknown>,
  reason: string
): Promise<IdJagValidationError> {
  const err = await promise.then(
    () => undefined,
    (e: unknown) => e
  );
  expect(err).toBeInstanceOf(IdJagValidationError);
  expect((err as IdJagValidationError).reason).toBe(reason);
  return err as IdJagValidationError;
}

describe('validateIdJagAssertion — happy path', () => {
  it('accepts a well-formed assertion from an allowlisted issuer', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({
      scope: 'chat.read chat.history chat.read',
    });

    const validated = await validateIdJagAssertion(fastify, REALM, {
      assertion,
      expectedClientId: CLIENT_ID,
      realm: 'master',
      resolver: trustedResolver(),
    });

    expect(validated.issuer).toBe(IDP_ISSUER);
    expect(validated.subject).toBe('U019488227');
    expect(validated.audience).toBe(AS_ISSUER);
    expect(validated.resource).toBe(MCP_SERVER);
    expect(validated.clientId).toBe(CLIENT_ID);
    // Deduped, so a repeated scope cannot bloat the granted set.
    expect(validated.scopes).toEqual(['chat.read', 'chat.history']);
  });

  it('reports the CONFIRMED issuer identifier, not the assertion text', async () => {
    const { fastify } = fastifyStub();
    // The assertion spells the issuer with a trailing slash; the resolver
    // confirms the canonical allowlist entry.
    const assertion = await makeAssertion({ iss: `${IDP_ISSUER}/` });

    const validated = await validateIdJagAssertion(fastify, REALM, {
      assertion,
      expectedClientId: CLIENT_ID,
      realm: 'master',
      resolver: trustedResolver(),
    });

    expect(validated.issuer).toBe(IDP_ISSUER);
  });
});

describe('validateIdJagAssertion — deny paths', () => {
  it('rejects everything when ID_JAG_ENABLED is false', async () => {
    ENV.ID_JAG_ENABLED = false;
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion();

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'disabled'
    );
  });

  it('rejects when the trusted-issuer allowlist resolves nothing (empty allowlist)', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion();

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: untrustedResolver,
      }),
      'unresolvable_key'
    );
  });

  it('rejects an issuer that is not on the allowlist', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({ iss: 'https://evil.example.com' });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'unresolvable_key'
    );
  });

  it('rejects `alg: none` before any key is resolved', async () => {
    const { fastify } = fastifyStub();
    const header = Buffer.from(
      JSON.stringify({ alg: 'none', typ: ID_JAG_TYP })
    ).toString('base64url');
    const payload = Buffer.from(
      JSON.stringify({
        jti: 'x',
        iss: IDP_ISSUER,
        sub: 'u',
        aud: AS_ISSUER,
        resource: MCP_SERVER,
        client_id: CLIENT_ID,
        iat: 1,
        exp: 2,
      })
    ).toString('base64url');
    const resolver = trustedResolver();

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion: `${header}.${payload}.`,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver,
      }),
      'unsupported_algorithm'
    );
    expect(resolver).not.toHaveBeenCalled();
  });

  it('rejects a MAC-algorithm assertion before any key is resolved', async () => {
    const { fastify } = fastifyStub();
    const secret = new Uint8Array(32).fill(7);
    const assertion = await new SignJWT({
      jti: 'x',
      iss: IDP_ISSUER,
      sub: 'u',
      aud: AS_ISSUER,
      resource: MCP_SERVER,
      client_id: CLIENT_ID,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 120,
    })
      .setProtectedHeader({ alg: 'HS256', typ: ID_JAG_TYP })
      .sign(secret);
    const resolver = trustedResolver();

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver,
      }),
      'unsupported_algorithm'
    );
    expect(resolver).not.toHaveBeenCalled();
  });

  it('rejects an assertion whose `typ` is not oauth-id-jag+jwt', async () => {
    const { fastify } = fastifyStub();
    // An access token minted by the same issuer must not be usable here.
    const assertion = await makeAssertion({ typ: 'at+jwt' });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'unsupported_typ'
    );
  });

  it('rejects an assertion signed with a key the issuer does not publish', async () => {
    const { fastify } = fastifyStub();
    const otherKeys = generateEd25519Pem();
    const otherPrivate = (await importPKCS8(
      otherKeys.privateKeyPem,
      'EdDSA'
    )) as CryptoKey;
    const assertion = await makeAssertion({ key: otherPrivate });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'signature_invalid'
    );
  });

  it('rejects an `aud` that is not this authorization server', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({
      aud: 'https://someone-else.example.com',
    });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'signature_invalid'
    );
  });

  it("expects the request realm's issuer as `aud`, not JWT_ISSUER (ADR-019 Decision 1, #490)", async () => {
    const { fastify } = fastifyStub();

    const validated = await validateIdJagAssertion(fastify, REALM_B, {
      assertion: await makeAssertion({ aud: REALM_B.issuer }),
      expectedClientId: CLIENT_ID,
      realm: 'b',
      resolver: trustedResolver(),
    });
    expect(validated.audience).toBe(REALM_B.issuer);

    // An assertion for another realm of this server is not one for realm B.
    await expectRejection(
      validateIdJagAssertion(fastify, REALM_B, {
        assertion: await makeAssertion({ aud: AS_ISSUER }),
        expectedClientId: CLIENT_ID,
        realm: 'b',
        resolver: trustedResolver(),
      }),
      'signature_invalid'
    );
  });

  it('rejects a MULTI-VALUED `aud` even when it contains this server', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({
      aud: [AS_ISSUER, 'https://other-as.example.com'],
    });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'audience_invalid'
    );
  });

  // ADR-011 gate 15. The regression this guards is specific: `idJagClaimsSchema`
  // is non-strict, so before the explicit check existed Zod stripped
  // `authorization_details` and the assertion was ACCEPTED with the IdP's
  // narrowing silently discarded — a privilege upgrade relative to what the
  // enterprise authorized. A passing "rejects" assertion here is only
  // meaningful alongside the sibling test below proving other unknown members
  // still pass, otherwise `.strict()` would satisfy this one and break callers.
  it('rejects an assertion carrying authorization_details (RFC 9396), never ignores it', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({
      extraClaims: {
        authorization_details: [
          { type: 'payment_initiation', actions: ['initiate'] },
        ],
      },
    });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'unsupported_constraint'
    );
  });

  it('still accepts an assertion carrying an unrecognised member that is NOT a constraint', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({
      extraClaims: { some_future_spec_member: 'tolerated' },
    });

    const result = await validateIdJagAssertion(fastify, REALM, {
      assertion,
      expectedClientId: CLIENT_ID,
      realm: 'master',
      resolver: trustedResolver(),
    });

    expect(result.clientId).toBe(CLIENT_ID);
  });

  it('rejects an expired assertion', async () => {
    const { fastify } = fastifyStub();
    const now = Math.floor(Date.now() / 1000);
    const assertion = await makeAssertion({ iat: now - 600, exp: now - 500 });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'signature_invalid'
    );
  });

  it('rejects an assertion whose declared lifetime exceeds the configured bound', async () => {
    const { fastify } = fastifyStub();
    const now = Math.floor(Date.now() / 1000);
    // Still unexpired, but the window is far longer than the replay cache retains.
    const assertion = await makeAssertion({ iat: now, exp: now + 86400 });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'lifetime_invalid'
    );
  });

  it('rejects an assertion issued in the future beyond the skew leeway', async () => {
    const { fastify } = fastifyStub();
    const now = Math.floor(Date.now() / 1000);
    const assertion = await makeAssertion({ iat: now + 3600, exp: now + 3660 });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'lifetime_invalid'
    );
  });

  it('rejects an assertion with NO `resource` claim', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({ resource: null });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'claims_invalid'
    );
  });

  it('rejects an assertion with a non-string `resource`', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({ resource: [MCP_SERVER] });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'claims_invalid'
    );
  });

  it('rejects a `jti` longer than the event that records it holds, before burning it', async () => {
    const { fastify, store } = fastifyStub();
    const assertion = await makeAssertion({ jti: 'j'.repeat(256) });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'claims_invalid'
    );
    expect(store.size).toBe(0);
  });

  it('rejects an assertion with no `client_id` claim', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({ clientId: 42 });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'claims_invalid'
    );
  });

  it('rejects anything that is not a compact JWS', async () => {
    const { fastify } = fastifyStub();

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion: 'not-a-jwt',
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'malformed'
    );
  });

  it('rejects an assertion whose `iss` disagrees with the issuer whose key verified it', async () => {
    const { fastify } = fastifyStub();
    // A resolver that hands back the IdP's key but CONFIRMS a different
    // identity — the shape a buggy or subverted backend would have. The
    // post-verification `iss` binding must catch it.
    const assertion = await makeAssertion({ iss: IDP_ISSUER });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver({
          identifier: 'https://someone-else.example.com',
        }),
      }),
      'issuer_invalid'
    );
  });
});

describe('validateIdJagAssertion — no self-issuance (ADR-011 gate 5)', () => {
  /** A resolver that would trust ANY issuer: gate 5 must not depend on the allowlist. */
  function trustEverything(key = idpPublicKey): IdJagIssuerKeyResolver {
    return vi.fn(async (request) => ({
      key,
      identifier: request.issuer.replace(/\/$/, ''),
    }));
  }

  it.each([AS_ISSUER, `${AS_ISSUER}/`])(
    'refuses an assertion whose iss is this server (%s), even when the allowlist lists it',
    async (selfIssuer) => {
      ENV.ID_JAG_TRUSTED_ISSUERS = [AS_ISSUER];
      const { fastify } = fastifyStub();
      const resolver = trustEverything();
      const assertion = await makeAssertion({ iss: selfIssuer });

      await expectRejection(
        validateIdJagAssertion(fastify, REALM, {
          assertion,
          expectedClientId: CLIENT_ID,
          realm: 'master',
          resolver,
        }),
        'self_issued'
      );
      // Refused before any key lookup, so a self-issued assertion cannot drive a fetch.
      expect(resolver).not.toHaveBeenCalled();
    }
  );

  it('refuses an ID-JAG this server minted for itself, end to end', async () => {
    ENV.ID_JAG_TRUSTED_ISSUERS = [AS_ISSUER];
    const { fastify } = fastifyStub();
    // The realm's genuine public key, from its JWKS: only gate 5 refuses it.
    const kid = await realmEdDsaKid(REALM);
    const realmKey = (await realmJwks(REALM)).keys.find(
      (key) => key.kid === kid
    );
    expect(realmKey).toBeDefined();
    const resolver = trustEverything(
      (await importJWK(realmKey as JWK, 'EdDSA')) as CryptoKey
    );
    const minted = await mintIdJag(fastify, REALM, {
      subject: 'user-1',
      audience: AS_ISSUER,
      resource: MCP_SERVER,
      clientId: CLIENT_ID,
    });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion: minted.assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver,
      }),
      'self_issued'
    );
  });
});

describe('validateIdJagAssertion — replay protection', () => {
  it('accepts an assertion once and rejects the replay', async () => {
    const { fastify } = fastifyStub();
    const assertion = await makeAssertion({ jti: 'single-use-1' });
    const resolver = trustedResolver();

    await expect(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver,
      })
    ).resolves.toBeDefined();
    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver,
      }),
      'replayed'
    );
  });

  // Regression (ANT-2026-D8J0C6IS): same arithmetic as the client assertion's
  // replay entry — the leeway was counted once, the verifier grants it twice.
  it('keeps the replay marker until the assertion itself stops being acceptable', async () => {
    // An IdP whose clock runs ahead, within the leeway, signing for the maximum
    // lifetime: the longest-lived assertion the verifier accepts.
    const { fastify, redis } = fastifyStub();
    const skew = ENV.ID_JAG_CLOCK_SKEW_LEEWAY - 5;
    const iat = Math.floor(Date.now() / 1000) + skew;
    const assertion = await makeAssertion({
      iat,
      exp: iat + ENV.ID_JAG_MAX_ASSERTION_LIFETIME,
    });

    await validateIdJagAssertion(fastify, REALM, {
      assertion,
      expectedClientId: CLIENT_ID,
      realm: 'master',
      resolver: trustedResolver(),
    });

    const [, , , ttl] = defined(redis.set.mock.calls[0]);
    expect(ttl).toBeGreaterThanOrEqual(
      skew + ENV.ID_JAG_MAX_ASSERTION_LIFETIME + ENV.ID_JAG_CLOCK_SKEW_LEEWAY
    );
  });

  it('does NOT burn the jti when the assertion names a different client', async () => {
    const { fastify, store } = fastifyStub();
    const assertion = await makeAssertion({ jti: 'not-yours' });
    const resolver = trustedResolver();

    // A second client presenting an assertion it does not own must not be able
    // to destroy it: the binding is checked BEFORE the single-use marker.
    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: 'some-other-client',
        realm: 'master',
        resolver,
      }),
      'client_mismatch'
    );
    expect(store.size).toBe(0);

    // The rightful client can still redeem it.
    await expect(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver,
      })
    ).resolves.toBeDefined();
  });

  it('scopes the replay marker by issuer, so two IdPs cannot collide on one jti', async () => {
    const { fastify, store } = fastifyStub();
    const secondIssuer = 'https://idp2.example.com';
    const secondKeys = generateEd25519Pem();
    const secondPrivate = (await importPKCS8(
      secondKeys.privateKeyPem,
      'EdDSA'
    )) as CryptoKey;
    const secondPublic = await importPublicSigningKey(
      secondKeys.publicKeyPem,
      'EdDSA'
    );

    const resolver: IdJagIssuerKeyResolver = vi.fn(async (request) => {
      if (request.issuer === IDP_ISSUER)
        return { key: idpPublicKey, identifier: IDP_ISSUER };
      if (request.issuer === secondIssuer)
        return { key: secondPublic, identifier: secondIssuer };
      return undefined;
    });

    // The SAME jti from two different issuers must both be accepted.
    await expect(
      validateIdJagAssertion(fastify, REALM, {
        assertion: await makeAssertion({ jti: 'shared-jti' }),
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver,
      })
    ).resolves.toBeDefined();
    await expect(
      validateIdJagAssertion(fastify, REALM, {
        assertion: await makeAssertion({
          jti: 'shared-jti',
          iss: secondIssuer,
          key: secondPrivate,
        }),
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver,
      })
    ).resolves.toBeDefined();

    expect(store.size).toBe(2);
    // ...and each is still single-use within its own issuer.
    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion: await makeAssertion({ jti: 'shared-jti' }),
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver,
      }),
      'replayed'
    );
  });

  it('FAILS CLOSED when the replay store is unavailable', async () => {
    const { fastify } = fastifyStub();
    fastify.redis.set.mockRejectedValue(new Error('redis down'));
    const assertion = await makeAssertion();

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'replay_store_unavailable'
    );
  });

  it('does not burn a jti for an assertion that fails verification', async () => {
    const { fastify, store } = fastifyStub();
    const assertion = await makeAssertion({
      aud: 'https://elsewhere.example.com',
    });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'signature_invalid'
    );
    expect(store.size).toBe(0);
  });
});

describe('validateIdJagAssertion — the cnf binding (draft §9.8.1.2, ADR-011 gate 16, #927)', () => {
  /** The thumbprint of the key the assertion is bound to, and of another key. */
  const BOUND_JKT = 'b'.repeat(43);
  const OTHER_JKT = 'o'.repeat(43);

  /** {@link fastifyStub} with DPoP on, as `fastify.dpop` is while `DPOP_ENABLED` is. */
  function dpopOnStub() {
    const stub = fastifyStub();
    stub.fastify.dpop = { verifyRequest: vi.fn() };
    return stub;
  }

  it('accepts a bound assertion with a proof under its key, and returns the key', async () => {
    const { fastify, store } = dpopOnStub();
    const assertion = await makeAssertion({
      extraClaims: { cnf: { jkt: BOUND_JKT } },
    });

    const validated = await validateIdJagAssertion(fastify, REALM, {
      assertion,
      expectedClientId: CLIENT_ID,
      dpopThumbprint: BOUND_JKT,
      realm: 'master',
      resolver: trustedResolver(),
    });

    expect(validated.cnfJkt).toBe(BOUND_JKT);
    expect(store.size).toBe(1);
  });

  it('accepts an unbound assertion with or without a proof, and names no key', async () => {
    for (const dpopThumbprint of [undefined, OTHER_JKT]) {
      const { fastify } = dpopOnStub();
      const validated = await validateIdJagAssertion(fastify, REALM, {
        assertion: await makeAssertion(),
        expectedClientId: CLIENT_ID,
        ...(dpopThumbprint === undefined ? {} : { dpopThumbprint }),
        realm: 'master',
        resolver: trustedResolver(),
      });
      expect(validated).not.toHaveProperty('cnfJkt');
    }
  });

  it.each([
    ['no proof, DPoP on', true, undefined, 'dpop_missing_proof'],
    ['no proof, DPoP off', false, undefined, 'dpop_disabled'],
    ['a proof under another key', true, OTHER_JKT, 'dpop_key_mismatch'],
  ] as const)(
    'refuses a bound assertion with %s, and leaves its jti unspent',
    async (_case, dpopOn, dpopThumbprint, reason) => {
      const { fastify, store } = dpopOn ? dpopOnStub() : fastifyStub();
      const assertion = await makeAssertion({
        extraClaims: { cnf: { jkt: BOUND_JKT } },
      });
      const resolver = trustedResolver();

      await expectRejection(
        validateIdJagAssertion(fastify, REALM, {
          assertion,
          expectedClientId: CLIENT_ID,
          ...(dpopThumbprint === undefined ? {} : { dpopThumbprint }),
          realm: 'master',
          resolver,
        }),
        reason
      );
      // Checked before the burn: a request without the key cannot destroy the
      // assertion, and the client can send it again with its proof.
      expect(store.size).toBe(0);
      fastify.dpop = { verifyRequest: vi.fn() };
      await expect(
        validateIdJagAssertion(fastify, REALM, {
          assertion,
          expectedClientId: CLIENT_ID,
          dpopThumbprint: BOUND_JKT,
          realm: 'master',
          resolver,
        })
      ).resolves.toMatchObject({ cnfJkt: BOUND_JKT });
    }
  );

  it('compares the thumbprint exactly: no case folding', async () => {
    const { fastify } = dpopOnStub();
    const jkt = `${'a'.repeat(42)}B`;
    const assertion = await makeAssertion({ extraClaims: { cnf: { jkt } } });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        dpopThumbprint: jkt.toLowerCase(),
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'dpop_key_mismatch'
    );
  });

  // `-05` says it outright: a confirmation method the server does not
  // support is a refusal. Read as unbound, the assertion would be redeemed
  // without the proof of possession its issuer required.
  it.each([
    ['an mTLS certificate binding', { 'x5t#S256': 'c'.repeat(43) }],
    [
      'jkt beside another method',
      { jkt: BOUND_JKT, 'x5t#S256': 'c'.repeat(43) },
    ],
    ['a bare jwk', { jwk: { kty: 'OKP', crv: 'Ed25519', x: 'x'.repeat(43) } }],
    ['an empty object', {}],
    ['null', null],
    ['an array', [{ jkt: BOUND_JKT }]],
    ['a string', BOUND_JKT],
  ])('refuses a cnf that is %s, whatever the proof', async (_case, cnf) => {
    const { fastify, store } = dpopOnStub();
    const assertion = await makeAssertion({ extraClaims: { cnf } });

    await expectRejection(
      validateIdJagAssertion(fastify, REALM, {
        assertion,
        expectedClientId: CLIENT_ID,
        dpopThumbprint: BOUND_JKT,
        realm: 'master',
        resolver: trustedResolver(),
      }),
      'unsupported_confirmation'
    );
    expect(store.size).toBe(0);
  });

  it.each([
    ['too short', 'b'.repeat(42)],
    ['too long', 'b'.repeat(44)],
    ['not base64url', `${'b'.repeat(42)}=`],
    ['not a string', 43],
  ])(
    'refuses a cnf.jkt that is %s as a malformed claim',
    async (_case, jkt) => {
      const { fastify, store } = dpopOnStub();
      const assertion = await makeAssertion({ extraClaims: { cnf: { jkt } } });

      await expectRejection(
        validateIdJagAssertion(fastify, REALM, {
          assertion,
          expectedClientId: CLIENT_ID,
          dpopThumbprint: typeof jkt === 'string' ? jkt : BOUND_JKT,
          realm: 'master',
          resolver: trustedResolver(),
        }),
        'claims_invalid'
      );
      expect(store.size).toBe(0);
    }
  );
});

describe('mintIdJag', () => {
  it('mints an assertion with exactly the ID-JAG claim set', async () => {
    const { fastify } = fastifyStub();
    const minted = await mintIdJag(fastify, REALM, {
      subject: 'user-uuid-1',
      audience: 'https://auth.chat.example',
      resource: 'https://mcp.chat.example/',
      clientId: CLIENT_ID,
      scope: 'chat.read chat.history',
    });

    // Signed by the signer with the realm's EdDSA key, which the header names (#491).
    expect(decodeProtectedHeader(minted.assertion)).toEqual({
      alg: 'EdDSA',
      kid: await realmEdDsaKid(REALM),
      typ: ID_JAG_TYP,
    });

    const claims = decodeJwt(minted.assertion) as Record<string, unknown>;
    expect(Object.keys(claims).sort()).toEqual(
      [
        'aud',
        'client_id',
        'exp',
        'iat',
        'iss',
        'jti',
        'resource',
        'scope',
        'sub',
      ].sort()
    );
    expect(claims['iss']).toBe(AS_ISSUER);
    expect(claims['sub']).toBe('user-uuid-1');
    // Single-valued: a string, never a one-element array.
    expect(claims['aud']).toBe('https://auth.chat.example');
    expect(claims['resource']).toBe('https://mcp.chat.example/');
    expect(claims['client_id']).toBe(CLIENT_ID);
    expect(claims['scope']).toBe('chat.read chat.history');
    expect(minted.expiresIn).toBe(300);
    expect((claims['exp'] as number) - (claims['iat'] as number)).toBe(300);
    expect(minted.jti).toBe(claims['jti']);
  });

  it("is a genuine signature that verifies with the realm's published JWKS, and only that realm's", async () => {
    const { fastify } = fastifyStub();
    const minted = await mintIdJag(fastify, REALM, {
      subject: 'user-uuid-1',
      audience: 'https://auth.chat.example',
      resource: 'https://mcp.chat.example/',
      clientId: CLIENT_ID,
    });

    // What the target AS does: verify against the realm's JWKS, pinning the
    // issuer it allowlisted, the `typ` and the audience (itself).
    const { payload, protectedHeader } = await jwtVerify(
      minted.assertion,
      createLocalJWKSet(await realmJwks(REALM)),
      {
        issuer: AS_ISSUER,
        audience: 'https://auth.chat.example',
        typ: ID_JAG_TYP,
        algorithms: ['EdDSA'],
      }
    );
    expect(payload.jti).toBe(minted.jti);
    expect(protectedHeader.kid).toBe(await realmEdDsaKid(REALM));

    // Another realm's keys do not verify it.
    await expect(
      jwtVerify(minted.assertion, createLocalJWKSet(await realmJwks(REALM_B)), {
        algorithms: ['EdDSA'],
      })
    ).rejects.toThrow();
  });

  it('omits `scope` entirely when nothing was granted', async () => {
    const { fastify } = fastifyStub();
    const minted = await mintIdJag(fastify, REALM, {
      subject: 'user-uuid-1',
      audience: 'https://auth.chat.example',
      resource: 'https://mcp.chat.example/',
      clientId: CLIENT_ID,
    });

    expect(decodeJwt(minted.assertion)).not.toHaveProperty('scope');
  });

  it('releases NO identity claims into the foreign trust domain', async () => {
    const { fastify } = fastifyStub();
    const minted = await mintIdJag(fastify, REALM, {
      subject: 'user-uuid-1',
      audience: 'https://auth.chat.example',
      resource: 'https://mcp.chat.example/',
      clientId: CLIENT_ID,
    });

    const claims = decodeJwt(minted.assertion);
    expect(claims).not.toHaveProperty('email');
    expect(claims).not.toHaveProperty('email_verified');
    expect(claims).not.toHaveProperty('name');
    expect(claims).not.toHaveProperty('act');
  });

  it('honours ID_JAG_ISSUED_LIFETIME', async () => {
    ENV.ID_JAG_ISSUED_LIFETIME = 60;
    const { fastify } = fastifyStub();
    const minted = await mintIdJag(fastify, REALM, {
      subject: 'user-uuid-1',
      audience: 'https://auth.chat.example',
      resource: 'https://mcp.chat.example/',
      clientId: CLIENT_ID,
    });

    const claims = decodeJwt(minted.assertion);
    expect(minted.expiresIn).toBe(60);
    expect((claims.exp as number) - (claims.iat as number)).toBe(60);
  });

  it('never outlives the authority it was minted from (maxLifetimeSeconds)', async () => {
    const { fastify } = fastifyStub();
    const minted = await mintIdJag(fastify, REALM, {
      subject: 'user-uuid-1',
      audience: 'https://auth.chat.example',
      resource: 'https://mcp.chat.example/',
      clientId: CLIENT_ID,
      maxLifetimeSeconds: 42,
    });

    const claims = decodeJwt(minted.assertion);
    expect(minted.expiresIn).toBe(42);
    expect((claims.exp as number) - (claims.iat as number)).toBe(42);
  });

  it('keeps ID_JAG_ISSUED_LIFETIME when the authority lives longer', async () => {
    const { fastify } = fastifyStub();
    const minted = await mintIdJag(fastify, REALM, {
      subject: 'user-uuid-1',
      audience: 'https://auth.chat.example',
      resource: 'https://mcp.chat.example/',
      clientId: CLIENT_ID,
      maxLifetimeSeconds: 3600,
    });

    const claims = decodeJwt(minted.assertion);
    expect(minted.expiresIn).toBe(300);
    expect((claims.exp as number) - (claims.iat as number)).toBe(300);
  });

  it("stamps the request realm's issuer as `iss` and signs with its key (ADR-019 Decision 1, #490, #491)", async () => {
    const { fastify } = fastifyStub();
    const minted = await mintIdJag(fastify, REALM_B, {
      subject: 'user-uuid-1',
      audience: 'https://auth.chat.example',
      resource: 'https://mcp.chat.example/',
      clientId: CLIENT_ID,
    });

    expect(decodeJwt(minted.assertion).iss).toBe(REALM_B.issuer);
    expect(decodeProtectedHeader(minted.assertion).kid).toBe(
      await realmEdDsaKid(REALM_B)
    );
    await expect(
      jwtVerify(minted.assertion, createLocalJWKSet(await realmJwks(REALM_B)), {
        issuer: REALM_B.issuer,
        typ: ID_JAG_TYP,
        algorithms: ['EdDSA'],
      })
    ).resolves.toBeDefined();
  });
});

describe('a minted ID-JAG is never an access token (ADR-011 §3)', () => {
  // The REAL JWT plugin over the very signer and realm key that signed the
  // assertion. The signature is genuine, so only the verifier's own `typ` gate
  // stands in the way. Run with the rollout switch both ways: a WRONG `typ` is
  // refused even when an absent one would be tolerated.
  it.each([false, true])(
    'is refused by verifyAccessToken (requireAccessTokenTyp=%s)',
    async (requireAccessTokenTyp) => {
      const app = Fastify({ logger: false });
      await app.register(jwtPlugin, {
        signer: SIGNER.signer,
        requestRealm: () => REALM,
        accessTokenLifespan: 900,
        refreshTokenLifespan: 3600,
        requireAccessTokenTyp,
      });
      await app.ready();
      try {
        const { fastify } = fastifyStub();
        const minted = await mintIdJag(fastify, REALM, {
          subject: 'user-1',
          audience: IDP_ISSUER,
          resource: MCP_SERVER,
          clientId: CLIENT_ID,
          scope: 'chat.read',
        });

        // The realm pins the issuer on every verification; plain, and with the
        // audience the assertion names: none of the optional checks may be what
        // saves us.
        for (const options of [undefined, { audience: IDP_ISSUER }]) {
          await expect(
            app.jwtUtils.verifyAccessToken(REALM, minted.assertion, options)
          ).rejects.toThrow(/typ is not at\+jwt/);
        }
      } finally {
        await app.close();
      }
    }
  );
});

describe('idJagCredentialProviderType', () => {
  it('namespaces the subject by issuer so two IdPs cannot collide', () => {
    expect(idJagCredentialProviderType(IDP_ISSUER)).toBe(`oidc_${IDP_ISSUER}`);
    expect(idJagCredentialProviderType('https://other.example.com')).not.toBe(
      idJagCredentialProviderType(IDP_ISSUER)
    );
  });
});
