import {
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';

import { InvalidTokenError } from './errors';
import { JwtValidator } from './jwt-validator';

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com';
const JWKS_URI = `${ISSUER}/.well-known/jwks.json`;

let privateKey: CryptoKey;
let publicJwk: JWK;
// A second, unrelated key — tokens signed with this must fail (bad signature).
let otherPrivateKey: CryptoKey;

/**
 * A jose-compatible fetch that serves our test JWKS, regardless of URL. jose
 * calls it with (url, options) and expects a Response-like with `.json()`.
 */
function jwksFetch(jwks: { keys: JWK[] }) {
  return async () =>
    ({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/jwk-set+json' }),
      json: async () => jwks,
      text: async () => JSON.stringify(jwks),
    }) as unknown as Response;
}

async function signToken(
  key: CryptoKey,
  claims: Record<string, unknown>,
  opts: {
    issuer?: string;
    audience?: string | string[];
    expSeconds?: number;
  } = {}
): Promise<string> {
  let jwt = new SignJWT(claims)
    .setProtectedHeader({ alg: 'EdDSA' })
    .setIssuedAt()
    .setIssuer(opts.issuer ?? ISSUER)
    .setExpirationTime(`${opts.expSeconds ?? 300}s`);
  if (opts.audience !== undefined) {
    jwt = jwt.setAudience(opts.audience);
  }
  return jwt.sign(key);
}

function validator(fetchImpl: ReturnType<typeof jwksFetch>) {
  return new JwtValidator({
    jwksUri: JWKS_URI,
    issuer: ISSUER,
    audience: RESOURCE,
    fetch: fetchImpl as never,
  });
}

beforeAll(async () => {
  const kp = await generateKeyPair('EdDSA', { extractable: true });
  privateKey = kp.privateKey;
  publicJwk = await exportJWK(kp.publicKey);
  publicJwk.alg = 'EdDSA';
  publicJwk.kid = 'test-key-1';
  const other = await generateKeyPair('EdDSA', { extractable: true });
  otherPrivateKey = other.privateKey;
});

describe('JwtValidator', () => {
  it('accepts a well-formed, audience-bound token and normalises claims', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { sub: 'user-123', client_id: 'client-abc', scope: 'mcp:read mcp:write' },
      { audience: RESOURCE }
    );
    const result = await validator(fetchImpl).validate(token);
    expect(result.sub).toBe('user-123');
    expect(result.clientId).toBe('client-abc');
    expect(result.scopes).toEqual(['mcp:read', 'mcp:write']);
    expect(result.audience).toContain(RESOURCE);
    expect(result.issuer).toBe(ISSUER);
  });

  it('accepts a token whose aud is an array containing the resource', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { sub: 's', client_id: 'c' },
      { audience: ['https://other.example.com', RESOURCE] }
    );
    const result = await validator(fetchImpl).validate(token);
    expect(result.audience).toEqual(['https://other.example.com', RESOURCE]);
  });

  it('rejects a token whose aud is a DIFFERENT resource (no passthrough, RFC 8707)', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { sub: 's', client_id: 'c' },
      { audience: 'https://other-resource.example.com' }
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toBeInstanceOf(
      InvalidTokenError
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toThrow(
      /audience/i
    );
  });

  it('rejects a token with no aud claim at all', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(privateKey, { sub: 's', client_id: 'c' });
    await expect(validator(fetchImpl).validate(token)).rejects.toBeInstanceOf(
      InvalidTokenError
    );
  });

  it('rejects a token from an untrusted issuer', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { sub: 's', client_id: 'c' },
      { issuer: 'https://evil.example.com', audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toThrow(
      /issuer/i
    );
  });

  it('rejects an expired token', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { sub: 's', client_id: 'c' },
      { audience: RESOURCE, expSeconds: -10 }
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toThrow(
      /expired/i
    );
  });

  it('rejects a token signed by an unknown key (no matching JWK)', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      otherPrivateKey,
      { sub: 's', client_id: 'c' },
      { audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toBeInstanceOf(
      InvalidTokenError
    );
  });

  it('rejects a structurally invalid token', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    await expect(
      validator(fetchImpl).validate('not-a-jwt')
    ).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it('never includes the token in the thrown reason', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { sub: 's', client_id: 'c' },
      { audience: 'https://other.example.com' }
    );
    try {
      await validator(fetchImpl).validate(token);
      expect.unreachable('should have thrown');
    } catch (error) {
      expect((error as Error).message).not.toContain(token);
    }
  });
});

describe('JwtValidator — RFC 9068 typ enforcement (#283)', () => {
  /**
   * Like {@link signToken}, but lets a test control the protected header so it
   * can mint an at+jwt access token, a `typ: JWT` ID token, or a hybrid header.
   */
  async function signWithHeader(
    header: Record<string, unknown>,
    claims: Record<string, unknown>,
    opts: { audience?: string | string[] } = {}
  ): Promise<string> {
    let jwt = new SignJWT(claims)
      .setProtectedHeader({ alg: 'EdDSA', ...header })
      .setIssuedAt()
      .setIssuer(ISSUER)
      .setExpirationTime('300s');
    if (opts.audience !== undefined) {
      jwt = jwt.setAudience(opts.audience);
    }
    return jwt.sign(privateKey);
  }

  function strictValidator(fetchImpl: ReturnType<typeof jwksFetch>) {
    return new JwtValidator({
      jwksUri: JWKS_URI,
      issuer: ISSUER,
      audience: RESOURCE,
      requireAccessTokenTyp: true,
      fetch: fetchImpl as never,
    });
  }

  it('accepts an access token carrying typ: at+jwt', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signWithHeader(
      { typ: 'at+jwt' },
      { sub: 'user-1', client_id: 'client-1', token_use: 'access' },
      { audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).resolves.toMatchObject({
      sub: 'user-1',
    });
  });

  it('rejects an ID token presented as an access token on typ grounds ALONE', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    // #283 acceptance criterion. `aud` is set to the RESOURCE — not a client_id
    // — so the RFC 8707 audience binding this guard normally leans on is
    // SATISFIED. The `iss` matches and the signature verifies against the same
    // JWKS entry, because the AS signs ID and access tokens with one key. `typ`
    // is the only thing left that can reject this token.
    const idToken = await signWithHeader(
      { typ: 'JWT' },
      { sub: 'user-1', token_use: 'id' },
      { audience: RESOURCE }
    );

    // Same claims, same audience, only the header type changed → accepted. This
    // pins the attribution: the failure below is `typ`, nothing else.
    const asAccessToken = await signWithHeader(
      { typ: 'at+jwt' },
      { sub: 'user-1', token_use: 'id' },
      { audience: RESOURCE }
    );
    await expect(
      validator(fetchImpl).validate(asAccessToken)
    ).resolves.toMatchObject({
      sub: 'user-1',
    });

    await expect(validator(fetchImpl).validate(idToken)).rejects.toThrow(
      InvalidTokenError
    );
    await expect(validator(fetchImpl).validate(idToken)).rejects.toThrow(
      /typ is not at\+jwt/
    );
  });

  it('coexists with the ADR-005 hybrid header members (pqc_alg / pqc_kid)', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    // A hybrid-signed access token is an ordinary Ed25519 JWS whose protected
    // header additionally carries the non-critical PQC members (#245). A
    // classical resource server must still verify it AND read its `typ`.
    const token = await signWithHeader(
      {
        typ: 'at+jwt',
        kid: 'test-key-1',
        pqc_alg: 'ML-DSA-65',
        pqc_kid: 'mldsa-1',
      },
      { sub: 'user-hybrid', client_id: 'client-1', token_use: 'access' },
      { audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).resolves.toMatchObject({
      sub: 'user-hybrid',
    });
  });

  it('rejects a hybrid-header ID token — pqc members do not launder a wrong typ', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signWithHeader(
      {
        typ: 'JWT',
        kid: 'test-key-1',
        pqc_alg: 'ML-DSA-65',
        pqc_kid: 'mldsa-1',
      },
      { sub: 'user-1', token_use: 'id' },
      { audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toThrow(
      /typ is not at\+jwt/
    );
  });

  it('accepts a typ-less token by default (AS not yet on #283, or still draining)', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { sub: 'user-legacy', client_id: 'client-1' },
      { audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).resolves.toMatchObject({
      sub: 'user-legacy',
    });
  });

  it('rejects a typ-less token under requireAccessTokenTyp (rollout phase 2)', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { sub: 'user-legacy', client_id: 'client-1' },
      { audience: RESOURCE }
    );
    await expect(strictValidator(fetchImpl).validate(token)).rejects.toThrow(
      /missing the required at\+jwt type/
    );
  });

  it('still rejects a wrong typ when requireAccessTokenTyp is off', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    // The flag governs only the ABSENT case; it can never be used to tolerate a
    // token that positively declares itself to be something else.
    const token = await signWithHeader(
      { typ: 'JWT' },
      { sub: 'user-1' },
      { audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toThrow(
      /typ is not at\+jwt/
    );
  });

  it('reads typ from the signed header — a spliced header fails at the signature', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const idToken = await signWithHeader(
      { typ: 'JWT' },
      { sub: 'user-1' },
      { audience: RESOURCE }
    );
    const [, payload, signature] = idToken.split('.');
    const forgedHeader = Buffer.from(
      JSON.stringify({ alg: 'EdDSA', typ: 'at+jwt', kid: 'test-key-1' })
    ).toString('base64url');

    // Rewriting the header to claim `at+jwt` changes the JWS signing input, so
    // this dies on the signature check — never on (or past) the typ check.
    await expect(
      validator(fetchImpl).validate(`${forgedHeader}.${payload}.${signature}`)
    ).rejects.toThrow(/signature verification failed/);
  });
});

describe('JwtValidator — sender-constrained tokens (RFC 9449 §7.2)', () => {
  // The SDK verifies no proof of possession, so a token bound to a key is
  // refused whatever its confirmation method: accepting it as a plain bearer
  // would let anyone who copied it use it.
  const DPOP_CNF = { jkt: '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I' };
  const CERT_CNF = {
    'x5t#S256': 'bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2',
  };
  const ordinary = { sub: 'user-1', client_id: 'client-1', scope: 'mcp:read' };

  it('accepts the same claims without cnf (pins the refusal below on cnf alone)', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(privateKey, ordinary, { audience: RESOURCE });
    await expect(validator(fetchImpl).validate(token)).resolves.toMatchObject({
      sub: 'user-1',
    });
  });

  it('refuses a DPoP-bound token (cnf.jkt) presented without a proof', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { ...ordinary, cnf: DPOP_CNF },
      { audience: RESOURCE }
    );
    const rejection = validator(fetchImpl).validate(token);
    await expect(rejection).rejects.toBeInstanceOf(InvalidTokenError);
    await expect(rejection).rejects.toMatchObject({
      reason: 'sender-constrained (DPoP-bound) token presented without a proof',
      jwksUnavailable: false,
    });
  });

  it('refuses a DPoP-bound access token with typ at+jwt, as QAuth mints it', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await new SignJWT({ ...ordinary, cnf: DPOP_CNF })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'at+jwt', kid: 'test-key-1' })
      .setIssuedAt()
      .setIssuer(ISSUER)
      .setAudience(RESOURCE)
      .setExpirationTime('300s')
      .sign(privateKey);
    await expect(validator(fetchImpl).validate(token)).rejects.toThrow(
      /DPoP-bound/
    );
  });

  it('refuses a certificate-bound (mTLS, cnf.x5t#S256) token', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { ...ordinary, cnf: CERT_CNF },
      { audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toMatchObject({
      reason: 'sender-constrained token presented without a proof',
    });
  });

  it.each([
    ['an unknown confirmation method', { kid: 'key-1' }],
    ['an empty cnf object', {}],
    ['a null cnf', null],
    ['an array cnf', []],
    ['a nested cnf (jkt one level down)', { inner: { jkt: DPOP_CNF.jkt } }],
  ])('fails closed on %s', async (_label, cnf) => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      privateKey,
      { ...ordinary, cnf },
      { audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toThrow(
      /sender-constrained token presented without a proof/
    );
  });

  it('still reports a bad signature before it reads cnf', async () => {
    const fetchImpl = jwksFetch({ keys: [publicJwk] });
    const token = await signToken(
      otherPrivateKey,
      { ...ordinary, cnf: DPOP_CNF },
      { audience: RESOURCE }
    );
    await expect(validator(fetchImpl).validate(token)).rejects.toMatchObject({
      reason: 'signature verification failed',
    });
  });
});

describe('JwtValidator — ES384 tokens (#1245)', () => {
  async function p384(kid: string) {
    const pair = await generateKeyPair('ES384', { extractable: true });
    const jwk = await exportJWK(pair.publicKey);
    return {
      privateKey: pair.privateKey,
      jwk: { ...jwk, alg: 'ES384', use: 'sig', kid },
    };
  }

  function es384Token(
    key: CryptoKey,
    kid: string,
    alg = 'ES384'
  ): Promise<string> {
    return new SignJWT({ sub: 'user-1', client_id: 'client-1' })
      .setProtectedHeader({ alg, kid, typ: 'at+jwt' })
      .setIssuedAt()
      .setIssuer(ISSUER)
      .setAudience(RESOURCE)
      .setExpirationTime('300s')
      .sign(key);
  }

  it('accepts an ES384 token by default, beside the EdDSA key of another realm', async () => {
    const { privateKey: ecKey, jwk } = await p384('ec-1');
    const fetchImpl = jwksFetch({ keys: [{ ...publicJwk }, jwk] });

    const result = await validator(fetchImpl).validate(
      await es384Token(ecKey, 'ec-1')
    );

    expect(result.sub).toBe('user-1');
  });

  it('refuses an ES384 token when the operator pinned EdDSA alone', async () => {
    const { privateKey: ecKey, jwk } = await p384('ec-1');
    const pinned = new JwtValidator({
      jwksUri: JWKS_URI,
      issuer: ISSUER,
      audience: RESOURCE,
      allowedAlgorithms: ['EdDSA'],
      fetch: jwksFetch({ keys: [jwk] }) as never,
    });

    await expect(
      pinned.validate(await es384Token(ecKey, 'ec-1'))
    ).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it('refuses an EdDSA token that names the P-384 key, and an ES384 token another key signed', async () => {
    const { jwk } = await p384('ec-1');
    const other = await p384('ec-2');
    const fetchImpl = jwksFetch({ keys: [jwk] });

    // An EdDSA signature with the P-384 key's kid: no EC key verifies EdDSA.
    const confused = await new SignJWT({ sub: 'user-1', client_id: 'client-1' })
      .setProtectedHeader({ alg: 'EdDSA', kid: 'ec-1' })
      .setIssuedAt()
      .setIssuer(ISSUER)
      .setAudience(RESOURCE)
      .setExpirationTime('300s')
      .sign(privateKey);
    await expect(
      validator(fetchImpl).validate(confused)
    ).rejects.toBeInstanceOf(InvalidTokenError);
    await expect(
      validator(fetchImpl).validate(await es384Token(other.privateKey, 'ec-1'))
    ).rejects.toBeInstanceOf(InvalidTokenError);
  });
});

describe('JwtValidator — an RS256 access token (#1177)', () => {
  /**
   * A QAuth realm signs a registered resource's access tokens with its RS256
   * key when the resource asks for it. The realm JWKS holds that key beside
   * the Ed25519 one.
   */
  async function rsaToken() {
    const rsa = await generateKeyPair('RS256', { extractable: true });
    const rsaJwk = {
      ...(await exportJWK(rsa.publicKey)),
      alg: 'RS256',
      kid: 'rsa-1',
      use: 'sig',
    };
    const token = await new SignJWT({
      sub: 'user-1',
      client_id: 'client-1',
      scope: 'read',
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'rsa-1', typ: 'at+jwt' })
      .setIssuedAt()
      .setIssuer(ISSUER)
      .setAudience(RESOURCE)
      .setExpirationTime('300s')
      .sign(rsa.privateKey);
    return { token, fetch: jwksFetch({ keys: [publicJwk, rsaJwk] }) };
  }

  it('is refused by the default algorithms, which stay the realm classical ones', async () => {
    const { token, fetch } = await rsaToken();
    await expect(validator(fetch).validate(token)).rejects.toBeInstanceOf(
      InvalidTokenError
    );
  });

  it('is accepted by a resource server that allows RS256, at a JWKS that also holds OKP keys', async () => {
    const { token, fetch } = await rsaToken();
    const rsaValidator = new JwtValidator({
      jwksUri: JWKS_URI,
      issuer: ISSUER,
      audience: RESOURCE,
      allowedAlgorithms: ['RS256'],
      requireAccessTokenTyp: true,
      fetch: fetch as never,
    });
    await expect(rsaValidator.validate(token)).resolves.toMatchObject({
      sub: 'user-1',
      clientId: 'client-1',
    });
  });
});
