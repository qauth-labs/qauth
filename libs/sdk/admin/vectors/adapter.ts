/**
 * The vector adapter of `@qauth-labs/admin` (#669): one function per vector
 * family this SDK claims in `claims.json`, each taking a case's `input` and
 * returning the outcome the SDK computes, in the shape the family's file
 * describes. The shared runner (`libs/shared/test-vectors`) imports this
 * module by path and compares every outcome with the case's `expected`;
 * `test-vectors/SDKS.md` states the contract.
 *
 * It drives the package through its public entry point. The client
 * assertion comes from a client made with `createAdminClient`, read back from
 * the token request a fake token endpoint receives; the DPoP proof from
 * `dpopProof`, which signs every request of the client. The clock is the
 * case's (`vi.setSystemTime`), and a `jti` the case fixes replaces the
 * platform's random UUID for the call. Signatures are checked with
 * node:crypto, not with jose, which signed them. Test code: nothing here
 * ships.
 */
import {
  createHash,
  createPublicKey,
  verify,
  type webcrypto,
} from 'node:crypto';

import type { JWK } from 'jose';
import { vi } from 'vitest';

import {
  AdminConfigurationError,
  createAdminClient,
  type DpopAlgorithm,
  dpopProof,
  type FetchLike,
  importDpopKey,
} from '../src/index.js';

type JsonObject = Record<string, unknown>;
type PrivateJwk = webcrypto.JsonWebKey & { kid?: string };

/** The admin listener of the client the assertion family makes; its host is never reached. */
const ADMIN_URL = 'https://admin.vectors.invalid';
const REALM_ID = '0199f2b4-0000-7000-8000-000000000001';

/** node:crypto's digest for each JWS algorithm; `null` for EdDSA, which takes none. */
const DIGESTS: Record<string, string | null> = {
  ES256: 'sha256',
  ES384: 'sha384',
  ES512: 'sha512',
  RS256: 'sha256',
  RS384: 'sha384',
  RS512: 'sha512',
  PS256: 'sha256',
  EdDSA: null,
};

const decodeSegment = (segment: string): JsonObject =>
  JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')) as JsonObject;

/** Run `body` at `seconds` (Unix time), with `jti` as the platform's random UUID, then restore both. */
async function at<T>(
  seconds: number,
  jti: string,
  body: () => Promise<T>
): Promise<T> {
  const uuid = vi
    .spyOn(crypto, 'randomUUID')
    .mockReturnValue(jti as ReturnType<Crypto['randomUUID']>);
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(seconds * 1000);
  try {
    return await body();
  } finally {
    vi.useRealTimers();
    uuid.mockRestore();
  }
}

/** Whether the compact JWS `token` verifies with the public half of `jwk`, by node:crypto. */
function signatureOf(token: string, jwk: PrivateJwk): 'valid' | 'invalid' {
  const [header, claims, signature] = token.split('.');
  const alg = decodeSegment(header ?? '')['alg'] as string;
  const digest = DIGESTS[alg];
  if (digest === undefined) throw new Error(`no node:crypto check for ${alg}`);
  const publicJwk: webcrypto.JsonWebKey = { ...jwk };
  delete publicJwk.d;
  const verifies = verify(
    digest,
    Buffer.from(`${header}.${claims}`),
    {
      key: createPublicKey({ key: publicJwk, format: 'jwk' }),
      ...(alg.startsWith('ES') ? { dsaEncoding: 'ieee-p1363' as const } : {}),
      ...(alg.startsWith('PS') ? { padding: 6 } : {}),
    },
    Buffer.from(signature ?? '', 'base64url')
  );
  return verifies ? 'valid' : 'invalid';
}

/** The RFC 7638 SHA-256 thumbprint of a public JWK, base64url, computed here rather than by jose. */
function thumbprintOf(jwk: JsonObject): string {
  const members =
    jwk['kty'] === 'EC' ? ['crv', 'kty', 'x', 'y'] : ['crv', 'kty', 'x'];
  const canonical = JSON.stringify(
    Object.fromEntries(members.map((m) => [m, jwk[m]]))
  );
  return createHash('sha256').update(canonical).digest('base64url');
}

/**
 * client/private-key-jwt: the assertion `createAdminClient` sends to the
 * token endpoint for a service account's key, read back from the request.
 */
async function privateKeyJwt(input: JsonObject): Promise<JsonObject> {
  const key = input['key'] as { alg: string; jwk?: PrivateJwk };
  const issuer = input['issuer'] as string;
  const tokenEndpoint = input['token_endpoint'] as string;
  let assertion: string | null = null;
  const fetch: FetchLike = async (url, init) => {
    if (url.endsWith('/.well-known/openid-configuration')) {
      return Response.json({ issuer, token_endpoint: tokenEndpoint });
    }
    if (url === tokenEndpoint && init.method === 'POST') {
      assertion = new URLSearchParams(String(init.body)).get(
        'client_assertion'
      );
      return Response.json({
        access_token: 'vector-access-token',
        token_type: 'DPoP',
        expires_in: 900,
      });
    }
    if (url.startsWith(`${ADMIN_URL}/`))
      return Response.json({ items: [], nextCursor: null });
    throw new Error(`the vector server has no ${url}`);
  };
  return at(input['now'] as number, input['jti'] as string, async () => {
    try {
      const client = createAdminClient({
        baseUrl: ADMIN_URL,
        auth: {
          method: 'private_key_jwt',
          issuer,
          clientId: input['client_id'] as string,
          privateKey: (key.jwk ?? {}) as JWK,
          algorithm: key.alg,
          scopes: ['qauth:admin:read'],
        },
        fetch,
      });
      await client.realms.list({ path: { realmId: REALM_ID } });
    } catch (error) {
      if (
        error instanceof AdminConfigurationError &&
        error.code === 'unsupported_alg'
      ) {
        return { error: 'unsupported_alg' };
      }
      throw error;
    }
    if (assertion === null || key.jwk === undefined)
      throw new Error('no assertion was sent');
    const [header, claims] = (assertion as string).split('.');
    return {
      header: decodeSegment(header ?? ''),
      claims: decodeSegment(claims ?? ''),
      signature: signatureOf(assertion, key.jwk),
    };
  });
}

/** client/dpop-proof: the proof `dpopProof` builds for one request, with a key `importDpopKey` made. */
async function clientDpopProof(input: JsonObject): Promise<JsonObject> {
  const key = input['key'] as { alg: string; jwk?: PrivateJwk };
  let dpopKey;
  try {
    dpopKey = await importDpopKey(
      (key.jwk ?? {}) as JWK,
      key.alg as DpopAlgorithm
    );
  } catch (error) {
    if (
      error instanceof AdminConfigurationError &&
      error.code === 'unsupported_alg'
    ) {
      return { error: 'unsupported_alg' };
    }
    throw error;
  }
  const accessToken = input['access_token'] as string | undefined;
  const nonce = input['nonce'] as string | undefined;
  const proof = await at(input['now'] as number, input['jti'] as string, () =>
    dpopProof(dpopKey, {
      method: input['method'] as string,
      url: input['url'] as string,
      ...(accessToken === undefined ? {} : { accessToken }),
      ...(nonce === undefined ? {} : { nonce }),
    })
  );
  const [header, claims] = proof.split('.');
  const { jwk, ...rest } = decodeSegment(header ?? '');
  return {
    header: {
      ...rest,
      jwk_members: Object.keys(jwk as JsonObject).sort(),
      jwk_thumbprint: thumbprintOf(jwk as JsonObject),
    },
    claims: decodeSegment(claims ?? ''),
    signature: signatureOf(proof, key.jwk as PrivateJwk),
  };
}

/** One function per claimed family, keyed by its id. */
export const adapters = {
  'client/dpop-proof': clientDpopProof,
  'client/private-key-jwt': privateKeyJwt,
};
