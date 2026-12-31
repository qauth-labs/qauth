import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  extractJwsSigningInput,
  getSignatureBackend,
  importPublicSigningJwk,
  jwsSigningInputDigest,
  PQC_PARALLEL_HYBRID_ID,
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
} from '@qauth-labs/core-crypto';
import { exportJWK, generateKeyPair, type JWK, SignJWT } from 'jose';
import { beforeAll, describe, expect, it, vi } from 'vitest';

import type { EgressGetResult } from './egress-get';

/**
 * TWO VERIFIERS, ONE RULE (ADR-022 §4, #1852): what a classical key's
 * `pqc_algs` requires of its tokens, as the server reads it for another
 * issuer's token and as `@qauth-labs/resource-guard` reads it with `pqc`
 * unset. Each list meets the same JWKS, the same tokens and the same
 * reference endpoint on both sides, and both must give the same answer.
 *
 * The guard is loaded by its package entry point, as the suites that run it
 * against the server load it: the server's own code never imports an SDK.
 */

const { egressGet } = vi.hoisted(() => ({ egressGet: vi.fn() }));
vi.mock('./egress-get', () => ({ egressGet }));

import { issuerPostQuantumOf } from './allowlisted-issuer-keys';
import {
  checkIssuerPqcSignature,
  IssuerPqcSignatureError,
} from './issuer-pqc-signature';

const ISSUER = 'https://idp.example.com';
const RESOURCE = 'https://notes.example.com';
const REFERENCE = `${ISSUER}/pqc/signature`;
const ML_DSA = getSignatureBackend('ML-DSA-87', ['ML-DSA-87']);
const SLH_DSA = getSignatureBackend('SLH-DSA-SHA2-128f', ['SLH-DSA-SHA2-128f']);

interface ResourceGuardModule {
  readonly ResourceGuard: new (config: Record<string, unknown>) => {
    authenticate(authorization: string): Promise<unknown>;
  };
  readonly InvalidTokenError: new (...args: never[]) => Error;
}

type TokenKind = 'classical' | 'ML-DSA' | 'ML-DSA and SLH-DSA';
const KINDS: readonly TokenKind[] = [
  'classical',
  'ML-DSA',
  'ML-DSA and SLH-DSA',
];

let guardModule: ResourceGuardModule;
let classicalJwk: JWK;
let postQuantumJwks: JWK[];
const tokens = new Map<TokenKind, string>();
/** The reference endpoint's answers, by digest. */
const kept = new Map<string, Record<string, string>>();

/** The reference endpoint: the signatures of a token it knows, `404` otherwise. */
function reference(url: string): EgressGetResult {
  const found = kept.get(new URL(url).searchParams.get('digest') ?? '');
  return {
    status: found === undefined ? 404 : 200,
    body: JSON.stringify(found ?? { title: 'Not Found' }),
    headers: {},
  };
}

beforeAll(async () => {
  guardModule = (await import(
    /* @vite-ignore */ pathToFileURL(
      resolve(__dirname, '../../../../../libs/sdk/resource-guard/src/index.ts')
    ).href
  )) as ResourceGuardModule;
  egressGet.mockImplementation(async (_fastify: unknown, url: string) =>
    reference(url)
  );

  const classical = await generateKeyPair('EdDSA', { extractable: true });
  const mlDsa = ML_DSA.generateKeyPair({ extractable: true });
  const slhDsa = SLH_DSA.generateKeyPair({ extractable: true });
  classicalJwk = {
    ...(await exportJWK(classical.publicKey)),
    kid: 'ed-1',
    alg: 'EdDSA',
  };
  postQuantumJwks = [
    {
      kty: 'AKP',
      kid: 'ml-1',
      alg: 'ML-DSA-87',
      pub: ML_DSA.exportKey(mlDsa.publicKey),
    },
    {
      kty: 'AKP',
      kid: 'slh-1',
      alg: 'SLH-DSA-SHA2-128f',
      pub: SLH_DSA.exportKey(slhDsa.publicKey),
    },
  ];

  const ML_DSA_HEADER = { pqc_alg: 'ML-DSA-87', pqc_kid: 'ml-1' };
  const headers: Record<TokenKind, Record<string, string>> = {
    classical: {},
    'ML-DSA': { pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0, ...ML_DSA_HEADER },
    'ML-DSA and SLH-DSA': {
      pqc_ver: PQC_PARALLEL_HYBRID_ID,
      ...ML_DSA_HEADER,
      pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
      pqc_hbs_kid: 'slh-1',
    },
  };
  for (const kind of KINDS) {
    const token = await new SignJWT({ sub: 'user-1', client_id: 'client-1' })
      .setProtectedHeader({
        alg: 'EdDSA',
        kid: 'ed-1',
        typ: 'at+jwt',
        ...headers[kind],
      })
      .setIssuedAt()
      .setIssuer(ISSUER)
      .setAudience(RESOURCE)
      .setExpirationTime('300s')
      .sign(classical.privateKey);
    tokens.set(kind, token);
    if (kind === 'classical') continue;
    const input = extractJwsSigningInput(token);
    const text = (signature: Uint8Array) =>
      Buffer.from(signature).toString('base64url');
    kept.set(jwsSigningInputDigest(token), {
      pqc_signature: text(ML_DSA.sign(mlDsa.privateKey, input)),
      pqc_alg: 'ML-DSA-87',
      ...(kind === 'ML-DSA'
        ? {}
        : {
            pqc_hbs_signature: text(
              await SLH_DSA.sign(slhDsa.privateKey, input)
            ),
            pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
          }),
    });
  }
});

/** Whether the server accepts the token's post-quantum half, as it does an ID-JAG's. */
async function serverAccepts(token: string, keys: JWK[]): Promise<boolean> {
  const [jwk] = keys;
  if (jwk === undefined) throw new Error('no classical key');
  const log = { debug: () => undefined };
  try {
    await checkIssuerPqcSignature({ log } as never, {
      token,
      alg: 'EdDSA',
      key: await importPublicSigningJwk({ ...jwk }, 'EdDSA'),
      postQuantum: issuerPostQuantumOf({ keys }, jwk, ISSUER, REFERENCE),
      realm: 'master',
      purpose: 'id-jag-pqc-signature',
      source: 'remote_document',
      timeoutMs: 1000,
      maxBytes: 65_536,
    });
    return true;
  } catch (error) {
    if (error instanceof IssuerPqcSignatureError) return false;
    throw error;
  }
}

/** Whether the guard accepts the token, its `pqc` option left unset. */
async function guardAccepts(token: string, keys: JWK[]): Promise<boolean> {
  const guard = new guardModule.ResourceGuard({
    resource: RESOURCE,
    authorizationServer: ISSUER,
    jwksUri: `${ISSUER}/jwks.json`,
    logger: { warn: () => undefined, error: () => undefined },
    fetch: async (input: string | URL) => {
      const url = String(input);
      const answer = url.startsWith(`${REFERENCE}?`)
        ? reference(url)
        : url === `${ISSUER}/jwks.json`
          ? { status: 200, body: JSON.stringify({ keys }) }
          : { status: 404, body: '{}' };
      return new Response(answer.body, { status: answer.status });
    },
  });
  try {
    await guard.authenticate(`Bearer ${token}`);
    return true;
  } catch (error) {
    if (error instanceof guardModule.InvalidTokenError) return false;
    throw error;
  }
}

/** Each list, and the tokens it lets pass where the issuer publishes ML-DSA-87 and SLH-DSA-SHA2-128f keys. */
const LISTS: readonly [string, unknown, readonly TokenKind[]][] = [
  ['no list', undefined, ['ML-DSA and SLH-DSA']],
  ['a list that is no array', 'ML-DSA-87', ['ML-DSA and SLH-DSA']],
  [
    'a list of nine names',
    Array.from({ length: 9 }, () => 'FALCON-1024'),
    ['ML-DSA and SLH-DSA'],
  ],
  ['[]', [], KINDS],
  ['["ML-DSA-87"]', ['ML-DSA-87'], ['ML-DSA', 'ML-DSA and SLH-DSA']],
  [
    'an unknown SLH-DSA name',
    ['SLH-DSA-SHA2-256f'],
    // The header names a signature QAuth can check, beside the list.
    ['ML-DSA and SLH-DSA'],
  ],
  [
    'an unknown name of another family',
    ['FALCON-1024'],
    ['ML-DSA', 'ML-DSA and SLH-DSA'],
  ],
  [
    'an unknown name of 40 characters',
    ['X'.repeat(40)],
    ['ML-DSA', 'ML-DSA and SLH-DSA'],
  ],
  [
    'a known ML-DSA name and an unknown SLH-DSA name',
    ['ML-DSA-87', 'SLH-DSA-SHA2-256f'],
    ['ML-DSA and SLH-DSA'],
  ],
];

describe('the server and the resource guard read pqc_algs alike (#1852)', () => {
  it.each(LISTS)('for %s', async (_name, pqcAlgs, accepted) => {
    const classical = {
      ...classicalJwk,
      ...(pqcAlgs === undefined ? {} : { pqc_algs: pqcAlgs }),
    } as JWK;
    const keys = [classical, ...postQuantumJwks];

    for (const kind of KINDS) {
      const token = tokens.get(kind) ?? '';
      const expected = accepted.includes(kind);
      expect(await serverAccepts(token, keys), `server, ${kind}`).toBe(
        expected
      );
      expect(await guardAccepts(token, keys), `guard, ${kind}`).toBe(expected);
    }
  });

  it.each(LISTS)(
    'for %s, where the issuer publishes no post-quantum key',
    async (_name, pqcAlgs) => {
      const classical = {
        ...classicalJwk,
        ...(pqcAlgs === undefined ? {} : { pqc_algs: pqcAlgs }),
      } as JWK;
      const token = tokens.get('classical') ?? '';
      // Only a list that names an algorithm requires anything there.
      const expected =
        !Array.isArray(pqcAlgs) || pqcAlgs.length === 0 || pqcAlgs.length > 8;

      expect(await serverAccepts(token, [classical]), 'server').toBe(expected);
      expect(await guardAccepts(token, [classical]), 'guard').toBe(expected);
    }
  );
});
