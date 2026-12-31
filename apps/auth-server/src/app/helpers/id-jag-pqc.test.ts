import {
  extractJwsSigningInput,
  getSignatureBackend,
  jwsSigningInputDigest,
} from '@qauth-labs/core-crypto';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { createExpiringRedis } from '../../testing/fake-id-jag-issuer';
import type { EgressGetResult } from './egress-get';

/**
 * QAUTH AS THE VERIFIER OF AN ID-JAG (ADR-011, ADR-022 §4, #1235): once the
 * issuer's JWKS publishes an ML-DSA key, an assertion is redeemed only with a
 * valid post-quantum signature, which the issuer's reference endpoint hands
 * out. End to end through `validateIdJagAssertion` with the real key
 * resolver, against a fake hybrid issuer behind the egress client.
 */

const { ENV, egressGet } = vi.hoisted(() => ({
  ENV: {
    ID_JAG_ENABLED: true,
    ID_JAG_TRUSTED_ISSUERS: ['https://idp.example.com'] as string[],
    ID_JAG_FETCH_TIMEOUT_MS: 5000,
    ID_JAG_JWKS_CACHE_TTL: 300,
    ID_JAG_JWKS_REFRESH_COOLDOWN: 30,
    ID_JAG_JWKS_NEGATIVE_CACHE_TTL: 30,
    ID_JAG_MAX_DOCUMENT_BYTES: 65536,
    ID_JAG_CLOCK_SKEW_LEEWAY: 60,
    ID_JAG_MAX_ASSERTION_LIFETIME: 300,
  },
  egressGet: vi.fn(),
}));

vi.mock('../../config/env', () => ({ env: ENV }));
vi.mock('./egress-get', () => ({ egressGet }));

import {
  ID_JAG_TYP,
  IdJagValidationError,
  validateIdJagAssertion,
} from './id-jag';

const IDP = 'https://idp.example.com';
const AS_ISSUER = 'https://auth.example.com';
const CLIENT_ID = 'mcp-client-1';
const ML_DSA = getSignatureBackend('ML-DSA-87', ['ML-DSA-87']);

function answer(status: number, body: unknown): EgressGetResult {
  return { status, body: JSON.stringify(body), headers: {} };
}

interface HybridIssuerOptions {
  /** The classical key's `pqc_algs`; `null` leaves the member out (#1195). */
  readonly pqcAlgs?: readonly string[] | null;
  /** Whether the JWKS publishes the ML-DSA key. Default: it does. */
  readonly publishesPqcKey?: boolean;
  /** The discovery document's `pqc_signature_endpoint`; `null` leaves it out. */
  readonly endpoint?: string | null;
  /** The reference endpoint's status for a digest it keeps nothing for. */
  readonly missStatus?: number;
}

/** An issuer with an EdDSA key and an ML-DSA-87 partner, its JWKS and reference endpoint. */
async function hybridIssuer(options: HybridIssuerOptions = {}) {
  const classical = await generateKeyPair('EdDSA', { extractable: true });
  const pqc = ML_DSA.generateKeyPair({ extractable: true });
  const pqcAlgs =
    options.pqcAlgs === undefined ? ['ML-DSA-87'] : options.pqcAlgs;
  const keys = [
    {
      ...(await exportJWK(classical.publicKey)),
      kid: 'ed-1',
      alg: 'EdDSA',
      ...(pqcAlgs === null ? {} : { pqc_algs: pqcAlgs }),
    },
    ...(options.publishesPqcKey === false
      ? []
      : [
          {
            kty: 'AKP',
            kid: 'ml-1',
            alg: 'ML-DSA-87',
            pub: ML_DSA.exportKey(pqc.publicKey),
          },
        ]),
  ];
  const endpoint =
    options.endpoint === undefined ? `${IDP}/pqc/sig` : options.endpoint;
  const kept = new Map<string, Record<string, string>>();
  let jti = 0;

  /** Keep the ML-DSA signature over `signed`'s signing input under `token`'s digest. */
  function keep(token: string, signed = token): void {
    kept.set(jwsSigningInputDigest(token), {
      pqc_signature: Buffer.from(
        ML_DSA.sign(pqc.privateKey, extractJwsSigningInput(signed))
      ).toString('base64url'),
      pqc_alg: 'ML-DSA-87',
    });
  }

  return {
    keep,
    async fetch(url: string): Promise<EgressGetResult> {
      if (url === `${IDP}/.well-known/openid-configuration`) {
        return answer(200, {
          issuer: IDP,
          jwks_uri: `${IDP}/jwks.json`,
          ...(endpoint === null ? {} : { pqc_signature_endpoint: endpoint }),
        });
      }
      if (url === `${IDP}/jwks.json`) return answer(200, { keys });
      const parsed = new URL(url);
      const digest = parsed.searchParams.get('digest') ?? '';
      const found = kept.get(digest);
      return found === undefined
        ? answer(options.missStatus ?? 404, { title: 'Not Found' })
        : answer(200, found);
    },
    /**
     * An ID-JAG for this AS: hybrid unless `classicalOnly`, its ML-DSA
     * signature kept unless `keep` is false, or one over another token's
     * signing input when `forged`.
     */
    async assertion(
      sign: { classicalOnly?: boolean; keep?: boolean; forged?: boolean } = {}
    ): Promise<string> {
      const now = Math.floor(Date.now() / 1000);
      const issue = (subject: string) =>
        new SignJWT({
          jti: `pqc-jti-${++jti}`,
          iss: IDP,
          sub: subject,
          aud: AS_ISSUER,
          client_id: CLIENT_ID,
          resource: 'https://mcp.example.com/',
          iat: now,
          exp: now + 120,
        })
          .setProtectedHeader({
            alg: 'EdDSA',
            typ: ID_JAG_TYP,
            kid: 'ed-1',
            ...(sign.classicalOnly === true
              ? {}
              : {
                  pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.0',
                  pqc_alg: 'ML-DSA-87',
                  pqc_kid: 'ml-1',
                }),
          })
          .sign(classical.privateKey);
      const token = await issue('U019488227');
      if (sign.classicalOnly !== true && sign.keep !== false) {
        keep(token, sign.forged === true ? await issue('someone-else') : token);
      }
      return token;
    },
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
let fastify: any;

beforeEach(() => {
  fastify = {
    redis: createExpiringRedis(),
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  };
  egressGet.mockReset();
});

async function present(assertion: string): Promise<string> {
  return (await refusalOf(assertion))?.reason ?? 'accepted';
}

/** Why the assertion is refused, or `undefined` when it is redeemed. */
async function refusalOf(
  assertion: string
): Promise<IdJagValidationError | undefined> {
  try {
    await validateIdJagAssertion(
      fastify,
      { issuer: AS_ISSUER },
      { assertion, expectedClientId: CLIENT_ID, realm: 'master' }
    );
    return undefined;
  } catch (error) {
    if (error instanceof IdJagValidationError) return error;
    throw error;
  }
}

/** The reference fetches the egress client made. */
function referenceFetches(): string[] {
  return egressGet.mock.calls
    .map(([, url]) => String(url))
    .filter((url) => url.includes('digest='));
}

describe('an ID-JAG from an issuer that publishes an ML-DSA key (ADR-022 §4, #1235)', () => {
  it('is redeemed with its ML-DSA signature from the issuer’s reference endpoint', async () => {
    const idp = await hybridIssuer();
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );
    const assertion = await idp.assertion();

    await expect(present(assertion)).resolves.toBe('accepted');
    expect(referenceFetches()).toEqual([
      `${IDP}/pqc/sig?digest=${jwsSigningInputDigest(assertion)}`,
    ]);
    expect(egressGet).toHaveBeenCalledWith(
      fastify,
      expect.stringContaining(`${IDP}/pqc/sig?`),
      expect.objectContaining({
        purpose: 'id-jag-pqc-signature',
        source: 'remote_document',
      })
    );
  });

  it.each([
    [
      'a classical-only assertion',
      { classicalOnly: true },
      'pqc_signature_missing',
    ],
    [
      'a hybrid assertion with nothing kept',
      { keep: false },
      'pqc_signature_missing',
    ],
    ['a forged ML-DSA signature', { forged: true }, 'pqc_signature_invalid'],
  ] as const)('refuses %s', async (_name, sign, reason) => {
    const idp = await hybridIssuer();
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );

    await expect(present(await idp.assertion(sign))).resolves.toBe(reason);
  });

  it('refuses a classical-only assertion by the rule when the key names no set (no pqc_algs)', async () => {
    const idp = await hybridIssuer({ pqcAlgs: null });
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );

    await expect(
      present(await idp.assertion({ classicalOnly: true }))
    ).resolves.toBe('pqc_signature_missing');
  });

  it('refuses when the endpoint cannot answer, and leaves the jti unspent', async () => {
    const idp = await hybridIssuer({ missStatus: 503 });
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );
    const assertion = await idp.assertion({ keep: false });

    await expect(present(assertion)).resolves.toBe('pqc_signature_unavailable');
    // Once the signature is there, the same assertion is redeemed: the
    // refusal burned nothing.
    idp.keep(assertion);
    await expect(present(assertion)).resolves.toBe('accepted');
    await expect(present(assertion)).resolves.toBe('replayed');
  });

  it('requires the hash-based signature when the key’s set names an SLH-DSA key', async () => {
    const idp = await hybridIssuer({
      pqcAlgs: ['ML-DSA-87', 'SLH-DSA-SHA2-128f'],
    });
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );

    await expect(present(await idp.assertion())).resolves.toBe(
      'pqc_signature_invalid'
    );
  });

  // #1852: the issuer publishes no post-quantum key, and its list alone says
  // that its tokens carry a post-quantum signature.
  it('refuses a classical-only assertion whose issuer names only an algorithm QAuth does not know, and says so', async () => {
    const idp = await hybridIssuer({
      pqcAlgs: ['SLH-DSA-SHA2-256f'],
      publishesPqcKey: false,
    });
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );

    const refusal = await refusalOf(
      await idp.assertion({ classicalOnly: true })
    );

    expect(refusal).toMatchObject({
      reason: 'pqc_signature_missing',
      message:
        'the issuer keeps no post-quantum signature for the token (the issuer names a post-quantum algorithm that QAuth cannot check)',
    });
  });

  it('names the outage alone when the reference endpoint of such an issuer does not answer', async () => {
    const idp = await hybridIssuer({
      pqcAlgs: ['SLH-DSA-SHA2-256f'],
      missStatus: 503,
    });
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );

    await expect(
      refusalOf(await idp.assertion({ classicalOnly: true }))
    ).resolves.toMatchObject({
      reason: 'pqc_signature_unavailable',
      message: 'the issuer’s post-quantum signature endpoint did not answer',
    });
  });

  it('refuses an assertion without the hash-based signature when the list names an SLH-DSA set QAuth does not know', async () => {
    const idp = await hybridIssuer({
      pqcAlgs: ['ML-DSA-87', 'SLH-DSA-SHA2-256f'],
    });
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );

    const refusal = await refusalOf(await idp.assertion());

    expect(refusal?.reason).toBe('pqc_signature_invalid');
    expect(refusal?.message).toContain(
      'the issuer names a post-quantum algorithm that QAuth cannot check'
    );
  });

  it('falls back to <issuer>/pqc/signature when the discovery document names no endpoint', async () => {
    const idp = await hybridIssuer({ endpoint: null });
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );
    const assertion = await idp.assertion();

    await expect(present(assertion)).resolves.toBe('accepted');
    expect(referenceFetches()).toEqual([
      `${IDP}/pqc/signature?digest=${jwsSigningInputDigest(assertion)}`,
    ]);
  });

  it('needs no post-quantum signature for a key outside any set (pqc_algs: [])', async () => {
    const idp = await hybridIssuer({ pqcAlgs: [] });
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );

    await expect(
      present(await idp.assertion({ classicalOnly: true }))
    ).resolves.toBe('accepted');
    expect(referenceFetches()).toEqual([]);
  });
});
