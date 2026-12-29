import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { jwtVerify } from 'jose';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';

import {
  getSignatureBackend,
  registerSignatureBackend,
  resetSignatureBackends,
} from './backend-registry';
import { CryptoVerificationError } from './errors';
import {
  PQC_HBS_ALG_SLH_DSA_SHA2_128F,
  PQC_PARALLEL_HYBRID_ID,
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
  type PqcHbsAlgorithm,
} from './hybrid-constants';
import {
  extractJwsSigningInput,
  type HybridSignedToken,
  type HybridVerifyKey,
  signHybrid,
  verifyHybrid,
} from './hybrid-signing';
import { generateSigningKeyPair } from './key-management';
import type {
  MlDsaKey,
  SigningKeyPair,
  SlhDsaKey,
  SlhDsaKeyPair,
} from './keys';
import { sign } from './signing';

/**
 * The hash-based second signature of the parallel carrier, `v1-rc.1` (#1247,
 * ADR-022, the 2026-12-05 amendment): a token signed with a P-384, an
 * ML-DSA-87 and an SLH-DSA-SHA2-128f key, and every rule `verifyHybrid`
 * applies to the hash-based signature.
 */
const ISSUER = 'https://auth.example.com';
const AUDIENCE = 'client-1';
const ENABLED = ['ES384', 'ML-DSA-87', 'SLH-DSA-SHA2-128f'] as const;
const mlDsa87 = getSignatureBackend('ML-DSA-87', ENABLED);
const slhDsa = getSignatureBackend('SLH-DSA-SHA2-128f', ENABLED);

const EC_KID = 'p384-1';
const ML_KID = 'ml-dsa-87-1';
const SLH_KID = 'slh-dsa-sha2-128f-1';

const signOpts = { issuer: ISSUER, expiresIn: 900, audience: AUDIENCE };
const policy = {
  algorithms: ['ES384' as const],
  issuer: ISSUER,
  audience: AUDIENCE,
  enabledSignatureAlgorithms: ENABLED,
  requirePqc: false,
};

let ec: SigningKeyPair;
let ml: { privateKey: MlDsaKey; publicKey: MlDsaKey };
let slh: SlhDsaKeyPair;
let otherSlh: SlhDsaKeyPair;

beforeAll(async () => {
  ec = await generateSigningKeyPair('ES384');
  ml = mlDsa87.generateKeyPair();
  slh = slhDsa.generateKeyPair();
  otherSlh = slhDsa.generateKeyPair();
});

afterEach(() => {
  resetSignatureBackends();
});

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const headerOf = (token: string): Record<string, unknown> =>
  JSON.parse(
    Buffer.from(token.split('.')[0] ?? '', 'base64url').toString('utf8')
  );

function signThree(claims: Record<string, unknown> = { sub: 'user-1' }) {
  return signHybrid(
    claims,
    {
      ed: ec.privateKey,
      classicalAlg: 'ES384',
      edKid: EC_KID,
      mlDsa: ml.privateKey,
      mlDsaKid: ML_KID,
      slhDsa: { key: slh.privateKey, kid: SLH_KID },
    },
    { ...signOpts, enabledSignatureAlgorithms: ENABLED }
  );
}

const verifyKeys = (): HybridVerifyKey => ({
  ed: ec.publicKey,
  mlDsa: ml.publicKey,
  slhDsa: slh.publicKey,
});

/**
 * A token whose protected header QAuth never writes, signed by the P-384 key,
 * with real ML-DSA-87 and SLH-DSA signatures over its signing input: only the
 * header differs from one signHybrid makes.
 */
async function tokenWithHeader(
  header: Record<string, unknown>
): Promise<HybridSignedToken> {
  const token = await sign({ sub: 'u' }, ec.privateKey, 'ES384', {
    ...signOpts,
    header: { kid: EC_KID, ...header },
  });
  const input = extractJwsSigningInput(token);
  return {
    token,
    pqcSignature: b64(mlDsa87.sign(ml.privateKey, input)),
    pqcAlg: 'ML-DSA-87',
    pqcHbsSignature: b64(await slhDsa.sign(slh.privateKey, input)),
  };
}

const fullHeader = {
  pqc_ver: PQC_PARALLEL_HYBRID_ID,
  pqc_alg: 'ML-DSA-87',
  pqc_kid: ML_KID,
  pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
  pqc_hbs_kid: SLH_KID,
};

const refusal = (detail: RegExp) =>
  expect.objectContaining({
    name: 'CryptoVerificationError',
    detail: expect.stringMatching(detail),
  });

describe('signHybrid with an SLH-DSA key (#1247)', () => {
  it('signs P-384, ML-DSA-87 and SLH-DSA-SHA2-128f under v1-rc.1; verifyHybrid accepts it and stock jose verifies ES384 alone', async () => {
    const hybrid = await signThree({ sub: 'user-1', role: 'admin' });

    expect(headerOf(hybrid.token)).toEqual({
      alg: 'ES384',
      kid: EC_KID,
      pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.1',
      pqc_alg: 'ML-DSA-87',
      pqc_kid: ML_KID,
      pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
      pqc_hbs_kid: SLH_KID,
    });
    expect(hybrid.pqcAlg).toBe('ML-DSA-87');
    expect(hybrid.pqcHbsAlg).toBe('SLH-DSA-SHA2-128f');
    // FIPS 205, Table 2: 17088 bytes, 22784 base64url characters.
    expect(hybrid.pqcHbsSignature).toHaveLength(22784);
    expect(Buffer.from(hybrid.pqcHbsSignature ?? '', 'base64url')).toHaveLength(
      17088
    );
    expect(hybrid.token).not.toContain(hybrid.pqcHbsSignature);

    const claims = await verifyHybrid(hybrid, verifyKeys(), {
      ...policy,
      requirePqc: true,
      requirePqcHbs: true,
    });
    expect(claims).toMatchObject({ sub: 'user-1', role: 'admin' });

    // A stock JOSE verifier with no PQC awareness, on ES384 alone.
    const { payload, protectedHeader } = await jwtVerify(
      hybrid.token,
      ec.publicKey,
      {
        algorithms: ['ES384'],
        issuer: ISSUER,
        audience: AUDIENCE,
      }
    );
    expect(payload['sub']).toBe('user-1');
    expect(protectedHeader['crit']).toBeUndefined();
  });

  it('signs the same JWS Signing Input with SLH-DSA, pure and with the empty context, as noble checks', async () => {
    const hybrid = await signThree();
    const input = extractJwsSigningInput(hybrid.token);
    const signature = Buffer.from(hybrid.pqcHbsSignature ?? '', 'base64url');
    expect(
      slh_dsa_sha2_128f.verify(signature, input, slh.publicKey.material())
    ).toBe(true);
  });

  it('keeps v1-rc.0 on a token without an SLH-DSA key, with no hash-based member', async () => {
    const hybrid = await signHybrid(
      { sub: 'u' },
      {
        ed: ec.privateKey,
        classicalAlg: 'ES384',
        mlDsa: ml.privateKey,
        mlDsaKid: ML_KID,
      },
      { ...signOpts, enabledSignatureAlgorithms: ENABLED }
    );
    const header = headerOf(hybrid.token);
    expect(header['pqc_ver']).toBe(PQC_PARALLEL_HYBRID_ID_V1_RC_0);
    expect(header).not.toHaveProperty('pqc_hbs_alg');
    expect(header).not.toHaveProperty('pqc_hbs_kid');
    expect(hybrid).not.toHaveProperty('pqcHbsSignature');
    expect(hybrid).not.toHaveProperty('pqcHbsAlg');
  });

  it('refuses before signing anything when SLH-DSA is not enabled', async () => {
    await expect(
      signHybrid(
        { sub: 'u' },
        {
          ed: ec.privateKey,
          classicalAlg: 'ES384',
          mlDsa: ml.privateKey,
          mlDsaKid: ML_KID,
          slhDsa: { key: slh.privateKey, kid: SLH_KID },
        },
        { ...signOpts, enabledSignatureAlgorithms: ['ES384', 'ML-DSA-87'] }
      )
    ).rejects.toThrow(/'SLH-DSA-SHA2-128f' is not enabled/);
  });

  it('refuses an SLH-DSA key without its key id, and a key that is not an SLH-DSA key', async () => {
    const keys = {
      ed: ec.privateKey,
      classicalAlg: 'ES384' as const,
      mlDsa: ml.privateKey,
    };
    const options = { ...signOpts, enabledSignatureAlgorithms: ENABLED };
    await expect(
      signHybrid(
        { sub: 'u' },
        { ...keys, slhDsa: { key: slh.privateKey, kid: '' } },
        options
      )
    ).rejects.toThrow(/pqc_hbs_kid/);
    await expect(
      signHybrid(
        { sub: 'u' },
        {
          ...keys,
          slhDsa: { key: ml.privateKey as unknown as SlhDsaKey, kid: SLH_KID },
        },
        options
      )
    ).rejects.toThrow(/not a hash-based algorithm/);
  });

  it('refuses a hash-based key without the ML-DSA key id, which ADR-022 makes always present', async () => {
    await expect(
      signHybrid(
        { sub: 'u' },
        {
          ed: ec.privateKey,
          classicalAlg: 'ES384',
          edKid: EC_KID,
          mlDsa: ml.privateKey,
          slhDsa: { key: slh.privateKey, kid: SLH_KID },
        },
        { ...signOpts, enabledSignatureAlgorithms: ENABLED }
      )
    ).rejects.toThrow(/needs the ML-DSA key id/);
  });

  it('signs through a registered SLH-DSA backend, the seam of the server signing pool (#1248)', async () => {
    const calls: number[] = [];
    registerSignatureBackend({
      ...slhDsa,
      async sign(privateKey, message) {
        calls.push(message.length);
        return slhDsa.sign(privateKey, message);
      },
    });
    const hybrid = await signThree();
    expect(calls).toEqual([extractJwsSigningInput(hybrid.token).length]);
  });
});

describe('verifyHybrid: the hash-based signature (#1247)', () => {
  it('refuses through a registered backend whose verify rejects rather than throws', async () => {
    const hybrid = await signThree();
    registerSignatureBackend({
      ...slhDsa,
      async verify() {
        throw new Error('the pool refused the signature');
      },
    });
    await expect(verifyHybrid(hybrid, verifyKeys(), policy)).rejects.toEqual(
      refusal(/SLH-DSA-SHA2-128f signature verification failed/)
    );
  });

  it('refuses a hash-based signature that is not unpadded canonical base64url', async () => {
    const hybrid = await signThree();
    const signature = hybrid.pqcHbsSignature ?? '';
    for (const respelled of [
      signature.replaceAll('-', '+').replaceAll('_', '/'),
      `${signature}=`,
      `${signature.slice(0, 100)} ${signature.slice(100)}`,
    ]) {
      expect(Buffer.from(respelled, 'base64url').toString('base64url')).toBe(
        signature
      );
      await expect(
        verifyHybrid(
          { ...hybrid, pqcHbsSignature: respelled },
          verifyKeys(),
          policy
        )
      ).rejects.toEqual(refusal(/not canonical base64url/));
    }
  });

  it('refuses a stripped hash-based signature even where the policy does not require one', async () => {
    const { pqcHbsSignature: _, ...stripped } = await signThree();
    await expect(verifyHybrid(stripped, verifyKeys(), policy)).rejects.toEqual(
      refusal(/hash-based signature absent/)
    );
    await expect(
      verifyHybrid({ ...stripped, pqcHbsSignature: '' }, verifyKeys(), policy)
    ).rejects.toEqual(refusal(/hash-based signature absent/));
  });

  it('refuses a truncated, a lengthened and a tampered hash-based signature', async () => {
    const hybrid = await signThree();
    const bytes = Buffer.from(hybrid.pqcHbsSignature ?? '', 'base64url');
    const flipped = Buffer.from(bytes);
    flipped[100] = (flipped[100] ?? 0) ^ 1;
    for (const signature of [
      bytes.subarray(0, 17087),
      Buffer.concat([bytes, Buffer.alloc(1)]),
      flipped,
    ]) {
      await expect(
        verifyHybrid(
          { ...hybrid, pqcHbsSignature: signature.toString('base64url') },
          verifyKeys(),
          policy
        )
      ).rejects.toEqual(
        refusal(
          /SLH-DSA-SHA2-128f signature verification failed|^signature verification failed$/
        )
      );
    }
  });

  it('refuses the hash-based signature of another token', async () => {
    const [a, b] = [await signThree(), await signThree({ sub: 'other' })];
    await expect(
      verifyHybrid(
        { ...a, pqcHbsSignature: b.pqcHbsSignature },
        verifyKeys(),
        policy
      )
    ).rejects.toThrow(CryptoVerificationError);
  });

  it('refuses a transport pqcHbsAlg that differs from the signed one, and accepts its absence', async () => {
    const hybrid = await signThree();
    await expect(
      verifyHybrid(
        { ...hybrid, pqcHbsAlg: 'SLH-DSA-SHA2-128s' as PqcHbsAlgorithm },
        verifyKeys(),
        policy
      )
    ).rejects.toEqual(refusal(/pqcHbsAlg does not match/));
    const { pqcHbsAlg: _, ...withoutHint } = hybrid;
    await expect(
      verifyHybrid(withoutHint, verifyKeys(), policy)
    ).resolves.toMatchObject({
      sub: 'user-1',
    });
  });

  it('resolves the SLH-DSA key from the signed pqc_hbs_kid and pqc_hbs_alg', async () => {
    const hybrid = await signThree();
    const seen: unknown[] = [];
    await verifyHybrid(
      hybrid,
      {
        ...verifyKeys(),
        slhDsa: (kid, alg) => {
          seen.push([kid, alg]);
          return kid === SLH_KID ? slh.publicKey : undefined;
        },
      },
      policy
    );
    expect(seen).toEqual([[SLH_KID, 'SLH-DSA-SHA2-128f']]);
  });

  it('refuses when no SLH-DSA key is given or resolves, and normalises a resolver that throws', async () => {
    const hybrid = await signThree();
    const { slhDsa: _, ...withoutSlh } = verifyKeys();
    await expect(verifyHybrid(hybrid, withoutSlh, policy)).rejects.toEqual(
      refusal(/no SLH-DSA-SHA2-128f key resolved for the signed pqc_hbs_kid/)
    );
    await expect(
      verifyHybrid(hybrid, { ...verifyKeys(), slhDsa: () => undefined }, policy)
    ).rejects.toEqual(refusal(/no SLH-DSA-SHA2-128f key resolved/));
    await expect(
      verifyHybrid(
        hybrid,
        {
          ...verifyKeys(),
          slhDsa: () => {
            throw new Error('jwks fetch failed');
          },
        },
        policy
      )
    ).rejects.toEqual(refusal(/failed to resolve an SLH-DSA-SHA2-128f key/));
  });

  it('refuses a key that is not an SLH-DSA key of the signed set, and the wrong SLH-DSA key', async () => {
    const hybrid = await signThree();
    await expect(
      verifyHybrid(
        hybrid,
        { ...verifyKeys(), slhDsa: ml.publicKey as unknown as SlhDsaKey },
        policy
      )
    ).rejects.toEqual(refusal(/the key for its pqc_hbs_kid is ML-DSA-87/));
    await expect(
      verifyHybrid(
        hybrid,
        { ...verifyKeys(), slhDsa: otherSlh.publicKey },
        policy
      )
    ).rejects.toThrow(CryptoVerificationError);
  });

  it('checks the ML-DSA signature first: a stripped ML-DSA signature fails as such', async () => {
    const hybrid = await signThree();
    await expect(
      verifyHybrid({ ...hybrid, pqcSignature: '' }, verifyKeys(), policy)
    ).rejects.toEqual(refusal(/PQC signature absent/));
  });

  it('propagates an operator allowlist without SLH-DSA as a misconfiguration, not a bad token', async () => {
    const hybrid = await signThree();
    const error = await verifyHybrid(hybrid, verifyKeys(), {
      ...policy,
      enabledSignatureAlgorithms: ['ES384', 'ML-DSA-87'],
    }).catch((e: unknown) => e);
    expect(error).not.toBeInstanceOf(CryptoVerificationError);
    expect(String(error)).toMatch(/'SLH-DSA-SHA2-128f' is not enabled/);
  });
});

describe('verifyHybrid: the header rules of v1-rc.1 (#1247)', () => {
  it('refuses a version outside pqcVersions, as the server does with v1-rc.1 before #1248', async () => {
    const hybrid = await signThree();
    await expect(
      verifyHybrid(hybrid, verifyKeys(), {
        ...policy,
        pqcVersions: [PQC_PARALLEL_HYBRID_ID_V1_RC_0],
      })
    ).rejects.toEqual(refusal(/unsupported signed pqc_ver/));
    await expect(
      verifyHybrid(hybrid, verifyKeys(), {
        ...policy,
        pqcVersions: [PQC_PARALLEL_HYBRID_ID],
      })
    ).resolves.toMatchObject({ sub: 'user-1' });
  });

  it('accepts the header signHybrid writes, built by hand', async () => {
    await expect(
      verifyHybrid(await tokenWithHeader(fullHeader), verifyKeys(), policy)
    ).resolves.toMatchObject({ sub: 'u' });
  });

  it('refuses a v1-rc.0 header that carries a hash-based member', async () => {
    for (const header of [
      { ...fullHeader, pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0 },
      {
        ...fullHeader,
        pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
        pqc_hbs_alg: undefined,
      },
      {
        ...fullHeader,
        pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
        pqc_hbs_kid: undefined,
      },
    ]) {
      await expect(
        verifyHybrid(await tokenWithHeader(header), verifyKeys(), policy)
      ).rejects.toEqual(
        refusal(
          /pqc_ver urn:qauth:jws:parallel-hybrid:v1-rc\.0 carries a hash-based/
        )
      );
    }
  });

  it('reads either hash-based member alone as a post-quantum assertion, and refuses it', async () => {
    // No pqc_ver: the version check refuses it, rather than reading it as classical.
    await expect(
      verifyHybrid(
        await tokenWithHeader({
          pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
          pqc_hbs_kid: SLH_KID,
        }),
        verifyKeys(),
        policy
      )
    ).rejects.toEqual(refusal(/carries no pqc_ver/));
    // pqc_ver without the ML-DSA members: the hash-based signature never stands alone.
    await expect(
      verifyHybrid(
        await tokenWithHeader({
          pqc_ver: PQC_PARALLEL_HYBRID_ID,
          pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
          pqc_hbs_kid: SLH_KID,
        }),
        verifyKeys(),
        policy
      )
    ).rejects.toEqual(refusal(/unsupported signed pqc_alg: undefined/));
  });

  it.each([
    [
      'an unknown pqc_hbs_alg',
      { pqc_hbs_alg: 'SLH-DSA-SHA2-128s' },
      /unsupported signed pqc_hbs_alg: SLH-DSA-SHA2-128s/,
    ],
    [
      'an ML-DSA pqc_hbs_alg',
      { pqc_hbs_alg: 'ML-DSA-87' },
      /unsupported signed pqc_hbs_alg/,
    ],
    ['no pqc_hbs_alg', { pqc_hbs_alg: undefined }, /carries no pqc_hbs_alg/],
    ['no pqc_hbs_kid', { pqc_hbs_kid: undefined }, /carries no pqc_hbs_kid/],
    [
      'a pqc_hbs_kid that is not a string',
      { pqc_hbs_kid: 7 },
      /pqc_hbs_kid is not a string/,
    ],
  ])('refuses %s', async (_, change, detail) => {
    await expect(
      verifyHybrid(
        await tokenWithHeader({ ...fullHeader, ...change }),
        verifyKeys(),
        policy
      )
    ).rejects.toEqual(refusal(detail));
  });
});

describe('verifyHybrid: the requirePqcHbs policy (#1247)', () => {
  const requiring = { ...policy, requirePqcHbs: true };

  it('accepts a v1-rc.1 header without the hash-based members only where the policy allows it', async () => {
    const header = {
      pqc_ver: PQC_PARALLEL_HYBRID_ID,
      pqc_alg: 'ML-DSA-87',
      pqc_kid: ML_KID,
    };
    const hybrid = await tokenWithHeader(header);
    // The version never decides whether the hash-based signature is required.
    await expect(
      verifyHybrid(hybrid, verifyKeys(), policy)
    ).resolves.toMatchObject({ sub: 'u' });
    await expect(verifyHybrid(hybrid, verifyKeys(), requiring)).rejects.toEqual(
      refusal(
        /hash-based signature is required but the signed header carries no pqc_hbs_alg/
      )
    );
  });

  it('refuses a v1-rc.0 token, whose header has no pqc_hbs_alg, and ignores an attached signature', async () => {
    const hybrid = await tokenWithHeader({
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
      pqc_alg: 'ML-DSA-87',
      pqc_kid: ML_KID,
    });
    // Its hash-based signature is genuine, but nothing the issuer signed vouches for it.
    await expect(verifyHybrid(hybrid, verifyKeys(), requiring)).rejects.toEqual(
      refusal(/carries no pqc_hbs_alg/)
    );
    await expect(
      verifyHybrid(hybrid, verifyKeys(), policy)
    ).resolves.toMatchObject({ sub: 'u' });
  });

  it('refuses a classical token: requirePqcHbs implies requirePqc', async () => {
    const token = await sign({ sub: 'u' }, ec.privateKey, 'ES384', {
      ...signOpts,
      header: { kid: EC_KID },
    });
    const hybrid = { token, pqcSignature: '', pqcAlg: 'ML-DSA-87' as const };
    await expect(
      verifyHybrid(hybrid, verifyKeys(), policy)
    ).resolves.toMatchObject({ sub: 'u' });
    await expect(verifyHybrid(hybrid, verifyKeys(), requiring)).rejects.toEqual(
      refusal(/asserts none/)
    );
  });
});
