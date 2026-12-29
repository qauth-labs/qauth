import { createHash } from 'node:crypto';

import { jwtVerify } from 'jose';
import { assert, describe, expect, it } from 'vitest';

import {
  getSignatureBackend,
  registerSignatureBackend,
  resetSignatureBackends,
} from './backend-registry';
import { CryptoVerificationError } from './errors';
import {
  assertsPqc,
  isPqcAlgorithm,
  PQC_ALG_ML_DSA_65,
  PQC_ALG_ML_DSA_87,
  PQC_ALGORITHMS,
  PQC_HEADER_ALG_MEMBER,
  PQC_HEADER_KID_MEMBER,
  PQC_HEADER_MEMBERS,
  PQC_HEADER_VERSION_MEMBER,
  PQC_JOSE_ALG_POLICY_SPEC,
  PQC_JOSE_MLDSA_SPEC,
  PQC_PARALLEL_HYBRID_ID,
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
  PQC_PARALLEL_HYBRID_IDS,
  PQC_SIGNATURE_ENDPOINT_METADATA_MEMBER,
  PQC_SIGNATURE_MEMBER,
  PQC_VERSIONS_METADATA_MEMBER,
} from './hybrid-constants';
import {
  extractJwsSigningInput,
  isJwsSigningInputDigest,
  jwsSigningInputDigest,
  signHybrid,
  verifyHybrid,
} from './hybrid-signing';
import { generateSigningKeyPair } from './key-management';
import { sign } from './signing';

const ISSUER = 'https://auth.example.com';
const AUDIENCE = 'client-1';
// The operator-enabled set (#248 F7/F11). Every hybrid call site now resolves
// its ML-DSA backend through this allowlist instead of reaching for noble.
const PQC_ENABLED = ['EdDSA', 'ML-DSA-65'] as const;
const noble = getSignatureBackend('ML-DSA-65', PQC_ENABLED);

async function makeKeys() {
  const ed = await generateSigningKeyPair('EdDSA', { extractable: true });
  const mlDsa = noble.generateKeyPair({ extractable: true });
  return { ed, mlDsa };
}

const signOpts = {
  issuer: ISSUER,
  expiresIn: 900,
  audience: AUDIENCE,
  enabledSignatureAlgorithms: PQC_ENABLED,
};

describe('hybrid signing (#245) — carrier shape + AC#2 compatibility', () => {
  it('AC#2 GOLD PROOF: the hybrid token is a stock-jose-verifiable Ed25519 JWS', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'user-1', role: 'admin' },
      {
        ed: ed.privateKey,
        mlDsa: mlDsa.privateKey,
        edKid: 'ed-1',
        mlDsaKid: 'ed-1-mldsa',
      },
      signOpts
    );

    // Zero QAuth verify code — a stock JOSE verifier with NO PQC awareness.
    const { payload, protectedHeader } = await jwtVerify(
      hybrid.token,
      ed.publicKey,
      {
        algorithms: ['EdDSA'],
        issuer: ISSUER,
        audience: AUDIENCE,
      }
    );
    expect(payload['sub']).toBe('user-1');
    expect(payload['role']).toBe('admin');
    // The classical verifier sees, and IGNORES, the non-critical PQC members.
    expect(protectedHeader.alg).toBe('EdDSA');
    expect(protectedHeader['pqc_ver']).toBe(
      'urn:qauth:jws:parallel-hybrid:v1-rc.0'
    );
    expect(protectedHeader['pqc_alg']).toBe('ML-DSA-65');
    expect(protectedHeader['pqc_kid']).toBe('ed-1-mldsa');
    expect(protectedHeader['crit']).toBeUndefined();
  });

  it('carries the ML-DSA signature ALONGSIDE, never inside the compact string', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );
    // Compact JWS has exactly three segments; the PQC sig is a separate field.
    expect(hybrid.token.split('.')).toHaveLength(3);
    expect(hybrid.pqcAlg).toBe(PQC_ALG_ML_DSA_65);
    expect(hybrid.pqcSignature.length).toBeGreaterThan(0);
    expect(hybrid.token).not.toContain(hybrid.pqcSignature);
  });
});

describe('hybrid signing (#245) — PQC verification (AC#3)', () => {
  it('verifyHybrid verifies BOTH components and returns the claims', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'user-1' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );
    const claims = await verifyHybrid(
      hybrid,
      { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
      {
        requirePqc: true,
        algorithms: ['EdDSA' as const],
        issuer: ISSUER,
        audience: AUDIENCE,
        enabledSignatureAlgorithms: PQC_ENABLED,
      }
    );
    expect(claims['sub']).toBe('user-1');
  });

  it('the ML-DSA signature verifies against exactly the JWS signing-input', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );
    const signingInput = extractJwsSigningInput(hybrid.token);
    const sig = new Uint8Array(Buffer.from(hybrid.pqcSignature, 'base64url'));
    expect(() =>
      noble.verify(mlDsa.publicKey, signingInput, sig)
    ).not.toThrow();
    // extractJwsSigningInput is the header.payload prefix.
    const expected = hybrid.token.slice(0, hybrid.token.lastIndexOf('.'));
    expect(new TextDecoder().decode(signingInput)).toBe(expected);
  });

  it('two signings of identical claims produce DIFFERENT pqc signatures (hedged), both valid', async () => {
    const { ed, mlDsa } = await makeKeys();
    const keys = { ed: ed.privateKey, mlDsa: mlDsa.privateKey };
    const a = await signHybrid({ sub: 'u' }, keys, signOpts);
    const b = await signHybrid({ sub: 'u' }, keys, signOpts);
    expect(a.pqcSignature).not.toBe(b.pqcSignature);
    const vkeys = { ed: ed.publicKey, mlDsa: mlDsa.publicKey };
    const vopts = {
      requirePqc: true,
      algorithms: ['EdDSA' as const],
      issuer: ISSUER,
      audience: AUDIENCE,
      enabledSignatureAlgorithms: PQC_ENABLED,
    };
    await expect(verifyHybrid(a, vkeys, vopts)).resolves.toBeDefined();
    await expect(verifyHybrid(b, vkeys, vopts)).resolves.toBeDefined();
  });
});

describe('hybrid signing (#245) — downgrade / stripping / mix-and-match', () => {
  const vopts = {
    requirePqc: true,
    algorithms: ['EdDSA' as const],
    issuer: ISSUER,
    audience: AUDIENCE,
    enabledSignatureAlgorithms: PQC_ENABLED,
  };

  it('rejects a stripped PQC signature when requirePqc is true', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );
    const stripped = { ...hybrid, pqcSignature: '' };
    await expect(
      verifyHybrid(
        stripped,
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        vopts
      )
    ).rejects.toThrow(/downgrade/);
  });

  // #275 / #248 F1 — THE downgrade-resistance test. Before this, stripping the
  // detached signature off a token whose ISSUER signed `pqc_alg` was accepted
  // whenever the verifier happened to pass requirePqc: false, making downgrade
  // resistance a per-call policy flag. The signed header is now binding.
  it('F1: rejects a stripped PQC signature EVEN WITH requirePqc=false when the signed header carries pqc_alg', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );
    // Sanity: the issuer really did sign the PQC assertion.
    const { protectedHeader } = await jwtVerify(hybrid.token, ed.publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(protectedHeader['pqc_alg']).toBe(PQC_ALG_ML_DSA_65);

    await expect(
      verifyHybrid(
        { ...hybrid, pqcSignature: '' },
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        { ...vopts, requirePqc: false }
      )
    ).rejects.toThrow(/downgrade attempt/);
  });

  it('F1: rejects when the transport pqcAlg contradicts the signed pqc_alg', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );
    const lying = {
      ...hybrid,
      pqcAlg: 'ML-DSA-44' as unknown as typeof PQC_ALG_ML_DSA_65,
    };
    await expect(
      verifyHybrid(lying, { ed: ed.publicKey, mlDsa: mlDsa.publicKey }, vopts)
    ).rejects.toThrow(/does not match the signed pqc_alg/);
  });

  it('accepts a purely classical token (no signed pqc_alg) when requirePqc is false', async () => {
    const { ed, mlDsa } = await makeKeys();
    // A plain Ed25519 JWS with NO pqc_alg header — the issuer asserted nothing.
    const token = await sign({ sub: 'u' }, ed.privateKey, 'EdDSA', signOpts);
    const claims = await verifyHybrid(
      { token, pqcSignature: '', pqcAlg: PQC_ALG_ML_DSA_65 },
      { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
      { ...vopts, requirePqc: false }
    );
    expect(claims['sub']).toBe('u');
  });

  it('rejects a purely classical token when requirePqc is true', async () => {
    const { ed, mlDsa } = await makeKeys();
    const token = await sign({ sub: 'u' }, ed.privateKey, 'EdDSA', signOpts);
    await expect(
      verifyHybrid(
        { token, pqcSignature: '', pqcAlg: PQC_ALG_ML_DSA_65 },
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        vopts
      )
    ).rejects.toThrow(/asserts none/);
  });

  it('ignores an unvouched-for PQC signature attached to a token with no signed pqc_alg', async () => {
    const { ed, mlDsa } = await makeKeys();
    // A real, cryptographically valid ML-DSA signature over this token's
    // signing-input — but the issuer never signed a pqc_alg assertion, so the
    // verifier must not treat the token as PQC-protected.
    const token = await sign({ sub: 'u' }, ed.privateKey, 'EdDSA', signOpts);
    const pqcSignature = Buffer.from(
      noble.sign(mlDsa.privateKey, extractJwsSigningInput(token))
    ).toString('base64url');

    // requirePqc=false → verifies classically, PQC material disregarded.
    await expect(
      verifyHybrid(
        { token, pqcSignature, pqcAlg: PQC_ALG_ML_DSA_65 },
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        { ...vopts, requirePqc: false }
      )
    ).resolves.toBeDefined();
    // requirePqc=true → an unsigned assertion cannot satisfy the policy.
    await expect(
      verifyHybrid(
        { token, pqcSignature, pqcAlg: PQC_ALG_ML_DSA_65 },
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        vopts
      )
    ).rejects.toThrow(/asserts none/);
  });

  it('rejects mix-and-match: token A body with token B PQC signature', async () => {
    const { ed, mlDsa } = await makeKeys();
    const keys = { ed: ed.privateKey, mlDsa: mlDsa.privateKey };
    const a = await signHybrid({ sub: 'a' }, keys, signOpts);
    const b = await signHybrid({ sub: 'b' }, keys, signOpts);
    const frankentoken = { ...a, pqcSignature: b.pqcSignature };
    await expect(
      verifyHybrid(
        frankentoken,
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        vopts
      )
    ).rejects.toThrow(CryptoVerificationError);
  });

  it('a single-byte payload mutation breaks BOTH the Ed25519 and ML-DSA components', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );
    const [h, p, s] = hybrid.token.split('.');
    assert.isDefined(p);
    // Flip a base64url char in the payload segment.
    const tamperedPayload = p[0] === 'A' ? `B${p.slice(1)}` : `A${p.slice(1)}`;
    const tampered = { ...hybrid, token: [h, tamperedPayload, s].join('.') };
    // Ed25519 verify fails (classical component).
    await expect(
      jwtVerify(tampered.token, ed.publicKey, { algorithms: ['EdDSA'] })
    ).rejects.toThrow();
    // ML-DSA verify over the new signing-input also fails (PQC component).
    const sig = new Uint8Array(Buffer.from(tampered.pqcSignature, 'base64url'));
    expect(() =>
      noble.verify(mlDsa.publicKey, extractJwsSigningInput(tampered.token), sig)
    ).toThrow();
  });
});

describe('hybrid signing (#740) — the versioned carrier identifier', () => {
  const vopts = {
    requirePqc: false,
    algorithms: ['EdDSA' as const],
    issuer: ISSUER,
    audience: AUDIENCE,
    enabledSignatureAlgorithms: PQC_ENABLED,
  };

  /**
   * A token signed by `ed` with `header` as its extra protected members, and a
   * real ML-DSA-65 signature over its signing input: only the header differs
   * from a token signHybrid would make.
   */
  async function signedWithHeader(header: Record<string, unknown>) {
    const { ed, mlDsa } = await makeKeys();
    const token = await sign({ sub: 'u' }, ed.privateKey, 'EdDSA', {
      ...signOpts,
      header,
    });
    const pqcSignature = Buffer.from(
      noble.sign(mlDsa.privateKey, extractJwsSigningInput(token))
    ).toString('base64url');
    return {
      hybrid: { token, pqcSignature, pqcAlg: PQC_ALG_ML_DSA_65 },
      keys: { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
    };
  }

  it('is a release-candidate URN in the ADR-018 §5 form', () => {
    expect(PQC_PARALLEL_HYBRID_ID_V1_RC_0).toBe(
      'urn:qauth:jws:parallel-hybrid:v1-rc.0'
    );
    // v1-rc.1 adds the hash-based signature (#1247, ADR-022).
    expect(PQC_PARALLEL_HYBRID_ID).toBe(
      'urn:qauth:jws:parallel-hybrid:v1-rc.1'
    );
    for (const id of PQC_PARALLEL_HYBRID_IDS) {
      expect(id).toMatch(/^urn:qauth:[a-z]+:[a-z-]+:v1-rc\.\d+$/);
    }
    expect(PQC_HEADER_MEMBERS).toEqual([
      'pqc_ver',
      'pqc_alg',
      'pqc_kid',
      'pqc_hbs_alg',
      'pqc_hbs_kid',
    ]);
  });

  it('names the delivery and discovery members the server answers with (#1199)', () => {
    expect(PQC_SIGNATURE_MEMBER).toBe('pqc_signature');
    expect(PQC_SIGNATURE_ENDPOINT_METADATA_MEMBER).toBe(
      'pqc_signature_endpoint'
    );
    expect(PQC_VERSIONS_METADATA_MEMBER).toBe('pqc_ver_values_supported');
  });

  it('accepts the header signHybrid writes, built by hand', async () => {
    const { hybrid, keys } = await signedWithHeader({
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
      pqc_alg: 'ML-DSA-65',
    });
    await expect(verifyHybrid(hybrid, keys, vopts)).resolves.toMatchObject({
      sub: 'u',
    });
  });

  it('refuses a signed pqc_alg with no pqc_ver, the header of a token signed before #740', async () => {
    const { hybrid, keys } = await signedWithHeader({
      pqc_alg: 'ML-DSA-65',
      pqc_kid: 'mldsa-1',
    });
    await expect(verifyHybrid(hybrid, keys, vopts)).rejects.toThrow(
      /carries no pqc_ver/
    );
  });

  /**
   * A carrier version no verifier implements, and none will (ADR-018 §5 names
   * versions `v<major>` and `v<major>-rc.<n>`). Not `v1-rc.1`, which ADR-022
   * assigns to the carrier with the hash-based signature (#1247).
   */
  const UNASSIGNED_VERSION = 'urn:qauth:jws:parallel-hybrid:unassigned';

  it('refuses a version it does not know, rather than reading the token as classical', async () => {
    const { hybrid, keys } = await signedWithHeader({
      pqc_ver: UNASSIGNED_VERSION,
      pqc_alg: 'ML-DSA-65',
    });
    await expect(verifyHybrid(hybrid, keys, vopts)).rejects.toThrow(
      /unsupported signed pqc_ver/
    );
  });

  it('refuses a version it does not know where the policy requires the post-quantum half (#1199)', async () => {
    // The signature is a real ML-DSA-65 signature over the token, and the key
    // verifies it: only the version is unknown, and that alone refuses it.
    const { hybrid, keys } = await signedWithHeader({
      pqc_ver: UNASSIGNED_VERSION,
      pqc_alg: 'ML-DSA-65',
    });
    await expect(
      verifyHybrid(hybrid, keys, { ...vopts, requirePqc: true })
    ).rejects.toThrow(`unsupported signed pqc_ver: ${UNASSIGNED_VERSION}`);
    // The same header with the carrier's version, signed the same way with
    // keys of its own, verifies under the same policy: the refusal above is
    // the version's.
    const known = await signedWithHeader({
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
      pqc_alg: 'ML-DSA-65',
    });
    await expect(
      verifyHybrid(known.hybrid, known.keys, { ...vopts, requirePqc: true })
    ).resolves.toMatchObject({ sub: 'u' });
  });

  it('refuses a pqc_ver with no pqc_alg: the assertion binds as a whole', async () => {
    const { hybrid, keys } = await signedWithHeader({
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    });
    await expect(verifyHybrid(hybrid, keys, vopts)).rejects.toThrow(
      /unsupported signed pqc_alg: undefined/
    );
  });

  it('reads a lone pqc_kid as an assertion too, and refuses it', async () => {
    const { hybrid, keys } = await signedWithHeader({ pqc_kid: 'mldsa-1' });
    await expect(verifyHybrid(hybrid, keys, vopts)).rejects.toThrow(
      /carries no pqc_ver/
    );
  });

  it('refuses an unsupported pqc_alg under a known version', async () => {
    // ML-DSA-44 is registered for JOSE (RFC 9964), but the carrier does not
    // take it; ML-DSA-87 is supported since #1198.
    const { hybrid, keys } = await signedWithHeader({
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
      pqc_alg: 'ML-DSA-44',
    });
    await expect(verifyHybrid(hybrid, keys, vopts)).rejects.toThrow(
      /unsupported signed pqc_alg/
    );
  });

  it('assertsPqc looks at every member of the carrier and at nothing else', () => {
    expect(assertsPqc({ alg: 'EdDSA', kid: 'ed-1', typ: 'at+jwt' })).toBe(
      false
    );
    for (const member of PQC_HEADER_MEMBERS) {
      expect(assertsPqc({ alg: 'EdDSA', [member]: 'x' })).toBe(true);
    }
  });
});

describe('hybrid signing (#245/#274) — standards pinning', () => {
  it('pins the AKP JWK shape and ML-DSA-65 spelling to RFC 9964 (AC#4)', () => {
    // #274: NOT the composite-signature draft — that specifies the concatenated
    // construction QAuth deliberately does not implement.
    expect(PQC_JOSE_MLDSA_SPEC).toBe('RFC 9964');
    expect(PQC_JOSE_MLDSA_SPEC).not.toMatch(/composite/i);
    expect(PQC_JOSE_MLDSA_SPEC).not.toMatch(/draft-/i);
  });

  it('pins the alg-identifier policy to RFC 9864 (fully-specified algorithms)', () => {
    expect(PQC_JOSE_ALG_POLICY_SPEC).toBe('RFC 9864');
  });

  it('uses the exact IANA-registered ML-DSA-65 alg spelling from RFC 9964', () => {
    // Case and hyphenation are load-bearing for interop: a verifier matches
    // this string literally against the AKP JWK `alg`.
    expect(PQC_ALG_ML_DSA_65).toBe('ML-DSA-65');
  });
});

describe('hybrid signing (#248 F7/F11) — the operator allowlist is authoritative', () => {
  const CLASSICAL_ONLY = ['EdDSA'] as const;

  it('refuses to SIGN when SIGNING_ALGORITHM_MODE has not enabled ML-DSA-65', async () => {
    const { ed, mlDsa } = await makeKeys();

    await expect(
      signHybrid(
        { sub: 'u' },
        { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
        {
          ...signOpts,
          enabledSignatureAlgorithms: CLASSICAL_ONLY,
        }
      )
    ).rejects.toThrow(/'ML-DSA-65' is not enabled/);
  });

  it('names SIGNING_ALGORITHM_MODE so the operator knows which knob to turn', async () => {
    const { ed, mlDsa } = await makeKeys();

    await expect(
      signHybrid(
        { sub: 'u' },
        { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
        {
          ...signOpts,
          enabledSignatureAlgorithms: CLASSICAL_ONLY,
        }
      )
    ).rejects.toThrow(/SIGNING_ALGORITHM_MODE/);
  });

  it('aborts BEFORE producing a token — no silent classical-only downgrade', async () => {
    const { ed, mlDsa } = await makeKeys();
    // The gate is checked before the Ed25519 JWS is built, so a disabled
    // ML-DSA-65 can never leave a half-hybrid (classical-only) token behind
    // that a caller might mistake for a hybrid one.
    const error = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      {
        ...signOpts,
        enabledSignatureAlgorithms: CLASSICAL_ONLY,
      }
    ).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(Error);
    expect(error).not.toHaveProperty('token');
  });

  it('refuses to VERIFY a present PQC component when ML-DSA-65 is not enabled', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );

    await expect(
      verifyHybrid(
        hybrid,
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        {
          requirePqc: true,
          algorithms: ['EdDSA'],
          issuer: ISSUER,
          audience: AUDIENCE,
          enabledSignatureAlgorithms: CLASSICAL_ONLY,
        }
      )
    ).rejects.toThrow(/'ML-DSA-65' is not enabled/);
  });

  it('routes signing through a REGISTERED backend rather than hardcoding noble', async () => {
    const { ed, mlDsa } = await makeKeys();
    const calls: number[] = [];
    // Proves the call site really goes through getSignatureBackend: a
    // registered backend (as the native #244 backend would be) is what signs.
    registerSignatureBackend({
      ...noble,
      sign(privateKey, message) {
        calls.push(message.length);
        return noble.sign(privateKey, message);
      },
    });
    try {
      const hybrid = await signHybrid(
        { sub: 'u' },
        { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
        signOpts
      );
      expect(calls).toHaveLength(1);
      expect(hybrid.pqcSignature.length).toBeGreaterThan(0);
    } finally {
      resetSignatureBackends();
    }
  });

  it('routes VERIFICATION through a REGISTERED backend rather than hardcoding noble', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );

    const calls: number[] = [];
    // The verify path resolves its own backend independently of the sign path.
    // Without this assertion, a call site that reverts to a hardcoded
    // `mlDsa65Backend.verify(...)` still passes every other test in this file
    // while silently ignoring the operator allowlist (#248 F7).
    registerSignatureBackend({
      ...noble,
      verify(publicKey, message, signature) {
        calls.push(message.length);
        return noble.verify(publicKey, message, signature);
      },
    });
    try {
      await expect(
        verifyHybrid(
          hybrid,
          { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
          {
            requirePqc: true,
            algorithms: ['EdDSA'],
            issuer: ISSUER,
            audience: AUDIENCE,
            enabledSignatureAlgorithms: signOpts.enabledSignatureAlgorithms,
          }
        )
      ).resolves.toMatchObject({ sub: 'u' });
      expect(calls).toHaveLength(1);
    } finally {
      resetSignatureBackends();
    }
  });
});

describe('hybrid signing — error normalisation on the verify path', () => {
  const vopts = {
    requirePqc: true,
    algorithms: ['EdDSA' as const],
    issuer: ISSUER,
    audience: AUDIENCE,
    enabledSignatureAlgorithms: PQC_ENABLED,
  };

  it('normalises a THROWING key resolver into a CryptoVerificationError', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey, mlDsaKid: 'mldsa-1' },
      signOpts
    );

    // A resolver reaching a JWKS cache / DB / network can reject with anything.
    // Callers catch CryptoVerificationError; an unresolvable key must not
    // escape as a generic Error and turn a 401 into a 500.
    const boom = new Error('jwks backend unreachable');
    await expect(
      verifyHybrid(
        hybrid,
        {
          ed: ed.publicKey,
          mlDsa: () => {
            throw boom;
          },
        },
        vopts
      )
    ).rejects.toBeInstanceOf(CryptoVerificationError);

    const error = await verifyHybrid(
      hybrid,
      {
        ed: ed.publicKey,
        mlDsa: () => Promise.reject(boom),
      },
      vopts
    ).catch((e: unknown) => e);
    // The underlying failure stays attached for diagnosis.
    expect((error as { cause?: unknown }).cause).toBe(boom);
  });

  it('lets an OPERATOR misconfiguration propagate as itself, not as a token error', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );

    // A disabled ML-DSA-65 is a SIGNING_ALGORITHM_MODE problem. Normalising it
    // into "invalid token" would tell an operator their tokens are bad when
    // their allowlist is wrong, and would defeat the F7/F11 refusal.
    const error = await verifyHybrid(
      hybrid,
      { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
      { ...vopts, enabledSignatureAlgorithms: ['EdDSA'] as const }
    ).catch((e: unknown) => e);

    expect(error).toBeInstanceOf(Error);
    expect(error).not.toBeInstanceOf(CryptoVerificationError);
    expect((error as Error).message).toMatch(/'ML-DSA-65' is not enabled/);
  });
});

describe('hybrid signing (#275) — F5: key resolution binds to the SIGNED pqc_kid', () => {
  const vopts = {
    requirePqc: true,
    algorithms: ['EdDSA' as const],
    issuer: ISSUER,
    audience: AUDIENCE,
    enabledSignatureAlgorithms: PQC_ENABLED,
  };

  it('never emits an unsigned pqcKid transport field', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey, mlDsaKid: 'mldsa-1' },
      signOpts
    );
    expect(hybrid).not.toHaveProperty('pqcKid');
    // The kid lives ONLY in the Ed25519-signed protected header.
    const { protectedHeader } = await jwtVerify(hybrid.token, ed.publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(protectedHeader['pqc_kid']).toBe('mldsa-1');
  });

  it('passes the SIGNED pqc_kid to the resolver and verifies with the key it returns', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey, mlDsaKid: 'mldsa-1' },
      signOpts
    );
    const seen: (string | undefined)[] = [];
    const claims = await verifyHybrid(
      hybrid,
      {
        ed: ed.publicKey,
        mlDsa: (kid) => {
          seen.push(kid);
          return kid === 'mldsa-1' ? mlDsa.publicKey : undefined;
        },
      },
      vopts
    );
    expect(seen).toEqual(['mldsa-1']);
    expect(claims['sub']).toBe('u');
  });

  it('fails closed when the resolver cannot resolve the signed pqc_kid', async () => {
    const { ed, mlDsa } = await makeKeys();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey, mlDsaKid: 'mldsa-1' },
      signOpts
    );
    await expect(
      verifyHybrid(hybrid, { ed: ed.publicKey, mlDsa: () => undefined }, vopts)
    ).rejects.toThrow(/no ML-DSA-65 key resolved/);
  });

  it('an attacker-supplied kid cannot steer key resolution — only the signed one is consulted', async () => {
    const { ed, mlDsa } = await makeKeys();
    const attacker = noble.generateKeyPair({ extractable: true });
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey, mlDsaKid: 'mldsa-1' },
      signOpts
    );
    // Attach an unsigned kid hint pointing at the attacker's key. The resolver
    // is a JWKS-like map; it must only ever be asked for the signed kid.
    const tampered = { ...hybrid, pqcKid: 'attacker-key' } as typeof hybrid;
    const resolve = (kid: string | undefined) =>
      kid === 'attacker-key'
        ? attacker.publicKey
        : kid === 'mldsa-1'
          ? mlDsa.publicKey
          : undefined;

    const claims = await verifyHybrid(
      tampered,
      { ed: ed.publicKey, mlDsa: resolve },
      vopts
    );
    expect(claims['sub']).toBe('u');

    // Proof the attacker key would NOT have verified this signature.
    expect(() =>
      noble.verify(
        attacker.publicKey,
        extractJwsSigningInput(hybrid.token),
        new Uint8Array(Buffer.from(hybrid.pqcSignature, 'base64url'))
      )
    ).toThrow();
  });
});

/**
 * The digest a hybrid token's detached signature is kept and served under
 * (ADR-022 §2): SHA-256 of the JWS Signing Input, base64url without padding.
 */
describe('jwsSigningInputDigest (ADR-022 §2)', () => {
  it('is the unpadded base64url SHA-256 of the header.payload prefix, 43 characters', () => {
    const token = 'eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1In0.c2ln';
    const expected = createHash('sha256')
      .update('eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1In0', 'ascii')
      .digest('base64url');
    expect(jwsSigningInputDigest(token)).toBe(expected);
    expect(expected).toHaveLength(43);
    expect(isJwsSigningInputDigest(expected)).toBe(true);
  });

  it('ignores the signature part, and changes with any byte of the header or payload', () => {
    const digest = jwsSigningInputDigest('aGVhZGVy.cGF5bG9hZA.one');
    expect(jwsSigningInputDigest('aGVhZGVy.cGF5bG9hZA.two')).toBe(digest);
    expect(jwsSigningInputDigest('aGVhZGVy.cGF5bG9hZB.one')).not.toBe(digest);
    expect(jwsSigningInputDigest('aGVhZGVz.cGF5bG9hZA.one')).not.toBe(digest);
  });

  it('refuses a string that is not a compact JWS', () => {
    expect(() => jwsSigningInputDigest('no-dot-at-all')).toThrow(
      CryptoVerificationError
    );
  });

  it.each([
    ['empty', ''],
    ['42 characters', 'A'.repeat(42)],
    ['44 characters', 'A'.repeat(44)],
    ['padded', `${'A'.repeat(42)}A=`],
    ['standard base64 alphabet', `${'+'.repeat(42)}A`],
    ['a last character with bits beyond the 256', `${'A'.repeat(42)}B`],
    ['a space', `${'A'.repeat(41)} A`],
  ])('refuses a value that is not a digest: %s', (_name, value) => {
    expect(isJwsSigningInputDigest(value)).toBe(false);
  });

  it('accepts every 32-byte value in its one spelling', () => {
    for (const fill of [0x00, 0x0f, 0xf0, 0xff]) {
      expect(
        isJwsSigningInputDigest(Buffer.alloc(32, fill).toString('base64url'))
      ).toBe(true);
    }
  });
});

describe('hybrid signing with an ML-DSA-87 partner (#1198)', () => {
  // A deployment that verifies both parameter sets.
  const BOTH = ['EdDSA', 'ML-DSA-65', 'ML-DSA-87'] as const;
  const noble87 = getSignatureBackend('ML-DSA-87', BOTH);
  const vopts = {
    requirePqc: true,
    algorithms: ['EdDSA' as const],
    issuer: ISSUER,
    audience: AUDIENCE,
    enabledSignatureAlgorithms: BOTH,
  };

  async function makeKeys87() {
    const ed = await generateSigningKeyPair('EdDSA', { extractable: true });
    return { ed, mlDsa: noble87.generateKeyPair({ extractable: true }) };
  }

  it('names the parameter set of its key in the signed pqc_alg, and both halves verify', async () => {
    const { ed, mlDsa } = await makeKeys87();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey, mlDsaKid: 'ml87' },
      { ...signOpts, enabledSignatureAlgorithms: BOTH }
    );
    expect(hybrid.pqcAlg).toBe(PQC_ALG_ML_DSA_87);
    // 4627 bytes, 6170 base64url characters (FIPS 204, Table 2).
    expect(Buffer.from(hybrid.pqcSignature, 'base64url')).toHaveLength(4627);
    expect(hybrid.pqcSignature).toHaveLength(6170);
    const { protectedHeader } = await jwtVerify(hybrid.token, ed.publicKey, {
      algorithms: ['EdDSA'],
    });
    expect(protectedHeader).toMatchObject({
      alg: 'EdDSA',
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
      pqc_alg: 'ML-DSA-87',
      pqc_kid: 'ml87',
    });

    let asked: unknown[] = [];
    const claims = await verifyHybrid(
      hybrid,
      {
        ed: ed.publicKey,
        mlDsa: (...args) => {
          asked = args;
          return mlDsa.publicKey;
        },
      },
      vopts
    );
    expect(claims).toMatchObject({ sub: 'u' });
    // The resolver is told the signed pqc_kid AND the signed pqc_alg.
    expect(asked).toEqual(['ml87', 'ML-DSA-87']);
  });

  it('refuses a token whose signed pqc_alg says ML-DSA-65 when its key is ML-DSA-87', async () => {
    // The signature itself is a valid ML-DSA-87 signature by the very key the
    // verifier holds: only the signed pqc_alg disagrees with the key's set.
    const { ed, mlDsa } = await makeKeys87();
    const token = await sign({ sub: 'u' }, ed.privateKey, 'EdDSA', {
      ...signOpts,
      header: {
        pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
        pqc_alg: 'ML-DSA-65',
        pqc_kid: 'ml87',
      },
    });
    const pqcSignature = Buffer.from(
      noble87.sign(mlDsa.privateKey, extractJwsSigningInput(token))
    ).toString('base64url');
    const hybrid = { token, pqcSignature, pqcAlg: PQC_ALG_ML_DSA_65 };

    await expect(
      verifyHybrid(hybrid, { ed: ed.publicKey, mlDsa: mlDsa.publicKey }, vopts)
    ).rejects.toThrow(
      /signed pqc_alg is ML-DSA-65, but the key for its pqc_kid is ML-DSA-87/
    );
    await expect(
      verifyHybrid(
        hybrid,
        { ed: ed.publicKey, mlDsa: () => mlDsa.publicKey },
        vopts
      )
    ).rejects.toThrow(CryptoVerificationError);
  });

  it('refuses the reverse: a signed pqc_alg of ML-DSA-87 with an ML-DSA-65 key', async () => {
    const { ed, mlDsa } = await makeKeys();
    const token = await sign({ sub: 'u' }, ed.privateKey, 'EdDSA', {
      ...signOpts,
      header: { pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0, pqc_alg: 'ML-DSA-87' },
    });
    const pqcSignature = Buffer.from(
      noble.sign(mlDsa.privateKey, extractJwsSigningInput(token))
    ).toString('base64url');
    await expect(
      verifyHybrid(
        { token, pqcSignature, pqcAlg: PQC_ALG_ML_DSA_87 },
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        vopts
      )
    ).rejects.toThrow(
      /signed pqc_alg is ML-DSA-87, but the key for its pqc_kid is ML-DSA-65/
    );
  });

  it('refuses an ML-DSA-87 token whose transport pqcAlg says ML-DSA-65', async () => {
    const { ed, mlDsa } = await makeKeys87();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      { ...signOpts, enabledSignatureAlgorithms: BOTH }
    );
    await expect(
      verifyHybrid(
        { ...hybrid, pqcAlg: PQC_ALG_ML_DSA_65 },
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        vopts
      )
    ).rejects.toThrow(/does not match the signed pqc_alg/);
  });

  it('a verifier that does not enable ML-DSA-87 refuses to check it, never reads the token as classical', async () => {
    const { ed, mlDsa } = await makeKeys87();
    const hybrid = await signHybrid(
      { sub: 'u' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      { ...signOpts, enabledSignatureAlgorithms: BOTH }
    );
    await expect(
      verifyHybrid(
        hybrid,
        { ed: ed.publicKey, mlDsa: mlDsa.publicKey },
        { ...vopts, requirePqc: false, enabledSignatureAlgorithms: PQC_ENABLED }
      )
    ).rejects.toThrow(/'ML-DSA-87' is not enabled/);
  });

  it('refuses to sign with an ML-DSA-87 key the allowlist does not enable', async () => {
    const { ed, mlDsa } = await makeKeys87();
    await expect(
      signHybrid(
        { sub: 'u' },
        { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
        signOpts
      )
    ).rejects.toThrow(/'ML-DSA-87' is not enabled/);
  });

  it('knows exactly the two parameter sets, in their RFC 9964 spelling', () => {
    expect(PQC_ALGORITHMS).toEqual(['ML-DSA-65', 'ML-DSA-87']);
    expect(isPqcAlgorithm('ML-DSA-87')).toBe(true);
    expect(isPqcAlgorithm('ML-DSA-44')).toBe(false);
    expect(isPqcAlgorithm('ml-dsa-87')).toBe(false);
  });
});

describe('hybrid signing (#1245) — an ES384 classical half', () => {
  async function p384Keys() {
    const es = await generateSigningKeyPair('ES384', { extractable: true });
    const mlDsa = noble.generateKeyPair({ extractable: true });
    return { es, mlDsa };
  }

  it('signs an ES384 hybrid token that a stock JOSE verifier accepts on ES384 alone', async () => {
    const { es, mlDsa } = await p384Keys();
    const hybrid = await signHybrid(
      { sub: 'user-1' },
      {
        ed: es.privateKey,
        classicalAlg: 'ES384',
        mlDsa: mlDsa.privateKey,
        edKid: 'p384-1',
        mlDsaKid: 'p384-1-mldsa',
      },
      signOpts
    );
    const { payload, protectedHeader } = await jwtVerify(
      hybrid.token,
      es.publicKey,
      {
        algorithms: ['ES384'],
        issuer: ISSUER,
        audience: AUDIENCE,
      }
    );
    expect(payload['sub']).toBe('user-1');
    expect(protectedHeader).toMatchObject({
      alg: 'ES384',
      kid: 'p384-1',
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
      pqc_alg: PQC_ALG_ML_DSA_65,
      pqc_kid: 'p384-1-mldsa',
    });
    // ES384's signature is 96 bytes: r and s of 48 bytes each (RFC 7518 §3.4).
    expect(
      Buffer.from(hybrid.token.split('.')[2] ?? '', 'base64url')
    ).toHaveLength(96);
  });

  it('verifies both halves of an ES384 hybrid token, and refuses a bit flipped in either', async () => {
    const { es, mlDsa } = await p384Keys();
    const hybrid = await signHybrid(
      { sub: 'user-1' },
      { ed: es.privateKey, classicalAlg: 'ES384', mlDsa: mlDsa.privateKey },
      signOpts
    );
    const keys = { ed: es.publicKey, mlDsa: mlDsa.publicKey };
    const options = { ...signOpts, algorithms: [], requirePqc: true };
    await expect(verifyHybrid(hybrid, keys, options)).resolves.toMatchObject({
      sub: 'user-1',
    });

    const flipped = Buffer.from(hybrid.pqcSignature, 'base64url');
    flipped[10] = (flipped[10] ?? 0) ^ 0x01;
    await expect(
      verifyHybrid(
        { ...hybrid, pqcSignature: flipped.toString('base64url') },
        keys,
        options
      )
    ).rejects.toBeInstanceOf(CryptoVerificationError);

    const [header, , signature] = hybrid.token.split('.');
    const otherPayload = Buffer.from(
      JSON.stringify({ sub: 'user-2' })
    ).toString('base64url');
    await expect(
      verifyHybrid(
        { ...hybrid, token: `${header}.${otherPayload}.${signature}` },
        keys,
        options
      )
    ).rejects.toBeInstanceOf(CryptoVerificationError);
  });

  it('never checks an ES384 token with an Ed25519 key, nor an EdDSA token with a P-384 key', async () => {
    const { es, mlDsa } = await p384Keys();
    const ed = await generateSigningKeyPair('EdDSA', { extractable: true });
    const options = { ...signOpts, algorithms: [], requirePqc: false };
    const es384 = await signHybrid(
      { sub: 'user-1' },
      { ed: es.privateKey, classicalAlg: 'ES384', mlDsa: mlDsa.privateKey },
      signOpts
    );
    await expect(
      verifyHybrid(es384, { ed: ed.publicKey, mlDsa: mlDsa.publicKey }, options)
    ).rejects.toBeInstanceOf(CryptoVerificationError);
    const eddsa = await signHybrid(
      { sub: 'user-1' },
      { ed: ed.privateKey, mlDsa: mlDsa.privateKey },
      signOpts
    );
    await expect(
      verifyHybrid(eddsa, { ed: es.publicKey, mlDsa: mlDsa.publicKey }, options)
    ).rejects.toBeInstanceOf(CryptoVerificationError);
  });

  it('refuses a classical algorithm a hybrid token does not take, before it signs', async () => {
    const { mlDsa } = await p384Keys();
    const rsa = await generateSigningKeyPair('RS256', { extractable: true });
    await expect(
      signHybrid(
        { sub: 'user-1' },
        {
          ed: rsa.privateKey,
          classicalAlg: 'RS256' as unknown as 'ES384',
          mlDsa: mlDsa.privateKey,
        },
        signOpts
      )
    ).rejects.toThrow(
      "signHybrid: 'RS256' is not a classical algorithm of a hybrid token"
    );
  });
});

describe('an RS256 classical half (ADR-022 §5, #1235)', () => {
  /** A hybrid token whose classical half is RS256, as the signer makes one for an RS256 set. */
  async function rs256Hybrid() {
    const rsa = await generateSigningKeyPair('RS256', { extractable: true });
    const mlDsa = noble.generateKeyPair({ extractable: true });
    const token = await sign({ sub: 'user-1' }, rsa.privateKey, 'RS256', {
      issuer: ISSUER,
      audience: AUDIENCE,
      expiresIn: 900,
      header: {
        [PQC_HEADER_VERSION_MEMBER]: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
        [PQC_HEADER_ALG_MEMBER]: 'ML-DSA-65',
        [PQC_HEADER_KID_MEMBER]: 'ml-1',
      },
    });
    const pqcSignature = Buffer.from(
      noble.sign(mlDsa.privateKey, extractJwsSigningInput(token))
    ).toString('base64url');
    return {
      rsa,
      mlDsa,
      hybrid: { token, pqcSignature, pqcAlg: 'ML-DSA-65' as const },
    };
  }

  it('verifies both halves once the verifier names RS256, and refuses it otherwise', async () => {
    const { rsa, mlDsa, hybrid } = await rs256Hybrid();
    const keys = { ed: rsa.publicKey, mlDsa: mlDsa.publicKey };
    const policy = {
      requirePqc: true,
      issuer: ISSUER,
      enabledSignatureAlgorithms: PQC_ENABLED,
    };

    await expect(
      verifyHybrid(hybrid, keys, {
        ...policy,
        algorithms: [],
        classicalAlgorithms: ['RS256'],
      })
    ).resolves.toMatchObject({ sub: 'user-1' });
    // The default list is the access tokens': EdDSA and ES384 only.
    await expect(
      verifyHybrid(hybrid, keys, { ...policy, algorithms: [] })
    ).rejects.toBeInstanceOf(CryptoVerificationError);
    // The ML-DSA half is still required: a stripped signature is refused.
    await expect(
      verifyHybrid({ ...hybrid, pqcSignature: '' }, keys, {
        ...policy,
        algorithms: [],
        classicalAlgorithms: ['RS256'],
      })
    ).rejects.toBeInstanceOf(CryptoVerificationError);
  });

  it('lets in no algorithm beyond the four, whatever the list names', async () => {
    const { rsa, mlDsa, hybrid } = await rs256Hybrid();

    await expect(
      verifyHybrid(
        hybrid,
        { ed: rsa.publicKey, mlDsa: mlDsa.publicKey },
        {
          requirePqc: true,
          algorithms: [],
          enabledSignatureAlgorithms: PQC_ENABLED,
          classicalAlgorithms: ['none', 'HS256'] as unknown as ['RS256'],
        }
      )
    ).rejects.toBeInstanceOf(CryptoVerificationError);
  });
});
