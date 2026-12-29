/**
 * Write `test-vectors/pqc/composite-jws.json` (#1200): JWSs signed with the
 * composite ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs-07, the
 * construction of RFC 10073 under the empty application context. Experimental:
 * QAuth signs no composite (ADR-018, answer 10), and the construction stays
 * outside the 1.0 promise until the draft is an RFC (ADR-018 §3). The vectors
 * serve the post-quantum library of ADR-018 §7, which implements it as
 * experimental.
 *
 * Its own cases are signed here from throwaway keys: the ML-DSA components by
 * `@noble/post-quantum` with the composite's label as the context string, which
 * this library's backends do not take (they sign with the empty context, as
 * RFC 9964 requires), and the ECDSA and Ed25519 components by `node:crypto`.
 * The `draft-07-example-*` cases are the draft's own JOSE examples (Appendix
 * A.1), signed by its authors: to add them, pass the path of the draft's text,
 *
 *   rsync rsync.ietf.org::id-archive/draft-ietf-jose-pq-composite-sigs-07.txt .
 *   pnpm exec nx run core-crypto:vectors-export -- --draft <path>
 *
 * once they are committed the script needs no path. ML-DSA and ECDSA signing
 * are randomized, so the script keeps every committed case by id and adds only
 * the cases the file lacks. Nothing imports this script.
 */
import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  type KeyObject,
  sign,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';

import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

import {
  committedCases,
  nonCanonicalBase64url,
  throwawaySeed,
  type VectorCase,
  writeVectorFile,
} from './vector-file';

const ID = 'pqc/composite-jws';
const DRAFT = 'draft-ietf-jose-pq-composite-sigs-07';

/** RFC 10073 §2.2, the draft's §4.1: the prefix of every message representative. */
const PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');

interface CompositeAlgorithm {
  /** The JOSE alg, draft-07 §5.1, Table 4. */
  readonly name: string;
  readonly mlDsa: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
  readonly traditional: 'P-256' | 'P-384' | 'Ed25519';
  /** PH, the pre-hash of the JWS signing input. */
  readonly preHash: 'sha256' | 'sha512';
  /** The label, draft-07 §5.3, Table 6. */
  readonly label: string;
}

/** The five JOSE algorithms of draft-07, Table 4. */
const ALGORITHMS: readonly CompositeAlgorithm[] = [
  {
    name: 'ML-DSA-44-ES256',
    mlDsa: 'ML-DSA-44',
    traditional: 'P-256',
    preHash: 'sha256',
    label: 'COMPSIG-MLDSA44-ECDSA-P256-SHA256',
  },
  {
    name: 'ML-DSA-65-ES256',
    mlDsa: 'ML-DSA-65',
    traditional: 'P-256',
    preHash: 'sha512',
    label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512',
  },
  {
    name: 'ML-DSA-65-ES384',
    mlDsa: 'ML-DSA-65',
    traditional: 'P-384',
    preHash: 'sha512',
    label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512',
  },
  {
    name: 'ML-DSA-87-ES384',
    mlDsa: 'ML-DSA-87',
    traditional: 'P-384',
    preHash: 'sha512',
    label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
  },
  {
    name: 'ML-DSA-44-Ed25519',
    mlDsa: 'ML-DSA-44',
    traditional: 'Ed25519',
    preHash: 'sha512',
    label: 'COMPSIG-MLDSA44-Ed25519-SHA512',
  },
];

const NOBLE = {
  'ML-DSA-44': ml_dsa44,
  'ML-DSA-65': ml_dsa65,
  'ML-DSA-87': ml_dsa87,
} as const;

/** RFC 8410 PKCS#8 header of an Ed25519 private key, before its 32-byte seed. */
const ED25519_PKCS8_PREFIX = Buffer.from(
  '302e020100300506032b657004220420',
  'hex'
);

/** Draft-07 §4.2.2, Table 3: the bytes around d in an ECPrivateKey. */
const EC_PRIVATE_KEY_FRAME = {
  'P-256': ['30310201010420', 'a00a06082a8648ce3d030107'],
  'P-384': ['303e0201010430', 'a00706052b81040022'],
} as const;

const algorithmNamed = (name: string): CompositeAlgorithm => {
  const found = ALGORITHMS.find((alg) => alg.name === name);
  if (found === undefined) throw new Error(`no composite algorithm ${name}`);
  return found;
};

interface Variant {
  /** The label in M' and the ML-DSA context, when not the algorithm's own. */
  label?: string;
  /** The ML-DSA context string, when not the label. */
  mlDsaContext?: Uint8Array;
  /** The application context ctx of M', empty in JOSE (draft-07 §4.1). */
  applicationContext?: Uint8Array;
  /** Whether M' holds PH(m) rather than m itself. */
  preHash?: boolean;
  /** The ECDSA signature encoding: DER Ecdsa-Sig-Value, or JWS's R || S. */
  ecdsaEncoding?: 'der' | 'ieee-p1363';
}

interface CompositeKey {
  alg: CompositeAlgorithm;
  jwk: { kty: 'AKP'; alg: string; pub: string; kid: string };
  /** SerializePrivateKey (RFC 10073 §4.2): the ML-DSA seed, then the traditional private key. */
  priv: Buffer;
  sign(signingInput: string, variant?: Variant): Buffer;
}

/** A composite key of `alg` from throwaway seeds labelled `n`. */
function compositeKey(alg: CompositeAlgorithm, n: number): CompositeKey {
  const name = alg.name.toLowerCase();
  const mlSeed = throwawaySeed(`composite ${name} ml-dsa key ${n}`);
  const ml = NOBLE[alg.mlDsa].keygen(mlSeed);
  let traditionalPublic: Buffer;
  let traditionalPrivate: Buffer;
  let traditionalSign: (
    message: Buffer,
    encoding: 'der' | 'ieee-p1363'
  ) => Buffer;
  if (alg.traditional === 'Ed25519') {
    const seed = throwawaySeed(`composite ${name} ed25519 key ${n}`);
    const key: KeyObject = createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
      format: 'der',
      type: 'pkcs8',
    });
    traditionalPublic = Buffer.from(
      createPublicKey(key).export({ format: 'jwk' }).x ?? '',
      'base64url'
    );
    traditionalPrivate = seed;
    traditionalSign = (message) => sign(null, message, key);
  } else {
    const curve = alg.traditional;
    const size = curve === 'P-256' ? 32 : 48;
    const hash = curve === 'P-256' ? 'sha256' : 'sha384';
    // A private scalar that says what it is: the hash of a throwaway label.
    const d = createHash(hash)
      .update(`qauth test-vectors throwaway composite ${name} ecdsa key ${n}`)
      .digest();
    const ecdh = createECDH(curve === 'P-256' ? 'prime256v1' : 'secp384r1');
    ecdh.setPrivateKey(d);
    traditionalPublic = ecdh.getPublicKey();
    const key = createPrivateKey({
      key: {
        kty: 'EC',
        crv: curve,
        x: traditionalPublic.subarray(1, 1 + size).toString('base64url'),
        y: traditionalPublic.subarray(1 + size).toString('base64url'),
        d: d.toString('base64url'),
      },
      format: 'jwk',
    });
    const [before, after] = EC_PRIVATE_KEY_FRAME[curve];
    traditionalPrivate = Buffer.concat([
      Buffer.from(before, 'hex'),
      d,
      Buffer.from(after, 'hex'),
    ]);
    traditionalSign = (message, encoding) =>
      sign(hash, message, { key, dsaEncoding: encoding });
  }
  return {
    alg,
    jwk: {
      kty: 'AKP',
      alg: alg.name,
      pub: Buffer.concat([ml.publicKey, traditionalPublic]).toString(
        'base64url'
      ),
      kid: `throwaway-test-composite-${name}-${n}`,
    },
    priv: Buffer.concat([mlSeed, traditionalPrivate]),
    sign(signingInput, variant = {}) {
      const label = Buffer.from(variant.label ?? alg.label, 'ascii');
      const context = variant.applicationContext ?? new Uint8Array(0);
      const message = Buffer.from(signingInput, 'ascii');
      // RFC 10073 §3.2: M' = Prefix || Label || len(ctx) || ctx || PH(M).
      const representative = Buffer.concat([
        PREFIX,
        label,
        Buffer.from([context.length]),
        context,
        variant.preHash === false
          ? message
          : createHash(alg.preHash).update(message).digest(),
      ]);
      const mlSignature = NOBLE[alg.mlDsa].sign(representative, ml.secretKey, {
        context: variant.mlDsaContext ?? label,
      });
      return Buffer.concat([
        mlSignature,
        traditionalSign(representative, variant.ecdsaEncoding ?? 'der'),
      ]);
    },
  };
}

const b64url = (value: unknown) =>
  Buffer.from(JSON.stringify(value)).toString('base64url');

/** A JWS by `key`, with claims numbered `n`; `header` replaces members of its header. */
function jws(
  key: CompositeKey,
  n: number,
  variant: Variant = {},
  header: object = {}
) {
  const signingInput = `${b64url({ alg: key.alg.name, kid: key.jwk.kid, ...header })}.${b64url(
    {
      iss: 'https://as.example.com',
      sub: 'throwaway-test-subject',
      jti: `throwaway-test-composite-${n}`,
    }
  )}`;
  return { signingInput, signature: key.sign(signingInput, variant) };
}

const compact = ({
  signingInput,
  signature,
}: {
  signingInput: string;
  signature: Buffer;
}) => `${signingInput}.${signature.toString('base64url')}`;

type Expected =
  | { valid: true }
  | { valid: false; reason: 'algorithm' | 'key' | 'signature' };
type CompositeCase = VectorCase<
  { jws: string; jwk: Record<string, string> },
  Expected
>;

/**
 * The JOSE examples of the draft's Appendix A.1, read from its text: RFC 8792
 * single-backslash folding undone, page breaks dropped. Only the public members
 * of each key are kept.
 */
function draftExamples(text: string): CompositeCase[] {
  const lines = text.split('\n');
  const start = lines.findIndex((line) => line.trim() === 'A.1.  JOSE');
  const end = lines.findIndex((line) => line.trim() === 'A.2.  COSE');
  if (start < 0 || end < start) throw new Error(`${DRAFT}: no Appendix A.1`);
  const kept = lines
    .slice(start + 1, end)
    .map((line) => line.replaceAll('\f', ''))
    .filter(
      (line) =>
        line.trim() !== '' &&
        !/^Prabel, et al\..*\[Page \d+\]$/.test(line.trim()) &&
        !/^Internet-Draft\s+JOSE\/COSE/.test(line.trim()) &&
        !line.includes('line wrapping per RFC 8792') &&
        !/^Figure \d+:/.test(line.trim())
    );
  let unfolded = '';
  for (const line of kept) {
    const continued = unfolded.endsWith('\\');
    unfolded = continued
      ? unfolded.slice(0, -1) + line.trimStart()
      : `${unfolded}\n${line}`;
  }
  const examples: { jwk: Record<string, string>; jws: string }[] = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < unfolded.length; i += 1) {
    if (unfolded[i] === '{' && depth++ === 0) from = i;
    if (unfolded[i] === '}' && --depth === 0)
      examples.push(JSON.parse(unfolded.slice(from, i + 1)));
  }
  if (examples.length !== ALGORITHMS.length) {
    throw new Error(
      `${DRAFT}: ${examples.length} JOSE examples, expected ${ALGORITHMS.length}`
    );
  }
  return examples.map(({ jwk, jws: token }) => {
    const alg = algorithmNamed(jwk['alg'] ?? '');
    const header = JSON.parse(
      Buffer.from(token.split('.')[0] ?? '', 'base64url').toString('utf8')
    );
    if (header.alg !== alg.name)
      throw new Error(`${DRAFT}: an example's alg is not its key's`);
    const pub = jwk['pub'] ?? '';
    const thumbprint = createHash('sha256')
      .update(JSON.stringify({ alg: alg.name, kty: 'AKP', pub }))
      .digest('base64url');
    if (header.kid !== thumbprint || jwk['kid'] !== thumbprint) {
      throw new Error(
        `${DRAFT}: the ${alg.name} example's kid is not its key's thumbprint`
      );
    }
    return {
      id: `draft-07-example-${alg.name.toLowerCase()}`,
      input: {
        jws: token,
        jwk: {
          kty: 'AKP',
          alg: alg.name,
          pub,
          kid: `throwaway-test-draft-07-example-${alg.name.toLowerCase()}`,
        },
      },
      expected: { valid: true },
      notes: `The ${alg.name} example of ${DRAFT}, Appendix A.1, signed by the draft's authors. The draft publishes its key's private half, so it is a throwaway key: its public members only, under a throwaway-test- kid. The JWS header's kid, ${thumbprint}, is the key's thumbprint (RFC 9964 section 6).`,
    };
  });
}

function cases(draftText: string | undefined): CompositeCase[] {
  const keys = new Map(
    ALGORITHMS.map((alg) => [alg.name, compositeKey(alg, 1)])
  );
  const keyOf = (name: string) => keys.get(name) as CompositeKey;
  const base = keyOf('ML-DSA-65-ES256');
  const ed = keyOf('ML-DSA-44-Ed25519');
  const mlDsaLength = 3309;
  const valid = (
    n: number,
    key: CompositeKey,
    notes: string
  ): CompositeCase => ({
    id: key.alg.name.toLowerCase(),
    input: { jws: compact(jws(key, n)), jwk: key.jwk },
    expected: { valid: true },
    notes,
  });
  const refused = (
    id: string,
    token: string,
    reason: 'algorithm' | 'key' | 'signature',
    notes: string,
    jwk: Record<string, string> = base.jwk
  ): CompositeCase => ({
    id,
    input: { jws: token, jwk },
    expected: { valid: false, reason },
    notes,
  });
  const withSignature = (
    n: number,
    change: (signature: Buffer) => Buffer,
    key = base
  ) => {
    const signed = jws(key, n);
    return compact({
      ...signed,
      signature: change(Buffer.from(signed.signature)),
    });
  };
  const flipped =
    (at: (signature: Buffer) => number) => (signature: Buffer) => {
      const i = at(signature);
      signature[i] = (signature[i] ?? 0) ^ 0x01;
      return signature;
    };
  const tampered = (() => {
    const signed = jws(base, 20);
    const [header] = signed.signingInput.split('.');
    const payload = b64url({
      iss: 'https://as.example.com',
      sub: 'throwaway-test-other-subject',
      jti: 'throwaway-test-composite-20',
    });
    return `${header}.${payload}.${signed.signature.toString('base64url')}`;
  })();
  const pub = Buffer.from(base.jwk.pub, 'base64url');

  const own: CompositeCase[] = [
    valid(
      1,
      keyOf('ML-DSA-44-ES256'),
      'ML-DSA-44 with ECDSA P-256 and SHA-256; PH is SHA-256.'
    ),
    valid(
      2,
      keyOf('ML-DSA-65-ES256'),
      'ML-DSA-65 with ECDSA P-256 and SHA-256; PH is SHA-512.'
    ),
    valid(
      3,
      keyOf('ML-DSA-65-ES384'),
      'ML-DSA-65 with ECDSA P-384 and SHA-384; PH is SHA-512.'
    ),
    valid(
      4,
      keyOf('ML-DSA-87-ES384'),
      'ML-DSA-87 with ECDSA P-384 and SHA-384; PH is SHA-512.'
    ),
    valid(5, ed, 'ML-DSA-44 with Ed25519; PH is SHA-512.'),
    refused(
      'ml-dsa-component-bit-flipped',
      withSignature(
        11,
        flipped(() => 100)
      ),
      'signature',
      'ML-DSA-65-ES256: one bit of the ML-DSA signature flipped (byte 100).'
    ),
    refused(
      'ecdsa-component-bit-flipped',
      withSignature(
        12,
        flipped((signature) => signature.length - 1)
      ),
      'signature',
      'ML-DSA-65-ES256: one bit of the ECDSA signature flipped (its last byte, the low byte of s): the DER encoding stays well formed.'
    ),
    refused(
      'ed25519-component-bit-flipped',
      withSignature(
        13,
        flipped((signature) => signature.length - 1),
        ed
      ),
      'signature',
      'ML-DSA-44-Ed25519: one bit of the Ed25519 signature flipped (its last byte).',
      ed.jwk
    ),
    refused(
      'ecdsa-component-missing',
      withSignature(14, (signature) => signature.subarray(0, mlDsaLength)),
      'signature',
      'ML-DSA-65-ES256: the ML-DSA signature alone, the ECDSA one stripped.'
    ),
    refused(
      'ml-dsa-component-missing',
      withSignature(15, (signature) => signature.subarray(mlDsaLength)),
      'signature',
      'ML-DSA-65-ES256: the ECDSA signature alone, the ML-DSA one stripped.'
    ),
    refused(
      'tampered-payload',
      tampered,
      'signature',
      'ML-DSA-65-ES256: the payload changed after signing.'
    ),
    refused(
      'ml-dsa-empty-context',
      compact(jws(base, 16, { mlDsaContext: new Uint8Array(0) })),
      'signature',
      "ML-DSA-65-ES256: the ML-DSA component signed M' with the empty context string, where RFC 10073 section 3.2 passes the label; the ECDSA component is valid."
    ),
    refused(
      'label-of-another-algorithm',
      compact(
        jws(base, 17, { label: algorithmNamed('ML-DSA-65-ES384').label })
      ),
      'signature',
      "ML-DSA-65-ES256 keys and alg, but M' and the ML-DSA context carry the label of ML-DSA-65-ES384: the label binds the signature to its algorithm."
    ),
    refused(
      'message-not-prehashed',
      compact(jws(base, 18, { preHash: false })),
      'signature',
      "ML-DSA-65-ES256: M' holds the JWS signing input itself, not its SHA-512."
    ),
    refused(
      'application-context-not-empty',
      compact(
        jws(base, 19, { applicationContext: Buffer.from('qauth', 'ascii') })
      ),
      'signature',
      "ML-DSA-65-ES256: M' carries the application context qauth (length byte 5), where JOSE fixes it as empty (draft-07 section 4.1)."
    ),
    refused(
      'ecdsa-component-raw-r-s',
      compact(jws(base, 21, { ecdsaEncoding: 'ieee-p1363' })),
      'signature',
      'ML-DSA-65-ES256: the ECDSA signature as R || S, 64 bytes, the encoding of a JWS ES256 signature, not the DER Ecdsa-Sig-Value the composite requires (draft-07 section 4.2.1).'
    ),
    refused(
      'jwk-alg-mismatch',
      compact(jws(base, 22)),
      'key',
      'A valid ML-DSA-65-ES256 JWS checked against the ML-DSA-65-ES384 key: the key alg must be the header alg.',
      keyOf('ML-DSA-65-ES384').jwk
    ),
    refused(
      'jwk-pub-one-byte-short',
      compact(jws(base, 23)),
      'key',
      'A valid ML-DSA-65-ES256 JWS; its key without the last byte of pub: the P-256 point is 64 bytes, not 65.',
      {
        ...base.jwk,
        pub: pub.subarray(0, pub.length - 1).toString('base64url'),
      }
    ),
    refused(
      'jwk-priv-present',
      compact(jws(base, 24)),
      'key',
      "A valid ML-DSA-65-ES256 JWS; its key carries priv, the throwaway ML-DSA seed and ECPrivateKey it was signed with (RFC 10073's SerializePrivateKey): priv MUST NOT be in a public key (RFC 9964 section 3).",
      { ...base.jwk, priv: base.priv.toString('base64url') }
    ),
    refused(
      'alg-ml-dsa-65-ed25519',
      compact(jws(base, 25, {}, { alg: 'ML-DSA-65-Ed25519' })),
      'algorithm',
      `The header alg ML-DSA-65-Ed25519: RFC 10073 defines that composite, but ${DRAFT} registers no JOSE algorithm for it. The signature, by the ML-DSA-65-ES256 key, is not read.`
    ),
  ];
  // A valid token whose signature has unused bits in its last base64url
  // character: ML-DSA and ECDSA signing are randomized, and the DER length of
  // the ECDSA signature varies, so sign until the length is not a multiple of 3.
  const nonCanonicalSignature = (() => {
    for (let attempt = 0; attempt < 64; attempt += 1) {
      const signed = jws(base, 27);
      if (signed.signature.length % 3 !== 0) {
        const encoded = signed.signature.toString('base64url');
        return `${signed.signingInput}.${nonCanonicalBase64url(encoded)}`;
      }
    }
    throw new Error('no signature with unused base64url bits in 64 attempts');
  })();
  own.push(
    refused(
      'jwk-pub-non-canonical',
      compact(jws(base, 26)),
      'key',
      'A valid ML-DSA-65-ES256 JWS; its key with an unused bit of the last base64url character of pub set: a lenient decoder reads the same 2017 bytes.',
      { ...base.jwk, pub: nonCanonicalBase64url(base.jwk.pub) }
    ),
    refused(
      'signature-non-canonical',
      nonCanonicalSignature,
      'signature',
      'A valid ML-DSA-65-ES256 JWS with an unused bit of the last base64url character of its signature set: a lenient decoder reads the same signature bytes.'
    )
  );
  const committed = new Set(committedCases(ID).map((c) => c.id));
  const examplesCommitted = ALGORITHMS.every((alg) =>
    committed.has(`draft-07-example-${alg.name.toLowerCase()}`)
  );
  if (draftText === undefined) {
    if (!examplesCommitted) {
      throw new Error(
        `the file lacks the ${DRAFT} examples: pass --draft <path of ${DRAFT}.txt> (rsync rsync.ietf.org::id-archive/${DRAFT}.txt .)`
      );
    }
    return own;
  }
  return [...own, ...draftExamples(draftText)];
}

const DESCRIPTION = [
  `Experimental: outside the 1.0 promise until the draft is an RFC (ADR-018 section 3), and QAuth's server signs no composite (ADR-018, answer 10). The composite ML-DSA JWS of ${DRAFT}: the five JOSE algorithms of its section 5.1, Table 4, each the Composite ML-DSA of RFC 10073 under the empty application context (section 4.1).`,
  "input.jws is a compact JWS and input.jwk the public key to check it with. Of the protected header only alg is read: its kid, which in the draft's examples is the key's RFC 9964 thumbprint, is not matched against input.jwk, and the members of input.jwk other than kty, alg, pub and priv are not read.",
  'A reader runs these checks in this order and stops at the first that fails, with the reason in brackets.',
  '(1) The protected header alg is ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384 or ML-DSA-44-Ed25519 [algorithm].',
  '(2) input.jwk has kty AKP and alg equal to the header alg, has no priv member, and its pub is canonical unpadded base64url (RFC 7515 section 2: no = padding, only the URL-safe alphabet, and the unused low bits of the last character zero, so that encoding the decoded bytes again gives the same string) of the ML-DSA public key of the parameter set the alg names (1312 bytes for ML-DSA-44, 1952 for ML-DSA-65, 2592 for ML-DSA-87) followed by the traditional public key: an X9.62 uncompressed point for ECDSA (0x04, then x and y, 65 bytes on P-256 and 97 on P-384), the 32-byte RFC 8032 key for Ed25519 [key].',
  "(3) The signature, the token's third segment as canonical unpadded base64url, is the ML-DSA signature (2420, 3309 or 4627 bytes) followed by the traditional one. M' is the ASCII prefix CompositeAlgorithmSignatures2025, then the ASCII label, then the byte 0x00 (the length of the empty context), then PH of the JWS signing input (the ASCII bytes of the token up to its last full stop).",
  'The labels are COMPSIG-MLDSA44-ECDSA-P256-SHA256, COMPSIG-MLDSA65-ECDSA-P256-SHA512, COMPSIG-MLDSA65-ECDSA-P384-SHA512, COMPSIG-MLDSA87-ECDSA-P384-SHA512 and COMPSIG-MLDSA44-Ed25519-SHA512, in the order of the algorithms in (1); PH is SHA-256 for ML-DSA-44-ES256 and SHA-512 for the other four.',
  "The ML-DSA signature verifies over M' (FIPS 204 ML-DSA.Verify, pure) with the label as its context string, and the traditional signature verifies over M': ECDSA with SHA-256 on P-256 or SHA-384 on P-384, encoded as a DER Ecdsa-Sig-Value (RFC 3279, the draft's section 4.2.1; any other encoding is refused), or Ed25519 (RFC 8032) [signature].",
  'expected is {"valid":true} when every check passes, otherwise {"valid":false,"reason":"<reason>"}.',
].join(' ');

const SOURCE = [
  `Generated by libs/core/crypto with libs/core/crypto/src/scripts/export-composite-jws-vectors.ts, at ${DRAFT} (2026-11-23, the newest revision on 2026-12-06), from throwaway keys: ML-DSA and Ed25519 seeds that are SHA-256 of fixed labels, ECDSA private scalars that are SHA-256 (P-256) or SHA-384 (P-384) of fixed labels.`,
  "The ML-DSA components are signed by @noble/post-quantum with the label as the context string, which this library's backends do not take, the ECDSA and Ed25519 components by node:crypto.",
  "The draft-07-example cases are the draft's five JOSE examples (Appendix A.1), signed by its authors, with the public members of their keys under a throwaway-test- kid: the draft publishes their private halves.",
  'Cross-checked, every case: with node:crypto over OpenSSL 3.5 (libs/shared/test-vectors), which CI runs on every change to this file, and with the Go standard library, crypto/mldsa, crypto/ecdsa and crypto/ed25519 (tools/pqc-interop, the independent verifier of #1201), which the pqc interop workflow runs on every change to this file, its generator or the verifier.',
  "The native backend (libs/core/crypto-native) checks no case: it signs and verifies ML-DSA-65 and ML-DSA-87 with the empty context only, and a composite's ML-DSA signature takes the label as its context.",
].join(' ');

const { values } = parseArgs({ options: { draft: { type: 'string' } } });
const draftText =
  values.draft === undefined ? undefined : readFileSync(values.draft, 'utf8');
writeVectorFile(
  ID,
  { description: DESCRIPTION, source: SOURCE },
  cases(draftText)
);
