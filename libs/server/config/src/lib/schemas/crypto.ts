import { readFileSync } from 'node:fs';

import type { SignatureAlgorithm } from '@qauth-labs/core-crypto';
import { z } from 'zod';

/**
 * Crypto / signing environment configuration (ADR-005, #243 + #245).
 *
 * `SIGNING_ALGORITHM_MODE` (#243) is the runtime algorithm-selection flag —
 * the classical Ed25519 and P-384 paths and the ML-DSA backends are compiled
 * in, and this decides which are ENABLED at runtime, and which of them a
 * realm's new token keys get (see {@link SIGNING_ALGORITHM_MODES}).
 *
 * `HYBRID_SIGNING_ENABLED` (#245, #275) turns on hybrid (classical + ML-DSA)
 * access-token issuance. Enabling it REQUIRES a `SIGNING_ALGORITHM_MODE` that
 * names an ML-DSA set — enforced here at startup (fail-fast). The ML-DSA-65
 * key is the realm's, in its key store (ADR-019 Decision 9, #491): a fresh
 * deployment generates the pair, `JWT_MLDSA_PRIVATE_KEY` imports one, and the
 * key boot step refuses to start a realm whose active token keys are half a
 * pair. The coupled fields live in this ONE schema so the cross-check is
 * actually enforceable (separately-parsed schemas cannot see each other's
 * fields).
 *
 * A hybrid token's detached ML-DSA-65 signature is a fixed 4412 base64url
 * bytes (measured — see the auth server's `token-size.bench.test.ts`), more
 * than a 4 KB cookie or a 2 KB URL holds, so it never travels inside the
 * token: introspection and the reference endpoint `GET /pqc/signature` hand it
 * to a verifier (ADR-022). No setting chooses how: `PQC_TOKEN_DELIVERY`,
 * which once did, and `PQC_SELF_CONTAINED_ACK` are removed keys
 * (`registry/removed.ts`).
 *
 * FAIL-SAFE DEFAULTS: `ed25519`, hybrid off — post-quantum is strictly opt-in,
 * and so is P-384 until #1195.
 */
function resolveMlDsaSeed(directValue?: string, filePath?: string): string | undefined {
  if (filePath) {
    const fromFile = readFileSync(filePath, 'utf-8').trim();
    if (fromFile.length > 0) return fromFile;
  }
  if (directValue && directValue.trim().length > 0) return directValue.trim();
  return undefined;
}

/** FIPS 204 ML-DSA-65 seed (ξ) length in bytes — the canonical private form. */
const ML_DSA_65_SEED_BYTES = 32;

/** base64url alphabet, unpadded (RFC 4648 §5) — what `exportKey` emits. */
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

/**
 * Why a configured ML-DSA seed is unusable, or `null` when it is valid (#248 F8).
 *
 * The config layer previously checked only PRESENCE, so a truncated, padded, or
 * standard-base64 seed sailed through startup and failed much later — deep in
 * the crypto layer, at first signing, in production. Validating the DECODED
 * length here keeps the fail-fast promise the rest of this schema makes.
 *
 * `Buffer.from(_, 'base64url')` is lenient (it silently ignores characters
 * outside the alphabet and truncates a trailing partial group), so the alphabet
 * is checked explicitly BEFORE decoding — otherwise `"AAAA...!!"` would decode
 * to a plausible-looking 32 bytes.
 */
function describeInvalidMlDsaSeed(seed: string): string | null {
  if (!BASE64URL_PATTERN.test(seed)) {
    return 'it is not unpadded base64url (allowed characters: A-Z a-z 0-9 - _; no "=" padding, no "+" or "/")';
  }
  const decoded = Buffer.from(seed, 'base64url');
  if (decoded.length !== ML_DSA_65_SEED_BYTES) {
    return `it decodes to ${decoded.length} bytes, expected exactly ${ML_DSA_65_SEED_BYTES}`;
  }
  return null;
}

/**
 * The values of `SIGNING_ALGORITHM_MODE`, and the signature algorithms each
 * enables (`enabledSignatureAlgorithms`).
 *
 * Every mode enables both classical algorithms, `EdDSA` (Ed25519) and `ES384`
 * (P-384, #1245), and every mode that names an ML-DSA set enables both sets,
 * ML-DSA-65 and ML-DSA-87 (#1198), and ML-DSA-44 (#1241), which signs only the
 * plain ML-DSA tokens a client or a resource asks for and is never the second
 * key of a hybrid pair: a realm keeps signing and rotating the keys
 * it has, whichever mode the deployment moves to, and every verifier accepts
 * all of them before any realm signs with them. What a mode chooses is what a
 * realm's NEW keys get when nobody names an algorithm: its first token and
 * event keys, and the second key of its first hybrid pair. That is why the
 * list is ordered: the classical algorithm and the ML-DSA set the mode names
 * come first among their kind (`ecdsa-p384+ml-dsa-87` lists `ES384` before
 * `EdDSA` and `ML-DSA-87` before `ML-DSA-65`), and the key factory reads the
 * first of each kind (`defaultAlgorithmOf` in `@qauth-labs/server-keys`).
 *
 * The `ecdsa-p384` values are ADR-005's 2026-12-05 amendment (#1245). No
 * default changes here: `ed25519` stays the default until #1195.
 */
export const SIGNING_ALGORITHM_MODES = {
  ed25519: ['EdDSA', 'ES384'],
  'ed25519+ml-dsa-65': ['EdDSA', 'ML-DSA-65', 'ML-DSA-87', 'ML-DSA-44', 'ES384'],
  'ecdsa-p384': ['ES384', 'EdDSA'],
  'ecdsa-p384+ml-dsa-65': ['ES384', 'ML-DSA-65', 'ML-DSA-87', 'ML-DSA-44', 'EdDSA'],
  'ecdsa-p384+ml-dsa-87': ['ES384', 'ML-DSA-87', 'ML-DSA-65', 'ML-DSA-44', 'EdDSA'],
} as const satisfies Record<string, readonly SignatureAlgorithm[]>;

/** A value of `SIGNING_ALGORITHM_MODE`. See {@link SIGNING_ALGORITHM_MODES}. */
export type SigningAlgorithmMode = keyof typeof SIGNING_ALGORITHM_MODES;

/** The modes that name an ML-DSA set: the ones `HYBRID_SIGNING_ENABLED=true` requires. */
export const HYBRID_SIGNING_ALGORITHM_MODES = [
  'ed25519+ml-dsa-65',
  'ecdsa-p384+ml-dsa-65',
  'ecdsa-p384+ml-dsa-87',
] as const satisfies readonly SigningAlgorithmMode[];

const SIGNING_ALGORITHM_MODE_NAMES = Object.keys(SIGNING_ALGORITHM_MODES) as [
  SigningAlgorithmMode,
  ...SigningAlgorithmMode[],
];

export const cryptoEnvSchema = z
  .object({
    SIGNING_ALGORITHM_MODE: z.enum(SIGNING_ALGORITHM_MODE_NAMES).default('ed25519'),
    HYBRID_SIGNING_ENABLED: z
      .enum(['true', 'false', '1', '0'])
      .default('false')
      .transform((v) => v === 'true' || v === '1'),
    /** ML-DSA-65 private key as a base64url 32-byte seed (#243 export form). */
    JWT_MLDSA_PRIVATE_KEY: z.string().optional(),
    /** Path to a file containing the base64url ML-DSA-65 seed. */
    JWT_MLDSA_PRIVATE_KEY_PATH: z.string().optional(),
    /** Key id for the ML-DSA key, published as `pqc_kid` / in JWKS (#246). */
    JWT_MLDSA_KID: z.string().optional(),
    /**
     * Which ML-DSA backend may sign (#1197). `native`, the default: a process
     * that signs ML-DSA-65 (it holds the `signer` role, and
     * SIGNING_ALGORITHM_MODE enables ML-DSA-65) refuses to start without the
     * native binding. `typescript` lets such a process start without it and
     * sign with `@noble/post-quantum`, a weaker choice: that library has not
     * been independently audited and does not claim constant-time execution.
     * The native binding signs wherever it loads, whichever value is set.
     */
    ML_DSA_BACKEND: z.enum(['native', 'typescript']).default('native'),
  })
  .superRefine((data, ctx) => {
    // #248 F8: a CONFIGURED seed must be well-formed whether or not hybrid is
    // on — a deployment that stages the key before flipping the flag should
    // learn about a bad seed now, not at the moment it enables PQC signing.
    // The seed value itself is NEVER echoed into the issue message.
    const configuredSeed = resolveMlDsaSeed(
      data.JWT_MLDSA_PRIVATE_KEY,
      data.JWT_MLDSA_PRIVATE_KEY_PATH
    );
    if (configuredSeed !== undefined) {
      const problem = describeInvalidMlDsaSeed(configuredSeed);
      if (problem !== null) {
        ctx.addIssue({
          code: 'custom',
          path: [
            data.JWT_MLDSA_PRIVATE_KEY_PATH
              ? 'JWT_MLDSA_PRIVATE_KEY_PATH'
              : 'JWT_MLDSA_PRIVATE_KEY',
          ],
          message: `The ML-DSA-65 private key must be a base64url-encoded ${ML_DSA_65_SEED_BYTES}-byte seed, but ${problem}.`,
        });
      }
    }

    if (!data.HYBRID_SIGNING_ENABLED) return;
    // The switch describes what the deployment's signer issues, so every
    // process of a hybrid deployment sets it, whatever its roles (#495): a
    // process without the signer verifies hybrid tokens with the realm's
    // published ML-DSA-65 keys (#491), and answers 503 when asked to sign.
    if (
      !(HYBRID_SIGNING_ALGORITHM_MODES as readonly string[]).includes(data.SIGNING_ALGORITHM_MODE)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['SIGNING_ALGORITHM_MODE'],
        message: `HYBRID_SIGNING_ENABLED=true requires a SIGNING_ALGORITHM_MODE that names an ML-DSA set: ${HYBRID_SIGNING_ALGORITHM_MODES.map((mode) => `'${mode}'`).join(', ')}.`,
      });
    }
    // No ML-DSA-65 variable is required (#491): the realm's key store holds
    // the hybrid pair, a fresh deployment generates it, and the key boot step
    // refuses to start a realm whose active token keys are half a pair.
  })
  .transform((data) => {
    // Ordered: the algorithms the mode names come first among their kind
    // (SIGNING_ALGORITHM_MODES).
    const enabledSignatureAlgorithms: readonly SignatureAlgorithm[] =
      SIGNING_ALGORITHM_MODES[data.SIGNING_ALGORITHM_MODE];
    return {
      SIGNING_ALGORITHM_MODE: data.SIGNING_ALGORITHM_MODE,
      HYBRID_SIGNING_ENABLED: data.HYBRID_SIGNING_ENABLED,
      JWT_MLDSA_PRIVATE_KEY: resolveMlDsaSeed(
        data.JWT_MLDSA_PRIVATE_KEY,
        data.JWT_MLDSA_PRIVATE_KEY_PATH
      ),
      JWT_MLDSA_KID: data.JWT_MLDSA_KID,
      ML_DSA_BACKEND: data.ML_DSA_BACKEND,
      enabledSignatureAlgorithms,
    };
  });

/** Crypto / signing environment configuration type. */
export type CryptoEnv = z.infer<typeof cryptoEnvSchema>;
