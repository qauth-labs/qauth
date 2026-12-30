import { readFileSync } from 'node:fs';
import { availableParallelism } from 'node:os';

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
 * `HYBRID_SIGNING_ENABLED` (#245, #275) turns on hybrid (classical + ML-DSA,
 * and SLH-DSA where the set has that key) token issuance. It REQUIRES a
 * `SIGNING_ALGORITHM_MODE` that names an ML-DSA set — enforced here at
 * startup (fail-fast). The post-quantum keys are the realm's, in its key
 * store (ADR-019 Decision 9, #491): a fresh deployment generates the set,
 * and an upgraded realm whose token key is Ed25519 gets a new set that a
 * planned switch moves it to (#1195). The coupled fields live in this ONE
 * schema so the cross-check is actually enforceable (separately-parsed
 * schemas cannot see each other's fields).
 *
 * A hybrid token's detached post-quantum signatures never travel inside the
 * token: introspection and the reference endpoint `GET /pqc/signature` hand
 * them to a verifier (ADR-022). No setting chooses how: `PQC_TOKEN_DELIVERY`,
 * which once did, and `PQC_SELF_CONTAINED_ACK` are removed keys
 * (`registry/removed.ts`).
 *
 * DEFAULTS (#1195; ADR-018 §3 as amended by #1191, ADR-005 and ADR-022, the
 * 2026-12-05 amendments): hybrid signing is ON, and the mode follows the
 * switch: `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` while it is on, and
 * `ecdsa-p384` when `HYBRID_SIGNING_ENABLED=false` opts out. The two values of
 * before, `ed25519` and `ed25519+ml-dsa-65`, stay accepted and are read as
 * the values of now ({@link LEGACY_SIGNING_ALGORITHM_MODES}), with a boot
 * warning ({@link signingModeWarnings}): they no longer hold a realm on
 * Ed25519.
 */
function resolveMlDsaSeed(
  directValue?: string,
  filePath?: string
): string | undefined {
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
 * The `ecdsa-p384` values are ADR-005's 2026-12-05 amendment (#1245). The
 * values of before #1195, `ed25519` and `ed25519+ml-dsa-65`, are not modes
 * any more: {@link LEGACY_SIGNING_ALGORITHM_MODES} reads each as a mode here.
 *
 * Every mode that names an ML-DSA set also enables `SLH-DSA-SHA2-128f`, the
 * hash-based signature of ADR-022's 2026-12-05 amendment (#1248), for the
 * same reason: a realm whose hybrid set has an SLH-DSA key keeps signing with
 * it, and every verifier keeps checking its signatures, whichever mode the
 * deployment moves to. Only the two `+slh-dsa-sha2-128f` modes NAME it, so
 * that a realm's new hybrid set gets an SLH-DSA key: they list it right after
 * the ML-DSA set they name, and every other mode lists it last
 * (`namesHashBasedSet` in `@qauth-labs/server-keys` reads it so). No mode
 * names it without an ML-DSA set, or with Ed25519 (ADR-022).
 */
export const SIGNING_ALGORITHM_MODES = {
  'ecdsa-p384': ['ES384', 'EdDSA'],
  'ecdsa-p384+ml-dsa-65': [
    'ES384',
    'ML-DSA-65',
    'ML-DSA-87',
    'ML-DSA-44',
    'EdDSA',
    'SLH-DSA-SHA2-128f',
  ],
  'ecdsa-p384+ml-dsa-87': [
    'ES384',
    'ML-DSA-87',
    'ML-DSA-65',
    'ML-DSA-44',
    'EdDSA',
    'SLH-DSA-SHA2-128f',
  ],
  'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f': [
    'ES384',
    'ML-DSA-87',
    'SLH-DSA-SHA2-128f',
    'ML-DSA-65',
    'ML-DSA-44',
    'EdDSA',
  ],
  'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f': [
    'ES384',
    'ML-DSA-65',
    'SLH-DSA-SHA2-128f',
    'ML-DSA-87',
    'ML-DSA-44',
    'EdDSA',
  ],
} as const satisfies Record<string, readonly SignatureAlgorithm[]>;

/** A mode of `SIGNING_ALGORITHM_MODE`. See {@link SIGNING_ALGORITHM_MODES}. */
export type SigningAlgorithmMode = keyof typeof SIGNING_ALGORITHM_MODES;

/**
 * The values of `SIGNING_ALGORITHM_MODE` from before #1195, and the mode each
 * is read as (ADR-005, the 2026-12-05 amendment: "`ed25519` and
 * `ed25519+ml-dsa-65` stay accepted, so that today's configurations still
 * boot, but they no longer hold a realm on Ed25519"). `ed25519` is read as
 * `ecdsa-p384`, and `ed25519+ml-dsa-65`, which every hybrid deployment of
 * before set, as the default hybrid mode: its realms move to a P-384,
 * ML-DSA-87 and SLH-DSA-SHA2-128f set like any other, once (ADR-022, the
 * 2026-12-05 amendment). The boot warns about either
 * ({@link signingModeWarnings}). Removing them follows ADR-018's rules for
 * removed settings, decided on its own.
 */
export const LEGACY_SIGNING_ALGORITHM_MODES = {
  ed25519: 'ecdsa-p384',
  'ed25519+ml-dsa-65': 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
} as const satisfies Record<string, SigningAlgorithmMode>;

/** A value of `SIGNING_ALGORITHM_MODE` from before #1195. See {@link LEGACY_SIGNING_ALGORITHM_MODES}. */
export type LegacySigningAlgorithmMode =
  keyof typeof LEGACY_SIGNING_ALGORITHM_MODES;

/** Every value `SIGNING_ALGORITHM_MODE` takes: a mode, or a value from before #1195. */
export type SigningAlgorithmModeValue =
  | SigningAlgorithmMode
  | LegacySigningAlgorithmMode;

/**
 * The default of `SIGNING_ALGORITHM_MODE` while hybrid signing is on, as it is
 * by default (#1195): a P-384 classical key with ML-DSA-87 and
 * SLH-DSA-SHA2-128f.
 */
export const DEFAULT_HYBRID_SIGNING_ALGORITHM_MODE =
  'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f' as const satisfies SigningAlgorithmMode;

/**
 * The default of `SIGNING_ALGORITHM_MODE` with `HYBRID_SIGNING_ENABLED=false`
 * (#1195): the classical key is P-384 then too (ADR-005, the 2026-12-05
 * amendment), and no post-quantum algorithm is enabled.
 */
export const DEFAULT_CLASSICAL_SIGNING_ALGORITHM_MODE =
  'ecdsa-p384' as const satisfies SigningAlgorithmMode;

/** The modes that name an ML-DSA set: the ones `HYBRID_SIGNING_ENABLED=true` requires. */
export const HYBRID_SIGNING_ALGORITHM_MODES = [
  'ecdsa-p384+ml-dsa-65',
  'ecdsa-p384+ml-dsa-87',
  'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
  'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f',
] as const satisfies readonly SigningAlgorithmMode[];

/**
 * The modes that name the hash-based set, SLH-DSA-SHA2-128f (ADR-022, the
 * 2026-12-05 amendment; #1248): a realm's new hybrid set gets an SLH-DSA key
 * beside its ML-DSA key.
 */
export const HASH_BASED_SIGNING_ALGORITHM_MODES = [
  'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
  'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f',
] as const satisfies readonly SigningAlgorithmMode[];

/** The most threads `PQC_HBS_SIGNING_THREADS` takes. */
export const MAX_PQC_HBS_SIGNING_THREADS = 256;

/**
 * The default of `PQC_HBS_SIGNING_THREADS` (#1248): the host's available
 * parallelism minus one, for the event loop, and at least one.
 */
export function defaultPqcHbsSigningThreads(
  parallelism: number = availableParallelism()
): number {
  return Math.min(
    MAX_PQC_HBS_SIGNING_THREADS,
    Math.max(1, Math.floor(parallelism) - 1)
  );
}

const SIGNING_ALGORITHM_MODE_VALUES = [
  ...Object.keys(SIGNING_ALGORITHM_MODES),
  ...Object.keys(LEGACY_SIGNING_ALGORITHM_MODES),
] as [SigningAlgorithmModeValue, ...SigningAlgorithmModeValue[]];

/** The mode a value of `SIGNING_ALGORITHM_MODE` is read as. */
function modeOf(value: SigningAlgorithmModeValue): SigningAlgorithmMode {
  return Object.hasOwn(LEGACY_SIGNING_ALGORITHM_MODES, value)
    ? LEGACY_SIGNING_ALGORITHM_MODES[value as LegacySigningAlgorithmMode]
    : (value as SigningAlgorithmMode);
}

/** Whether a mode names an ML-DSA set. */
function namesMlDsaSet(mode: SigningAlgorithmMode): boolean {
  return (HYBRID_SIGNING_ALGORITHM_MODES as readonly string[]).includes(mode);
}

export const cryptoEnvSchema = z
  .object({
    /**
     * Unset, it follows `HYBRID_SIGNING_ENABLED` (#1195):
     * {@link DEFAULT_HYBRID_SIGNING_ALGORITHM_MODE} while hybrid signing is
     * on, {@link DEFAULT_CLASSICAL_SIGNING_ALGORITHM_MODE} when it is off.
     */
    SIGNING_ALGORITHM_MODE: z.enum(SIGNING_ALGORITHM_MODE_VALUES).optional(),
    // On by default since #1195 (ADR-018 §3 as amended by #1191).
    HYBRID_SIGNING_ENABLED: z
      .enum(['true', 'false', '1', '0'])
      .default('true')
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
    /**
     * How many worker threads sign the hash-based SLH-DSA signatures of
     * hybrid tokens (#1248, ADR-022): about 40 signatures a second each.
     * Default {@link defaultPqcHbsSigningThreads}. Read only where the
     * process signs.
     */
    PQC_HBS_SIGNING_THREADS: z.coerce
      .number()
      .int()
      .min(1)
      .max(MAX_PQC_HBS_SIGNING_THREADS)
      .optional(),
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
    // published post-quantum keys (#491), and answers 503 when asked to sign.
    // An unset mode follows the switch, so only a mode set to a value that
    // names no ML-DSA set fails here. The switch is on by default (#1195),
    // so a configuration that sets such a mode and leaves the switch unset
    // stops here too, and the message says both ways out.
    const configured = data.SIGNING_ALGORITHM_MODE;
    if (configured !== undefined && !namesMlDsaSet(modeOf(configured))) {
      ctx.addIssue({
        code: 'custom',
        path: ['SIGNING_ALGORITHM_MODE'],
        message:
          `HYBRID_SIGNING_ENABLED is true (its default since 0.2.11 when unset), which requires a SIGNING_ALGORITHM_MODE that names an ML-DSA set, but SIGNING_ALGORITHM_MODE=${configured} names none. ` +
          `To sign classical tokens only, set HYBRID_SIGNING_ENABLED=false. To sign hybrid tokens, remove SIGNING_ALGORITHM_MODE, whose default is then '${DEFAULT_HYBRID_SIGNING_ALGORITHM_MODE}', or set one of ${HYBRID_SIGNING_ALGORITHM_MODES.map((mode) => `'${mode}'`).join(', ')}.`,
      });
    }
    // No ML-DSA variable is required (#491): the realm's key store holds the
    // hybrid set, and a fresh deployment generates it.
  })
  .transform((data) => {
    const configuredSigningAlgorithmMode = data.SIGNING_ALGORITHM_MODE;
    // The mode follows the switch when unset (#1195), and a value of before
    // #1195 is read as a mode of now (LEGACY_SIGNING_ALGORITHM_MODES).
    const mode: SigningAlgorithmMode =
      configuredSigningAlgorithmMode === undefined
        ? data.HYBRID_SIGNING_ENABLED
          ? DEFAULT_HYBRID_SIGNING_ALGORITHM_MODE
          : DEFAULT_CLASSICAL_SIGNING_ALGORITHM_MODE
        : modeOf(configuredSigningAlgorithmMode);
    // Ordered: the algorithms the mode names come first among their kind
    // (SIGNING_ALGORITHM_MODES).
    const enabledSignatureAlgorithms: readonly SignatureAlgorithm[] =
      SIGNING_ALGORITHM_MODES[mode];
    return {
      SIGNING_ALGORITHM_MODE: mode,
      HYBRID_SIGNING_ENABLED: data.HYBRID_SIGNING_ENABLED,
      /**
       * The value `SIGNING_ALGORITHM_MODE` was set to, `undefined` when unset:
       * for the boot's warnings ({@link signingModeWarnings}). Every other
       * reader takes `SIGNING_ALGORITHM_MODE`, the mode it is read as.
       */
      configuredSigningAlgorithmMode,
      JWT_MLDSA_PRIVATE_KEY: resolveMlDsaSeed(
        data.JWT_MLDSA_PRIVATE_KEY,
        data.JWT_MLDSA_PRIVATE_KEY_PATH
      ),
      JWT_MLDSA_KID: data.JWT_MLDSA_KID,
      ML_DSA_BACKEND: data.ML_DSA_BACKEND,
      PQC_HBS_SIGNING_THREADS:
        data.PQC_HBS_SIGNING_THREADS ?? defaultPqcHbsSigningThreads(),
      enabledSignatureAlgorithms,
    };
  });

/** Crypto / signing environment configuration type. */
export type CryptoEnv = z.infer<typeof cryptoEnvSchema>;

/** A boot warning about the signing settings: the variable, and what to say. */
export interface SigningModeWarning {
  readonly variable: 'SIGNING_ALGORITHM_MODE';
  readonly message: string;
}

/** Where ADR-005's 2026-12-05 amendment (P-384 and ML-DSA-87) is read. */
const ADR_005_URL =
  'https://docs.qauth.dev/reference/records/adr/005-pqc-hybrid-signing/';

/** Where ADR-022's 2026-12-05 amendment (the hash-based signature) is read. */
const ADR_022_URL =
  'https://docs.qauth.dev/reference/records/adr/022-pqc-signature-delivery/';

/**
 * The warnings the boot logs about the signing settings (#1195), one per
 * fault, each naming the variable:
 *
 * - a value of before #1195 (`ed25519`, `ed25519+ml-dsa-65`): it is read as
 *   a mode of now, and no longer holds a realm on Ed25519 (ADR-005, the
 *   2026-12-05 amendment);
 * - with hybrid signing on, a mode without `+slh-dsa-sha2-128f`: the
 *   operator's explicit choice to sign hybrid tokens without the hash-based
 *   signature (ADR-022, the 2026-12-05 amendment). It holds for a realm whose
 *   set has no SLH-DSA key; a rotation keeps the key of a set that has one.
 *
 * Takes the parsed environment.
 */
export function signingModeWarnings(
  env: Pick<
    CryptoEnv,
    | 'SIGNING_ALGORITHM_MODE'
    | 'HYBRID_SIGNING_ENABLED'
    | 'configuredSigningAlgorithmMode'
  >
): SigningModeWarning[] {
  const warnings: SigningModeWarning[] = [];
  const configured = env.configuredSigningAlgorithmMode;
  if (
    configured !== undefined &&
    Object.hasOwn(LEGACY_SIGNING_ALGORITHM_MODES, configured)
  ) {
    warnings.push({
      variable: 'SIGNING_ALGORITHM_MODE',
      message: `SIGNING_ALGORITHM_MODE=${configured} is a value of before 0.2.11, read as '${env.SIGNING_ALGORITHM_MODE}': QAuth no longer keeps a realm on Ed25519, so a realm whose token key is Ed25519 moves to a new ${env.HYBRID_SIGNING_ENABLED ? 'P-384 hybrid key set' : 'P-384 key'}, published ahead for the pre-publication window and then switched to. Set SIGNING_ALGORITHM_MODE to '${env.SIGNING_ALGORITHM_MODE}', or remove it to take the default. See ${ADR_005_URL} (the 2026-12-05 amendment).`,
    });
  }
  if (
    env.HYBRID_SIGNING_ENABLED &&
    namesMlDsaSet(env.SIGNING_ALGORITHM_MODE) &&
    !(HASH_BASED_SIGNING_ALGORITHM_MODES as readonly string[]).includes(
      env.SIGNING_ALGORITHM_MODE
    )
  ) {
    warnings.push({
      variable: 'SIGNING_ALGORITHM_MODE',
      message: `SIGNING_ALGORITHM_MODE=${env.SIGNING_ALGORITHM_MODE} names no hash-based set: the new hybrid key sets of a realm that has no SLH-DSA-SHA2-128f key get none, so their tokens carry no hash-based signature beside the ML-DSA one and rest on lattices and a classical curve alone. A realm whose set has one keeps it through every rotation the server makes. Use '${env.SIGNING_ALGORITHM_MODE}+slh-dsa-sha2-128f', or remove SIGNING_ALGORITHM_MODE to take the default '${DEFAULT_HYBRID_SIGNING_ALGORITHM_MODE}'. See ${ADR_022_URL} (the 2026-12-05 amendment).`,
    });
  }
  return warnings;
}
