import { importHashRefusal } from '@qauth-labs/shared-validation';
import { z } from 'zod';

import type { KeycloakCredential } from './export-model';

/**
 * A Keycloak password credential as a PHC string, the form `db:import-users`
 * reads (#1341). Keycloak keeps the hash in two JSON texts: `credentialData`,
 * with the algorithm and its cost, and `secretData`, with the hash and its salt
 * in Base64 (`PasswordCredentialData`, `PasswordSecretData`).
 *
 * Nothing here says why a text could not be read: a parser's message may quote
 * the hash.
 */

const credentialDataModel = z.looseObject({
  algorithm: z.string(),
  hashIterations: z.number().int().positive(),
  additionalParameters: z
    .record(z.string(), z.array(z.string().nullable()).nullable())
    .nullish(),
});
const secretDataModel = z.looseObject({ value: z.string(), salt: z.string() });

/** Keycloak's PBKDF2 providers, each with its name in the stored form of #1342. */
const PBKDF2: Readonly<Record<string, string>> = Object.freeze({
  pbkdf2: 'pbkdf2-sha1',
  'pbkdf2-sha256': 'pbkdf2-sha256',
  'pbkdf2-sha512': 'pbkdf2-sha512',
});

type OutOfLimits = 'Argon2id out of limits' | 'PBKDF2 out of limits';

/** What became of a password credential. */
export type ConvertedPassword =
  /** `algorithm` is Keycloak's name of it. */
  | { readonly hash: string; readonly algorithm: string }
  /** Hashed in a way QAuth does not read; `algorithm` when it may be shown. */
  | { readonly problem: 'unsupported'; readonly algorithm?: string }
  /** A hash outside what the import takes (`IMPORT_HASH_LIMITS`). */
  | { readonly problem: OutOfLimits }
  /** Not what Keycloak writes. */
  | { readonly problem: 'unreadable' };

const UNREADABLE = { problem: 'unreadable' } as const;

/** An algorithm's name, short and plain: not a hash that stands where the name belongs. */
const ALGORITHM_NAME = /^[A-Za-z][A-Za-z0-9 ._-]{0,29}$/;

const unsupported = (algorithm: string): ConvertedPassword => ({
  problem: 'unsupported',
  ...(ALGORITHM_NAME.test(algorithm) ? { algorithm } : {}),
});

/** `text`, a JSON object, as `model` reads it. */
function parsed<T extends z.ZodType>(
  model: T,
  text: string | null | undefined
): z.output<T> | undefined {
  try {
    return model.safeParse(JSON.parse(text ?? '')).data;
  } catch {
    return undefined;
  }
}

/**
 * Base64 as PHC writes it, without padding; `undefined` for text no encoder
 * writes. Keycloak's own decoder passes over line breaks.
 */
function phcBase64(text: string): string | undefined {
  const compact = text.replace(/\s+/g, '').replace(/={1,2}$/, '');
  const encoded = Buffer.from(compact, 'base64')
    .toString('base64')
    .replace(/=+$/, '');
  return compact !== '' && encoded === compact ? compact : undefined;
}

/** The hash `phc`, unless the import refuses it. */
function importable(
  algorithm: string,
  phc: string,
  outOfLimits: OutOfLimits
): ConvertedPassword {
  const refusal = importHashRefusal(phc);
  if (refusal === undefined) return { algorithm, hash: phc };
  return refusal === 'hash_out_of_limits'
    ? { problem: outOfLimits }
    : UNREADABLE;
}

/** A parameter of Argon2, which Keycloak keeps as a text in a list. */
const COUNT = /^[1-9]\d{0,9}$/;

/**
 * The hash of `credential` as a PHC string. `maxPaddingLength` is Keycloak's
 * `max-padding-length`, which its PBKDF2 providers alone have.
 */
export function convertPassword(
  credential: KeycloakCredential,
  maxPaddingLength: number
): ConvertedPassword {
  const data = parsed(credentialDataModel, credential.credentialData);
  if (data === undefined) return UNREADABLE;
  const { algorithm, hashIterations, additionalParameters } = data;
  const isArgon2 = algorithm === 'argon2';
  const pbkdf2 = Object.hasOwn(PBKDF2, algorithm)
    ? PBKDF2[algorithm]
    : undefined;
  if (!isArgon2 && pbkdf2 === undefined) return unsupported(algorithm);

  const secret = parsed(secretDataModel, credential.secretData);
  const salt = phcBase64(secret?.salt ?? '');
  const hash = phcBase64(secret?.value ?? '');
  if (salt === undefined || hash === undefined) return UNREADABLE;

  if (pbkdf2 !== undefined) {
    const pad = maxPaddingLength > 0 ? `,pad=${maxPaddingLength}` : '';
    const phc = `$${pbkdf2}$i=${hashIterations}${pad}$${salt}$${hash}`;
    return importable(algorithm, phc, 'PBKDF2 out of limits');
  }
  const parameter = (name: string): string =>
    additionalParameters?.[name]?.[0] ?? '';
  const [type, version, memory, parallelism] = [
    'type',
    'version',
    'memory',
    'parallelism',
  ].map(parameter) as [string, string, string, string];
  if (type !== 'id' || version !== '1.3')
    return unsupported(`argon2${type} ${version}`.trim());
  if (!COUNT.test(memory) || !COUNT.test(parallelism)) return UNREADABLE;
  const phc = `$argon2id$v=19$m=${memory},t=${hashIterations},p=${parallelism}$${salt}$${hash}`;
  return importable(algorithm, phc, 'Argon2id out of limits');
}
