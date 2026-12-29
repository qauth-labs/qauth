import { createPrivateKey, type JsonWebKeyInput } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';

import { CliError } from '../errors';
import type { SigningAlgorithm, SigningKey } from './jws';
import { SIGNING_ALGORITHMS } from './jws';

/**
 * THE SERVICE ACCOUNT'S KEY FILE (#522, #532): the private key the service
 * account signs its client assertions with, as a JSON Web Key (RFC 7517),
 * or a JWK Set holding exactly that one key. Its public half is what the
 * service account's client lists (`service-accounts create --jwks` or
 * `--jwks-uri`). The key stays on the caller's machine: the CLI reads it,
 * signs with it, and sends only the signatures.
 *
 * `alg` names the algorithm; without it the key's type decides (EC P-256
 * ES256, P-384 ES384, P-521 ES512, Ed25519 EdDSA, RSA RS256). `kid`, when the
 * key has one, goes in each assertion's header, so the server picks the key
 * from the client's set.
 *
 * No message ever quotes the file: a parse error of `JSON.parse` would show
 * a piece of the key.
 */

/** A service account's private key, as the key file gives it. */
export interface ServiceAccountKey extends SigningKey {
  readonly kid?: string;
}

/** The algorithms each key type signs with, and the one it signs with when `alg` is unset. */
const ALGORITHMS_OF: Readonly<
  Record<
    string,
    { readonly default: SigningAlgorithm; readonly allowed: readonly string[] }
  >
> = Object.freeze({
  'EC P-256': { default: 'ES256', allowed: ['ES256'] },
  'EC P-384': { default: 'ES384', allowed: ['ES384'] },
  'EC P-521': { default: 'ES512', allowed: ['ES512'] },
  'OKP Ed25519': { default: 'EdDSA', allowed: ['EdDSA', 'Ed25519'] },
  RSA: {
    default: 'RS256',
    allowed: ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'],
  },
});

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The one JWK of `document`: the document itself, or the single key of a JWK Set. */
function jwkOf(document: unknown, path: string): Record<string, unknown> {
  if (isObject(document) && Array.isArray(document['keys'])) {
    const keys = document['keys'] as unknown[];
    if (keys.length !== 1 || !isObject(keys[0])) {
      throw new CliError(
        `The key file ${path} is a JWK Set with ${keys.length} keys: give it exactly one, the service account's private key.`
      );
    }
    return keys[0];
  }
  if (!isObject(document)) {
    throw new CliError(`The key file ${path} is not a JSON Web Key.`);
  }
  return document;
}

/** The algorithm `jwk` signs with, from its `alg` or its type. */
function algorithmOf(
  jwk: Record<string, unknown>,
  path: string
): SigningAlgorithm {
  const type =
    jwk['kty'] === 'RSA'
      ? 'RSA'
      : `${String(jwk['kty'])} ${String(jwk['crv'])}`;
  const algorithms = ALGORITHMS_OF[type];
  if (algorithms === undefined) {
    throw new CliError(
      `The key in ${path} is of a type the token endpoint does not verify: use an EC (P-256, P-384, P-521), Ed25519 or RSA key.`
    );
  }
  const alg = jwk['alg'];
  if (alg === undefined) return algorithms.default;
  if (typeof alg !== 'string' || !algorithms.allowed.includes(alg)) {
    throw new CliError(
      `The key in ${path} names alg ${JSON.stringify(alg)}, which its type does not sign with.`
    );
  }
  // RFC 9864's fully specified name for EdDSA over Ed25519 signs the same way.
  const named = alg === 'Ed25519' ? 'EdDSA' : alg;
  return (
    SIGNING_ALGORITHMS.find((candidate) => candidate === named) ??
    algorithms.default
  );
}

/**
 * Read the service account's private key from the key file at `path`.
 * `warn` is told when the file can be read by others than its owner.
 *
 * @throws CliError when the file cannot be read, or holds no private key the
 *   CLI signs with
 */
export async function readServiceAccountKey(
  path: string,
  warn: (message: string) => void
): Promise<ServiceAccountKey> {
  let text: string;
  try {
    text = await readFile(path, 'utf8');
  } catch (error) {
    throw new CliError(
      `The key file ${path} cannot be read (${(error as NodeJS.ErrnoException).code ?? 'error'}).`
    );
  }
  try {
    // A key readable by every user of the machine is a key they can use.
    if (
      process.platform !== 'win32' &&
      ((await stat(path)).mode & 0o077) !== 0
    ) {
      warn(
        `Warning: the key file ${path} can be read by other users of this machine; restrict it to its owner (chmod 600).`
      );
    }
  } catch {
    // The read succeeded; a failed stat only skips the warning.
  }

  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch {
    throw new CliError(
      `The key file ${path} is not JSON: it holds a JSON Web Key.`
    );
  }
  const jwk = jwkOf(document, path);
  if (jwk['d'] === undefined) {
    throw new CliError(
      `The key in ${path} is a public key: the key file holds the service account's private key.`
    );
  }
  const alg = algorithmOf(jwk, path);
  let key;
  try {
    key = createPrivateKey({ key: jwk, format: 'jwk' } as JsonWebKeyInput);
  } catch {
    throw new CliError(`The key in ${path} is not a valid private key.`);
  }
  const kid = jwk['kid'];
  if (kid !== undefined && typeof kid !== 'string') {
    throw new CliError(`The key in ${path} has a kid that is not a string.`);
  }
  return { key, alg, ...(kid === undefined ? {} : { kid }) };
}
