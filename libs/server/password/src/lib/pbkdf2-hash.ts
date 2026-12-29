import { pbkdf2, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

/**
 * PBKDF2 PASSWORD HASHES FROM ANOTHER IDENTITY PROVIDER (#1342; ADR-017 F1d
 * and question 5). QAuth verifies them, so an imported account signs in with
 * the password it has, and never writes one: the first sign-in replaces it
 * with Argon2id (`PasswordHasher.needsRehash`).
 *
 * The stored form follows the PHC string format:
 *
 *   $pbkdf2-sha256$i=<iterations>[,pad=<n>]$<salt>$<hash>
 *
 * with the salt and the hash in unpadded base64. The key length is the length
 * of the hash. `pad` says that a password shorter than that many characters
 * was padded with U+0000 before it was hashed, as a provider in FIPS mode does
 * (e.g. Keycloak's `max-padding-length`). A provider that pads nothing has no
 * `pad`.
 */

/**
 * The PBKDF2 formats, by the name a stored hash starts with: the digest of
 * each, and the bytes it gives.
 */
const PBKDF2_DIGESTS = Object.freeze({
  'pbkdf2-sha1': Object.freeze({ digest: 'sha1', bytes: 20 }),
  'pbkdf2-sha256': Object.freeze({ digest: 'sha256', bytes: 32 }),
  'pbkdf2-sha512': Object.freeze({ digest: 'sha512', bytes: 64 }),
});

/** A PBKDF2 format of a stored password hash. */
export type Pbkdf2HashFormat = keyof typeof PBKDF2_DIGESTS;

/** The PBKDF2 formats {@link readPbkdf2Hash} reads. */
export const PBKDF2_HASH_FORMATS = Object.freeze(
  Object.keys(PBKDF2_DIGESTS) as Pbkdf2HashFormat[]
);

/** What a stored PBKDF2 hash says. */
export interface Pbkdf2Hash {
  readonly format: Pbkdf2HashFormat;
  readonly iterations: number;
  /** The characters the password was padded to with U+0000; absent when it was not. */
  readonly pad?: number;
  readonly salt: Buffer;
  /** The derived key, whose length is the key length. */
  readonly hash: Buffer;
}

/** No number has a leading zero, and `pad`, when it is there, is not zero. */
const PBKDF2_PHC =
  /^\$(pbkdf2-sha(?:1|256|512))\$i=([1-9]\d{0,9})(?:,pad=([1-9]\d{0,9}))?\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;

/** The bytes of unpadded base64, or `undefined` for text no encoder writes. */
function base64Bytes(text: string): Buffer | undefined {
  const bytes = Buffer.from(text, 'base64');
  return bytes.toString('base64').replace(/={1,2}$/, '') === text
    ? bytes
    : undefined;
}

/**
 * Read a stored PBKDF2 hash.
 *
 * @returns `undefined` for anything else, a PBKDF2 hash in another notation included.
 */
export function readPbkdf2Hash(stored: string): Pbkdf2Hash | undefined {
  const match = PBKDF2_PHC.exec(stored);
  if (match === null) return undefined;
  const [, format, iterations, pad, saltText, hashText] = match;
  const salt = base64Bytes(saltText as string);
  const hash = base64Bytes(hashText as string);
  if (salt === undefined || hash === undefined) return undefined;
  return {
    format: format as Pbkdf2HashFormat,
    iterations: Number(iterations),
    ...(pad === undefined ? {} : { pad: Number(pad) }),
    salt,
    hash,
  };
}

const derive = promisify(pbkdf2);

/**
 * Whether `password` is the password of a PBKDF2 hash. The password is hashed
 * as it was typed, in UTF-8: the provider that wrote the hash did not
 * normalise it. It runs on the libuv thread pool, one thread for the whole
 * derivation, so the caller takes a slot for it.
 *
 * Only the key's first block, as long as the digest, is derived and compared.
 * PBKDF2 runs every iteration again for each further block, so a 64-byte key
 * of SHA-1 costs four times its iterations, and a wrong password would hold a
 * thread for all of them. The first block says as much: whoever guesses a
 * password offline needs no other one either.
 *
 * A password that ends in U+0000 never matches. HMAC fills a short key with
 * zeros, so it has the hash of the password without them, and the Argon2id
 * hash that then takes this one's place would be of a password its owner
 * never set.
 */
export async function verifyPbkdf2(
  stored: Pbkdf2Hash,
  password: string
): Promise<boolean> {
  // `padEnd` counts UTF-16 code units, as Java's `String.length()` does.
  const input =
    stored.pad === undefined ? password : password.padEnd(stored.pad, '\0');
  const { digest, bytes } = PBKDF2_DIGESTS[stored.format];
  const block = stored.hash.subarray(0, bytes);
  const derived = await derive(
    input,
    stored.salt,
    stored.iterations,
    block.length,
    digest
  );
  // Derived either way, so the refusal takes the time of any wrong password.
  return timingSafeEqual(derived, block) && !password.endsWith('\0');
}
