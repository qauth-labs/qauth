/**
 * WHICH PASSWORD HASHES `db:import-users` TAKES OVER (#648; ADR-017 Decision
 * 12). The CLI's realm converter asks the same rule (#1341), so it promises
 * nobody a sign-in that the import refuses.
 */

/**
 * The most a hash may cost to verify. Every sign-in to the account, a wrong
 * password's included, runs the hash's own parameters on the auth server, so
 * the file must not choose a cost that lets a few requests exhaust it.
 * Memory is four times QAuth's default (`PASSWORD_MEMORY_COST`, 64 MiB); time
 * and parallelism are the password hasher's own limits.
 *
 * A PBKDF2 hash (#1342) has a floor too: below it the hash was weak at its
 * source already, and the account is better off with a reset. The most a
 * password is padded to is far past what a provider pads to, and keeps the
 * file from choosing how much memory a sign-in takes.
 */
export const IMPORT_HASH_LIMITS = Object.freeze({
  /** KiB. */
  memoryCost: 262_144,
  timeCost: 10,
  parallelism: 255,
  pbkdf2Iterations: Object.freeze({ min: 10_000, max: 2_000_000 }),
  /** Characters. */
  pbkdf2Pad: 1024,
});

/** The salt and the tag, in bytes: a shorter tag is matched by a guess, a longer one buys nothing. */
const SALT_BYTES = Object.freeze({ min: 8, max: 64 });
const TAG_BYTES = Object.freeze({ min: 16, max: 64 });

/**
 * An Argon2id hash in the PHC string format, of Argon2 version 1.3 (`v=19`),
 * as `@node-rs/argon2` writes and reads it: the parameters in this order, no
 * leading zero, and unpadded base64.
 */
const ARGON2ID_PHC =
  /^\$argon2id\$v=19\$m=([1-9]\d{0,9}),t=([1-9]\d{0,9}),p=([1-9]\d{0,9})\$([A-Za-z0-9+/]{1,88})\$([A-Za-z0-9+/]{1,88})$/;

/**
 * A PBKDF2 hash in the notation the password hasher reads (#1342;
 * `readPbkdf2Hash` of `@qauth-labs/server-password`, which this layer cannot
 * import): `$pbkdf2-sha256$i=<iterations>[,pad=<n>]$<salt>$<hash>`. The two
 * must read the same hashes, and `import-users-record.test.ts` of the auth
 * server holds them to it.
 */
const PBKDF2_PHC =
  /^\$pbkdf2-sha(?:1|256|512)\$i=([1-9]\d{0,9})(?:,pad=([1-9]\d{0,9}))?\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;

const BASE64 =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/**
 * The bytes of unpadded base64, or `undefined` for text no encoder writes: a
 * last character that completes no byte, or one with bits past the last byte
 * that are not zero.
 */
function base64Bytes(text: string): number | undefined {
  const bits = text.length * 6;
  const spare = bits % 8;
  const last = BASE64.indexOf(text.charAt(text.length - 1));
  return spare === 6 || last % 2 ** spare !== 0
    ? undefined
    : (bits - spare) / 8;
}

/** Why a hash is not taken over: another format, or a cost or size past the limits. */
export type ImportHashRefusal = 'unsupported_hash' | 'hash_out_of_limits';

const sizesWithin = (salt: number, tag: number): boolean =>
  salt >= SALT_BYTES.min &&
  salt <= SALT_BYTES.max &&
  tag >= TAG_BYTES.min &&
  tag <= TAG_BYTES.max;

/**
 * Whether `hash` can be taken over as it is; the reason when it cannot. An
 * Argon2id hash, or a PBKDF2 one, which the account's first sign-in replaces
 * with Argon2id (#1342).
 */
export function importHashRefusal(hash: string): ImportHashRefusal | undefined {
  const pbkdf2 = PBKDF2_PHC.exec(hash);
  if (pbkdf2 !== null) {
    const iterations = Number(pbkdf2[1]);
    const salt = base64Bytes(pbkdf2[3] as string);
    const tag = base64Bytes(pbkdf2[4] as string);
    if (salt === undefined || tag === undefined) return 'unsupported_hash';
    const within =
      iterations >= IMPORT_HASH_LIMITS.pbkdf2Iterations.min &&
      iterations <= IMPORT_HASH_LIMITS.pbkdf2Iterations.max &&
      Number(pbkdf2[2] ?? 0) <= IMPORT_HASH_LIMITS.pbkdf2Pad &&
      sizesWithin(salt, tag);
    return within ? undefined : 'hash_out_of_limits';
  }
  const match = ARGON2ID_PHC.exec(hash);
  if (match === null) return 'unsupported_hash';
  const [memoryCost, timeCost, parallelism] = match.slice(1, 4).map(Number) as [
    number,
    number,
    number,
  ];
  const salt = base64Bytes(match[4] as string);
  const tag = base64Bytes(match[5] as string);
  // Argon2 needs 8 KiB per lane; a hash that says less verifies nothing.
  if (salt === undefined || tag === undefined || memoryCost < 8 * parallelism) {
    return 'unsupported_hash';
  }
  const within =
    memoryCost <= IMPORT_HASH_LIMITS.memoryCost &&
    timeCost <= IMPORT_HASH_LIMITS.timeCost &&
    parallelism <= IMPORT_HASH_LIMITS.parallelism &&
    sizesWithin(salt, tag);
  return within ? undefined : 'hash_out_of_limits';
}
