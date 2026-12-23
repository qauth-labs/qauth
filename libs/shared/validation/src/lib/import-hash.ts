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
 */
export const IMPORT_HASH_LIMITS = Object.freeze({
  /** KiB. */
  memoryCost: 262_144,
  timeCost: 10,
  parallelism: 255,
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

const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/**
 * The bytes of unpadded base64, or `undefined` for text no encoder writes: a
 * last character that completes no byte, or one with bits past the last byte
 * that are not zero.
 */
function base64Bytes(text: string): number | undefined {
  const bits = text.length * 6;
  const spare = bits % 8;
  const last = BASE64.indexOf(text.charAt(text.length - 1));
  return spare === 6 || last % 2 ** spare !== 0 ? undefined : (bits - spare) / 8;
}

/** Why a hash is not taken over: another format, or a cost or size past the limits. */
export type ImportHashRefusal = 'unsupported_hash' | 'hash_out_of_limits';

/** Whether `hash` can be taken over as it is; the reason when it cannot. */
export function importHashRefusal(hash: string): ImportHashRefusal | undefined {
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
    salt >= SALT_BYTES.min &&
    salt <= SALT_BYTES.max &&
    tag >= TAG_BYTES.min &&
    tag <= TAG_BYTES.max;
  return within ? undefined : 'hash_out_of_limits';
}
