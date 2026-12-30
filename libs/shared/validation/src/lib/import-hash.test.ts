import { describe, expect, it } from 'vitest';

import { IMPORT_HASH_LIMITS, importHashRefusal } from './import-hash';

/** Another provider's Argon2id parameters: less memory and more passes than QAuth's. */
const OTHER_PROVIDER =
  '$argon2id$v=19$m=7168,t=5,p=1$BwcHBwcHBwcHBwcHBwcHBw$fa+qNNUDrXo/TV/DkEjqECMpAe2xRAMFzKBvIhZP5ns';
const BCRYPT = '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW';

/** `OTHER_PROVIDER` with other parameters. */
const withCost = (m: number, t: number, p: number) =>
  OTHER_PROVIDER.replace('m=7168,t=5,p=1', `m=${m},t=${t},p=${p}`);

/** `length` bytes in unpadded base64. */
const bytes = (length: number) =>
  Buffer.alloc(length, 7).toString('base64').replace(/=+$/, '');

/** A PBKDF2 hash as an import file holds it (#1342). */
const pbkdf2 = ({
  digest = 'sha256',
  parameters = 'i=27500',
  salt = 16,
  tag = 32,
} = {}) => `$pbkdf2-${digest}$${parameters}$${bytes(salt)}$${bytes(tag)}`;

describe('importHashRefusal (#648)', () => {
  it("takes a hash with another provider's parameters", () => {
    expect(importHashRefusal(OTHER_PROVIDER)).toBe(undefined);
  });

  it.each([
    ['bcrypt', BCRYPT],
    ['scrypt', '$scrypt$ln=17,r=8,p=1$c2FsdHNhbHQ$aGFzaGhhc2g'],
    ['Argon2i', OTHER_PROVIDER.replace('argon2id', 'argon2i')],
    ['Argon2d', OTHER_PROVIDER.replace('argon2id', 'argon2d')],
    ['an older Argon2 version', OTHER_PROVIDER.replace('v=19', 'v=16')],
    ['no version', OTHER_PROVIDER.replace('$v=19', '')],
    ['a hex digest', 'a'.repeat(64)],
    ['a clear-text password', 'hunter2'],
    ['nothing', ''],
    ['padded base64', `${OTHER_PROVIDER}=`],
    ['base64 no encoder writes', `${OTHER_PROVIDER.slice(0, -1)}t`],
    ['text after it', `${OTHER_PROVIDER}\n`],
    [
      'parameters in another order',
      OTHER_PROVIDER.replace('m=7168,t=5', 't=5,m=7168'),
    ],
    ['a leading zero', OTHER_PROVIDER.replace('m=7168', 'm=07168')],
    ['less memory than its lanes need', withCost(15, 1, 2)],
  ])('refuses %s', (_name, hash) => {
    expect(importHashRefusal(hash)).toBe('unsupported_hash');
  });

  it('bounds what a sign-in to the account may cost', () => {
    const { memoryCost, timeCost, parallelism } = IMPORT_HASH_LIMITS;
    expect(importHashRefusal(withCost(memoryCost, timeCost, parallelism))).toBe(
      undefined
    );
    expect(importHashRefusal(withCost(memoryCost + 1, 1, 1))).toBe(
      'hash_out_of_limits'
    );
    expect(importHashRefusal(withCost(65_536, timeCost + 1, 1))).toBe(
      'hash_out_of_limits'
    );
    expect(importHashRefusal(withCost(65_536, 1, parallelism + 1))).toBe(
      'hash_out_of_limits'
    );
  });

  it('refuses a tag short enough to match by chance, and a salt too short or too long', () => {
    const sized = (salt: number, tag: number) =>
      `$argon2id$v=19$m=64,t=1,p=1$${bytes(salt)}$${bytes(tag)}`;
    expect(importHashRefusal(sized(16, 32))).toBe(undefined);
    for (const hash of [
      sized(16, 15),
      sized(16, 65),
      sized(7, 32),
      sized(65, 32),
    ]) {
      expect(importHashRefusal(hash), hash).toBe('hash_out_of_limits');
    }
  });

  it.each([
    ['SHA-1', { digest: 'sha1', tag: 20 }],
    ['SHA-256', {}],
    ['SHA-512', { digest: 'sha512', tag: 64 }],
    ['the fewest iterations', { parameters: 'i=10000' }],
    ['the most iterations', { parameters: 'i=2000000' }],
    ['the longest padding', { parameters: 'i=27500,pad=1024' }],
    ['the smallest salt and tag', { salt: 8, tag: 16 }],
    ['the largest salt and tag', { salt: 64, tag: 64 }],
  ])('takes a PBKDF2 hash with %s (#1342)', (_name, parts) => {
    expect(importHashRefusal(pbkdf2(parts))).toBe(undefined);
  });

  it.each([
    ['too few iterations', { parameters: 'i=9999' }],
    ['too many iterations', { parameters: 'i=2000001' }],
    ['padding past the most', { parameters: 'i=27500,pad=1025' }],
    ['a salt too short', { salt: 7 }],
    ['a salt too long', { salt: 65 }],
    ['a tag too short', { tag: 15 }],
    ['a tag too long', { tag: 65 }],
  ])('puts a PBKDF2 hash with %s out of the limits (#1342)', (_name, parts) => {
    expect(importHashRefusal(pbkdf2(parts))).toBe('hash_out_of_limits');
  });

  it.each([
    ['another digest', pbkdf2({ digest: 'sha384' })],
    ['no digest', pbkdf2().replace('-sha256', '')],
    ['a key length of its own', pbkdf2({ parameters: 'i=27500,l=32' })],
    ['no iterations', pbkdf2().replace('i=27500$', '')],
    ['bare iterations', pbkdf2({ parameters: '27500' })],
    ['a leading zero', pbkdf2({ parameters: 'i=027500' })],
    ['padding of nothing', pbkdf2({ parameters: 'i=27500,pad=0' })],
    ['padded base64', `${pbkdf2()}=`],
    ['base64 no encoder writes', `${pbkdf2().slice(0, -1)}d`],
    ['text after it', `${pbkdf2()}\n`],
  ])('refuses a PBKDF2 hash with %s (#1342)', (_name, hash) => {
    expect(importHashRefusal(hash)).toBe('unsupported_hash');
  });
});
