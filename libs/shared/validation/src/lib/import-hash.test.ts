import { describe, expect, it } from 'vitest';

import { IMPORT_HASH_LIMITS, importHashRefusal } from './import-hash';

/** Another provider's Argon2id parameters: less memory and more passes than QAuth's. */
const OTHER_PROVIDER =
  '$argon2id$v=19$m=7168,t=5,p=1$BwcHBwcHBwcHBwcHBwcHBw$fa+qNNUDrXo/TV/DkEjqECMpAe2xRAMFzKBvIhZP5ns';
const BCRYPT = '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW';

/** `OTHER_PROVIDER` with other parameters. */
const withCost = (m: number, t: number, p: number) =>
  OTHER_PROVIDER.replace('m=7168,t=5,p=1', `m=${m},t=${t},p=${p}`);

describe('importHashRefusal (#648)', () => {
  it("takes a hash with another provider's parameters", () => {
    expect(importHashRefusal(OTHER_PROVIDER)).toBe(undefined);
  });

  it.each([
    ['bcrypt', BCRYPT],
    ['PBKDF2', '$pbkdf2-sha512$i=210000,l=64$c2FsdHNhbHQ$aGFzaGhhc2g'],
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
    ['parameters in another order', OTHER_PROVIDER.replace('m=7168,t=5', 't=5,m=7168')],
    ['a leading zero', OTHER_PROVIDER.replace('m=7168', 'm=07168')],
    ['less memory than its lanes need', withCost(15, 1, 2)],
  ])('refuses %s', (_name, hash) => {
    expect(importHashRefusal(hash)).toBe('unsupported_hash');
  });

  it('bounds what a sign-in to the account may cost', () => {
    const { memoryCost, timeCost, parallelism } = IMPORT_HASH_LIMITS;
    expect(importHashRefusal(withCost(memoryCost, timeCost, parallelism))).toBe(undefined);
    expect(importHashRefusal(withCost(memoryCost + 1, 1, 1))).toBe('hash_out_of_limits');
    expect(importHashRefusal(withCost(65_536, timeCost + 1, 1))).toBe('hash_out_of_limits');
    expect(importHashRefusal(withCost(65_536, 1, parallelism + 1))).toBe('hash_out_of_limits');
  });

  it('refuses a tag short enough to match by chance, and a salt too short or too long', () => {
    const sized = (salt: number, tag: number) => {
      const bytes = (length: number) =>
        Buffer.alloc(length, 7).toString('base64').replace(/=+$/, '');
      return `$argon2id$v=19$m=64,t=1,p=1$${bytes(salt)}$${bytes(tag)}`;
    };
    expect(importHashRefusal(sized(16, 32))).toBe(undefined);
    for (const hash of [sized(16, 15), sized(16, 65), sized(7, 32), sized(65, 32)]) {
      expect(importHashRefusal(hash), hash).toBe('hash_out_of_limits');
    }
  });
});
