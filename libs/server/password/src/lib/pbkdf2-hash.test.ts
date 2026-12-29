import { describe, expect, it } from 'vitest';

import { createPasswordHasher, passwordHashFormat } from './password-hash';
import { readPbkdf2Hash } from './pbkdf2-hash';

/**
 * PBKDF2 hashes of another identity provider (#1342), in the form the import
 * stores them.
 *
 * The first two are real ones: credentials of the example realms Keycloak's
 * own migration tests import (e.g. keycloak/keycloak 26.8.2,
 * `migration-realm-1.9.8.Final-Migration.json`, its `offline-test-user` and
 * `migration-test-user`), the `value` and `salt` they hold without base64
 * padding. Those realms hold no `pbkdf2-sha512` credential, so that one was
 * computed with Python's `hashlib.pbkdf2_hmac`, not with the code under test,
 * at that provider's defaults: 210,000 iterations, a 16-byte salt and a
 * 64-byte key.
 */
const IMPORTED = {
  'pbkdf2-sha1':
    '$pbkdf2-sha1$i=20000$C2vKhAsajS53Xu816IcKIw$D3F6cEj0pNv1UvkPq2XhnH5TTg2BaR2qKQd+vMoT8Pj+cHEGvISbBujjD9+889LIhWUSbQS8nkZH0yEnrTKBAA',
  'pbkdf2-sha256':
    '$pbkdf2-sha256$i=27500$rEIJDbs+BQqpx31v8mONWA$kNwotFPNeuwelpT1HWt+E4ONXFK6wjd+h0zbzNBRGwOqacAjeY7vYN9QZQ46DlEKSdn04cEU/3RvX8WPcRegxg',
  'pbkdf2-sha512':
    '$pbkdf2-sha512$i=210000$jxwKW+PSd0aRL9C+WsPoEQ$YzfV5ck+lHBBfwS/8vTIMywBWqcSIHvhAPO1s2VYjJn2tfaYAGhZCiQDlwcU8TCfJjTkIACNP3OBKTPayFOT3A',
} as const;
const PASSWORD = 'password2';

/** `password2` padded to 128 characters, past the 64-byte block of SHA-256 (hashlib). */
const PADDED =
  '$pbkdf2-sha256$i=27500,pad=128$jxwKW+PSd0aRL9C+WsPoEQ$9hAU+Bkp/PMSOepHb40FEg8WQiuPxV5E+b7Wjz7MY4k';
/** `password2` padded to 14 characters, the least a FIPS provider takes (hashlib). */
const PADDED_WITHIN_A_BLOCK =
  '$pbkdf2-sha256$i=27500,pad=14$jxwKW+PSd0aRL9C+WsPoEQ$bGrYy5dgBzczeg09nh5GTSwwWpcOwWWNWYETfvtOazI';
/** An emoji, two UTF-16 code units, and `abc`, padded to 70 code units (hashlib). */
const PADDED_SURROGATES =
  '$pbkdf2-sha256$i=10000,pad=70$jxwKW+PSd0aRL9C+WsPoEQ$q/VG9iSxe9zn0BDpJUomc4lcNJKTiUJJfgl4J1R+ejU';
/** `Zürich-42` typed as `u` and U+0308, the form a Mac sends (hashlib). */
const DECOMPOSED =
  '$pbkdf2-sha256$i=10000$jxwKW+PSd0aRL9C+WsPoEQ$Jrjkj5Td7GKZjygQWaxVreIUqTNSl5+JeZIrsf4Pwgw';

const hasher = createPasswordHasher({
  memoryCost: 8192,
  timeCost: 2,
  parallelism: 1,
});

describe('verifyPassword of a PBKDF2 hash (#1342)', () => {
  it.each(Object.entries(IMPORTED))(
    'verifies an imported %s hash, and not with another password',
    async (format, stored) => {
      expect(passwordHashFormat(stored)).toBe(format);
      await expect(hasher.verifyPassword(stored, PASSWORD)).resolves.toBe(true);
      await expect(hasher.verifyPassword(stored, 'password3')).resolves.toBe(
        false
      );
      await expect(hasher.verifyPassword(stored, '')).resolves.toBe(false);
    }
  );

  it('pads the password with U+0000 to `pad` characters', async () => {
    await expect(hasher.verifyPassword(PADDED, PASSWORD)).resolves.toBe(true);
    await expect(hasher.verifyPassword(PADDED, 'password3')).resolves.toBe(
      false
    );
    // The padding is part of what was hashed: without it the same hash does not match.
    await expect(
      hasher.verifyPassword(PADDED.replace(',pad=128', ''), PASSWORD)
    ).resolves.toBe(false);
  });

  it('verifies a padding that stays within the digest’s block, which changes nothing', async () => {
    // HMAC fills a short key with zeros itself, so the hash is the unpadded one.
    await expect(
      hasher.verifyPassword(PADDED_WITHIN_A_BLOCK, PASSWORD)
    ).resolves.toBe(true);
    await expect(
      hasher.verifyPassword(
        PADDED_WITHIN_A_BLOCK.replace(',pad=14', ''),
        PASSWORD
      )
    ).resolves.toBe(true);
  });

  it('counts the padding in UTF-16 code units, as Java does', async () => {
    await expect(
      hasher.verifyPassword(PADDED_SURROGATES, '\u{1F600}abc')
    ).resolves.toBe(true);
  });

  it('leaves a password longer than `pad` as it is', async () => {
    const stored = IMPORTED['pbkdf2-sha256'].replace(
      'i=27500',
      'i=27500,pad=4'
    );
    await expect(hasher.verifyPassword(stored, PASSWORD)).resolves.toBe(true);
  });

  it('matches no password that ends in U+0000, whose HMAC key is the same', async () => {
    for (const stored of [
      ...Object.values(IMPORTED),
      PADDED,
      PADDED_WITHIN_A_BLOCK,
    ]) {
      await expect(
        hasher.verifyPassword(stored, `${PASSWORD}\0`)
      ).resolves.toBe(false);
      await expect(
        hasher.verifyPassword(stored, PASSWORD.padEnd(14, '\0'))
      ).resolves.toBe(false);
    }
  });

  it('derives the first block of a longer key only', async () => {
    const tail = (stored: string, last: string) =>
      `${stored.slice(0, -last.length)}${last}`;
    // 64 bytes of SHA-1 are four blocks, and of SHA-256 two; of SHA-512 they are one.
    const [sha1, sha256, sha512] = [
      tail(IMPORTED['pbkdf2-sha1'], 'AAAA'),
      tail(IMPORTED['pbkdf2-sha256'], 'AAAA'),
      tail(IMPORTED['pbkdf2-sha512'], 'AAAA'),
    ];
    await expect(hasher.verifyPassword(sha1, PASSWORD)).resolves.toBe(true);
    await expect(hasher.verifyPassword(sha256, PASSWORD)).resolves.toBe(true);
    await expect(hasher.verifyPassword(sha512, PASSWORD)).resolves.toBe(false);
  });

  it('hashes the password as typed, without normalising it', async () => {
    await expect(
      hasher.verifyPassword(DECOMPOSED, 'Zu\u0308rich-42')
    ).resolves.toBe(true);
    await expect(
      hasher.verifyPassword(DECOMPOSED, 'Z\u00FCrich-42')
    ).resolves.toBe(false);
  });

  it.each([
    [
      'a name of another digest',
      IMPORTED['pbkdf2-sha256'].replace('sha256', 'sha384'),
    ],
    ['no digest', IMPORTED['pbkdf2-sha1'].replace('pbkdf2-sha1', 'pbkdf2')],
    [
      'a key length of its own',
      IMPORTED['pbkdf2-sha512'].replace('i=210000', 'i=210000,l=64'),
    ],
    ['no iterations', IMPORTED['pbkdf2-sha256'].replace('i=27500', 'i=0')],
    [
      'a leading zero',
      IMPORTED['pbkdf2-sha256'].replace('i=27500', 'i=027500'),
    ],
    [
      'a padding of zero',
      IMPORTED['pbkdf2-sha256'].replace('i=27500', 'i=27500,pad=0'),
    ],
    ['padded base64', `${IMPORTED['pbkdf2-sha256']}==`],
    ['base64 no encoder writes', `${IMPORTED['pbkdf2-sha256'].slice(0, -1)}h`],
    ['no salt', '$pbkdf2-sha256$i=27500$$qf3Mi9ccEAT4'],
    ['no hash', '$pbkdf2-sha256$i=27500$jxwKW+PSd0aRL9C+WsPoEQ$'],
    ['text after it', `${IMPORTED['pbkdf2-sha256']}\n`],
  ])('reads no hash with %s, and matches nothing', async (_name, stored) => {
    expect(readPbkdf2Hash(stored)).toBe(undefined);
    expect(passwordHashFormat(stored)).toBe(undefined);
    expect(hasher.needsRehash(stored)).toBe(false);
    await expect(hasher.verifyPassword(stored, PASSWORD)).resolves.toBe(false);
  });

  it('answers false for more iterations than the derivation takes', async () => {
    const stored = IMPORTED['pbkdf2-sha256'].replace('i=27500', 'i=9999999999');
    await expect(hasher.verifyPassword(stored, PASSWORD)).resolves.toBe(false);
  });
});

describe('needsRehash (#1342)', () => {
  const server = createPasswordHasher({
    memoryCost: 65536,
    timeCost: 3,
    parallelism: 4,
  });
  const argon2id = (m: number, t: number, p: number) =>
    `$argon2id$v=19$m=${m},t=${t},p=${p}$BwcHBwcHBwcHBwcHBwcHBw$fa+qNNUDrXo/TV/DkEjqECMpAe2xRAMFzKBvIhZP5ns`;

  it.each(Object.values(IMPORTED))('is true for %s', (stored) => {
    expect(server.needsRehash(stored)).toBe(true);
  });

  it('is true for Argon2id below the server in memory, time or parallelism', () => {
    // Another provider’s parameters, e.g. Keycloak’s own.
    expect(server.needsRehash(argon2id(7168, 5, 1))).toBe(true);
    expect(server.needsRehash(argon2id(65535, 3, 4))).toBe(true);
    expect(server.needsRehash(argon2id(65536, 2, 4))).toBe(true);
    expect(server.needsRehash(argon2id(65536, 3, 3))).toBe(true);
  });

  it('is false for Argon2id at the server’s parameters or above them', () => {
    expect(server.needsRehash(argon2id(65536, 3, 4))).toBe(false);
    expect(server.needsRehash(argon2id(131072, 4, 8))).toBe(false);
  });

  it('is false for the hash the hasher itself just wrote', async () => {
    expect(hasher.needsRehash(await hasher.hashPassword(PASSWORD))).toBe(false);
  });

  it('is false for text in no format the hasher reads', () => {
    for (const stored of ['', 'hunter2', '$2b$12$R9h/cIPz0gi.URNNX3kh2O']) {
      expect(server.needsRehash(stored), stored).toBe(false);
    }
  });
});

describe('hashPassword (#1342)', () => {
  it('writes Argon2id whatever the password looks like, a PBKDF2 hash included', async () => {
    for (const password of [PASSWORD, ...Object.values(IMPORTED)]) {
      const stored = await hasher.hashPassword(password);
      expect(passwordHashFormat(stored)).toBe('argon2id');
      await expect(hasher.verifyPassword(stored, password)).resolves.toBe(true);
    }
  });
});

describe('unmatchableHash (#1342)', () => {
  it('is an Argon2id hash at the hasher’s parameters, another each time', () => {
    const stored = hasher.unmatchableHash();
    expect(stored).toMatch(
      /^\$argon2id\$v=19\$m=8192,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/
    );
    expect(hasher.needsRehash(stored)).toBe(false);
    expect(hasher.unmatchableHash()).not.toBe(stored);
  });

  it('is verified like any other hash, and matches nothing', async () => {
    const stored = hasher.unmatchableHash();
    await expect(hasher.verifyPassword(stored, PASSWORD)).resolves.toBe(false);
    await expect(hasher.verifyPassword(stored, '')).resolves.toBe(false);
    await expect(hasher.verifyPassword(stored, stored)).resolves.toBe(false);
  });
});
