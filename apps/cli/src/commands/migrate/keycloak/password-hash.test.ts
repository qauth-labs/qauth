import { pbkdf2Sync } from 'node:crypto';

import { verify } from '@node-rs/argon2';
import { describe, expect, it } from 'vitest';

import { convertPassword } from './password-hash';

/**
 * A Keycloak password credential as a PHC string (#1341). That each kind of
 * hash still verifies the password it was made of is shown in
 * `migrate.test.ts`, on whole exports; the edge cases are here.
 */

const SALT = Buffer.alloc(16, 7);
const PASSWORD = 'fixture-only-password';

const credential = (
  data: Record<string, unknown> | string | null,
  secret: Record<string, unknown> | string | null = {}
) => ({
  type: 'password',
  credentialData:
    typeof data === 'object' && data !== null ? JSON.stringify(data) : data,
  secretData:
    typeof secret === 'object' && secret !== null
      ? JSON.stringify({
          value: Buffer.alloc(32, 9).toString('base64'),
          salt: SALT.toString('base64'),
          additionalParameters: {},
          ...secret,
        })
      : secret,
});

const ARGON2 = {
  algorithm: 'argon2',
  hashIterations: 5,
  additionalParameters: {
    hashLength: ['32'],
    memory: ['7168'],
    type: ['id'],
    version: ['1.3'],
    parallelism: ['1'],
  },
};
const argon2With = (members: Record<string, unknown>) => ({
  ...ARGON2,
  additionalParameters: { ...ARGON2.additionalParameters, ...members },
});

describe('convertPassword (#1341)', () => {
  it('writes Argon2id as the PHC string the hasher verifies', async () => {
    // Made with Argon2id, m=7168, t=5, p=1, of the text `correct horse`.
    const value = 'fa+qNNUDrXo/TV/DkEjqECMpAe2xRAMFzKBvIhZP5ns=';
    const converted = convertPassword(credential(ARGON2, { value }), 0);
    expect(converted).toEqual({
      algorithm: 'argon2',
      hash: '$argon2id$v=19$m=7168,t=5,p=1$BwcHBwcHBwcHBwcHBwcHBw$fa+qNNUDrXo/TV/DkEjqECMpAe2xRAMFzKBvIhZP5ns',
    });
    const { hash } = converted as { hash: string };
    await expect(verify(hash, 'correct horse')).resolves.toBe(true);
    await expect(verify(hash, 'another')).resolves.toBe(false);
  });

  it.each([
    ['pbkdf2', 'pbkdf2-sha1'],
    ['pbkdf2-sha256', 'pbkdf2-sha256'],
    ['pbkdf2-sha512', 'pbkdf2-sha512'],
  ])('writes %s as %s, with the iterations', (algorithm, name) => {
    const converted = convertPassword(
      credential({ algorithm, hashIterations: 27_500 }),
      0
    );
    expect(converted).toEqual({
      algorithm,
      hash: `$${name}$i=27500$BwcHBwcHBwcHBwcHBwcHBw$CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk`,
    });
  });

  it('carries the padding of FIPS mode into a PBKDF2 hash, which then verifies, and into no other', () => {
    // As Keycloak's `PaddingUtils.padding`: U+0000 up to the length.
    const padded = PASSWORD.padEnd(30, '\0');
    const value = pbkdf2Sync(padded, SALT, 10_000, 32, 'sha256').toString(
      'base64'
    );
    const converted = convertPassword(
      credential(
        { algorithm: 'pbkdf2-sha256', hashIterations: 10_000 },
        { value }
      ),
      30
    );
    const { hash } = converted as { hash: string };
    const [, name, parameters, salt, tag] = hash.split('$');
    expect([name, parameters]).toEqual(['pbkdf2-sha256', 'i=10000,pad=30']);
    expect(
      pbkdf2Sync(
        padded,
        Buffer.from(salt as string, 'base64'),
        10_000,
        32,
        'sha256'
      )
        .toString('base64')
        .replace(/=+$/, '')
    ).toBe(tag);

    expect(convertPassword(credential(ARGON2), 30)).toEqual(
      convertPassword(credential(ARGON2), 0)
    );
  });

  it('reads Base64 in lines, as Keycloak does', () => {
    const value = `${'CQkJ'.repeat(5)}\r\n${'CQkJ'.repeat(5)}CQk=\n`;
    expect(convertPassword(credential(ARGON2, { value }), 0)).toEqual(
      convertPassword(credential(ARGON2), 0)
    );
  });

  it.each([
    ['bcrypt', { algorithm: 'bcrypt', hashIterations: 10 }, 'bcrypt'],
    ['Argon2i', argon2With({ type: ['i'] }), 'argon2i 1.3'],
    ['Argon2d', argon2With({ type: ['d'] }), 'argon2d 1.3'],
    ['Argon2 1.0', argon2With({ version: ['1.0'] }), 'argon2id 1.0'],
    ['Argon2 of no type', argon2With({ type: null }), 'argon2 1.3'],
    [
      'a name every object has',
      { algorithm: 'constructor', hashIterations: 1 },
      'constructor',
    ],
  ])('says that %s is not supported, by its name', (_, data, algorithm) => {
    expect(convertPassword(credential(data), 0)).toEqual({
      problem: 'unsupported',
      algorithm,
    });
  });

  it.each([
    ['too few iterations', 9_999, 0],
    ['too many iterations', 2_000_001, 0],
    ['padding past the most', 27_500, 1025],
  ])(
    'says that PBKDF2 with %s is outside what the import takes (#1342)',
    (_, work, pad) => {
      const pbkdf2 = credential({
        algorithm: 'pbkdf2-sha256',
        hashIterations: work,
      });
      expect(convertPassword(pbkdf2, pad)).toEqual({
        problem: 'PBKDF2 out of limits',
      });
    }
  );

  it('says that Argon2id at too high a cost is outside what the import takes', () => {
    expect(
      convertPassword(credential({ ...ARGON2, hashIterations: 11 }), 0)
    ).toEqual({
      problem: 'Argon2id out of limits',
    });
  });

  it('shows no algorithm that is no name', () => {
    const algorithm =
      '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW';
    expect(
      convertPassword(credential({ algorithm, hashIterations: 12 }), 0)
    ).toEqual({
      problem: 'unsupported',
    });
  });

  it.each([
    ['no credential data', credential(null)],
    ['credential data that is no JSON', credential('{')],
    ['no algorithm', credential({ hashIterations: 5 })],
    ['no iterations', credential({ algorithm: 'pbkdf2-sha256' })],
    [
      'negative iterations',
      credential({ algorithm: 'pbkdf2-sha256', hashIterations: -1 }),
    ],
    ['no memory', credential(argon2With({ memory: undefined }))],
    [
      'memory that is no number',
      credential(argon2With({ memory: ['7168,t=1'] })),
    ],
    ['no lanes', credential(argon2With({ parallelism: [] }))],
    ['no secret data', credential(ARGON2, null)],
    ['secret data that is no JSON', credential(ARGON2, 'secret')],
    ['no salt', credential(ARGON2, { salt: null })],
    ['a salt that is no Base64', credential(ARGON2, { salt: '__SALT__' })],
    ['an empty hash', credential(ARGON2, { value: '' })],
    ['a hash that is no Base64', credential(ARGON2, { value: 'a$b' })],
  ])(
    'says that a credential with %s cannot be read, and not why',
    (_, unreadable) => {
      expect(convertPassword(unreadable, 0)).toEqual({ problem: 'unreadable' });
    }
  );
});
