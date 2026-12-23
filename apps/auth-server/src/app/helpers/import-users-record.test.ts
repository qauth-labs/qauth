import { pbkdf2Sync } from 'node:crypto';

import { passwordPlugin } from '@qauth-labs/fastify-plugin-password';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { hashRefusal, IMPORT_HASH_LIMITS, parseImportRecord } from './import-users-record';

/** One line of an import file (#648): what is taken over, and what is refused and why. */

const PASSWORD = 'correct horse';
/** The smallest salt and tag the import takes, at the least cost. */
const SMALLEST = '$argon2id$v=19$m=64,t=1,p=1$BwcHBwcHBwc$DOHY2OccmBDHWfkela3ctQ';
/** The largest salt and tag it takes. */
const LARGEST =
  '$argon2id$v=19$m=64,t=1,p=1$BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw$SC7FH/wttl9bN62oadyHayKthCfhM2g/McshLGV8HZb8Se6VcyUczuB9maNUNCAqW0PZJGvXnVZJG4ZcN1qH4w';
/** Another provider's Argon2id parameters: less memory and more passes than QAuth's. */
const OTHER_PROVIDER =
  '$argon2id$v=19$m=7168,t=5,p=1$BwcHBwcHBwcHBwcHBwcHBw$fa+qNNUDrXo/TV/DkEjqECMpAe2xRAMFzKBvIhZP5ns';
const BCRYPT = '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW';

const unpadded = (bytes: Buffer) => bytes.toString('base64').replace(/=+$/, '');

/** A PBKDF2 hash of `PASSWORD` as an import file holds it (#1342). */
function pbkdf2Hash({
  digest = 'sha256',
  iterations = 10_000,
  salt = 16,
  tag = 32,
  pad = 0,
}: { digest?: string; iterations?: number; salt?: number; tag?: number; pad?: number } = {}) {
  const saltBytes = Buffer.alloc(salt, 7);
  // The least work that gives a hash of the right shape: a test of the limits verifies none.
  const work = iterations === 10_000 ? iterations : 1;
  const derived = pbkdf2Sync(PASSWORD.padEnd(pad, '\0'), saltBytes, work, tag, digest);
  const parameters = `i=${iterations}${pad === 0 ? '' : `,pad=${pad}`}`;
  return `$pbkdf2-${digest}$${parameters}$${unpadded(saltBytes)}$${unpadded(derived)}`;
}

const line = (members: Record<string, unknown>) =>
  JSON.stringify({
    email: 'ada@example.com',
    identity_proved: true,
    password_hash: OTHER_PROVIDER,
    ...members,
  });

/** `OTHER_PROVIDER` with other parameters. */
const withCost = (m: number, t: number, p: number) =>
  OTHER_PROVIDER.replace('m=7168,t=5,p=1', `m=${m},t=${t},p=${p}`);

describe('hashRefusal (#648)', () => {
  let server: FastifyInstance;

  beforeAll(async () => {
    server = Fastify();
    await server.register(passwordPlugin, {});
    await server.ready();
  });
  afterAll(async () => {
    await server.close();
  });

  it.each([
    ['the smallest salt and tag', SMALLEST],
    ['the largest salt and tag', LARGEST],
  ])('takes a hash with %s, which the password hasher verifies', async (_name, hash) => {
    expect(hashRefusal(hash)).toBe(undefined);
    await expect(server.passwordHasher.verifyPassword(hash, PASSWORD)).resolves.toBe(true);
    await expect(server.passwordHasher.verifyPassword(hash, 'another')).resolves.toBe(false);
  });

  it("takes a hash with another provider's parameters", () => {
    expect(hashRefusal(OTHER_PROVIDER)).toBe(undefined);
  });

  it.each([
    ['SHA-1', { digest: 'sha1', tag: 20 }],
    ['SHA-256', { digest: 'sha256' }],
    ['SHA-512', { digest: 'sha512', tag: 64 }],
    ['the smallest salt and tag', { salt: 8, tag: 16 }],
    ['the largest salt and tag', { salt: 64, tag: 64 }],
    ['a padded password', { pad: 14 }],
    ['the longest padding', { pad: IMPORT_HASH_LIMITS.pbkdf2Pad }],
  ])(
    'takes a PBKDF2 hash with %s, which the password hasher verifies (#1342)',
    async (_name, options) => {
      const hash = pbkdf2Hash(options);
      expect(hashRefusal(hash)).toBe(undefined);
      await expect(server.passwordHasher.verifyPassword(hash, PASSWORD)).resolves.toBe(true);
      await expect(server.passwordHasher.verifyPassword(hash, 'another')).resolves.toBe(false);
    }
  );

  it('bounds the iterations, the padding and the sizes of a PBKDF2 hash (#1342)', () => {
    for (const iterations of [10_000, 2_000_000]) {
      expect(hashRefusal(pbkdf2Hash({ iterations })), `${iterations}`).toBe(undefined);
    }
    for (const options of [
      { iterations: 9_999 },
      { iterations: 2_000_001 },
      { iterations: 1 },
      { pad: IMPORT_HASH_LIMITS.pbkdf2Pad + 1 },
      { salt: 7 },
      { salt: 65 },
      { tag: 15 },
      { tag: 65 },
    ]) {
      expect(hashRefusal(pbkdf2Hash(options)), JSON.stringify(options)).toBe('hash_out_of_limits');
    }
  });

  it.each([
    ['another digest', pbkdf2Hash().replace('sha256', 'sha384')],
    ['no digest', pbkdf2Hash().replace('-sha256', '')],
    ['a key length of its own', pbkdf2Hash().replace('i=10000', 'i=10000,l=32')],
    ['no iterations', pbkdf2Hash().replace('i=10000$', '')],
    ['bare iterations', pbkdf2Hash().replace('i=10000', '10000')],
    ['a leading zero', pbkdf2Hash().replace('i=10000', 'i=010000')],
    ['padding of nothing', pbkdf2Hash().replace('i=10000', 'i=10000,pad=0')],
    ['padded base64', `${pbkdf2Hash()}=`],
    ['text after it', `${pbkdf2Hash()}\n`],
  ])('refuses a PBKDF2 hash with %s (#1342)', (_name, hash) => {
    expect(hashRefusal(hash)).toBe('unsupported_hash');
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
    ['parameters in another order', OTHER_PROVIDER.replace('m=7168,t=5', 't=5,m=7168')],
    ['a leading zero', OTHER_PROVIDER.replace('m=7168', 'm=07168')],
    ['less memory than its lanes need', withCost(15, 1, 2)],
  ])('refuses %s', (_name, hash) => {
    expect(hashRefusal(hash)).toBe('unsupported_hash');
  });

  it('bounds what a sign-in to the account may cost', () => {
    const { memoryCost, timeCost, parallelism } = IMPORT_HASH_LIMITS;
    expect(hashRefusal(withCost(memoryCost, timeCost, parallelism))).toBe(undefined);
    expect(hashRefusal(withCost(memoryCost + 1, 1, 1))).toBe('hash_out_of_limits');
    expect(hashRefusal(withCost(65_536, timeCost + 1, 1))).toBe('hash_out_of_limits');
    expect(hashRefusal(withCost(65_536, 1, parallelism + 1))).toBe('hash_out_of_limits');
  });

  it('refuses a tag short enough to match by chance, and a salt too short or too long', () => {
    const sized = (salt: number, tag: number) => {
      const bytes = (length: number) =>
        Buffer.alloc(length, 7).toString('base64').replace(/=+$/, '');
      return `$argon2id$v=19$m=64,t=1,p=1$${bytes(salt)}$${bytes(tag)}`;
    };
    expect(hashRefusal(sized(16, 32))).toBe(undefined);
    for (const hash of [sized(16, 15), sized(16, 65), sized(7, 32), sized(65, 32)]) {
      expect(hashRefusal(hash), hash).toBe('hash_out_of_limits');
    }
  });
});

describe('parseImportRecord (#648)', () => {
  it('reads a record, with its address normalized and its subject as given', () => {
    expect(
      parseImportRecord(line({ email: 'Ada@Example.com', source_subject: 'F:7|ÄdA' }))
    ).toEqual({
      record: {
        email: 'ada@example.com',
        identityProved: true,
        passwordHash: OTHER_PROVIDER,
        sourceSubject: 'F:7|ÄdA',
      },
    });
    expect(parseImportRecord(line({ identity_proved: false }))).toEqual({
      record: { email: 'ada@example.com', identityProved: false, passwordHash: OTHER_PROVIDER },
    });
  });

  it('names a refused record by its address and subject, never by its hash', () => {
    const parsed = parseImportRecord(line({ password_hash: BCRYPT, source_subject: 'u-1' }));
    expect(parsed).toEqual({
      refused: { reason: 'unsupported_hash', email: 'ada@example.com', sourceSubject: 'u-1' },
    });
    expect(JSON.stringify(parsed)).not.toContain('$2b$');
  });

  it('names a record whose PBKDF2 hash is out of the limits by its address, for the report (#1342)', () => {
    const parsed = parseImportRecord(line({ password_hash: pbkdf2Hash({ iterations: 9_999 }) }));
    expect(parsed).toEqual({
      refused: { reason: 'hash_out_of_limits', email: 'ada@example.com' },
    });
  });

  it('never repeats a hash that stands where the subject belongs', () => {
    expect(parseImportRecord(line({ source_subject: BCRYPT }))).toEqual({
      refused: { reason: 'invalid_record', members: ['source_subject'], email: 'ada@example.com' },
    });
  });

  it('refuses a line that is not JSON', () => {
    expect(parseImportRecord('ada@example.com,true')).toEqual({
      refused: { reason: 'invalid_json' },
    });
  });

  it('refuses a member it does not know rather than drop it', () => {
    expect(parseImportRecord(line({ totp_secret: 'JBSWY3DP' }))).toEqual({
      refused: { reason: 'unknown_member', email: 'ada@example.com' },
    });
  });

  it.each<[string, Record<string, unknown>, string[]]>([
    ['no address', { email: undefined }, ['email']],
    ['an address that is none', { email: 'ada' }, ['email']],
    ['an address too long', { email: `ada@${'example.'.repeat(31)}com` }, ['email']],
    // The verified state of an account is never guessed.
    ['no word on the proof', { identity_proved: undefined }, ['identity_proved']],
    ['a proof that is no boolean', { identity_proved: 'true' }, ['identity_proved']],
    ['no hash', { password_hash: null }, ['password_hash']],
    ['an empty subject', { source_subject: '' }, ['source_subject']],
    ['a subject too long', { source_subject: 'x'.repeat(256) }, ['source_subject']],
    // The database and the event store refuse these, which would stop a batch.
    ['a subject with U+0000', { source_subject: 'a\u0000b' }, ['source_subject']],
    ['a subject with a lone surrogate', { source_subject: 'a\ud800' }, ['source_subject']],
    [
      'a subject shaped like a token',
      { source_subject: 'eyJhbGci.eyJzdWIi.c2ln' },
      ['source_subject'],
    ],
    // The event keeps the subject, and holds no address and no hash.
    ['the address as its subject', { source_subject: ' ADA@example.com' }, ['source_subject']],
    ['a hash as its subject', { source_subject: BCRYPT }, ['source_subject']],
    ['a hash after a space as its subject', { source_subject: ` ${BCRYPT}` }, ['source_subject']],
    ['an Argon2id hash as its subject', { source_subject: OTHER_PROVIDER }, ['source_subject']],
    ['two wrong members', { email: 1, identity_proved: 1 }, ['email', 'identity_proved']],
  ])('refuses a record with %s, and names the member', (_name, members, at) => {
    const parsed = parseImportRecord(line(members));
    expect('refused' in parsed && parsed.refused).toMatchObject({
      reason: 'invalid_record',
      members: at,
    });
  });

  it.each(['null', '[]', '"text"', '7'])('refuses %s, which is no object', (text) => {
    expect(parseImportRecord(text)).toEqual({ refused: { reason: 'invalid_record' } });
  });
});
