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
        enabled: true,
      },
    });
    expect(parseImportRecord(line({ identity_proved: false }))).toEqual({
      record: {
        email: 'ada@example.com',
        identityProved: false,
        passwordHash: OTHER_PROVIDER,
        enabled: true,
      },
    });
  });

  it('reads the id to keep, the names and a disabled account (#1341)', () => {
    const id = '6f1d3c52-8a0e-4b7d-9c34-2e5b7a90d1f3';
    expect(
      parseImportRecord(line({ id, first_name: 'Ada', last_name: 'Lovelace', enabled: false }))
    ).toEqual({
      record: {
        email: 'ada@example.com',
        identityProved: true,
        passwordHash: OTHER_PROVIDER,
        id,
        firstName: 'Ada',
        lastName: 'Lovelace',
        enabled: false,
      },
    });
  });

  it('names a refused record by its address and subject, never by its hash', () => {
    const parsed = parseImportRecord(line({ password_hash: BCRYPT, source_subject: 'u-1' }));
    expect(parsed).toEqual({
      refused: { reason: 'unsupported_hash', email: 'ada@example.com', sourceSubject: 'u-1' },
    });
    expect(JSON.stringify(parsed)).not.toContain('$2b$');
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
    ['an id that is no UUID', { id: 'user-1' }, ['id']],
    ['the nil UUID as its id', { id: '00000000-0000-0000-0000-000000000000' }, ['id']],
    // The database would store it in lower case, so the `sub` would not be the one asked for.
    ['an id in upper case', { id: '6F1D3C52-8A0E-4B7D-9C34-2E5B7A90D1F3' }, ['id']],
    ['no id where it names one', { id: null }, ['id']],
    ['a name of two lines', { first_name: 'Ada\nLovelace' }, ['first_name']],
    ['an empty name', { last_name: '' }, ['last_name']],
    ['a state that is no boolean', { enabled: 'false' }, ['enabled']],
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
