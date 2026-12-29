import { pbkdf2Sync } from 'node:crypto';

import {
  passwordPlugin,
  readPbkdf2Hash,
} from '@qauth-labs/fastify-plugin-password';
import {
  IMPORT_HASH_LIMITS,
  importHashRefusal,
} from '@qauth-labs/shared-validation';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { parseImportRecord } from './import-users-record';

/** One line of an import file (#648): what is taken over, and what is refused and why. */

const PASSWORD = 'correct horse';
/** The smallest salt and tag the import takes, at the least cost. */
const SMALLEST =
  '$argon2id$v=19$m=64,t=1,p=1$BwcHBwcHBwc$DOHY2OccmBDHWfkela3ctQ';
/** The largest salt and tag it takes. */
const LARGEST =
  '$argon2id$v=19$m=64,t=1,p=1$BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw$SC7FH/wttl9bN62oadyHayKthCfhM2g/McshLGV8HZb8Se6VcyUczuB9maNUNCAqW0PZJGvXnVZJG4ZcN1qH4w';
/** Another provider's Argon2id parameters: less memory and more passes than QAuth's. */
const OTHER_PROVIDER =
  '$argon2id$v=19$m=7168,t=5,p=1$BwcHBwcHBwcHBwcHBwcHBw$fa+qNNUDrXo/TV/DkEjqECMpAe2xRAMFzKBvIhZP5ns';
const BCRYPT = '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW';

/** 20 bytes in base32. */
const TOTP_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const link = (alias: string) => ({ alias, subject: '1' });

const unpadded = (bytes: Buffer) => bytes.toString('base64').replace(/=+$/, '');

/** A PBKDF2 hash of `PASSWORD` as an import file holds it (#1342). */
function pbkdf2Hash({
  digest = 'sha256',
  iterations = 10_000,
  salt = 16,
  tag = 32,
  pad = 0,
}: {
  digest?: string;
  iterations?: number;
  salt?: number;
  tag?: number;
  pad?: number;
} = {}) {
  const saltBytes = Buffer.alloc(salt, 7);
  // The least work that gives a hash of the right shape: a test of the limits verifies none.
  const work = iterations === 10_000 ? iterations : 1;
  const derived = pbkdf2Sync(
    PASSWORD.padEnd(pad, '\0'),
    saltBytes,
    work,
    tag,
    digest
  );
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

describe('a hash the import takes (#648)', () => {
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
  ])(
    'takes a hash with %s, which the password hasher verifies',
    async (_name, hash) => {
      expect(importHashRefusal(hash)).toBe(undefined);
      await expect(
        server.passwordHasher.verifyPassword(hash, PASSWORD)
      ).resolves.toBe(true);
      await expect(
        server.passwordHasher.verifyPassword(hash, 'another')
      ).resolves.toBe(false);
    }
  );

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
      expect(importHashRefusal(hash)).toBe(undefined);
      await expect(
        server.passwordHasher.verifyPassword(hash, PASSWORD)
      ).resolves.toBe(true);
      await expect(
        server.passwordHasher.verifyPassword(hash, 'another')
      ).resolves.toBe(false);
    }
  );

  // The import's rule and the hasher's reader each have the notation: a rule
  // that took more would import a hash nobody can sign in with.
  it.each([
    ['a hash within the limits', pbkdf2Hash()],
    ['one with padding', pbkdf2Hash({ pad: 14 })],
    ['one out of the limits', pbkdf2Hash({ iterations: 1 })],
    ['a long salt and tag', pbkdf2Hash({ salt: 200, tag: 200 })],
    [
      'ten digits of iterations',
      pbkdf2Hash().replace('i=10000', 'i=9999999999'),
    ],
    [
      'eleven digits of iterations',
      pbkdf2Hash().replace('i=10000', 'i=10000000000'),
    ],
    ['another digest', pbkdf2Hash().replace('sha256', 'sha384')],
    ['a digest in upper case', pbkdf2Hash().replace('sha256', 'SHA256')],
    [
      'a key length of its own',
      pbkdf2Hash().replace('i=10000', 'i=10000,l=32'),
    ],
    ['no iterations', pbkdf2Hash().replace('i=10000$', '')],
    ['a leading zero', pbkdf2Hash().replace('i=10000', 'i=010000')],
    ['padding of nothing', pbkdf2Hash().replace('i=10000', 'i=10000,pad=0')],
    ['no salt', pbkdf2Hash({ salt: 0 })],
    ['padded base64', `${pbkdf2Hash()}=`],
    ['URL-safe base64', pbkdf2Hash().replace(/.$/, '_')],
    ['base64 no encoder writes', pbkdf2Hash().replace(/.$/, 'B')],
    ['a last character that completes no byte', `${pbkdf2Hash({ tag: 33 })}A`],
    ['text after it', `${pbkdf2Hash()}\n`],
  ])(
    'reads PBKDF2 with %s as the password hasher does (#1342)',
    (_name, hash) => {
      expect(importHashRefusal(hash) !== 'unsupported_hash').toBe(
        readPbkdf2Hash(hash) !== undefined
      );
    }
  );
});

describe('parseImportRecord (#648)', () => {
  it('reads a record, with its address normalized and its subject as given', () => {
    expect(
      parseImportRecord(
        line({ email: 'Ada@Example.com', source_subject: 'F:7|ÄdA' })
      )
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
      parseImportRecord(
        line({ id, first_name: 'Ada', last_name: 'Lovelace', enabled: false })
      )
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

  it('reads what a person has besides a password (#1343)', () => {
    expect(
      parseImportRecord(
        line({
          totp_secret: TOTP_SECRET,
          upstream_links: [
            {
              alias: 'partner',
              subject: '1078',
              issuer: 'https://accounts.partner.example',
            },
            { alias: 'acme_id', subject: 'F:7|Ada' },
          ],
          required_actions: ['update_password', 'setup_passkey'],
          roles: [{ role: 'auditor' }, { role: 'manage', client_id: 'orders' }],
          groups: ['staff.admins'],
          attributes: { department: 'Finance' },
        })
      )
    ).toEqual({
      record: {
        email: 'ada@example.com',
        identityProved: true,
        passwordHash: OTHER_PROVIDER,
        enabled: true,
        totpSecret: TOTP_SECRET,
        upstreamLinks: [
          {
            alias: 'partner',
            subject: '1078',
            issuer: 'https://accounts.partner.example',
          },
          { alias: 'acme_id', subject: 'F:7|Ada' },
        ],
        requiredActions: ['update_password', 'setup_passkey'],
        roles: [{ role: 'auditor' }, { role: 'manage', clientId: 'orders' }],
        groups: ['staff.admins'],
        attributes: { department: 'Finance' },
      },
    });
  });

  it('takes a record with an upstream identity and no password (#1343)', () => {
    const links = [{ alias: 'partner', subject: '1078' }];
    expect(
      parseImportRecord(
        line({ password_hash: undefined, upstream_links: links })
      )
    ).toEqual({
      record: {
        email: 'ada@example.com',
        identityProved: true,
        enabled: true,
        upstreamLinks: links,
      },
    });
  });

  it('tells no groups from no word on them (#1343)', () => {
    expect(parseImportRecord(line({ groups: [] }))).toMatchObject({
      record: { groups: [] },
    });
    expect(parseImportRecord(line({}))).not.toHaveProperty('record.groups');
  });

  it('names a refused record by its address and subject, never by its hash', () => {
    const parsed = parseImportRecord(
      line({ password_hash: BCRYPT, source_subject: 'u-1' })
    );
    expect(parsed).toEqual({
      refused: {
        reason: 'unsupported_hash',
        email: 'ada@example.com',
        sourceSubject: 'u-1',
      },
    });
    expect(JSON.stringify(parsed)).not.toContain('$2b$');
  });

  it('names a record whose PBKDF2 hash is out of the limits by its address, for the report (#1342)', () => {
    const parsed = parseImportRecord(
      line({ password_hash: pbkdf2Hash({ iterations: 9_999 }) })
    );
    expect(parsed).toEqual({
      refused: { reason: 'hash_out_of_limits', email: 'ada@example.com' },
    });
  });

  it('never repeats a hash that stands where the subject belongs', () => {
    expect(parseImportRecord(line({ source_subject: BCRYPT }))).toEqual({
      refused: {
        reason: 'invalid_record',
        members: ['source_subject'],
        email: 'ada@example.com',
      },
    });
  });

  it('refuses a line that is not JSON', () => {
    expect(parseImportRecord('ada@example.com,true')).toEqual({
      refused: { reason: 'invalid_json' },
    });
  });

  it.each([
    ['of its own', { recovery_codes: ['a1b2'] }],
    [
      'of an identity',
      { upstream_links: [{ ...link('partner'), username: 'ada' }] },
    ],
  ])(
    'refuses a member %s it does not know rather than drop it',
    (_, members) => {
      expect(parseImportRecord(line(members))).toEqual({
        refused: { reason: 'unknown_member', email: 'ada@example.com' },
      });
    }
  );

  it.each<[string, Record<string, unknown>, string[]]>([
    ['no address', { email: undefined }, ['email']],
    ['an address that is none', { email: 'ada' }, ['email']],
    [
      'an address too long',
      { email: `ada@${'example.'.repeat(31)}com` },
      ['email'],
    ],
    // The verified state of an account is never guessed.
    [
      'no word on the proof',
      { identity_proved: undefined },
      ['identity_proved'],
    ],
    [
      'a proof that is no boolean',
      { identity_proved: 'true' },
      ['identity_proved'],
    ],
    ['no hash', { password_hash: null }, ['password_hash']],
    // It would be an account nobody can sign in to (#1343).
    [
      'no hash and no upstream identity',
      { password_hash: undefined },
      ['password_hash'],
    ],
    [
      'no hash and an empty list of upstream identities',
      { password_hash: undefined, upstream_links: [] },
      ['password_hash'],
    ],
    [
      'a TOTP secret in lower case',
      { totp_secret: TOTP_SECRET.toLowerCase() },
      ['totp_secret'],
    ],
    [
      'a TOTP secret of another length',
      { totp_secret: 'JBSWY3DP' },
      ['totp_secret'],
    ],
    [
      'an alias no provider of QAuth has',
      { upstream_links: [link('Partner')] },
      ['upstream_links'],
    ],
    [
      'two identities at one provider',
      {
        upstream_links: [link('partner'), { ...link('partner'), subject: '2' }],
      },
      ['upstream_links'],
    ],
    [
      'an identity with no subject',
      { upstream_links: [{ alias: 'partner' }] },
      ['upstream_links'],
    ],
    [
      'an action QAuth has not',
      { required_actions: ['VERIFY_EMAIL'] },
      ['required_actions'],
    ],
    [
      'an action twice',
      { required_actions: ['setup_mfa', 'setup_mfa'] },
      ['required_actions'],
    ],
    [
      'a role name of two words',
      { roles: [{ role: 'sales manager' }] },
      ['roles'],
    ],
    [
      'a role twice',
      { roles: [{ role: 'auditor' }, { role: 'auditor' }] },
      ['roles'],
    ],
    ['a group path', { groups: ['/staff'] }, ['groups']],
    [
      'an attribute of several values',
      { attributes: { department: ['a'] } },
      ['attributes'],
    ],
    ['an empty subject', { source_subject: '' }, ['source_subject']],
    [
      'a subject too long',
      { source_subject: 'x'.repeat(256) },
      ['source_subject'],
    ],
    // The database and the event store refuse these, which would stop a batch.
    [
      'a subject with U+0000',
      { source_subject: 'a\u0000b' },
      ['source_subject'],
    ],
    [
      'a subject with a lone surrogate',
      { source_subject: 'a\ud800' },
      ['source_subject'],
    ],
    [
      'a subject shaped like a token',
      { source_subject: 'eyJhbGci.eyJzdWIi.c2ln' },
      ['source_subject'],
    ],
    // The event keeps the subject, and holds no address and no hash.
    [
      'the address as its subject',
      { source_subject: ' ADA@example.com' },
      ['source_subject'],
    ],
    ['a hash as its subject', { source_subject: BCRYPT }, ['source_subject']],
    [
      'a hash after a space as its subject',
      { source_subject: ` ${BCRYPT}` },
      ['source_subject'],
    ],
    [
      'an Argon2id hash as its subject',
      { source_subject: OTHER_PROVIDER },
      ['source_subject'],
    ],
    ['an id that is no UUID', { id: 'user-1' }, ['id']],
    [
      'the nil UUID as its id',
      { id: '00000000-0000-0000-0000-000000000000' },
      ['id'],
    ],
    // The database would store it in lower case, so the `sub` would not be the one asked for.
    [
      'an id in upper case',
      { id: '6F1D3C52-8A0E-4B7D-9C34-2E5B7A90D1F3' },
      ['id'],
    ],
    ['no id where it names one', { id: null }, ['id']],
    ['a name of two lines', { first_name: 'Ada\nLovelace' }, ['first_name']],
    ['an empty name', { last_name: '' }, ['last_name']],
    ['a state that is no boolean', { enabled: 'false' }, ['enabled']],
    [
      'two wrong members',
      { email: 1, identity_proved: 1 },
      ['email', 'identity_proved'],
    ],
  ])('refuses a record with %s, and names the member', (_name, members, at) => {
    const parsed = parseImportRecord(line(members));
    expect('refused' in parsed && parsed.refused).toMatchObject({
      reason: 'invalid_record',
      members: at,
    });
  });

  it.each(['null', '[]', '"text"', '7'])(
    'refuses %s, which is no object',
    (text) => {
      expect(parseImportRecord(text)).toEqual({
        refused: { reason: 'invalid_record' },
      });
    }
  );
});
