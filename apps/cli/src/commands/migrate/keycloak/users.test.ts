import { describe, expect, it } from 'vitest';

import { clientLine, convertRealm, realmLine } from '../../../testing/keycloak-realm';
import type { Conversion } from './convert';

/**
 * The people of an export as records for `db:import-users` (#1341): what a
 * record holds, who has none, and what the report says of the rest. Whole
 * exports are in `migrate.test.ts`, the hashes in `password-hash.test.ts`.
 */

const JANE = '6f1d3c52-8a0e-4b7d-9c34-2e5b7a90d1f3';
const OMAR = 'b2c4e6f8-1a3b-4d5e-8f70-91a2b3c4d5e6';
const LINE_OF_JANE = `users["${JANE}"]`;

const SALT = 'BwcHBwcHBwcHBwcHBwcHBw';
const HASH = 'CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk';
const credential = (algorithm: string, hashIterations = 27_500) => ({
  type: 'password',
  credentialData: JSON.stringify({ algorithm, hashIterations, additionalParameters: {} }),
  secretData: JSON.stringify({ value: `${HASH}=`, salt: `${SALT}==`, additionalParameters: {} }),
});
const PASSWORD = credential('pbkdf2-sha256');
const argon2 = (members: Record<string, unknown>) => ({
  ...PASSWORD,
  credentialData: JSON.stringify({
    algorithm: 'argon2',
    hashIterations: 5,
    additionalParameters: { type: ['id'], version: ['1.3'], memory: ['7168'], parallelism: ['1'] },
    ...members,
  }),
});

const person = (members: Record<string, unknown> = {}) => ({
  id: JANE,
  username: 'jane',
  email: 'jane@acme.example',
  emailVerified: true,
  enabled: true,
  credentials: [PASSWORD],
  ...members,
});
const omar = (members: Record<string, unknown> = {}) =>
  person({ id: OMAR, username: 'omar', email: 'omar@acme.example', ...members });

const WITHOUT_ID = {
  email: 'jane@acme.example',
  identity_proved: true,
  password_hash: `$pbkdf2-sha256$i=27500$${SALT}$${HASH}`,
  source_subject: JANE,
};
const RECORD = { ...WITHOUT_ID, id: JANE };

const convert = (users: readonly unknown[], options = {}) =>
  convertRealm({ users }, { newIds: false, maxPaddingLength: 0, ...options });

/** The lines of the report that speak of people. */
const linesOf = ({ report }: Conversion) =>
  report.realm.filter(({ element }) => /^(users|federatedUsers)\b/.test(element));

describe('a record of the users file (#1341)', () => {
  it('holds the address, its proof, the hash, the names and the id', async () => {
    const { users } = await convert([
      person({ email: 'Jane@Acme.example', firstName: ' Jane ', lastName: 'Doe' }),
    ]);
    expect(users).toEqual([{ ...RECORD, first_name: 'Jane', last_name: 'Doe' }]);
  });

  it.each([false, null, undefined])(
    'says the address is not proved when `emailVerified` is %s',
    async (emailVerified) => {
      const { users } = await convert([person({ emailVerified })]);
      expect(users).toEqual([{ ...RECORD, identity_proved: false }]);
    }
  );

  it.each([false, null, undefined])(
    'is of a disabled account when `enabled` is %s',
    async (enabled) => {
      const { users } = await convert([person({ enabled })]);
      expect(users).toEqual([{ ...RECORD, enabled: false }]);
    }
  );

  it('has no id with --new-ids, and still says which it was', async () => {
    const result = await convert([person()], { newIds: true });
    expect(result.users).toEqual([WITHOUT_ID]);
    expect(realmLine(result, 'users')).toMatchObject({ status: 'changed', value: 1 });
  });

  it('has no id when Keycloak’s is not a UUID QAuth can keep, and the report says so without it', async () => {
    const result = await convert([person({ id: 'jane-doe' })]);
    expect(result.users).toEqual([{ ...WITHOUT_ID, source_subject: 'jane-doe' }]);
    expect(realmLine(result, 'users[0].id')).toMatchObject({ status: 'needs-operator' });
    expect(JSON.stringify(result.report)).not.toContain('jane');
  });

  it('leaves out a name QAuth does not take, and no name that is blank', async () => {
    const result = await convert([person({ firstName: 'Ja\nne', lastName: ' ' })]);
    expect(result.users).toEqual([RECORD]);
    expect(realmLine(result, `${LINE_OF_JANE}.firstName`)).toMatchObject({
      status: 'needs-operator',
    });
    expect(realmLine(result, `${LINE_OF_JANE}.lastName`)).toBeUndefined();
  });

  it('carries the padding of FIPS mode', async () => {
    const { users } = await convert([person()], { maxPaddingLength: 14 });
    expect(users[0]?.password_hash).toBe(`$pbkdf2-sha256$i=27500,pad=14$${SALT}$${HASH}`);
  });

  it('is of the password, whatever other credentials come first', async () => {
    const old = { ...credential('pbkdf2'), type: 'password-history' };
    const { users } = await convert([person({ credentials: [{ type: 'otp' }, old, PASSWORD] })]);
    expect(users).toEqual([RECORD]);
  });
});

describe('a person who cannot be imported (#1341)', () => {
  it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
    ['has no address', { email: undefined }, { status: 'needs-operator' }],
    ['has a blank address', { email: ' ' }, { status: 'needs-operator' }],
    ['has an address that is none', { email: 'jane' }, { status: 'needs-operator' }],
    ['is of a directory', { federationLink: 'component-1' }, { status: 'unsupported' }],
    [
      'is of a directory and has no address either',
      { federationLink: 'component-1', email: null },
      { status: 'unsupported' },
    ],
    ['has no password', { credentials: [] }, { status: 'needs-operator' }],
    [
      'has no password but a link to an identity provider',
      { credentials: null, federatedIdentities: [{ identityProvider: 'partner' }] },
      { status: 'unsupported', issue: 1343 },
    ],
    [
      'has a hash QAuth does not read',
      { credentials: [credential('bcrypt')] },
      { status: 'unsupported', value: 'bcrypt' },
    ],
    [
      'has an Argon2id hash that costs more than the import takes',
      { credentials: [argon2({ hashIterations: 20 })] },
      { status: 'unsupported', detail: expect.stringContaining('10 iterations') },
    ],
    [
      'has a PBKDF2 hash of fewer iterations than the import takes',
      { credentials: [credential('pbkdf2-sha256', 9_999)] },
      { status: 'unsupported', detail: expect.stringContaining('at least 10000 iterations') },
    ],
    [
      'has a credential nobody can read',
      { credentials: [{ ...PASSWORD, secretData: '{' }] },
      { status: 'needs-operator' },
    ],
  ])('has a line and no record: %s', async (_, members, expected) => {
    const result = await convert([person(members), omar()]);
    expect(result.users.map(({ email }) => email)).toEqual(['omar@acme.example']);
    expect(realmLine(result, LINE_OF_JANE)).toMatchObject(expected);
    expect(realmLine(result, 'users')).toMatchObject({ status: 'mapped', value: 1 });
    expect(realmLine(result, 'users')?.detail).toContain('1 more cannot be imported');
    expect(result.people).toBe(2);
  });

  it('is each of those who share an address, whatever its case', async () => {
    const result = await convertRealm({
      duplicateEmailsAllowed: true,
      users: [person(), omar({ email: 'JANE@acme.example' })],
    });
    expect(result.users).toEqual([]);
    for (const element of ['duplicateEmailsAllowed', LINE_OF_JANE, `users["${OMAR}"]`]) {
      expect(realmLine(result, element), element).toMatchObject({ status: 'needs-operator' });
    }
    expect(realmLine(result, 'users')).toMatchObject({ status: 'needs-operator', value: 0 });
  });

  it('is no service account, whose client carries over', async () => {
    const service = { id: OMAR, serviceAccountClientId: 'orders', email: 'jane@acme.example' };
    const result = await convert([person(), service]);
    // It shares its address with nobody either.
    expect(result.users).toEqual([RECORD]);
    expect(result.people).toBe(1);
    expect(realmLine(result, 'users.serviceAccountClientId')).toMatchObject({
      status: 'dropped',
      value: 1,
    });
  });

  it('is counted, not named, when a user store alone holds them', async () => {
    const result = await convertRealm({ federatedUsers: [{ id: 'f:component-2:lena' }] });
    expect(result.users).toEqual([]);
    expect(realmLine(result, 'federatedUsers')).toMatchObject({ status: 'unsupported', value: 1 });
    expect(JSON.stringify(result.report)).not.toContain('lena');
  });
});

describe('what the report says of the people (#1341)', () => {
  it('counts what the records do not hold, one line for each kind', async () => {
    const more = {
      attributes: { department: ['sales'] },
      realmRoles: ['staff'],
      groups: ['/staff'],
      requiredActions: ['UPDATE_PASSWORD'],
      federatedIdentities: [{ identityProvider: 'partner', userName: 'jane' }],
      credentials: [PASSWORD, { type: 'otp' }, { type: 'webauthn' }, { type: 'webauthn' }],
      futureSetting: 'a value',
    };
    const result = await convert([person(more), omar({ ...more, username: 'omar@acme.example' })]);
    const lines = Object.fromEntries(
      linesOf(result).map(({ element, status, value, issue }) => [
        element,
        [status, value, ...(issue === undefined ? [] : [issue])],
      ])
    );
    expect(lines).toEqual({
      users: ['mapped', 2],
      'users.credentials["password"].pbkdf2-sha256': ['mapped', 2],
      'users.attributes': ['unsupported', 2, 1343],
      'users.realmRoles': ['unsupported', 2, 1343],
      'users.groups': ['unsupported', 2, 1343],
      'users.requiredActions': ['unsupported', 2, 1343],
      'users.federatedIdentities': ['unsupported', 2, 1343],
      'users.credentials["otp"]': ['unsupported', 2, 1343],
      'users.credentials["webauthn"]': ['needs-operator', 2],
      [LINE_OF_JANE]: ['needs-operator', 'setup_mfa, update_password'],
      [`users["${OMAR}"]`]: ['needs-operator', 'setup_mfa, update_password'],
      'users.futureSetting': ['needs-operator', 2],
      // One signs in with the address already.
      'users.username': ['dropped', 1],
    });
  });

  it.each<[string, Record<string, unknown>, string | undefined]>([
    ['an authenticator app', { credentials: [PASSWORD, { type: 'otp' }] }, 'setup_mfa'],
    ['a security key', { credentials: [PASSWORD, { type: 'webauthn' }] }, 'setup_mfa'],
    ['a passkey', { credentials: [PASSWORD, { type: 'webauthn-passwordless' }] }, undefined],
    ['a password to replace', { requiredActions: ['UPDATE_PASSWORD'] }, 'update_password'],
    [
      'factors to set up',
      { requiredActions: ['webauthn-register', 'CONFIGURE_TOTP'] },
      'setup_mfa, setup_passkey',
    ],
    ['an address to verify', { requiredActions: ['VERIFY_EMAIL'] }, undefined],
  ])('names who QAuth must ask something of: a person with %s', async (_, members, value) => {
    const result = await convert([person(members)]);
    expect(result.users).toEqual([RECORD]);
    expect(realmLine(result, LINE_OF_JANE)?.value).toBe(value);
  });

  it('keeps out a client whose client_id is the `sub` a person keeps', async () => {
    const realm = {
      clients: [{ clientId: JANE, serviceAccountsEnabled: true }],
      users: [person()],
    };
    const kept = await convertRealm(realm);
    expect(kept.users).toEqual([RECORD]);
    expect(kept.file.clients).toEqual([]);
    expect(clientLine(kept, JANE, 'clientId')).toMatchObject({ status: 'needs-operator' });
    const renewed = await convertRealm(realm, { newIds: true, maxPaddingLength: 0 });
    expect(clientLine(renewed, JANE, 'clientId')?.status).not.toBe('needs-operator');
  });

  it('says to give the padding of a PBKDF2 hash only when nobody did', async () => {
    const line = 'users.credentials["password"].pbkdf2-sha256';
    const flag = '--keycloak-max-padding-length';
    expect(realmLine(await convert([person()]), line)?.detail).toContain(flag);
    const padded = await convert([person()], { maxPaddingLength: 14 });
    expect(realmLine(padded, line)?.detail).not.toContain(flag);
  });

  it('holds no name, no address and no hash', async () => {
    const result = await convert([
      person({ firstName: 'Jane', lastName: 'Do\ne' }),
      omar({ credentials: [credential('bcrypt')] }),
    ]);
    const report = JSON.stringify(result.report);
    for (const text of ['jane', 'Jane', 'omar', 'acme.example', SALT, HASH]) {
      expect(report, text).not.toContain(text);
    }
    expect(result.text).not.toContain(HASH);
  });

  /** From `UserRepresentation` of 24.0.5, 25.0.6 and 26.8.2, so a member the converter forgot fails here. */
  it('knows every member Keycloak writes', async () => {
    const members = `
      access applicationRoles attributes clientConsents clientRoles createdTimestamp credentials
      disableableCredentialTypes email emailVerified enabled federatedIdentities federationLink
      firstName groups id issuedVerifiableCredentials lastName notBefore origin realmRoles
      requiredActions self serviceAccountClientId socialLinks totp userProfileMetadata username
      verifiableCredentials
    `;
    const typed: Record<string, unknown> = {
      attributes: { a: ['b'] },
      clientRoles: { orders: ['approve'] },
      groups: ['/staff'],
      realmRoles: ['staff'],
      // Who has one of these has no record.
      federationLink: null,
      serviceAccountClientId: null,
    };
    const everything = Object.fromEntries(
      members
        .trim()
        .split(/\s+/)
        .map((name) => [name, Object.hasOwn(typed, name) ? typed[name] : ['x']])
    );
    const result = await convert([
      { ...everything, ...person({ firstName: 'Jane', lastName: 'Doe' }) },
    ]);
    expect(result.users).toHaveLength(1);
    expect(linesOf(result).filter(({ detail }) => detail.includes('does not know'))).toEqual([]);
  });
});
