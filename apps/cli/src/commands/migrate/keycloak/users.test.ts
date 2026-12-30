import { describe, expect, it } from 'vitest';

import {
  clientLine,
  convertRealm,
  realmLine,
} from '../../../testing/keycloak-realm';
import type { Conversion } from './convert';

/**
 * The people of an export as records for `db:import-users` (#1341, #1343): what
 * a record holds, who has none, and what the report says of the rest. Whole
 * exports are in `migrate.test.ts`, the hashes in `password-hash.test.ts`.
 */

const JANE = '6f1d3c52-8a0e-4b7d-9c34-2e5b7a90d1f3';
const OMAR = 'b2c4e6f8-1a3b-4d5e-8f70-91a2b3c4d5e6';
const LINE_OF_JANE = `users["${JANE}"]`;

const SALT = 'BwcHBwcHBwcHBwcHBwcHBw';
const HASH = 'CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk';
const credential = (algorithm: string, hashIterations = 27_500) => ({
  type: 'password',
  credentialData: JSON.stringify({
    algorithm,
    hashIterations,
    additionalParameters: {},
  }),
  secretData: JSON.stringify({
    value: `${HASH}=`,
    salt: `${SALT}==`,
    additionalParameters: {},
  }),
});
const PASSWORD = credential('pbkdf2-sha256');
const argon2 = (members: Record<string, unknown>) => ({
  ...PASSWORD,
  credentialData: JSON.stringify({
    algorithm: 'argon2',
    hashIterations: 5,
    additionalParameters: {
      type: ['id'],
      version: ['1.3'],
      memory: ['7168'],
      parallelism: ['1'],
    },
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
  person({
    id: OMAR,
    username: 'omar',
    email: 'omar@acme.example',
    ...members,
  });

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
  report.realm.filter(({ element }) =>
    /^(users|federatedUsers)\b/.test(element)
  );

describe('a record of the users file (#1341)', () => {
  it('holds the address, its proof, the hash, the names and the id', async () => {
    const { users } = await convert([
      person({
        email: 'Jane@Acme.example',
        firstName: ' Jane ',
        lastName: 'Doe',
      }),
    ]);
    expect(users).toEqual([
      { ...RECORD, first_name: 'Jane', last_name: 'Doe' },
    ]);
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
    expect(realmLine(result, 'users')).toMatchObject({
      status: 'changed',
      value: 1,
    });
  });

  it('has no id when Keycloak’s is not a UUID QAuth can keep, and the report says so without it', async () => {
    const result = await convert([person({ id: 'jane-doe' })]);
    expect(result.users).toEqual([
      { ...WITHOUT_ID, source_subject: 'jane-doe' },
    ]);
    expect(realmLine(result, 'users[0].id')).toMatchObject({
      status: 'needs-operator',
    });
    expect(JSON.stringify(result.report)).not.toContain('jane');
  });

  it('leaves out a name QAuth does not take, and no name that is blank', async () => {
    const result = await convert([
      person({ firstName: 'Ja\nne', lastName: ' ' }),
    ]);
    expect(result.users).toEqual([RECORD]);
    expect(realmLine(result, `${LINE_OF_JANE}.firstName`)).toMatchObject({
      status: 'needs-operator',
    });
    expect(realmLine(result, `${LINE_OF_JANE}.lastName`)).toBeUndefined();
  });

  it('carries the padding of FIPS mode', async () => {
    const { users } = await convert([person()], { maxPaddingLength: 14 });
    expect(users[0]?.password_hash).toBe(
      `$pbkdf2-sha256$i=27500,pad=14$${SALT}$${HASH}`
    );
  });

  it('is of the password, whatever other credentials come first', async () => {
    const old = { ...credential('pbkdf2'), type: 'password-history' };
    const { users } = await convert([person({ credentials: [old, PASSWORD] })]);
    expect(users).toEqual([RECORD]);
  });
});

describe('a person who cannot be imported (#1341)', () => {
  it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
    ['has no address', { email: undefined }, { status: 'needs-operator' }],
    ['has a blank address', { email: ' ' }, { status: 'needs-operator' }],
    [
      'has an address that is none',
      { email: 'jane' },
      { status: 'needs-operator' },
    ],
    [
      'is of a directory',
      { federationLink: 'component-1' },
      { status: 'unsupported' },
    ],
    [
      'is of a directory and has no address either',
      { federationLink: 'component-1', email: null },
      { status: 'unsupported' },
    ],
    ['has no password', { credentials: [] }, { status: 'needs-operator' }],
    [
      'has no password but a link that does not carry over',
      {
        credentials: null,
        federatedIdentities: [{ identityProvider: 'partner', userId: '7' }],
      },
      {
        status: 'needs-operator',
        detail: expect.stringContaining('users.federatedIdentities'),
      },
    ],
    [
      'has a hash QAuth does not read',
      { credentials: [credential('bcrypt')] },
      { status: 'unsupported', value: 'bcrypt' },
    ],
    [
      'has an Argon2id hash that costs more than the import takes',
      { credentials: [argon2({ hashIterations: 20 })] },
      {
        status: 'unsupported',
        detail: expect.stringContaining('10 iterations'),
      },
    ],
    [
      'has a PBKDF2 hash of fewer iterations than the import takes',
      { credentials: [credential('pbkdf2-sha256', 9_999)] },
      {
        status: 'unsupported',
        detail: expect.stringContaining('at least 10000 iterations'),
      },
    ],
    [
      'has a credential nobody can read',
      { credentials: [{ ...PASSWORD, secretData: '{' }] },
      { status: 'needs-operator' },
    ],
  ])('has a line and no record: %s', async (_, members, expected) => {
    const result = await convert([person(members), omar()]);
    expect(result.users.map(({ email }) => email)).toEqual([
      'omar@acme.example',
    ]);
    expect(realmLine(result, LINE_OF_JANE)).toMatchObject(expected);
    expect(realmLine(result, 'users')).toMatchObject({
      status: 'mapped',
      value: 1,
    });
    expect(realmLine(result, 'users')?.detail).toContain(
      '1 more cannot be imported'
    );
    expect(result.people).toBe(2);
  });

  it('is each of those who share an address, whatever its case', async () => {
    const result = await convertRealm({
      duplicateEmailsAllowed: true,
      users: [person(), omar({ email: 'JANE@acme.example' })],
    });
    expect(result.users).toEqual([]);
    for (const element of [
      'duplicateEmailsAllowed',
      LINE_OF_JANE,
      `users["${OMAR}"]`,
    ]) {
      expect(realmLine(result, element), element).toMatchObject({
        status: 'needs-operator',
      });
    }
    expect(realmLine(result, 'users')).toMatchObject({
      status: 'needs-operator',
      value: 0,
    });
  });

  it('is no service account, whose client carries over', async () => {
    const service = {
      id: OMAR,
      serviceAccountClientId: 'orders',
      email: 'jane@acme.example',
    };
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
    const result = await convertRealm({
      federatedUsers: [{ id: 'f:component-2:lena' }],
    });
    expect(result.users).toEqual([]);
    expect(realmLine(result, 'federatedUsers')).toMatchObject({
      status: 'unsupported',
      value: 1,
    });
    expect(JSON.stringify(result.report)).not.toContain('lena');
  });
});

/** RFC 6238's test key, and the same 20 bytes in base32. */
const OTP_KEY = '12345678901234567890';
const OTP_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const otp = (data: Record<string, unknown> = {}, value = OTP_KEY) => ({
  type: 'otp',
  credentialData: JSON.stringify({
    subType: 'totp',
    digits: 6,
    counter: 0,
    period: 30,
    algorithm: 'HmacSHA1',
    ...data,
  }),
  secretData: JSON.stringify({ value }),
});

describe('an authenticator app (#1343)', () => {
  const line = 'users.credentials["otp"]';

  it.each([
    ['whose key is its own text, as Keycloak makes one', otp()],
    ['whose key is in base32', otp({ secretEncoding: 'BASE32' }, OTP_SECRET)],
    [
      'whose key is in base32, as a person may write it',
      otp({ secretEncoding: 'base32' }, OTP_SECRET.toLowerCase()),
    ],
  ])('goes in the record, with no action: one %s', async (_, app) => {
    const result = await convert([person({ credentials: [PASSWORD, app] })]);
    expect(result.users).toEqual([{ ...RECORD, totp_secret: OTP_SECRET }]);
    expect(realmLine(result, line)).toMatchObject({
      status: 'mapped',
      value: 1,
    });
    expect(JSON.stringify(result.report)).not.toMatch(
      new RegExp(`${OTP_KEY}|${OTP_SECRET}`)
    );
  });

  it('is the first that QAuth can use', async () => {
    const { users } = await convert([
      person({
        credentials: [
          PASSWORD,
          otp({ digits: 8 }),
          otp(),
          otp({}, 'x'.repeat(20)),
        ],
      }),
    ]);
    expect(users).toEqual([{ ...RECORD, totp_secret: OTP_SECRET }]);
  });

  it.each([
    ['of a counter', otp({ subType: 'hotp' })],
    ['of 8 digits', otp({ digits: 8 })],
    ['of 60 seconds', otp({ period: 60 })],
    ['of SHA-256', otp({ algorithm: 'HmacSHA256' })],
    ['with a shorter key', otp({}, 'short')],
    ['with an encoding Keycloak has not', otp({ secretEncoding: 'HEX' })],
    [
      'with a key that is no base32',
      otp({ secretEncoding: 'BASE32' }, '1'.repeat(32)),
    ],
    ['nobody can read', { ...otp(), secretData: '{' }],
  ])('is set up again when it is one %s', async (_, app) => {
    const result = await convert([person({ credentials: [PASSWORD, app] })]);
    expect(result.users).toEqual([
      { ...RECORD, required_actions: ['setup_mfa'] },
    ]);
    expect(realmLine(result, `${line}.other`)).toMatchObject({
      status: 'changed',
      value: 1,
    });
    expect(realmLine(result, line)).toBeUndefined();
  });
});

describe('what the next sign-in asks for (#1343)', () => {
  it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
    [
      'a security key, which was a second factor',
      { credentials: [PASSWORD, { type: 'webauthn' }] },
      { required_actions: ['setup_mfa'] },
    ],
    [
      'recovery codes, which were the only second factor',
      { credentials: [PASSWORD, { type: 'recovery-authn-codes' }] },
      { required_actions: ['setup_mfa'] },
    ],
    [
      'recovery codes beside an authenticator app, which carries over',
      { credentials: [PASSWORD, otp(), { type: 'recovery-authn-codes' }] },
      { totp_secret: OTP_SECRET },
    ],
    [
      'a passkey, which was none',
      { credentials: [PASSWORD, { type: 'webauthn-passwordless' }] },
      {},
    ],
    [
      'a password to replace and a profile to fill in',
      { requiredActions: ['UPDATE_PROFILE', 'UPDATE_PASSWORD'] },
      { required_actions: ['complete_profile', 'update_password'] },
    ],
    [
      'factors to set up',
      {
        requiredActions: [
          'webauthn-register',
          'webauthn-register-passwordless',
          'CONFIGURE_TOTP',
        ],
      },
      { required_actions: ['setup_mfa', 'setup_passkey'] },
    ],
    [
      'an address to verify',
      { requiredActions: ['VERIFY_EMAIL'] },
      { identity_proved: false },
    ],
    [
      'terms to accept, which QAuth has not',
      { requiredActions: ['TERMS_AND_CONDITIONS'] },
      {},
    ],
  ])('goes in the record: %s', async (_, members, expected) => {
    const { users } = await convert([person(members)]);
    expect(users).toEqual([{ ...RECORD, ...expected }]);
  });

  it('has a line for each action', async () => {
    const result = await convert([
      person({
        requiredActions: [
          'VERIFY_EMAIL',
          'UPDATE_PROFILE',
          'TERMS_AND_CONDITIONS',
        ],
      }),
    ]);
    const statusOf = (action: string) =>
      realmLine(result, `users.requiredActions["${action}"]`)?.status;
    expect(statusOf('VERIFY_EMAIL')).toBe('mapped');
    expect(statusOf('UPDATE_PROFILE')).toBe('changed');
    expect(statusOf('TERMS_AND_CONDITIONS')).toBe('unsupported');
  });
});

describe('a link to an identity provider (#1343)', () => {
  const realm = (users: readonly unknown[]) =>
    convertRealm({
      identityProviders: [
        { alias: 'google', providerId: 'google', config: {} },
        {
          alias: 'Acme-ID',
          providerId: 'oidc',
          config: { issuer: 'https://login.acme.example' },
        },
        { alias: 'plain', providerId: 'keycloak-oidc' },
        { alias: 'gitlab', providerId: 'gitlab', config: { issuer: ' ' } },
        {
          alias: 'spaced',
          providerId: 'oidc',
          config: { issuer: ' https://one.example , ' },
        },
        {
          alias: 'moved',
          providerId: 'oidc',
          config: { issuer: 'https://old.example, https://new.example' },
        },
        { alias: 'github', providerId: 'github' },
        { alias: 'two.names', providerId: 'oidc' },
        { alias: 'two-names', providerId: 'oidc' },
      ],
      users,
    });
  const link = (identityProvider: string, userId: string | null = 'u-7') => ({
    identityProvider,
    userId,
    userName: 'jane.at.work',
  });

  it('goes in the record by the `sub` at the provider, with its issuer when that is known', async () => {
    const result = await realm([
      person({
        federatedIdentities: [
          'google',
          'Acme-ID',
          'plain',
          'gitlab',
          'spaced',
        ].map((alias) => link(alias)),
      }),
    ]);
    expect(result.users).toEqual([
      {
        ...RECORD,
        upstream_links: [
          {
            alias: 'google',
            subject: 'u-7',
            issuer: 'https://accounts.google.com',
          },
          {
            alias: 'acme_id',
            subject: 'u-7',
            issuer: 'https://login.acme.example',
          },
          { alias: 'plain', subject: 'u-7' },
          { alias: 'gitlab', subject: 'u-7', issuer: 'https://gitlab.com' },
          { alias: 'spaced', subject: 'u-7', issuer: 'https://one.example' },
        ],
      },
    ]);
    const lineOf = (alias: string) =>
      realmLine(result, `users.federatedIdentities["${alias}"]`);
    expect(lineOf('google')).toMatchObject({ status: 'mapped', value: 1 });
    expect(lineOf('Acme-ID')).toMatchObject({
      status: 'changed',
      target: 'users.jsonl: upstream_links["acme_id"]',
    });
    // Nothing for the import to compare with the realm's provider.
    expect(lineOf('plain')).toMatchObject({
      status: 'needs-operator',
      target: 'users.jsonl: upstream_links["plain"]',
      detail: expect.stringContaining('names no issuer'),
    });
    expect(JSON.stringify(result.report)).not.toMatch(/u-7|jane/);
  });

  it.each([
    ['github', 'u-7', 'unsupported', ''],
    ['two-names', 'u-7', 'needs-operator', ''],
    ['moved', 'u-7', 'needs-operator', ''],
    ['nowhere', 'u-7', 'needs-operator', ''],
    ['google', null, 'needs-operator', '.userId'],
    ['google', 'x'.repeat(256), 'needs-operator', '.userId'],
  ])(
    'stays behind, with a line: %s as %s',
    async (alias, userId, status, suffix) => {
      const result = await realm([
        person({ federatedIdentities: [link(alias, userId)] }),
      ]);
      expect(result.users).toEqual([RECORD]);
      expect(
        realmLine(result, `users.federatedIdentities["${alias}"]${suffix}`)
      ).toMatchObject({
        status,
        value: 1,
      });
    }
  );

  it('is a way in without a password', async () => {
    const { password_hash: _, ...withoutPassword } = RECORD;
    const only = {
      ...withoutPassword,
      upstream_links: [
        {
          alias: 'google',
          subject: 'u-7',
          issuer: 'https://accounts.google.com',
        },
      ],
    };
    const federatedIdentities = [link('google')];
    const none = await realm([
      // Keycloak asks for a second factor after the password alone.
      person({ federatedIdentities, credentials: [{ type: 'webauthn' }] }),
    ]);
    expect(none.users).toEqual([only]);
    expect(realmLine(none, 'users.username')).toBeUndefined();

    const unread = await realm([
      person({ federatedIdentities, credentials: [credential('bcrypt')] }),
    ]);
    expect(unread.users).toEqual([only]);
    expect(
      realmLine(unread, `${LINE_OF_JANE}.credentials["password"]`)
    ).toMatchObject({
      status: 'unsupported',
      value: 'bcrypt',
    });
  });
});

describe('roles, groups and attributes (#1343)', () => {
  const access = {
    roles: {
      realm: [
        { name: 'default-roles-acme', composites: { realm: ['member'] } },
        { name: 'member' },
        {
          name: 'director',
          composites: { realm: ['auditor'], client: { orders: ['manage'] } },
        },
        { name: 'auditor' },
      ],
      client: { orders: [{ name: 'manage' }] },
    },
    defaultRole: { name: 'default-roles-acme' },
    groups: [
      {
        name: 'staff',
        path: '/staff',
        subGroups: [{ name: 'admins', path: '/staff/admins' }],
      },
    ],
    clients: [
      {
        clientId: 'orders',
        serviceAccountsEnabled: true,
        secret: 'orders-secret-1',
      },
    ],
  };

  it('are the roles a composite reaches, and every group on the path', async () => {
    const { users } = await convertRealm({
      ...access,
      users: [
        person({
          realmRoles: ['default-roles-acme', 'director'],
          groups: ['/staff/admins'],
        }),
        // Not even in the default groups, which every new account joins.
        omar(),
      ],
    });
    expect(users).toEqual([
      {
        ...RECORD,
        roles: [
          { role: 'auditor' },
          { role: 'director' },
          { role: 'manage', client_id: 'orders' },
        ],
        groups: ['default-roles', 'staff', 'staff:admins'],
      },
      expect.objectContaining({ email: 'omar@acme.example', groups: [] }),
    ]);
    expect(users[1]).not.toHaveProperty('roles');
  });

  it('are named as the profile fields of realm.json, and the rest by the same rule', async () => {
    const result = await convertRealm({
      clients: [
        {
          clientId: 'orders',
          redirectUris: ['https://orders.example/cb'],
          defaultClientScopes: [],
          fullScopeAllowed: true,
          protocolMappers: [
            {
              name: 'cost center',
              protocol: 'openid-connect',
              protocolMapper: 'oidc-usermodel-attribute-mapper',
              config: {
                'user.attribute': 'cost_center',
                'claim.name': 'costCenter',
                'jsonType.label': 'String',
                'access.token.claim': 'true',
                'id.token.claim': 'true',
                'userinfo.token.claim': 'true',
              },
            },
          ],
        },
      ],
      users: [
        person({
          attributes: {
            // Another attribute that would have the name of the mapper's field.
            costCenter: ['other'],
            cost_center: ['4711'],
            department: ['logistics'],
            phones: ['1', '2'],
            größe: ['L'],
          },
        }),
      ],
    });
    expect(
      result.file.policies?.userProfile?.fields?.map(({ name }) => name)
    ).toEqual([
      // Every new realm's own (#1094).
      'name',
      'costCenter',
    ]);
    expect(result.users[0]?.attributes).toEqual({
      costCenter: '4711',
      department: 'logistics',
    });
    const statusOf = (element: string) =>
      realmLine(result, `users.attributes${element}`)?.status;
    expect(statusOf('["cost_center"]')).toBe('changed');
    expect(statusOf('["costCenter"]')).toBe('needs-operator');
    // realm.json has no field for it: the operator adds one, or the value stays behind.
    expect(statusOf('["department"]')).toBe('needs-operator');
    expect(statusOf('["phones"].several')).toBe('needs-operator');
    expect(statusOf('["größe"]')).toBe('needs-operator');
    expect(JSON.stringify(result.report)).not.toContain('4711');
  });
});

describe('what the report says of the people (#1341)', () => {
  it('counts what the records do not hold, one line for each kind', async () => {
    const more = {
      attributes: { department: ['sales'], empty: [''] },
      realmRoles: ['staff'],
      groups: ['/staff'],
      requiredActions: ['UPDATE_PASSWORD'],
      federatedIdentities: [
        { identityProvider: 'partner', userId: '7', userName: 'jane' },
      ],
      credentials: [
        PASSWORD,
        { type: 'otp' },
        { type: 'webauthn' },
        { type: 'webauthn' },
      ],
      futureSetting: 'a value',
    };
    const result = await convert([
      person(more),
      omar({ ...more, username: 'omar@acme.example' }),
    ]);
    const lines = Object.fromEntries(
      linesOf(result).map(({ element, status, value, issue }) => [
        element,
        [status, value, ...(issue === undefined ? [] : [issue])],
      ])
    );
    expect(lines).toEqual({
      users: ['mapped', 2],
      'users.credentials["password"].pbkdf2-sha256': ['mapped', 2],
      'users.attributes["department"]': ['needs-operator', 2],
      'users.realmRoles': ['mapped', 2],
      'users.groups': ['mapped', 2],
      'users.requiredActions["UPDATE_PASSWORD"]': ['mapped', 2],
      'users.federatedIdentities["partner"]': ['needs-operator', 2],
      'users.credentials["otp"].other': ['changed', 2],
      'users.credentials["webauthn"]': ['changed', 2],
      'users.futureSetting': ['needs-operator', 2],
      // One signs in with the address already.
      'users.username': ['dropped', 1],
    });
  });

  it('keeps out a client whose client_id is the `sub` a person keeps', async () => {
    const realm = {
      clients: [{ clientId: JANE, serviceAccountsEnabled: true }],
      users: [person()],
    };
    const kept = await convertRealm(realm);
    expect(kept.users).toEqual([RECORD]);
    expect(kept.file.clients).toEqual([]);
    expect(clientLine(kept, JANE, 'clientId')).toMatchObject({
      status: 'needs-operator',
    });
    const renewed = await convertRealm(realm, {
      newIds: true,
      maxPaddingLength: 0,
    });
    expect(clientLine(renewed, JANE, 'clientId')?.status).not.toBe(
      'needs-operator'
    );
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
      federatedIdentities: [{ identityProvider: 'partner', userId: '7' }],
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
    expect(
      linesOf(result).filter(({ detail }) => detail.includes('does not know'))
    ).toEqual([]);
  });
});
