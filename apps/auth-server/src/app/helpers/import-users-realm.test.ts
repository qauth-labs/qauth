import {
  DEFAULT_DISPLAY_NAME_FIELD,
  type ProfileField,
} from '@qauth-labs/shared-user-profile';
import { describe, expect, it } from 'vitest';

import {
  identityKey,
  type ImportRealm,
  issuerOf,
  planExtras,
} from './import-users-realm';
import type { ImportRecord } from './import-users-record';

/** What the names in an import record come to in a realm (#1343), without a database. */

const PARTNER = 'https://accounts.partner.example';

const field = (
  name: string,
  members: Partial<ProfileField> = {}
): ProfileField => ({
  name,
  label: name,
  help: null,
  type: 'text',
  required: false,
  editor: 'user',
  validators: [],
  ...members,
});

const REALM: ImportRealm = {
  providers: [
    { type: 'oidc_partner', issuer: PARTNER, marksVerified: true },
    {
      type: 'oidc_acme',
      issuer: 'https://login.acme.example',
      marksVerified: false,
    },
  ],
  roles: [
    { id: 'role-auditor', name: 'auditor', clientId: null },
    { id: 'role-manage', name: 'manage', clientId: 'orders' },
  ],
  groups: [
    { id: 'group-all', name: 'everyone', isDefault: true },
    { id: 'group-staff', name: 'staff', isDefault: false },
  ],
  fields: [
    field('department', { editor: 'admin' }),
    field('birthdate', { type: 'date', validators: [] }),
  ],
  passkeys: true,
};

const record = (members: Partial<ImportRecord> = {}): ImportRecord => ({
  email: 'ada@example.com',
  identityProved: true,
  passwordHash: '$argon2id$',
  enabled: true,
  ...members,
});

const plan = (
  members: Partial<ImportRecord>,
  options: {
    realm?: Partial<ImportRealm>;
    taken?: ReadonlyMap<string, string>;
  } = {}
) =>
  planExtras(
    { ...REALM, ...options.realm },
    record(members),
    options.taken ?? new Map()
  );

describe('planExtras (#1343)', () => {
  it('finds everything a record names', () => {
    expect(
      plan({
        upstreamLinks: [{ alias: 'partner', subject: '1078', issuer: PARTNER }],
        requiredActions: [
          'update_password',
          'setup_mfa',
          'setup_passkey',
          'complete_profile',
        ],
        roles: [{ role: 'auditor' }, { role: 'manage', clientId: 'orders' }],
        groups: ['staff'],
        attributes: { department: 'Finance', birthdate: '1990-04-01' },
      })
    ).toEqual({
      planned: {
        links: [
          {
            type: 'oidc_partner',
            subject: '1078',
            issuer: PARTNER,
            verified: true,
          },
        ],
        requiredActions: [
          'update_password',
          'setup_mfa',
          'setup_passkey',
          'complete_profile',
        ],
        roles: ['role-auditor', 'role-manage'],
        groups: ['group-staff'],
        // The account joins it as every new account does, and its record does not name it.
        notGroups: ['group-all'],
        attributes: [
          { name: 'department', value: 'Finance' },
          { name: 'birthdate', value: '1990-04-01' },
        ],
      },
      leftOut: [],
    });
  });

  it('takes a display name the field takes, in NFC, and leaves out one it refuses (#1094)', () => {
    const realm = { fields: [DEFAULT_DISPLAY_NAME_FIELD] };
    expect(
      plan({ attributes: { name: 'Zoe\u0308' } }, { realm }).planned.attributes
    ).toEqual([{ name: 'name', value: 'Zo\u00eb' }]);
    for (const name of ['', '  ', 'x'.repeat(101), 'Ada\u0007']) {
      const { planned, leftOut } = plan({ attributes: { name } }, { realm });
      expect(planned.attributes, JSON.stringify(name)).toEqual([]);
      expect(leftOut).toEqual([
        { member: 'attributes', name: 'name', reason: 'invalid_attribute' },
      ]);
    }
  });

  it('lists everything the realm lacks, and never a value of the person’s', () => {
    const { planned, leftOut } = plan(
      {
        upstreamLinks: [
          { alias: 'social', subject: 'secret-subject' },
          {
            alias: 'partner',
            subject: 'secret-subject',
            issuer: 'https://elsewhere.example',
          },
          { alias: 'acme', subject: 'held' },
        ],
        requiredActions: ['setup_passkey'],
        roles: [{ role: 'manage' }, { role: 'auditor', clientId: 'orders' }],
        groups: ['admins'],
        attributes: { cost_center: 'secret-value', birthdate: 'secret-value' },
      },
      {
        realm: { passkeys: false },
        taken: new Map([
          [identityKey({ type: 'oidc_acme', subject: 'held' }), 'somebody'],
        ]),
      }
    );
    expect(leftOut).toEqual([
      { member: 'upstream_links', name: 'social', reason: 'unknown_provider' },
      { member: 'upstream_links', name: 'partner', reason: 'issuer_differs' },
      {
        member: 'upstream_links',
        name: 'acme',
        reason: 'upstream_identity_exists',
      },
      {
        member: 'required_actions',
        name: 'setup_passkey',
        reason: 'passkeys_off',
      },
      // A role of the realm and one of a client are never taken for each other.
      { member: 'roles', name: 'manage', reason: 'unknown_role' },
      {
        member: 'roles',
        name: 'auditor',
        client_id: 'orders',
        reason: 'unknown_role',
      },
      { member: 'groups', name: 'admins', reason: 'unknown_group' },
      {
        member: 'attributes',
        name: 'cost_center',
        reason: 'unknown_attribute',
      },
      { member: 'attributes', name: 'birthdate', reason: 'invalid_attribute' },
    ]);
    expect(JSON.stringify(leftOut)).not.toContain('secret');
    expect(planned).toMatchObject({
      links: [],
      requiredActions: [],
      roles: [],
      groups: [],
      attributes: [],
    });
  });

  it.each([
    ['a proved identity', { identityProved: true }, 'acme', true],
    [
      'an unproved one beside a password',
      { identityProved: false },
      'partner',
      false,
    ],
    [
      'an unproved one alone, of a provider whose accounts count as verified',
      { identityProved: false, passwordHash: undefined },
      'partner',
      true,
    ],
    [
      'an unproved one alone, of another provider',
      { identityProved: false, passwordHash: undefined },
      'acme',
      false,
    ],
  ] as const)('links %s', (_name, members, alias, verified) => {
    const { planned } = plan({
      ...members,
      upstreamLinks: [{ alias, subject: '1' }],
    });
    expect(planned.links).toEqual([expect.objectContaining({ verified })]);
  });

  it('asks an account without a password for no new one', () => {
    const { planned, leftOut } = plan({
      passwordHash: undefined,
      upstreamLinks: [{ alias: 'partner', subject: '1' }],
      requiredActions: ['update_password', 'setup_mfa'],
    });
    expect(planned.requiredActions).toEqual(['setup_mfa']);
    expect(leftOut).toEqual([
      {
        member: 'required_actions',
        name: 'update_password',
        reason: 'no_password',
      },
    ]);
  });

  it('leaves the default groups to an account whose record has no groups', () => {
    expect(plan({ roles: [] }).planned).toMatchObject({
      groups: [],
      notGroups: [],
    });
    expect(plan({ groups: [] }).planned).toMatchObject({
      groups: [],
      notGroups: ['group-all'],
    });
    expect(plan({ groups: ['everyone'] }).planned).toMatchObject({
      groups: ['group-all'],
      notGroups: [],
    });
  });
});

describe('issuerOf', () => {
  it('reads the issuer of a stored provider config, and none of another', () => {
    expect(issuerOf({ issuer: PARTNER })).toBe(PARTNER);
    for (const config of [null, {}, { issuer: 7 }, 'text'])
      expect(issuerOf(config)).toBe(undefined);
  });
});
