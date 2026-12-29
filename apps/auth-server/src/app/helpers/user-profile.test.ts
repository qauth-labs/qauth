import {
  DEFAULT_DISPLAY_NAME_FIELD,
  type ProfileField,
} from '@qauth-labs/shared-user-profile';
import { describe, expect, it } from 'vitest';

import {
  accountProfileOf,
  changeProfile,
  PROFILE_CHANGE_REFUSED_MESSAGE,
  profileChangeRefusal,
  profileRowsOf,
} from './user-profile';

/**
 * An account's profile values (#697): which attribute rows are one, the
 * schema's fields with their values, the refusal a change is answered with,
 * and the write, against fakes of the policy store and the repository. The
 * database function is held by `database-users.integration.test.ts` and the
 * routes by `admin-user-profile.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const USER = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const TX = { name: 'tx' } as never;

const FIELDS: ProfileField[] = [
  {
    name: 'department',
    label: 'Department',
    help: null,
    type: 'text',
    required: true,
    editor: 'admin',
    validators: [{ kind: 'length', min: 2, max: 16 }],
  },
  {
    name: 'nickname',
    label: 'Nickname',
    help: null,
    type: 'text',
    required: false,
    editor: 'user',
    validators: [],
  },
];

function serverWith(
  rows: { key: string; source: string; value: string }[] = [],
  fields: readonly ProfileField[] = FIELDS
) {
  const writes: string[] = [];
  const server = {
    policyStore: {
      get: async () => ({ policies: { userProfile: { fields } } }),
    },
    repositories: {
      userAttributes: {
        listForAccount: async () => rows,
        setProfileValue: async (
          realmId: string,
          userId: string,
          key: string,
          source: string,
          value: string | null
        ) => {
          writes.push(
            `${realmId === REALM ? 'realm' : 'other'} ${key} ${source} ${value}`
          );
          return userId === USER;
        },
      },
    },
  } as never;
  return { server, writes };
}

describe('the profile rows of an account (#697)', () => {
  it('are a profile source’s rows under a name no server-set claim takes', () => {
    expect(
      profileRowsOf([
        { key: 'nickname', source: 'self_reported', value: 'Ada' },
        { key: 'department', source: 'admin_reported', value: 'eng' },
        { key: 'costCenter', source: 'imported', value: '4711' },
        { key: 'email', source: 'self_reported', value: 'ada@example.com' },
        { key: 'department', source: 'oidc_example', value: 'idp' },
      ])
    ).toEqual([
      { key: 'nickname', source: 'self_reported', value: 'Ada' },
      { key: 'department', source: 'admin_reported', value: 'eng' },
      { key: 'costCenter', source: 'imported', value: '4711' },
    ]);
  });

  it('gives each field of the schema its value and who last edited it', () => {
    expect(
      accountProfileOf(FIELDS, [
        { key: 'department', source: 'oidc_example', value: 'idp' },
        { key: 'nickname', source: 'admin_reported', value: 'Countess' },
      ]).map(({ name, value, source }) => ({ name, value, source }))
    ).toEqual([
      { name: 'department', value: null, source: null },
      // Written by an admin while the field was the admin's: still its value.
      { name: 'nickname', value: 'Countess', source: 'admin_reported' },
    ]);
  });
});

describe('a refused profile change (#697)', () => {
  it('names each refused member by its pointer, escaped', () => {
    const refusal = profileChangeRefusal([
      { field: 'nickname', reason: 'read_only' },
      { field: 'a/b~c', reason: 'unknown' },
    ]);
    expect(refusal.statusCode).toBe(422);
    expect(refusal.message).toBe(PROFILE_CHANGE_REFUSED_MESSAGE);
    expect(refusal.fields.map((field) => field.pointer)).toEqual([
      '/profile/nickname',
      '/profile/a~1b~0c',
    ]);
    expect(refusal.fields.map((field) => field.reason)).toEqual([
      'read_only',
      'unknown',
    ]);
  });

  it('points into the account API’s `fields` when asked (#698)', () => {
    const refusal = profileChangeRefusal(
      [{ field: 'nickname', reason: 'too_long' }],
      'fields'
    );
    expect(refusal.fields).toEqual([
      {
        pointer: '/fields/nickname',
        message: 'fields.nickname is longer than the field allows',
        reason: 'too_long',
      },
    ]);
  });
});

describe('a change of profile values (#697)', () => {
  it('writes the editor’s fields under its source, and skips a value already held', async () => {
    const { server, writes } = serverWith([
      { key: 'nickname', source: 'self_reported', value: 'Ada' },
    ]);
    expect(
      await changeProfile(server, {
        realmId: REALM,
        userId: USER,
        editor: 'user',
        change: { nickname: 'Ada' },
        tx: TX,
      })
    ).toEqual([]);
    expect(
      await changeProfile(server, {
        realmId: REALM,
        userId: USER,
        editor: 'admin',
        change: { department: 'eng' },
        tx: TX,
      })
    ).toEqual(['department']);
    expect(writes).toEqual(['realm department admin_reported eng']);
  });

  it('writes the text the other editor wrote before, as this editor’s word (#1094)', async () => {
    const { server, writes } = serverWith([
      { key: 'department', source: 'self_reported', value: 'eng' },
    ]);
    const change = { department: 'eng' };
    expect(
      await changeProfile(server, {
        realmId: REALM,
        userId: USER,
        editor: 'admin',
        change,
        tx: TX,
      })
    ).toEqual(['department']);
    expect(writes).toEqual(['realm department admin_reported eng']);
  });

  it('writes nothing when one member is refused', async () => {
    const { server, writes } = serverWith();
    for (const [editor, change] of [
      ['admin', { department: 'eng', nickname: 'Ada' }],
      ['user', { nickname: 'Ada', department: 'eng' }],
      ['admin', { department: 'e' }],
      ['admin', { department: null }],
    ] as const) {
      await expect(
        changeProfile(server, {
          realmId: REALM,
          userId: USER,
          editor,
          change,
          tx: TX,
        })
      ).rejects.toMatchObject({ statusCode: 422 });
    }
    expect(writes).toEqual([]);
  });

  it('refuses an admin a name the display name field refuses, where an admin edits it (#1094)', async () => {
    const field: ProfileField = {
      ...DEFAULT_DISPLAY_NAME_FIELD,
      required: true,
      editor: 'admin',
    };
    const { server, writes } = serverWith([], [field]);
    const change = (name: string) =>
      changeProfile(server, {
        realmId: REALM,
        userId: USER,
        editor: 'admin',
        change: { name },
        tx: TX,
      });
    for (const [name, reason] of [
      ['', 'required'],
      ['  ', 'invalid_format'],
      ['x'.repeat(101), 'too_long'],
      ['Ada\u0000Lovelace', 'invalid_format'],
    ] as const) {
      await expect(change(name), JSON.stringify(name)).rejects.toMatchObject({
        statusCode: 422,
        fields: [expect.objectContaining({ pointer: '/profile/name', reason })],
      });
    }
    expect(writes).toEqual([]);
    expect(await change('Zoe\u0308')).toEqual(['name']);
    expect(writes).toEqual(['realm name admin_reported Zo\u00eb']);
  });

  it('answers 404 for an account the function does not find', async () => {
    const { server } = serverWith();
    await expect(
      changeProfile(server, {
        realmId: REALM,
        userId: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e99',
        editor: 'admin',
        change: { department: 'eng' },
        tx: TX,
      })
    ).rejects.toMatchObject({ statusCode: 404 });
  });
});
