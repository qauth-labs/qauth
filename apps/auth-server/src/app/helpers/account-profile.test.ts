import {
  DEFAULT_DISPLAY_NAME_FIELD,
  type ProfileField,
} from '@qauth-labs/shared-user-profile';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// Which verified row QAuth stands behind is `email-claims.test.ts`'s subject;
// here it is a lever.
vi.mock('./trusted-attributes', () => ({ trustedAttributeOf: vi.fn() }));
vi.mock('./user-events', () => ({ emitUserEvent: vi.fn() }));

import {
  profileEntityTag,
  profileFieldView,
  readAccountProfile,
  updateAccountProfile,
} from './account-profile';
import { trustedAttributeOf } from './trusted-attributes';
import { emitUserEvent } from './user-events';

/**
 * A person's own profile (#698) against fakes of the policy store and the
 * repositories: what each field says of itself, what a change writes, and
 * what refuses one. The routes are held by
 * `account-profile.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const USER = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const OWNER = { realmId: REALM, userId: USER };
const REQUEST = {
  jwtPayload: { clientId: 'account-console' },
} as unknown as FastifyRequest;

const FIELDS: ProfileField[] = [
  {
    name: 'nickname',
    label: 'Nickname',
    help: 'What the team calls you.',
    type: 'text',
    required: true,
    editor: 'user',
    validators: [{ kind: 'length', min: 2, max: 16 }],
  },
  {
    name: 'website',
    label: 'Website',
    help: null,
    type: 'text',
    required: false,
    editor: 'user',
    validators: [{ kind: 'length', min: 0, max: 100 }, { kind: 'url' }],
  },
  {
    name: 'birthdate',
    label: 'Date of birth',
    help: null,
    type: 'date',
    required: false,
    editor: 'user',
    validators: [{ kind: 'dateRange', min: '1900-01-01', max: null }],
  },
  {
    name: 'department',
    label: 'Department',
    help: null,
    type: 'choice',
    required: false,
    editor: 'admin',
    validators: [
      {
        kind: 'options',
        options: [
          { value: 'eng', label: 'Engineering' },
          { value: 'ops', label: 'Operations' },
        ],
      },
    ],
  },
];

interface Row {
  key: string;
  source: string;
  value: string;
  verified: boolean;
  expiresAt: number | null;
}

const row = (
  key: string,
  source: string,
  value: string,
  verified = false
): Row => ({
  key,
  source,
  value,
  verified,
  expiresAt: null,
});

/** A server whose account holds `rows`; `writes` lists what was written, in order. */
function serverWith(
  rows: Row[],
  options: {
    readonly account?: boolean;
    readonly fields?: readonly ProfileField[];
    readonly names?: { firstName: string | null; lastName: string | null };
  } = {}
) {
  const writes: string[] = [];
  const locks: string[] = [];
  const server = {
    db: { transaction: (run: (tx: unknown) => unknown) => run({ name: 'tx' }) },
    policyStore: {
      get: async () => ({
        policies: { userProfile: { fields: options.fields ?? FIELDS } },
      }),
    },
    repositories: {
      users: {
        findById: async () =>
          options.names ?? { firstName: null, lastName: null },
      },
      userCredentials: {
        lockUser: async (realmId: string, userId: string) => {
          locks.push(`${realmId} ${userId}`);
          return options.account !== false;
        },
      },
      userAttributes: {
        listForAccount: async () => rows,
        setProfileValue: async (
          _realmId: string,
          _userId: string,
          key: string,
          source: string,
          value: string | null
        ) => {
          writes.push(`${key} ${source} ${value}`);
          const kept = rows.filter((held) => held.key !== key || held.verified);
          rows.splice(0, rows.length, ...kept);
          if (value !== null) rows.push(row(key, source, value));
          return true;
        },
      },
      groups: { listOfAccount: async () => [{ id: 'g', name: 'Research' }] },
    },
  } as unknown as FastifyInstance;
  return { server, writes, locks };
}

const always = () => true;

beforeEach(() => {
  vi.mocked(trustedAttributeOf).mockReset().mockResolvedValue(undefined);
  vi.mocked(emitUserEvent).mockReset();
});

describe('a field of the profile (#698)', () => {
  it('carries its rules, and leaves out those the realm sets none of', async () => {
    const { server } = serverWith([row('department', 'admin_reported', 'eng')]);
    const { fields, groups } = await readAccountProfile(server, OWNER);
    expect(fields).toEqual([
      {
        name: 'nickname',
        label: 'Nickname',
        help: 'What the team calls you.',
        type: 'text',
        required: true,
        editable: true,
        verified: false,
        minLength: 2,
        maxLength: 16,
        value: null,
      },
      {
        name: 'website',
        label: 'Website',
        type: 'text',
        required: false,
        editable: true,
        verified: false,
        maxLength: 100,
        format: 'url',
        value: null,
      },
      {
        name: 'birthdate',
        label: 'Date of birth',
        type: 'date',
        required: false,
        editable: true,
        verified: false,
        maxLength: 10,
        min: '1900-01-01',
        value: null,
      },
      {
        name: 'department',
        label: 'Department',
        type: 'choice',
        required: false,
        editable: false,
        verified: false,
        maxLength: 3,
        options: [
          { value: 'eng', label: 'Engineering' },
          { value: 'ops', label: 'Operations' },
        ],
        value: 'eng',
      },
    ]);
    expect(groups).toEqual([{ id: 'g', name: 'Research' }]);
    // No verified row is there, so none is asked for.
    expect(trustedAttributeOf).not.toHaveBeenCalled();
  });

  it('shows the verified value in place of the person’s own, and is read only', () => {
    expect(
      profileFieldView(FIELDS[2] as ProfileField, '1990-01-01', '1815-12-10')
    ).toMatchObject({
      editable: false,
      verified: true,
      value: '1815-12-10',
    });
  });

  it('is the person’s own again once the verified row no longer stands', async () => {
    // A verified row whose issuer the realm stopped trusting, or that expired.
    const { server } = serverWith([
      row('birthdate', 'wallet', '1815-12-10', true),
      row('birthdate', 'self_reported', '1990-01-01'),
    ]);
    const { fields } = await readAccountProfile(server, OWNER);
    expect(trustedAttributeOf).toHaveBeenCalledTimes(1);
    expect(fields[2]).toMatchObject({
      editable: true,
      verified: false,
      value: '1990-01-01',
    });
  });
});

describe('a change of the profile (#698)', () => {
  it('writes the person’s fields as self-reported, under the account’s lock, and answers the new profile', async () => {
    const { server, writes, locks } = serverWith([
      row('nickname', 'imported', 'Ada'),
    ]);
    const result = await updateAccountProfile(server, REQUEST, OWNER, {
      change: { nickname: 'Countess', website: null },
      precondition: always,
    });
    expect(locks).toEqual([`${REALM} ${USER}`]);
    // The website is empty already: it is not written again.
    expect(writes).toEqual(['nickname self_reported Countess']);
    expect(result).toMatchObject({
      kind: 'updated',
      profile: {
        fields: [{ name: 'nickname', value: 'Countess' }, {}, {}, {}],
      },
    });
  });

  it('refuses a server-set claim, an admin’s field, a verified one and a wrong value, and writes nothing', async () => {
    vi.mocked(trustedAttributeOf).mockResolvedValue('1815-12-10');
    const { server, writes } = serverWith([
      row('birthdate', 'wallet', '1815-12-10', true),
    ]);
    await expect(
      updateAccountProfile(server, REQUEST, OWNER, {
        change: {
          nickname: 'Countess',
          email: 'ada@example.com',
          emailVerified: 'true',
          sub: 'someone-else',
          firstName: 'Ada',
          department: 'ops',
          birthdate: '1990-01-01',
          website: 'javascript:alert(1)',
        },
        precondition: always,
      })
    ).rejects.toMatchObject({
      statusCode: 422,
      fields: [
        { pointer: '/fields/email', reason: 'unknown' },
        { pointer: '/fields/emailVerified', reason: 'unknown' },
        { pointer: '/fields/sub', reason: 'unknown' },
        { pointer: '/fields/firstName', reason: 'unknown' },
        { pointer: '/fields/department', reason: 'read_only' },
        { pointer: '/fields/birthdate', reason: 'read_only' },
        { pointer: '/fields/website', reason: 'invalid_format' },
      ].map((field) => expect.objectContaining(field)),
    });
    expect(writes).toEqual([]);
  });

  it('refuses to empty a required field', async () => {
    const { server, writes } = serverWith([
      row('nickname', 'self_reported', 'Ada'),
    ]);
    await expect(
      updateAccountProfile(server, REQUEST, OWNER, {
        change: { nickname: null },
        precondition: always,
      })
    ).rejects.toMatchObject({
      fields: [
        expect.objectContaining({
          pointer: '/fields/nickname',
          reason: 'required',
        }),
      ],
    });
    expect(writes).toEqual([]);
  });

  it('writes nothing when the fields changed since, or the account is gone', async () => {
    const { server, writes } = serverWith([
      row('nickname', 'self_reported', 'Ada'),
    ]);
    const seen: unknown[] = [];
    expect(
      await updateAccountProfile(server, REQUEST, OWNER, {
        change: { nickname: 'Countess' },
        precondition: (current) => {
          seen.push(current.fields[0]?.value);
          return false;
        },
      })
    ).toEqual({ kind: 'precondition_failed' });
    expect(seen).toEqual(['Ada']);
    const gone = serverWith([], { account: false });
    expect(
      await updateAccountProfile(gone.server, REQUEST, OWNER, {
        change: { nickname: 'Countess' },
        precondition: always,
      })
    ).toEqual({ kind: 'gone' });
    expect([...writes, ...gone.writes]).toEqual([]);
  });
});

describe('the display name (#1094)', () => {
  const fields = [DEFAULT_DISPLAY_NAME_FIELD];
  const ADA = { firstName: 'Ada', lastName: 'Lovelace' };
  const change = (at: ReturnType<typeof serverWith>, name: string | null) =>
    updateAccountProfile(at.server, REQUEST, OWNER, {
      change: { name },
      precondition: always,
    });

  it('is the person’s to change, and the event names it', async () => {
    const at = serverWith([], { fields });
    expect((await readAccountProfile(at.server, OWNER)).fields).toEqual([
      {
        name: 'name',
        label: 'Name',
        help: 'The apps you sign in to may show it to other people.',
        type: 'text',
        required: false,
        editable: true,
        verified: false,
        minLength: 1,
        maxLength: 100,
        value: null,
      },
    ]);
    // Stored in NFC, whatever form it was typed in.
    expect(await change(at, 'Zoe\u0308')).toMatchObject({
      profile: { fields: [{ value: 'Zo\u00eb' }] },
    });
    expect(at.writes).toEqual(['name self_reported Zo\u00eb']);
    expect(vi.mocked(emitUserEvent).mock.calls[0]?.[2]).toEqual({
      fields: ['name'],
    });
  });

  it('shows the first and last name an admin gave until the person gives their own', async () => {
    const at = serverWith([], { fields, names: ADA });
    expect((await readAccountProfile(at.server, OWNER)).fields[0]?.value).toBe(
      'Ada Lovelace'
    );
    await change(at, 'Countess Ada');
    expect((await readAccountProfile(at.server, OWNER)).fields[0]?.value).toBe(
      'Countess Ada'
    );
    // Emptied, it is the admin's word again: what the apps are told.
    await change(at, null);
    expect((await readAccountProfile(at.server, OWNER)).fields[0]?.value).toBe(
      'Ada Lovelace'
    );
    expect(at.writes).toEqual([
      'name self_reported Countess Ada',
      'name self_reported null',
    ]);
  });

  it('is the person’s own word beside a credential’s, as apps are told it, and theirs to change', async () => {
    vi.mocked(trustedAttributeOf).mockResolvedValue('Augusta Ada King');
    const at = serverWith(
      [
        row('name', 'wallet', 'Augusta Ada King', true),
        row('name', 'self_reported', 'Ada'),
      ],
      { fields }
    );
    expect(
      (await readAccountProfile(at.server, OWNER)).fields[0]
    ).toMatchObject({
      value: 'Ada',
      editable: true,
      verified: false,
    });
    expect(await change(at, 'Countess Ada')).toMatchObject({ kind: 'updated' });
    expect(at.writes).toEqual(['name self_reported Countess Ada']);
  });

  it.each([
    ['a blank one', '   ', 'invalid_format'],
    ['one nobody sees', '\u2800', 'invalid_format'],
    ['one of 101 characters', 'é'.repeat(101), 'too_long'],
    ['one with a control character', 'Ada\u0000Lovelace', 'invalid_format'],
  ])(
    'is refused as %s, and nothing is written',
    async (_label, name, reason) => {
      const at = serverWith([row('name', 'self_reported', 'Ada')], { fields });
      await expect(change(at, name)).rejects.toMatchObject({
        statusCode: 422,
        fields: [expect.objectContaining({ pointer: '/fields/name', reason })],
      });
      expect(at.writes).toEqual([]);
    }
  );

  it('is not emptied while the realm requires it', async () => {
    const at = serverWith([row('name', 'self_reported', 'Ada')], {
      fields: [{ ...DEFAULT_DISPLAY_NAME_FIELD, required: true }],
    });
    await expect(change(at, null)).rejects.toMatchObject({
      fields: [
        expect.objectContaining({
          pointer: '/fields/name',
          reason: 'required',
        }),
      ],
    });
    expect(at.writes).toEqual([]);
  });
});

describe('the event of a change of the profile (#698)', () => {
  const change = { nickname: 'Countess', website: null };

  it('names the changed fields, the app and the person, in the change’s transaction, with no value', async () => {
    const { server } = serverWith([row('nickname', 'self_reported', 'Ada')]);
    await updateAccountProfile(server, REQUEST, OWNER, {
      change,
      precondition: always,
    });
    // The website was empty already, so it did not change.
    expect(vi.mocked(emitUserEvent).mock.calls).toEqual([
      [
        REQUEST,
        'urn:qauth:event:user.profile_changed:v1-rc.0',
        { fields: ['nickname'] },
        {
          tx: { name: 'tx' },
          realmId: REALM,
          userId: USER,
          clientId: 'account-console',
          actor: 'user',
        },
      ],
    ]);
  });

  it('carries the act chain of a delegated token', async () => {
    const act = { sub: 'support-agent' };
    const delegated = {
      jwtPayload: { clientId: 'agent', act },
    } as unknown as FastifyRequest;
    const { server } = serverWith([]);
    await updateAccountProfile(server, delegated, OWNER, {
      change,
      precondition: always,
    });
    expect(vi.mocked(emitUserEvent).mock.calls[0]?.[3]).toMatchObject({
      clientId: 'agent',
      act,
    });
  });

  it('is not recorded when nothing changed, or the change was refused', async () => {
    const { server } = serverWith([
      row('nickname', 'self_reported', 'Countess'),
    ]);
    await updateAccountProfile(server, REQUEST, OWNER, {
      change,
      precondition: always,
    });
    await updateAccountProfile(server, REQUEST, OWNER, {
      change,
      precondition: () => false,
    });
    await expect(
      updateAccountProfile(server, REQUEST, OWNER, {
        change: { nickname: 'C' },
        precondition: always,
      })
    ).rejects.toMatchObject({ statusCode: 422 });
    expect(emitUserEvent).not.toHaveBeenCalled();
  });
});

describe('the profile’s ETag (#698)', () => {
  it('follows the fields and their values, not the groups', async () => {
    const { server } = serverWith([row('nickname', 'self_reported', 'Ada')]);
    const profile = await readAccountProfile(server, OWNER);
    const tag = profileEntityTag(profile);
    expect(tag).toMatch(/^"[A-Za-z0-9_-]{43}"$/);
    expect(profileEntityTag({ ...profile, groups: [] } as never)).toBe(tag);
    const { server: changed } = serverWith([
      row('nickname', 'self_reported', 'Countess'),
    ]);
    expect(profileEntityTag(await readAccountProfile(changed, OWNER))).not.toBe(
      tag
    );
  });
});
