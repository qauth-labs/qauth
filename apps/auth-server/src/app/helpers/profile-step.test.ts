import {
  DEFAULT_DISPLAY_NAME_FIELD,
  type ProfileField,
} from '@qauth-labs/shared-user-profile';
import type { FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { keptPersonalData, keptStep, PROFILE_STEP } from './interaction-record';
import {
  asksProfileOfPeople,
  createServerAccountProfiles,
  profileFormField,
  profileStepPersonal,
  readProfileForm,
  shownProfileStep,
} from './profile-step';
import { emitUserEvent } from './user-events';

vi.mock('./user-events', () => ({ emitUserEvent: vi.fn() }));

/**
 * The `profile` step's server side (#1506): the fields and the values its page
 * shows, what an answer stores and refuses, and what the interaction keeps of
 * it, against fakes of the policy store and the repository. The engine's
 * rules are its library's (`profile.test.ts`), and the whole sign-in is
 * `profile-step.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const USER = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const TX = { name: 'tx' };
const REQUEST = { id: 'request-1' } as FastifyRequest;

beforeEach(() => vi.mocked(emitUserEvent).mockReset());

const field = (overrides: Partial<ProfileField>): ProfileField => ({
  name: 'nickname',
  label: 'Nickname',
  help: null,
  type: 'text',
  required: false,
  editor: 'user',
  validators: [],
  ...overrides,
});

const DEPARTMENT = field({
  name: 'department',
  label: 'Department',
  help: 'Your team.',
  required: true,
  validators: [{ kind: 'length', min: 2, max: 16 }],
});
const NICKNAME = field({});
const BADGE = field({
  name: 'badge',
  label: 'Badge',
  required: true,
  editor: 'admin',
});
const FIELDS = [DEPARTMENT, NICKNAME, BADGE];

interface Row {
  readonly key: string;
  readonly source: string;
  readonly value: string;
  readonly expiresAt: number | null;
}
const row = (
  key: string,
  source: string,
  value: string,
  expiresAt: number | null = null
): Row => ({
  key,
  source,
  value,
  expiresAt,
});

function serverWith(
  options: {
    fields?: readonly ProfileField[];
    rows?: readonly Row[];
    gone?: boolean;
    /** The first and last name an admin gave the account: none, unless a case says otherwise. */
    names?: { firstName: string | null; lastName: string | null };
    request?: FastifyRequest | null;
  } = {}
) {
  const writes: string[] = [];
  const transactions: unknown[] = [];
  const server = {
    policyStore: {
      get: async () => ({
        policies: { userProfile: { fields: options.fields ?? FIELDS } },
      }),
    },
    db: {
      transaction: async (run: (tx: unknown) => Promise<unknown>) => run(TX),
    },
    repositories: {
      users: {
        findById: async (_realmId: string, _userId: string, tx?: unknown) => {
          transactions.push(tx);
          return options.names ?? { firstName: null, lastName: null };
        },
      },
      userAttributes: {
        listForAccount: async (
          realmId: string,
          userId: string,
          tx?: unknown
        ) => {
          transactions.push(tx);
          return realmId === REALM && userId === USER
            ? (options.rows ?? [])
            : [];
        },
        setProfileValue: async (
          realmId: string,
          userId: string,
          key: string,
          source: string,
          value: string | null,
          tx: unknown
        ) => {
          transactions.push(tx);
          writes.push(
            `${realmId === REALM && userId === USER} ${key} ${source} ${value}`
          );
          return options.gone !== true;
        },
      },
    },
  } as never;
  const profiles = createServerAccountProfiles(server, {
    requestOf: () =>
      options.request === null ? undefined : (options.request ?? REQUEST),
  });
  return { server, writes, transactions, profiles };
}

describe('a field as the step carries it', () => {
  it('names what the page needs to ask for the value, and no help the schema does not have', () => {
    expect(profileFormField(DEPARTMENT)).toEqual({
      name: 'department',
      label: 'Department',
      help: 'Your team.',
      type: 'text',
      required: true,
      min_length: 2,
      max_length: 16,
    });
    expect(profileFormField(NICKNAME)).toEqual({
      name: 'nickname',
      label: 'Nickname',
      type: 'text',
      required: false,
      max_length: 255,
    });
    expect(
      profileFormField(field({ validators: [{ kind: 'url' }] }))
    ).toMatchObject({
      format: 'url',
    });
  });

  it('gives a date its bounds and a choice its options', () => {
    expect(
      profileFormField(
        field({
          type: 'date',
          validators: [{ kind: 'dateRange', min: '1900-01-01', max: null }],
        })
      )
    ).toEqual({
      name: 'nickname',
      label: 'Nickname',
      type: 'date',
      required: false,
      min: '1900-01-01',
    });
    expect(
      profileFormField(
        field({
          type: 'choice',
          validators: [
            {
              kind: 'options',
              options: [{ value: 'eng', label: 'Engineering' }],
            },
          ],
        })
      )
    ).toEqual({
      name: 'nickname',
      label: 'Nickname',
      type: 'choice',
      required: false,
      options: [{ value: 'eng', label: 'Engineering' }],
    });
  });
});

describe('the profile details of an account', () => {
  it('are the fields the person edits alone, with their own values', async () => {
    const { server } = serverWith({
      rows: [
        row('department', 'self_reported', 'Ports'),
        row('badge', 'admin_reported', '7'),
        row('unknown', 'self_reported', 'x'),
      ],
    });
    const form = await readProfileForm(server, REALM, USER);
    expect(form.fields.map(({ name }) => name)).toEqual([
      'department',
      'nickname',
    ]);
    expect(form.values).toEqual({ department: 'Ports' });
    // The admin's required field is not the person's to fill.
    expect(form.incomplete).toBe(false);
  });

  it('show what a provider sent of a field with no value, which does not complete it', async () => {
    const { server } = serverWith({
      rows: [
        row('department', 'oidc_corp', 'Research'),
        row('nickname', 'oidc_corp', 'Ada', Date.now() - 1),
      ],
    });
    const form = await readProfileForm(server, REALM, USER);
    expect(form.values).toEqual({ department: 'Research' });
    expect(form.incomplete).toBe(true);
  });

  it('show no provider value the field refuses, and the person’s own before a provider’s', async () => {
    const { server } = serverWith({
      rows: [
        row('department', 'oidc_corp', 'far longer than sixteen'),
        row('nickname', 'oidc_corp', 'Provider'),
        row('nickname', 'self_reported', 'Own'),
      ],
    });
    expect((await readProfileForm(server, REALM, USER)).values).toEqual({
      nickname: 'Own',
    });
  });

  it('are nothing in a realm whose schema has no field the person edits', async () => {
    const { server, transactions, profiles } = serverWith({ fields: [BADGE] });
    expect(await readProfileForm(server, REALM, USER)).toEqual({
      fields: [],
      values: {},
      incomplete: false,
    });
    expect(transactions).toEqual([]);
    expect(await asksProfileOfPeople(server, REALM)).toBe(false);
    expect(await profiles.required({ realmId: REALM })).toBe(false);
  });

  it('are required once a field the person edits is', async () => {
    expect(await serverWith().profiles.required({ realmId: REALM })).toBe(true);
    const optional = serverWith({ fields: [NICKNAME, BADGE] });
    expect(await optional.profiles.required({ realmId: REALM })).toBe(false);
    expect(await asksProfileOfPeople(optional.server, REALM)).toBe(true);
  });
});

describe('an answer’s values', () => {
  const save = (
    at: ReturnType<typeof serverWith>,
    values: Record<string, string>
  ) => at.profiles.save({ realmId: REALM, userId: USER, values });

  it('are stored as the person’s own word, in one transaction', async () => {
    const at = serverWith({ rows: [row('nickname', 'self_reported', 'Old')] });
    expect(await save(at, { department: ' Ports ', nickname: '' })).toEqual({
      kind: 'saved',
    });
    expect(at.writes).toEqual([
      'true department self_reported Ports',
      'true nickname self_reported null',
    ]);
    expect(at.transactions.every((tx) => tx === TX)).toBe(true);
  });

  it('are refused by name, and then none is stored', async () => {
    const at = serverWith();
    expect(
      await save(at, {
        department: 'x',
        nickname: 'Ada',
        badge: '7',
        role: 'admin',
      })
    ).toEqual({
      kind: 'rejected',
      rejected: [
        { field: 'department', code: 'too_short' },
        { field: 'badge', code: 'read_only' },
        { field: 'role', code: 'unknown' },
      ],
    });
    expect(await save(at, { nickname: 'Ada' })).toEqual({
      kind: 'rejected',
      rejected: [{ field: 'department', code: 'required' }],
    });
    expect(at.writes).toEqual([]);
  });

  it('do not take a provider’s value for one the answer leaves out', async () => {
    const at = serverWith({
      rows: [row('department', 'oidc_corp', 'Research')],
    });
    expect(await save(at, {})).toMatchObject({ kind: 'rejected' });
  });

  it('name at most as many refused fields as a schema holds', async () => {
    const unknown = Object.fromEntries(
      Array.from({ length: 64 }, (_, i) => [`x${i}`, '1'])
    );
    const outcome = await save(serverWith(), unknown);
    expect(outcome.kind === 'rejected' && outcome.rejected.length).toBe(64);
  });

  it('record which fields changed, in the transaction that stores them, and never a value (#1094)', async () => {
    const at = serverWith({ rows: [row('nickname', 'self_reported', 'Ada')] });
    expect(await save(at, { department: 'Ports', nickname: 'Ada' })).toEqual({
      kind: 'saved',
    });
    expect(vi.mocked(emitUserEvent).mock.calls).toEqual([
      [
        REQUEST,
        'urn:qauth:event:user.profile_changed:v1-rc.0',
        { fields: ['department'] },
        { tx: TX, realmId: REALM, userId: USER, actor: 'user' },
      ],
    ]);
    // Nothing changed, or nothing stored: nothing to record.
    vi.mocked(emitUserEvent).mockClear();
    const held = serverWith({
      rows: [row('department', 'self_reported', 'Ports')],
    });
    expect(await save(held, { department: 'Ports' })).toEqual({
      kind: 'saved',
    });
    await save(serverWith(), { department: 'x' });
    await save(serverWith({ gone: true }), { department: 'Ports' });
    expect(emitUserEvent).not.toHaveBeenCalled();
    // A change nobody could be told of is not made.
    await expect(
      save(serverWith({ request: null }), { department: 'Ports' })
    ).rejects.toThrow('outside the request');
  });

  it('say the account is gone when no row was written for it', async () => {
    expect(
      await save(serverWith({ gone: true }), { department: 'Ports' })
    ).toEqual({
      kind: 'gone',
    });
  });
});

describe('the display name (#1094)', () => {
  const REQUIRED: ProfileField = {
    ...DEFAULT_DISPLAY_NAME_FIELD,
    required: true,
  };
  const ADA = { firstName: 'Ada', lastName: 'Lovelace' };
  const save = (
    at: ReturnType<typeof serverWith>,
    values: Record<string, string>
  ) => at.profiles.save({ realmId: REALM, userId: USER, values });

  it('is asked of an account with no name once the realm requires it, and not while it does not', async () => {
    const required = serverWith({ fields: [REQUIRED] });
    expect(await readProfileForm(required.server, REALM, USER)).toMatchObject({
      values: {},
      incomplete: true,
    });
    const optional = serverWith({ fields: [DEFAULT_DISPLAY_NAME_FIELD] });
    expect(
      (await readProfileForm(optional.server, REALM, USER)).incomplete
    ).toBe(false);
    const given = serverWith({
      fields: [REQUIRED],
      rows: [row('name', 'self_reported', 'Ada')],
    });
    expect(await readProfileForm(given.server, REALM, USER)).toMatchObject({
      values: { name: 'Ada' },
      incomplete: false,
    });
  });

  it('is the first and last name an admin gave until the person gives one, and is then not missing', async () => {
    const at = serverWith({ fields: [REQUIRED], names: ADA });
    expect(await readProfileForm(at.server, REALM, USER)).toMatchObject({
      values: { name: 'Ada Lovelace' },
      incomplete: false,
    });
    expect(await save(at, {})).toEqual({ kind: 'saved' });
    expect(at.writes).toEqual([]);
    expect(await save(at, { name: 'Countess Ada' })).toEqual({ kind: 'saved' });
    expect(at.writes).toEqual(['true name self_reported Countess Ada']);
    // The form starts with the admin's name: sent back as it was, it stays the
    // admin's, and nothing changed.
    vi.mocked(emitUserEvent).mockClear();
    const same = serverWith({ fields: [REQUIRED], names: ADA });
    expect(await save(same, { name: ' Ada Lovelace ' })).toEqual({
      kind: 'saved',
    });
    expect(same.writes).toEqual([]);
    expect(emitUserEvent).not.toHaveBeenCalled();
    // A name the field refuses is no value of it.
    const long = serverWith({
      fields: [REQUIRED],
      names: { ...ADA, lastName: 'L'.repeat(100) },
    });
    expect(await readProfileForm(long.server, REALM, USER)).toMatchObject({
      values: {},
      incomplete: true,
    });
  });

  it('is asked again once the realm gave the field to the person: an admin’s word is no longer it', async () => {
    const at = serverWith({
      fields: [REQUIRED],
      rows: [row('name', 'admin_reported', 'Ada')],
    });
    expect(await readProfileForm(at.server, REALM, USER)).toMatchObject({
      values: {},
      incomplete: true,
    });
    // The same text, said by the person, is written: until then no app is told it.
    expect(await save(at, { name: 'Ada' })).toEqual({ kind: 'saved' });
    expect(at.writes).toEqual(['true name self_reported Ada']);
  });

  it('starts as what a provider sent, which the person has not said yet', async () => {
    const at = serverWith({
      fields: [REQUIRED],
      rows: [row('name', 'oidc_corp', 'A. Lovelace')],
    });
    expect(await readProfileForm(at.server, REALM, USER)).toMatchObject({
      values: { name: 'A. Lovelace' },
      incomplete: true,
    });
  });

  it.each([
    ['an empty one', '', 'required'],
    ['a blank one', ' \t ', 'required'],
    ['one of 101 characters', 'é'.repeat(101), 'too_long'],
    ['one with a control character', 'Ada\u0007Lovelace', 'invalid_format'],
    ['one with a line break', 'Ada\nLovelace', 'invalid_format'],
    [
      'one that turns the text around it',
      'Ada\u202eLovelace',
      'invalid_format',
    ],
  ])('is refused as %s, and nothing is stored', async (_label, name, code) => {
    const at = serverWith({ fields: [REQUIRED] });
    expect(await save(at, { name })).toEqual({
      kind: 'rejected',
      rejected: [{ field: 'name', code }],
    });
    expect(at.writes).toEqual([]);
  });

  it('may be left empty while it is optional, and is stored in NFC', async () => {
    const at = serverWith({ fields: [DEFAULT_DISPLAY_NAME_FIELD] });
    expect(await save(at, { name: '' })).toEqual({ kind: 'saved' });
    expect(at.writes).toEqual([]);
    expect(await save(at, { name: ' Zoe\u0308 ' })).toEqual({ kind: 'saved' });
    expect(at.writes).toEqual(['true name self_reported Zo\u00eb']);
  });
});

describe('what the interaction keeps of the step', () => {
  const step = {
    name: PROFILE_STEP,
    params: { purpose: 'missing', fields: [profileFormField(DEPARTMENT)] },
    alternatives: [],
  };
  const rejected = {
    ...step,
    params: { ...step.params, rejected: [{ field: 'department' }] },
  };

  it('is no field and no known value', () => {
    expect(keptStep(step)).toEqual({
      ...step,
      params: { purpose: 'missing', fields: [] },
    });
    expect(
      keptPersonalData(step, {
        identifier: 'ada@example.com',
        values: { department: 'Ports' },
      })
    ).toEqual({ identifier: 'ada@example.com' });
  });

  it('is what a refused answer typed, while it is small', () => {
    const typed = { values: { department: 'x' } };
    expect(keptPersonalData(rejected, typed)).toEqual(typed);
    expect(
      keptPersonalData(rejected, { values: { department: 'x'.repeat(9_000) } })
    ).toEqual({});
  });

  it('is shown with the realm’s fields and the account’s values as they are now', async () => {
    const { server } = serverWith({
      rows: [row('department', 'self_reported', 'Ports')],
    });
    const shown = await shownProfileStep(server, REALM, keptStep(step));
    expect(shown.params['fields']).toEqual([
      profileFormField(DEPARTMENT),
      profileFormField(NICKNAME),
    ]);
    expect(shown.params['purpose']).toBe('missing');
    expect(
      await profileStepPersonal(server, REALM, USER, {
        identifier: 'a@example.com',
      })
    ).toEqual({ identifier: 'a@example.com', values: { department: 'Ports' } });
    // What the person typed stays theirs to correct.
    const typed = { values: { department: 'x' } };
    expect(await profileStepPersonal(server, REALM, USER, typed)).toBe(typed);
    // Any other step is as it is kept.
    const other = { name: 'other', params: {}, alternatives: [] };
    expect(await shownProfileStep(server, REALM, other)).toBe(other);
  });
});
