import { describe, expect, it } from 'vitest';

import { isProfileSchema, profileSchemaProblems } from './problems';
import { isServerSetClaim, SERVER_SET_CLAIMS } from './schema';

const field = (overrides: Record<string, unknown> = {}) => ({
  name: 'department',
  label: 'Department',
  help: null,
  type: 'text',
  required: false,
  editor: 'admin',
  validators: [],
  ...overrides,
});

const codes = (fields: unknown) =>
  profileSchemaProblems(fields).map((problem) => problem.code);

describe('a field named after a claim the server sets', () => {
  it.each(SERVER_SET_CLAIMS)('refuses %s', (claim) => {
    expect(isServerSetClaim(claim)).toBe(true);
  });

  it.each([
    'email',
    'sub',
    'iss',
    'scope',
    'emailVerified',
    'authTime',
    'clientId',
    'treeId',
    'aud',
    'tokenUse',
    'clientName',
  ])('refuses a field named %s, in any spelling', (name) => {
    expect(profileSchemaProblems([field({ name })])).toEqual([
      {
        path: [0, 'name'],
        code: 'reserved_name',
        message:
          'names a claim the server sets itself, which no profile field may take',
      },
    ]);
  });

  it('takes a name that only starts like one', () => {
    expect(
      codes([field({ name: 'emailAlias' }), field({ name: 'subTeam' })])
    ).toEqual([]);
  });
});

describe('profileSchemaProblems', () => {
  it('takes an empty schema and a schema of every type', () => {
    expect(isProfileSchema([])).toBe(true);
    expect(
      isProfileSchema([
        field({
          validators: [{ kind: 'length', min: 1, max: 32 }, { kind: 'email' }],
        }),
        field({
          name: 'birthdate',
          type: 'date',
          editor: 'user',
          required: true,
          help: 'As on your passport.',
          validators: [{ kind: 'dateRange', min: '1900-01-01', max: null }],
        }),
        field({
          name: 'team',
          type: 'choice',
          validators: [
            { kind: 'options', options: [{ value: 'a.b-c_1', label: 'A' }] },
          ],
        }),
      ])
    ).toBe(true);
  });

  it('refuses a name that is not lower camelCase, and one taken in another case', () => {
    expect(codes([field({ name: 'Department' })])).toEqual(['invalid_name']);
    expect(codes([field({ name: 'given_name' })])).toEqual(['invalid_name']);
    expect(
      codes([field({ name: 'teamName' }), field({ name: 'teamname' })])
    ).toEqual(['duplicate_name']);
  });

  it('refuses a label or help text that is not one line of plain text', () => {
    expect(codes([field({ label: '' })])).toEqual(['invalid_label']);
    expect(codes([field({ label: 'x'.repeat(65) })])).toEqual([
      'invalid_label',
    ]);
    expect(codes([field({ label: '<script>' })])).toEqual(['invalid_label']);
    expect(codes([field({ help: 'two\nlines' })])).toEqual(['invalid_help']);
    expect(codes([field({ help: '' })])).toEqual(['invalid_help']);
  });

  it('refuses an unknown type, editor or member', () => {
    expect(
      codes([field({ type: 'number', editor: 'anyone', extra: 1 })])
    ).toEqual(['unknown_member', 'invalid_type', 'invalid_editor']);
  });

  it('refuses a validator the type does not take, or one repeated', () => {
    expect(
      codes([field({ type: 'date', validators: [{ kind: 'email' }] })])
    ).toEqual(['validator_not_for_type']);
    expect(
      codes([
        field({
          validators: [
            { kind: 'length', min: 0, max: 5 },
            { kind: 'length', min: 0, max: 6 },
          ],
        }),
      ])
    ).toEqual(['validator_repeated']);
    expect(
      codes([field({ validators: [{ kind: 'email' }, { kind: 'url' }] })])
    ).toEqual(['formats_conflict']);
    expect(
      codes([field({ validators: [{ kind: 'pattern', pattern: '(a+)+$' }] })])
    ).toEqual(['unknown_validator']);
  });

  it('refuses a length or a date range that cannot hold a value', () => {
    expect(
      codes([field({ validators: [{ kind: 'length', min: 5, max: 4 }] })])
    ).toEqual(['invalid_length']);
    expect(
      codes([field({ validators: [{ kind: 'length', min: 0, max: 256 }] })])
    ).toEqual(['invalid_length']);
    expect(
      codes([
        field({
          type: 'date',
          validators: [
            { kind: 'dateRange', min: '2020-01-02', max: '2020-01-01' },
          ],
        }),
      ])
    ).toEqual(['invalid_date_range']);
    expect(
      codes([
        field({
          type: 'date',
          validators: [{ kind: 'dateRange', min: '2023-02-29', max: null }],
        }),
      ])
    ).toEqual(['invalid_date_range']);
  });

  it('refuses a choice field with no options, bad options or a repeated value', () => {
    expect(codes([field({ type: 'choice' })])).toEqual(['options_missing']);
    expect(
      codes([
        field({
          type: 'choice',
          validators: [{ kind: 'options', options: [] }],
        }),
      ])
    ).toEqual(['invalid_options']);
    expect(
      codes([
        field({
          type: 'choice',
          validators: [
            { kind: 'options', options: [{ value: 'a b', label: 'A' }] },
          ],
        }),
      ])
    ).toEqual(['invalid_options']);
    expect(
      codes([
        field({
          type: 'choice',
          validators: [
            {
              kind: 'options',
              options: [
                { value: 'a', label: 'A' },
                { value: 'a', label: 'Again' },
              ],
            },
          ],
        }),
      ])
    ).toEqual(['duplicate_option']);
  });

  it('refuses more than 64 fields and anything that is not a list', () => {
    expect(
      codes(
        Array.from({ length: 65 }, (_, index) =>
          field({ name: `field${index}` })
        )
      )
    ).toEqual(['too_many_fields']);
    expect(codes({})).toEqual(['not_a_list']);
    expect(codes([null])).toEqual(['not_a_field']);
  });
});
