import { describe, expect, it } from 'vitest';

import { profileSchemaProblems } from './problems';
import {
  DEFAULT_DISPLAY_NAME_FIELD,
  DISPLAY_NAME_MAX_LENGTH,
  type ProfileField,
} from './schema';
import {
  assertedProfileValue,
  missingRequiredFields,
  profileSourceOf,
  profileValueOf,
  profileValueProblem,
  storedProfileText,
  validateProfileChange,
  validateProfileForm,
} from './validate';

const text = (overrides: Partial<ProfileField> = {}): ProfileField => ({
  name: 'department',
  label: 'Department',
  help: null,
  type: 'text',
  required: false,
  editor: 'admin',
  validators: [],
  ...overrides,
});

describe('profileValueProblem: the type of a field', () => {
  it('takes one line of text of up to 255 characters', () => {
    expect(profileValueProblem(text(), 'Research')).toBeUndefined();
    expect(profileValueProblem(text(), 'Ç'.repeat(255))).toBeUndefined();
    expect(profileValueProblem(text(), 'a'.repeat(256))).toBe('too_long');
    expect(profileValueProblem(text(), 'two\nlines')).toBe('invalid_format');
    expect(profileValueProblem(text(), ' padded')).toBe('invalid_format');
    expect(profileValueProblem(text(), '<b>bold</b>')).toBe('invalid_format');
    expect(profileValueProblem(text(), 'right\u202eleft')).toBe(
      'invalid_format'
    );
    expect(profileValueProblem(text(), 42 as unknown as string)).toBe(
      'invalid_format'
    );
  });

  it('takes a full date that names a day for a date field', () => {
    const field = text({ type: 'date' });
    expect(profileValueProblem(field, '2024-02-29')).toBeUndefined();
    expect(profileValueProblem(field, '2023-02-29')).toBe('invalid_format');
    expect(profileValueProblem(field, '2024-04-31')).toBe('invalid_format');
    expect(profileValueProblem(field, '2024-13-01')).toBe('invalid_format');
    expect(profileValueProblem(field, '24-01-01')).toBe('invalid_format');
    expect(profileValueProblem(field, '2024-01-01T00:00:00Z')).toBe(
      'invalid_format'
    );
  });

  it('refuses emptying a required field, and takes it for an optional one', () => {
    expect(profileValueProblem(text({ required: true }), null)).toBe(
      'required'
    );
    expect(profileValueProblem(text(), null)).toBeUndefined();
  });
});

describe('profileValueProblem: each validator', () => {
  it('length: between its minimum and maximum, counted in characters', () => {
    const field = text({ validators: [{ kind: 'length', min: 2, max: 4 }] });
    expect(profileValueProblem(field, 'ab')).toBeUndefined();
    expect(profileValueProblem(field, 'çğüş')).toBeUndefined();
    expect(profileValueProblem(field, 'a')).toBe('too_short');
    expect(profileValueProblem(field, 'abcde')).toBe('too_long');
  });

  it('email: a mail address with a dotted domain', () => {
    const field = text({ validators: [{ kind: 'email' }] });
    expect(profileValueProblem(field, 'ada@example.com')).toBeUndefined();
    expect(
      profileValueProblem(field, 'ada@mail.example.co.uk')
    ).toBeUndefined();
    expect(profileValueProblem(field, 'ada@localhost')).toBe('invalid_format');
    expect(profileValueProblem(field, 'ada.example.com')).toBe(
      'invalid_format'
    );
    expect(profileValueProblem(field, 'ada@@example.com')).toBe(
      'invalid_format'
    );
    expect(profileValueProblem(field, 'a da@example.com')).toBe(
      'invalid_format'
    );
  });

  it('url: an http or https URL with a host and no user info', () => {
    const field = text({ validators: [{ kind: 'url' }] });
    expect(
      profileValueProblem(field, 'https://example.com/me')
    ).toBeUndefined();
    expect(profileValueProblem(field, 'http://example.com')).toBeUndefined();
    expect(profileValueProblem(field, 'javascript:alert(1)')).toBe(
      'invalid_format'
    );
    expect(profileValueProblem(field, 'ftp://example.com')).toBe(
      'invalid_format'
    );
    expect(profileValueProblem(field, 'https://user:pw@example.com')).toBe(
      'invalid_format'
    );
    expect(profileValueProblem(field, 'https:example.com')).toBe(
      'invalid_format'
    );
    expect(profileValueProblem(field, 'example.com')).toBe('invalid_format');
  });

  it('dateRange: on or after its start and on or before its end', () => {
    const field = text({
      type: 'date',
      validators: [{ kind: 'dateRange', min: '1900-01-01', max: '2020-12-31' }],
    });
    expect(profileValueProblem(field, '1900-01-01')).toBeUndefined();
    expect(profileValueProblem(field, '2020-12-31')).toBeUndefined();
    expect(profileValueProblem(field, '1899-12-31')).toBe('not_allowed');
    expect(profileValueProblem(field, '2021-01-01')).toBe('not_allowed');
    const open = text({
      type: 'date',
      validators: [{ kind: 'dateRange', min: null, max: null }],
    });
    expect(profileValueProblem(open, '0001-01-01')).toBeUndefined();
  });

  it('options: one of the listed values, never a label', () => {
    const field = text({
      type: 'choice',
      validators: [
        {
          kind: 'options',
          options: [
            { value: 'research', label: 'Research' },
            { value: 'ops', label: 'Operations' },
          ],
        },
      ],
    });
    expect(profileValueProblem(field, 'research')).toBeUndefined();
    expect(profileValueProblem(field, 'Research')).toBe('not_allowed');
    expect(profileValueProblem(field, 'sales')).toBe('not_allowed');
    expect(profileValueProblem(text({ type: 'choice' }), 'research')).toBe(
      'not_allowed'
    );
  });
});

describe('validateProfileChange', () => {
  const fields: ProfileField[] = [
    text({ name: 'department', editor: 'admin', required: true }),
    text({
      name: 'nickname',
      editor: 'user',
      validators: [{ kind: 'length', min: 0, max: 8 }],
    }),
  ];

  it('takes what the editor may edit, and reads an empty string as no value', () => {
    expect(validateProfileChange(fields, { nickname: 'Ada' }, 'user')).toEqual({
      values: { nickname: 'Ada' },
      errors: [],
    });
    expect(validateProfileChange(fields, { nickname: '' }, 'user')).toEqual({
      values: { nickname: null },
      errors: [],
    });
  });

  it('refuses a field the other party edits, in either direction', () => {
    expect(
      validateProfileChange(fields, { department: 'R&D' }, 'user').errors
    ).toEqual([{ field: 'department', reason: 'read_only' }]);
    expect(
      validateProfileChange(fields, { nickname: 'Ada' }, 'admin').errors
    ).toEqual([{ field: 'nickname', reason: 'read_only' }]);
  });

  it('refuses a field the schema does not hold, and a claim the server sets', () => {
    expect(
      validateProfileChange(fields, { email: 'a@b.c', toString: 'x' }, 'user')
    ).toEqual({
      values: {},
      errors: [
        { field: 'email', reason: 'unknown' },
        { field: 'toString', reason: 'unknown' },
      ],
    });
  });

  it('is whole or nothing: one refused member keeps every value out', () => {
    const change = validateProfileChange(
      fields,
      { department: null, nickname: 'Ada' },
      'admin'
    );
    expect(change.values).toEqual({});
    expect(change.errors).toEqual([
      { field: 'department', reason: 'required' },
      { field: 'nickname', reason: 'read_only' },
    ]);
  });

  it('refuses a value that is not text', () => {
    expect(
      validateProfileChange(fields, { nickname: 7 }, 'user').errors
    ).toEqual([{ field: 'nickname', reason: 'invalid_format' }]);
  });
});

describe('profileValueOf', () => {
  const field = { name: 'department', editor: 'admin' as const };

  it('reads the row of the editor’s source', () => {
    expect(
      profileValueOf(field, [
        { key: 'department', source: 'self_reported', value: 'old' },
        { key: 'department', source: 'admin_reported', value: 'Research' },
      ])
    ).toEqual({ value: 'Research', source: 'admin_reported' });
  });

  it('reads the other profile source’s row after the editor changed', () => {
    expect(
      profileValueOf(field, [
        { key: 'department', source: 'self_reported', value: 'Ops' },
      ])
    ).toEqual({ value: 'Ops', source: 'self_reported' });
  });

  it('reads the row an import wrote until somebody edits the value (#1343)', () => {
    const imported = { key: 'department', source: 'imported', value: 'Old' };
    expect(profileValueOf(field, [imported])).toEqual({
      value: 'Old',
      source: 'imported',
    });
    const person = { key: 'department', source: 'self_reported', value: 'Ops' };
    for (const rows of [
      [imported, person],
      [person, imported],
    ]) {
      expect(profileValueOf(field, rows)).toEqual({
        value: 'Ops',
        source: 'self_reported',
      });
    }
  });

  it('never reads an upstream or wallet row as a profile value', () => {
    expect(
      profileValueOf(field, [
        { key: 'department', source: 'oidc_corp', value: 'Upstream' },
        { key: 'department', source: 'wallet', value: 'Wallet' },
      ])
    ).toEqual({ value: null, source: null });
  });
});

describe('missingRequiredFields and profileSourceOf', () => {
  it('lists the required fields the editor may fill that hold no value', () => {
    const fields = [
      text({ name: 'constructor', editor: 'user', required: true }),
      text({ name: 'nickname', editor: 'user', required: true }),
      text({ name: 'department', editor: 'admin', required: true }),
    ];
    expect(
      missingRequiredFields(fields, { nickname: 'Ada' }, 'user').map(
        (field) => field.name
      )
    ).toEqual(['constructor']);
  });

  it('writes the person’s values as self_reported and an admin’s as admin_reported', () => {
    expect(profileSourceOf('user')).toBe('self_reported');
    expect(profileSourceOf('admin')).toBe('admin_reported');
  });
});

describe('validateProfileForm (#1506)', () => {
  const fields = [
    text({ name: 'department', editor: 'user', required: true }),
    text({ name: 'nickname', editor: 'user', required: false }),
    text({ name: 'badge', editor: 'admin', required: true }),
  ];
  const check = (
    form: Record<string, string>,
    current: Record<string, string | null> = {}
  ) => validateProfileForm(fields, current, form, 'user');

  it('takes spaces off both ends, and empties a field sent blank', () => {
    expect(check({ department: ' Ports ', nickname: '   ' })).toEqual({
      values: { department: 'Ports', nickname: null },
      errors: [],
    });
  });

  it('refuses a required field left out with no value, and keeps one that has a value', () => {
    expect(check({ nickname: 'Al' })).toEqual({
      values: {},
      errors: [{ field: 'department', reason: 'required' }],
    });
    expect(check({ nickname: 'Al' }, { department: 'Ports' })).toEqual({
      values: { nickname: 'Al' },
      errors: [],
    });
    // A value the account has does not stand in for one the form empties.
    expect(check({ department: ' ' }, { department: 'Ports' }).errors).toEqual([
      { field: 'department', reason: 'required' },
    ]);
  });

  it('refuses the other editor’s field and one the schema does not hold, by name', () => {
    expect(
      check({ department: 'Ports', badge: '7', role: 'admin' }).errors
    ).toEqual([
      { field: 'badge', reason: 'read_only' },
      { field: 'role', reason: 'unknown' },
    ]);
    // The admin's required field is not the person's to fill.
    expect(check({ department: 'Ports' }).errors).toEqual([]);
  });
});

describe('the display name (#1094)', () => {
  const required: ProfileField = {
    ...DEFAULT_DISPLAY_NAME_FIELD,
    required: true,
  };
  const change = (field: ProfileField, name: unknown) =>
    validateProfileChange([field], { name }, 'user');

  it('is a field any realm may have: optional, and the person’s', () => {
    expect(profileSchemaProblems([DEFAULT_DISPLAY_NAME_FIELD])).toEqual([]);
    expect(DEFAULT_DISPLAY_NAME_FIELD).toMatchObject({
      name: 'name',
      required: false,
      editor: 'user',
    });
  });

  it('takes the names people have, up to 100 characters', () => {
    for (const name of [
      'Ada',
      'Ada Lovelace',
      'José Ñ. Öz-Şahin',
      '李小龍',
      "D'Arcy",
      'X',
      '\u845b\u{e0100}\u57ce',
    ]) {
      expect(change(required, name)).toEqual({ values: { name }, errors: [] });
    }
    const longest = '𝒜'.repeat(DISPLAY_NAME_MAX_LENGTH);
    expect(change(required, longest).errors).toEqual([]);
  });

  it('refuses an empty, a blank, a too long and a control-character one', () => {
    for (const [name, reason] of [
      ['', 'required'],
      [' ', 'invalid_format'],
      ['\u3000', 'invalid_format'],
      ['\u200b', 'invalid_format'],
      ['\u3164', 'invalid_format'],
      // Nothing a person sees: a blank Braille cell, and marks with no letter.
      ['\u2800', 'invalid_format'],
      ['\ufe0f', 'invalid_format'],
      ['\u034f\u0301', 'invalid_format'],
      ['\u{e0100}', 'invalid_format'],
      ['x'.repeat(DISPLAY_NAME_MAX_LENGTH + 1), 'too_long'],
      ['Ada\u0000', 'invalid_format'],
      ['Ada\tLovelace', 'invalid_format'],
      ['Ada\u0085Lovelace', 'invalid_format'],
      ['Ada\u2028Lovelace', 'invalid_format'],
      ['\u202eadA', 'invalid_format'],
      ['<b>Ada</b>', 'invalid_format'],
      [42, 'invalid_format'],
    ] as const) {
      expect(change(required, name), JSON.stringify(name)).toEqual({
        values: {},
        errors: [{ field: 'name', reason }],
      });
    }
    expect(change(DEFAULT_DISPLAY_NAME_FIELD, '')).toEqual({
      values: { name: null },
      errors: [],
    });
  });

  it('is stored in NFC, and counted in it; any other field is stored as it came', () => {
    const typed = 'Zoe\u0308';
    expect(change(required, typed).values).toEqual({ name: 'Zo\u00eb' });
    expect(
      change(required, 'e\u0301'.repeat(DISPLAY_NAME_MAX_LENGTH)).errors
    ).toEqual([]);
    expect(storedProfileText({ name: 'nickname' }, typed)).toBe(typed);
  });
});

describe('assertedProfileValue', () => {
  const field = { name: 'name', editor: 'user' } as const;
  const row = (source: string, value: string, key = 'name') => ({
    key,
    source,
    value,
  });

  it('is the word of the field’s editor, then an import’s', () => {
    const rows = [
      row('admin_reported', 'Admin'),
      row('imported', 'Import'),
      row('self_reported', 'Own'),
    ];
    expect(assertedProfileValue(field, rows)).toBe('Own');
    expect(assertedProfileValue({ ...field, editor: 'admin' }, rows)).toBe(
      'Admin'
    );
    expect(assertedProfileValue(field, rows.slice(0, 2))).toBe('Import');
  });

  it('is never the other editor’s, a provider’s, a wallet’s or another field’s', () => {
    expect(
      assertedProfileValue(field, [
        row('admin_reported', 'Admin'),
        row('oidc_corp', 'Provider'),
        row('wallet', 'Wallet'),
        row('self_reported', 'Nick', 'nickname'),
      ])
    ).toBeUndefined();
  });
});
