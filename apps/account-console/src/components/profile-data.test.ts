import { describe, expect, it } from 'vitest';

import { FAKE_PROFILE } from '../testing/fake-account-realm';
import {
  type ConsoleProfileField,
  consoleProfileOf,
  DETAILS_PREVIEWS,
  detailsChangeOf,
  isChanged,
  isEditedHere,
  profileUpdateInputOf,
  refusalsOf,
  textOf,
} from './profile-data';

/**
 * WHAT THE PROFILE'S DETAILS READ, CHECK AND SEND (#698): the account API's
 * profile as the console takes it, the page's own check of a form, and the
 * input of the page's one action.
 */

const ETAG = '"Vn3"';
const FIELDS = consoleProfileOf(FAKE_PROFILE, ETAG)?.fields ?? [];

const fieldNamed = (name: string): ConsoleProfileField => {
  const field = FIELDS.find((candidate) => candidate.name === name);
  if (field === undefined)
    throw new Error(`the fake profile has no field ${name}`);
  return field;
};

/** The form as it opens, with `typed` over it. */
const formWith = (typed: Record<string, string> = {}) =>
  new Map([
    ...FIELDS.filter(isEditedHere).map(
      (field) => [field.name, textOf(field)] as const
    ),
    ...Object.entries(typed),
  ]);

describe('the profile as the account API answers it', () => {
  it('is read field by field, with the version a change names', () => {
    expect(consoleProfileOf(FAKE_PROFILE, ETAG)).toEqual({
      etag: ETAG,
      ...FAKE_PROFILE,
    });
  });

  it('is refused without a strong entity tag, or when a part is not the contract’s', () => {
    for (const etag of [undefined, '', 'W/"a"', '"a', 'a"', '"a"b"']) {
      expect(
        consoleProfileOf(FAKE_PROFILE, etag),
        String(etag)
      ).toBeUndefined();
    }
    const field = FAKE_PROFILE.fields[0];
    for (const profile of [
      null,
      [],
      { fields: [] },
      { groups: [] },
      { fields: [{ ...field, name: '__proto__' }], groups: [] },
      { fields: [{ ...field, value: 3 }], groups: [] },
      { fields: [{ ...field, editable: undefined }], groups: [] },
      { fields: [], groups: [{ id: 'a' }] },
      { fields: Array.from({ length: 65 }, () => field), groups: [] },
    ]) {
      expect(
        consoleProfileOf(profile, ETAG),
        JSON.stringify(profile)?.slice(0, 60)
      ).toBeUndefined();
    }
  });

  it('shows a field of a type the console does not know, and edits none of it', () => {
    const odd = { ...FAKE_PROFILE.fields[0], type: 'colour' };
    const choice = {
      ...FAKE_PROFILE.fields[0],
      name: 'office',
      type: 'choice',
    };
    const read =
      consoleProfileOf({ fields: [odd, choice], groups: [] }, ETAG)?.fields ??
      [];
    // A choice with no choices is none either.
    expect(read.map(({ type }) => type)).toEqual(['other', 'other']);
    expect(read.filter(isEditedHere)).toEqual([]);
  });

  it('takes no control for an admin’s field and a verified one', () => {
    expect(FIELDS.filter(isEditedHere).map(({ name }) => name)).toEqual([
      'nickname',
      'pronunciation',
      'website',
      'birthdate',
      'office',
    ]);
  });
});

describe('the check of a form before it is sent', () => {
  it('sends what changed alone, without the spaces around it, and null for an emptied field', () => {
    expect(detailsChangeOf(FIELDS, formWith())).toEqual({
      fields: {},
      refusals: new Map(),
    });
    expect(
      detailsChangeOf(
        FIELDS,
        formWith({ nickname: '  Countess ', website: ' ', office: 'turin' })
      )
    ).toEqual({
      fields: { nickname: 'Countess', website: null, office: 'turin' },
      refusals: new Map(),
    });
    expect(isChanged(fieldNamed('nickname'), ' Ada ')).toBe(false);
  });

  it('refuses each value the realm’s rules refuse, by its field', () => {
    const { refusals } = detailsChangeOf(
      FIELDS,
      formWith(DETAILS_PREVIEWS.refused.typed)
    );
    expect([...refusals]).toEqual([
      ['nickname', 'required'],
      ['pronunciation', 'too_short'],
      ['website', 'invalid_format'],
      ['birthdate', 'not_allowed'],
    ]);
    const more = detailsChangeOf(
      FIELDS,
      formWith({
        nickname: 'x'.repeat(41),
        pronunciation: 'A <b>',
        office: 'paris',
      })
    );
    expect([...more.refusals]).toEqual([
      ['nickname', 'too_long'],
      ['pronunciation', 'invalid_format'],
      ['office', 'not_allowed'],
    ]);
  });

  it('asks for a required field that has no value, though nothing changed it', () => {
    const empty = FIELDS.map((field) =>
      field.name === 'nickname' ? { ...field, value: null } : field
    );
    const { fields, refusals } = detailsChangeOf(
      empty,
      formWith({ nickname: '', office: 'turin' })
    );
    expect(refusals).toEqual(new Map([['nickname', 'required']]));
    expect(fields).toEqual({ office: 'turin' });
  });

  it('leaves a value from before the realm changed its field alone', () => {
    // The value breaks today's rule, and nobody touched it.
    const long = { ...fieldNamed('nickname'), maxLength: 2 };
    expect(detailsChangeOf([long], new Map([['nickname', 'Ada']]))).toEqual({
      fields: {},
      refusals: new Map(),
    });
    // A value that is no day shows as nothing in a date field: that is no change.
    const noDay = { ...fieldNamed('birthdate'), value: 'December' };
    expect(textOf(noDay)).toBe('');
    expect(
      detailsChangeOf([noDay], new Map([['birthdate', '']])).fields
    ).toEqual({});
  });
});

describe('the action’s input', () => {
  it('takes a version and one to 64 values under names a field may have', () => {
    const input = {
      etag: ETAG,
      fields: { nickname: 'Countess', website: null },
    };
    expect(profileUpdateInputOf(input)).toEqual(input);
    const many = Object.fromEntries(
      Array.from({ length: 65 }, (_, at) => [`field${at}`, 'a'])
    );
    for (const refused of [
      undefined,
      'a',
      { fields: { nickname: 'a' } },
      { etag: 'W/"a"', fields: { nickname: 'a' } },
      { etag: `"a"\r\nx-other: 1`, fields: { nickname: 'a' } },
      { etag: ETAG, fields: {} },
      { etag: ETAG, fields: many },
      { etag: ETAG, fields: { email_verified: 'true' } },
      { etag: ETAG, fields: { nickname: 3 } },
      { etag: ETAG, fields: { nickname: '' } },
      { etag: ETAG, fields: { nickname: 'a'.repeat(511) } },
      { etag: ETAG, fields: { nickname: 'a' }, sub: 'another' },
    ]) {
      expect(
        profileUpdateInputOf(refused),
        JSON.stringify(refused)?.slice(0, 60)
      ).toBeUndefined();
    }
  });
});

describe('the fields a refusal names', () => {
  it('are read by their pointer, and a pointer of anything else is left out', () => {
    expect(
      refusalsOf([
        { pointer: '/fields/nickname', reason: 'too_long' },
        { pointer: '/fields', reason: 'invalid_format' },
        { pointer: '/fields/a/b', reason: 'invalid_format' },
        { pointer: '/groups/0', reason: 'unknown' },
      ])
    ).toEqual(new Map([['nickname', 'too_long']]));
    expect(refusalsOf(undefined).size).toBe(0);
  });
});
