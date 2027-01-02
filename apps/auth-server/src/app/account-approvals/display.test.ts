import { describe, expect, it } from 'vitest';

import { DISPLAY_LIMITS } from '../approvals/display-text';
import {
  accountApprovalDisplay,
  AccountApprovalRenderError,
  AccountApprovalTooLongError,
  type RenderedAccountOperation,
  storedAccountDisplay,
} from './display';

const FIELD = { label: 'Scopes', value: 'widgets:write' };

describe('what an approval of an account operation shows (#1665)', () => {
  it('is the renderer’s text under the display rules, which reads back as it was stored', () => {
    const shown = accountApprovalDisplay({
      title: 'Raise what "Release\u202Ebot" may do',
      fields: [{ ...FIELD, before: 'widgets:read\nall' }],
    });
    expect(shown).toEqual({
      title: 'Raise what "Release\\u{202E}bot" may do',
      fields: [{ ...FIELD, before: 'widgets:read\\u{000A}all' }],
    });
    expect(storedAccountDisplay(JSON.parse(JSON.stringify(shown)))).toEqual(
      shown
    );
    expect(accountApprovalDisplay({ title: 'End it' })).toEqual({
      title: 'End it',
      fields: [],
    });
  });

  it.each<[string, unknown]>([
    ['no title', { title: ' ' }],
    ['a title that is no text', { title: 7 }],
    ['fields that are no list', { title: 'x', fields: {} }],
    [
      'a field with no label',
      { title: 'x', fields: [{ ...FIELD, label: '' }] },
    ],
    [
      'a value that is no text',
      { title: 'x', fields: [{ ...FIELD, value: 1 }] },
    ],
    [
      'a before that is no text',
      { title: 'x', fields: [{ ...FIELD, before: null }] },
    ],
  ])('refuses a renderer that returns %s', (_what, rendered) => {
    expect(() =>
      accountApprovalDisplay(rendered as RenderedAccountOperation)
    ).toThrow(AccountApprovalRenderError);
  });

  it('cuts nothing: a text or a list that does not fit is refused', () => {
    const long = (limit: number) => 'x'.repeat(limit + 1);
    for (const rendered of [
      { title: long(DISPLAY_LIMITS.title) },
      { title: 'x', fields: Array(DISPLAY_LIMITS.fields + 1).fill(FIELD) },
      { title: 'x', fields: [{ ...FIELD, label: long(DISPLAY_LIMITS.label) }] },
      { title: 'x', fields: [{ ...FIELD, value: long(DISPLAY_LIMITS.value) }] },
      {
        title: 'x',
        fields: [{ ...FIELD, before: long(DISPLAY_LIMITS.value) }],
      },
      // It fits as it was sent, and not as it is shown.
      {
        title: 'x',
        fields: [{ ...FIELD, value: '\u202E'.repeat(DISPLAY_LIMITS.value) }],
      },
    ])
      expect(() => accountApprovalDisplay(rendered)).toThrow(
        AccountApprovalTooLongError
      );
    const value = 'x'.repeat(DISPLAY_LIMITS.value);
    expect(
      accountApprovalDisplay({ title: 'x', fields: [{ ...FIELD, value }] })
    ).toEqual({ title: 'x', fields: [{ ...FIELD, value }] });
  });

  it('refuses a text that shows a secret of the request, or a part of it', () => {
    const secret = '-----BEGIN PRIVATE KEY-----MIIEvQ';
    for (const text of [
      secret,
      `The key ${secret.slice(0, 12)}…`,
      `ends in ${secret.slice(-8)}`,
    ]) {
      for (const rendered of [
        { title: text },
        { title: 'x', fields: [{ ...FIELD, value: text }] },
        { title: 'x', fields: [{ ...FIELD, before: text }] },
        { title: 'x', fields: [{ ...FIELD, label: text }] },
      ]) {
        const attempt = () =>
          accountApprovalDisplay(rendered, [{ jwk: { d: [secret] } }]);
        expect(attempt).toThrow(AccountApprovalRenderError);
        expect(attempt).not.toThrow(/BEGIN|MIIEvQ/);
      }
    }
    // What is too short to tell a secret by is not looked for, such as a key's use.
    const jwk = { kty: 'EC', use: 'sig', d: secret };
    expect(
      accountApprovalDisplay({ title: 'Add a signing key to design-bot' }, [
        jwk,
      ])
    ).toEqual({ title: 'Add a signing key to design-bot', fields: [] });
    expect(
      accountApprovalDisplay({ title: 'Upload a key' }, [secret, '', undefined])
    ).toEqual({ title: 'Upload a key', fields: [] });
  });

  it.each<[string, unknown]>([
    ['nothing', null],
    ['no title', { title: '', fields: [] }],
    ['a raw control', { title: 'a\u202Eb', fields: [] }],
    ['no list of fields', { title: 'x' }],
    ['a field that is none', { title: 'x', fields: ['x'] }],
    [
      'a raw line break in a field',
      { title: 'x', fields: [{ ...FIELD, value: 'a\nb' }] },
    ],
  ])('shows no stored text with %s', (_what, stored) => {
    expect(() => storedAccountDisplay(stored)).toThrow(
      AccountApprovalRenderError
    );
  });
});
