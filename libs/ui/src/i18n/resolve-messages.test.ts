import { describe, expect, it } from 'vitest';

import { type MessageKey, SOURCE_CATALOG } from './catalog';
import { PSEUDO_LOCALE } from './locales';
import {
  MAX_OVERRIDE_LENGTH,
  messageTags,
  overrideText,
  resolveMessages,
} from './resolve-messages';
import { createTranslator } from './translator';

/** The text a page shows for `key`, with `overrides` for English. */
const shown = (
  overrides: Record<string, unknown> | null,
  key: MessageKey = 'ceremony.title'
) => createTranslator('en', resolveMessages('en', overrides)).t(key);

describe('resolveMessages', () => {
  it('gives the catalog’s message without overrides', () => {
    const messages = resolveMessages('en');
    expect(messages['ceremony.title']).toBe(
      SOURCE_CATALOG['ceremony.title'].message
    );
    expect(shown(null)).toBe('Sign in');
    expect(shown({})).toBe('Sign in');
  });

  it('applies an override, which wins over the catalog', () => {
    expect(shown({ 'ceremony.title': 'Sign in to Example Bank' })).toBe(
      'Sign in to Example Bank'
    );
    // The others keep the catalog's text.
    const translator = createTranslator(
      'en',
      resolveMessages('en', { 'ceremony.title': 'Welcome' })
    );
    expect(translator.t('ceremony.error.ended.title')).toBe(
      'This sign-in has ended'
    );
  });

  it('ignores a key the catalog does not have, and a value that is not a string', () => {
    const messages = resolveMessages('en', {
      'ceremony.unknown': 'Hello',
      'ceremony.title': 42,
      'ceremony.error.ended.title': { text: 'x' },
      __proto__: 'polluted',
      constructor: 'x',
      toString: 'x',
    });
    expect(Object.keys(messages)).toEqual(Object.keys(SOURCE_CATALOG));
    expect(messages).not.toHaveProperty('ceremony.unknown');
    expect(shown({ 'ceremony.title': 42 })).toBe('Sign in');
    expect(Object.getPrototypeOf(messages)).toBe(Object.prototype);
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
  });

  it('ignores overrides that are not an object of strings', () => {
    for (const overrides of [
      'ceremony.title',
      ['Sign in'],
      7,
      true,
    ] as unknown[]) {
      expect(shown(overrides as Record<string, unknown>)).toBe('Sign in');
    }
  });

  it('strips HTML tags, and keeps no tag that stripping would assemble', () => {
    expect(
      shown({ 'ceremony.title': '<b>Sign</b> in <script>alert(1)</script>' })
    ).toBe('Sign in alert(1)');
    expect(shown({ 'ceremony.title': '<<b>script>x<</b>/script>' })).toBe('x');
    expect(
      shown({
        'ceremony.title': 'A <!-- note --> B <img src=x onerror=alert(1)>',
      })
    ).toBe('A  B');
    expect(shown({ 'ceremony.title': '<!DOCTYPE html><?xml x?>Plain' })).toBe(
      'Plain'
    );
  });

  it('strips in bounded time whatever the value holds', () => {
    const started = performance.now();
    for (const value of [
      `Sign in ${'<!--'.repeat(250_000)}`,
      `${'<'.repeat(200_000)}${'b>'.repeat(200_000)}`,
      'x'.repeat(1_000_000),
    ]) {
      const text = overrideText(value);
      // No complete tag is left; an opener that never closes stays as text.
      expect(text).not.toMatch(/<[!A-Za-z/?][^<>]*>/);
      expect(Array.from(text).length).toBeLessThanOrEqual(MAX_OVERRIDE_LENGTH);
    }
    expect(performance.now() - started).toBeLessThan(250);
    // A tag nested past the passes loses its brackets instead.
    expect(overrideText(`${'<'.repeat(20)}${'b>'.repeat(20)}Hi`)).toMatch(
      /^b+Hi$/
    );
  });

  it('reads only the catalog’s keys of a large overrides object', () => {
    const overrides: Record<string, string> = { 'ceremony.title': 'Welcome' };
    for (let i = 0; i < 100_000; i += 1) overrides[`unknown.key-${i}`] = 'x';
    const started = performance.now();
    expect(shown(overrides)).toBe('Welcome');
    expect(performance.now() - started).toBeLessThan(250);
  });

  it('never leaves half a character where it cuts the raw value', () => {
    const text = overrideText(`${'a'.repeat(MAX_OVERRIDE_LENGTH * 4 - 1)}😀`);
    expect(text).toBe('a'.repeat(MAX_OVERRIDE_LENGTH));
    expect(overrideText(`<b>${'😀'.repeat(MAX_OVERRIDE_LENGTH + 500)}`)).toBe(
      '😀'.repeat(MAX_OVERRIDE_LENGTH)
    );
  });

  it('keeps a < or > that starts no tag', () => {
    expect(shown({ 'ceremony.title': 'a < b and c > d' })).toBe(
      'a < b and c > d'
    );
    expect(shown({ 'ceremony.title': '1 <2' })).toBe('1 <2');
  });

  it('keeps the catalog’s message when the override is empty once stripped', () => {
    expect(shown({ 'ceremony.title': '   ' })).toBe('Sign in');
    expect(shown({ 'ceremony.title': '<b></b>' })).toBe('Sign in');
  });

  it('caps the length, by characters, never splitting one', () => {
    const long = '😀'.repeat(MAX_OVERRIDE_LENGTH + 20);
    const text = shown({ 'ceremony.title': long });
    expect(Array.from(text)).toHaveLength(MAX_OVERRIDE_LENGTH);
    expect(text).toBe('😀'.repeat(MAX_OVERRIDE_LENGTH));
    expect(overrideText('x'.repeat(MAX_OVERRIDE_LENGTH * 3))).toHaveLength(
      MAX_OVERRIDE_LENGTH
    );
  });

  it('reads an override as ICU MessageFormat, as the message it replaces', () => {
    const translator = createTranslator(
      'en',
      resolveMessages('en', {
        'ui.copy-field.copied-status': 'Take {label} with you',
      })
    );
    expect(
      translator.t('ui.copy-field.copied-status', { label: 'Client ID' })
    ).toBe('Take Client ID with you');
    // An apostrophe is text, unless it quotes a brace.
    expect(shown({ 'ceremony.title': "It's yours" })).toBe("It's yours");
    expect(shown({ 'ceremony.title': "Use '{x}'" })).toBe('Use {x}');
  });

  it('reads the tags of a text of any length in one pass', () => {
    for (const start of ['<!--', '<', '<a', '</']) {
      expect(
        [...messageTags(`${start.repeat(250_000)}<account>`)],
        start
      ).toEqual(['account']);
    }
  });

  it('keeps the tags of the message an override replaces, and no other', () => {
    expect([
      ...messageTags('Sent to <account></account>, a < b, <img src=x>'),
    ]).toEqual(['account']);
    const messages = resolveMessages('en', {
      'ceremony.code.sent-to':
        'We <b>wrote</b> to <account></account><account onclick=x>',
      'ceremony.title': '<account>Sign in</account> now',
    });
    expect(messages['ceremony.code.sent-to']).toBe(
      'We wrote to <account></account>'
    );
    expect(messages['ceremony.title']).toBe('Sign in now');
  });

  it('shows English for a locale with no catalog', () => {
    expect(resolveMessages('de')).toBe(resolveMessages('en'));
    expect(createTranslator('de').t('ceremony.title')).toBe('Sign in');
  });

  it('makes the test locale from the English catalog', () => {
    const translator = createTranslator(PSEUDO_LOCALE);
    expect(translator.t('ceremony.title')).toMatch(/^\[Šîĝñ îñ .+\]$/);
  });
});
