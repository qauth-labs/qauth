import { describe, expect, it } from 'vitest';

import { asciiHost, durationText, hostParts, plainText } from './display';

describe('plainText', () => {
  it('writes out the characters a display value may not show as they are', () => {
    expect(plainText('Notes\u202Eexe.txt')).toBe('Notes\\u{202E}exe.txt');
    expect(plainText('a\u200Bb\u2028c\u0007d\uE000')).toBe(
      'a\\u{200B}b\\u{2028}c\\u{0007}d\\u{E000}'
    );
    expect(plainText('😀 Ünïcödé')).toBe('😀 Ünïcödé');
  });

  it('leaves markup as text, for React to escape', () => {
    expect(plainText('<b>Notes</b>')).toBe('<b>Notes</b>');
  });
});

describe('asciiHost', () => {
  it('keeps an ASCII host as it is, in lower case', () => {
    expect(asciiHost('login.xn--pple-43d.com')).toBe('login.xn--pple-43d.com');
    expect(asciiHost('App.Example.COM')).toBe('app.example.com');
  });

  it('shows an internationalized host by its xn-- labels', () => {
    expect(asciiHost('login.\u0430pple.com')).toBe('login.xn--pple-43d.com');
  });

  it('shows a value that is no host as plain text', () => {
    expect(asciiHost('a b\u202E')).toBe('a b\\u{202E}');
  });
});

describe('hostParts', () => {
  it('splits a host at its registrable domain', () => {
    expect(hostParts('app.example.com', 'example.com')).toEqual({
      prefix: 'app.',
      registrable: 'example.com',
    });
    expect(hostParts('example.com', 'example.com')).toEqual({
      prefix: '',
      registrable: 'example.com',
    });
  });

  it('highlights nothing of a host that does not end in the domain at a label boundary', () => {
    expect(hostParts('evilexample.com', 'example.com')).toEqual({
      prefix: 'evilexample.com',
      registrable: '',
    });
    expect(hostParts('example.com.evil.net', 'example.com')).toEqual({
      prefix: 'example.com.evil.net',
      registrable: '',
    });
  });
});

describe('durationText', () => {
  const format =
    (locale: string) => (value: number, options: Intl.NumberFormatOptions) =>
      new Intl.NumberFormat(locale, options).format(value);

  it('names every unit the duration holds, in the locale’s words', () => {
    expect(durationText(3_600, 'en', format('en'))).toBe('1 hour');
    expect(durationText(93_600, 'en', format('en'))).toBe('1 day and 2 hours');
    expect(durationText(2_592_061, 'en', format('en'))).toBe(
      '30 days, 1 minute, and 1 second'
    );
    expect(durationText(7_200, 'de', format('de'))).toBe('2 Stunden');
  });

  it('says zero seconds for no time at all', () => {
    expect(durationText(0, 'en', format('en'))).toBe('0 seconds');
  });
});
