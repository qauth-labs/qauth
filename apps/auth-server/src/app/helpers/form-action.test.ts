import { describe, expect, it } from 'vitest';

import { formActionSourceOf } from './form-action';

describe('formActionSourceOf (#675)', () => {
  it.each([
    [
      'an https URI',
      'https://notes.example.com:8443/signed-out?x=1#f',
      'https://notes.example.com:8443',
    ],
    [
      'an http loopback URI',
      'http://127.0.0.1:4000/out',
      'http://127.0.0.1:4000',
    ],
    ['an IPv6 loopback URI', 'http://[::1]:4000/out', 'http://[::1]:4000'],
    [
      'a native app scheme',
      'com.example.notes:/signed-out',
      'com.example.notes:',
    ],
  ])('gives the source of %s', (_label, uri, source) => {
    expect(formActionSourceOf(uri)).toBe(source);
  });

  it.each([
    ['no URI', 'not a uri'],
    ['an empty string', ''],
    ['a scheme with a quote', "a'b:/x"],
  ])('gives nothing for %s', (_label, uri) => {
    expect(formActionSourceOf(uri)).toBeUndefined();
  });
});
