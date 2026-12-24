import { describe, expect, it } from 'vitest';

import { base32Decode, base32Encode } from './base32';

const VECTORS: readonly [text: string, encoded: string][] = [
  ['', ''],
  ['f', 'MY'],
  ['fo', 'MZXQ'],
  ['foo', 'MZXW6'],
  ['foob', 'MZXW6YQ'],
  ['fooba', 'MZXW6YTB'],
  ['foobar', 'MZXW6YTBOI'],
];
const bytesOf = (text: string) => new Uint8Array(Buffer.from(text, 'ascii'));

describe('base32', () => {
  it.each(VECTORS)('encodes and decodes "%s", unpadded', (text, encoded) => {
    expect(base32Encode(bytesOf(text))).toBe(encoded);
    expect(base32Decode(encoded)).toEqual(bytesOf(text));
  });

  it('gives back every byte, in every place', () => {
    const bytes = Uint8Array.from({ length: 256 }, (_, index) => index);
    for (const from of [0, 1, 2, 3, 4]) {
      const part = bytes.subarray(from);
      expect(base32Decode(base32Encode(part))).toEqual(Uint8Array.from(part));
    }
  });

  it.each([
    ['a lowercase character', 'my'],
    ['padding', 'MY======'],
    ['a character out of the alphabet', 'M1'],
    ['a space', 'MZ XQ'],
    ['a character that completes no byte', 'MZXW6Y'],
    ['one character', 'M'],
    ['bits after the last byte', 'MZ'],
  ])('refuses %s', (_name, text) => {
    expect(base32Decode(text)).toBe(undefined);
  });
});
