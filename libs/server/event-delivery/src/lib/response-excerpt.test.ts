import { describe, expect, it } from 'vitest';

import { responseExcerptOf } from './response-excerpt';
import { RESPONSE_EXCERPT_MAX_LENGTH } from './types';

describe('responseExcerptOf (#538)', () => {
  it('keeps a short answer as it is, trimmed', () => {
    expect(responseExcerptOf(Buffer.from('  {"error":"busy"}\n'))).toBe(
      '{"error":"busy"}'
    );
  });

  it('cuts a long answer to the excerpt length, and never reads past four bytes a character', () => {
    const excerpt = responseExcerptOf(Buffer.alloc(1024 * 1024, 'a'));
    expect(excerpt).toBe('a'.repeat(RESPONSE_EXCERPT_MAX_LENGTH));
  });

  it('turns controls, line separators and bidirectional formatting into spaces', () => {
    const answer = [
      'a',
      '\u0000',
      'b',
      '\u001b[31m',
      'c',
      ' ',
      'd',
      '‮',
      'e',
      '\u0085',
    ];
    expect(responseExcerptOf(answer.join(''))).toBe('a b [31mc d e');
  });

  it('reads bytes that are not UTF-8 as U+FFFD, and a lone surrogate too', () => {
    expect(responseExcerptOf(Uint8Array.from([0x6f, 0x6b, 0xff]))).toBe('ok�');
    expect(responseExcerptOf('ok\ud800')).toBe('ok�');
  });

  it('never ends on half of a surrogate pair', () => {
    const answer = `${'a'.repeat(RESPONSE_EXCERPT_MAX_LENGTH - 1)}\u{1F600}`;
    expect(responseExcerptOf(answer)).toBe(
      'a'.repeat(RESPONSE_EXCERPT_MAX_LENGTH - 1)
    );
  });

  it('is undefined for an empty answer or one of blanks alone', () => {
    expect(responseExcerptOf(new Uint8Array())).toBeUndefined();
    expect(responseExcerptOf(' \r\n\t')).toBeUndefined();
  });
});
