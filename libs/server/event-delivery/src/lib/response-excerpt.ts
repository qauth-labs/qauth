import { RESPONSE_EXCERPT_MAX_LENGTH } from './types';

/**
 * Characters an excerpt never keeps: controls (C0, DEL, C1), the line and
 * paragraph separators, and the bidirectional formatting characters, which
 * could make an admin console show text other than what was stored. Each
 * becomes a space.
 */
const UNSHOWN =
  // eslint-disable-next-line no-control-regex -- matching control characters is the purpose of this pattern
  /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu;

/** A surrogate without its pair: Postgres stores none, and no answer means one. */
const LONE_SURROGATE =
  /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

/** The most bytes of an answer read for an excerpt: four for each character kept. */
const EXCERPT_BYTES = RESPONSE_EXCERPT_MAX_LENGTH * 4;

/**
 * The start of a destination's answer, as the delivery history keeps it
 * (#538): at most {@link RESPONSE_EXCERPT_MAX_LENGTH} characters, read as
 * UTF-8 (a byte that is not becomes U+FFFD), with every control, line
 * separator and bidirectional formatting character turned into a space and
 * the ends trimmed. `undefined` for an empty answer, or one of only such
 * characters.
 *
 * An excerpt is never the whole answer when the answer is longer: a route
 * keeps no more of it, so the history cannot hold a large body, or much of
 * one that echoes something back.
 *
 * @param answer - The answer's body, or text already taken from it
 */
export function responseExcerptOf(
  answer: Uint8Array | string
): string | undefined {
  const text =
    typeof answer === 'string'
      ? answer.slice(0, EXCERPT_BYTES)
      : new TextDecoder('utf-8').decode(answer.subarray(0, EXCERPT_BYTES));
  let excerpt = text.replace(LONE_SURROGATE, '�').replace(UNSHOWN, ' ').trim();
  if (excerpt.length > RESPONSE_EXCERPT_MAX_LENGTH) {
    excerpt = excerpt.slice(0, RESPONSE_EXCERPT_MAX_LENGTH);
    // A cut between the two halves of a pair leaves a lone high surrogate.
    if (/[\ud800-\udbff]$/.test(excerpt)) excerpt = excerpt.slice(0, -1);
    excerpt = excerpt.trimEnd();
  }
  return excerpt.length === 0 ? undefined : excerpt;
}
