/**
 * TEXT AN APPROVER IS SHOWN (ADR-019 Decision 6, issues #512 and #1655).
 *
 * An approval page shows text that QAuth did not write: a name out of a
 * request, a reason its requester gave. Every such string follows the display
 * rules of ADR-019 Decision 6: it is length-capped, and it shows no control,
 * bidirectional or other invisible character, nor one whose look the page
 * cannot vouch for (private use, unassigned, a space other than U+0020).
 * Each such character is shown escaped, as `\u{202E}`, so the approver sees
 * that the text held one and the text cannot reorder or hide what the page
 * shows around it. A backslash is shown doubled, so a text that spells an
 * escape out cannot pass for one, and combining marks past the third on one
 * character are shown escaped, so a pile of them cannot spill over the lines
 * around it.
 *
 * What the requester wrote comes apart, as quoted text attributed to the
 * requester ({@link QuotedText}), and never as the operation. What is shown
 * is typed data, never HTML.
 */

/** The length caps, in code points. A longer string ends in `…`. */
export const DISPLAY_LIMITS = Object.freeze({
  operation: 128,
  title: 200,
  label: 100,
  value: 1000,
  reason: 500,
  /** The most fields one rendered operation shows. */
  fields: 50,
});

/**
 * Code points a display string never carries as they are: controls (C0, DEL,
 * C1), format characters (the bidirectional embeddings, overrides, isolates
 * and marks, zero-width characters, the byte order mark, tag characters),
 * the line and paragraph separators, lone surrogates, every other code point
 * Unicode says to render as nothing (`Default_Ignorable_Code_Point`: the
 * Hangul fillers, the combining grapheme joiner, variation selectors), and
 * two that render blank or as a box, the blank Braille pattern and the object
 * replacement character. And code points whose look the page cannot vouch
 * for: private-use ones, which a font may draw as anything; unassigned ones;
 * and every space but U+0020, so no-break, ideographic, thin and other
 * spaces cannot pass for an ordinary one.
 */
const UNSAFE_CODE_POINT =
  /^(?:[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Default_Ignorable_Code_Point}\u2800\ufffc]|\p{Cs}|(?!\u0020)\p{Zs})$/u;

/** A combining mark, which draws on the character before it. */
const COMBINING_MARK = /^\p{M}$/u;

/** The combining marks shown on one character; any after them is shown escaped. */
const MAX_COMBINING_MARKS = 3;

/** `codePoint` escaped: `\u{XXXX}`. */
function escaped(codePoint: string): string {
  const hex = (codePoint.codePointAt(0) ?? 0)
    .toString(16)
    .toUpperCase()
    .padStart(4, '0');
  return `\\u{${hex}}`;
}

/** Each code point of `value` as it is shown: itself, doubled for a backslash, or escaped. */
function shownParts(value: string): string[] {
  const parts: string[] = [];
  let marks = 0;
  for (const codePoint of value) {
    if (UNSAFE_CODE_POINT.test(codePoint)) {
      parts.push(escaped(codePoint));
      marks = 0;
    } else if (COMBINING_MARK.test(codePoint)) {
      marks += 1;
      parts.push(marks > MAX_COMBINING_MARKS ? escaped(codePoint) : codePoint);
    } else {
      parts.push(codePoint === '\\' ? '\\\\' : codePoint);
      marks = 0;
    }
  }
  return parts;
}

const ELLIPSIS = '…';

/**
 * `value` as a display string: each unsafe code point escaped, a backslash
 * doubled, a fourth and later combining mark on one character escaped, and
 * the whole cut to `maxLength` code points, an escape never cut in two, with
 * `…` at the end when anything was cut.
 */
export function displayText(value: string, maxLength: number): string {
  const parts = shownParts(value);
  let length = 0;
  let out = '';
  for (const [index, part] of parts.entries()) {
    const partLength = Array.from(part).length;
    const last = index === parts.length - 1;
    // Room for the ellipsis, unless this is the last part and it fits.
    if (length + partLength > maxLength - (last ? 0 : 1)) {
      return `${out}${ELLIPSIS}`;
    }
    out += part;
    length += partLength;
  }
  return out;
}

/**
 * Whether `value` is a string as {@link displayText} shows one: at most
 * `maxLength` code points, none of which is shown escaped.
 */
export function isShownText(
  value: unknown,
  maxLength: number
): value is string {
  if (typeof value !== 'string') return false;
  let length = 0;
  for (const codePoint of value) {
    if (UNSAFE_CODE_POINT.test(codePoint)) return false;
    length += 1;
  }
  return length <= maxLength;
}

/**
 * A display string of an approval as the Interaction API and the account API
 * show it: as the approval stored it, which shows every character the rules
 * above may not show as it is escaped and a backslash doubled, with the
 * characters the contracts' display rule also refuses escaped the same way: a
 * markup bracket, and a space at either end.
 */
export function interactionDisplayText(stored: string): string {
  const shown = Array.from(stored, (codePoint) =>
    codePoint === '<' || codePoint === '>' ? escaped(codePoint) : codePoint
  );
  for (
    let index = 0;
    index < shown.length && shown[index] === ' ';
    index += 1
  ) {
    shown[index] = escaped(' ');
  }
  for (
    let index = shown.length - 1;
    index >= 0 && shown[index] === ' ';
    index -= 1
  ) {
    shown[index] = escaped(' ');
  }
  return shown.join('');
}

/** Text the requester wrote, shown as a quotation and never as the operation. */
export interface QuotedText {
  readonly type: 'quote';
  readonly source: 'requester';
  readonly text: string;
}

/** `text`, which the requester wrote, as it is quoted: under the display rules, and capped as a reason. */
export function quotedText(text: string): QuotedText {
  return Object.freeze({
    type: 'quote' as const,
    source: 'requester' as const,
    text: displayText(text, DISPLAY_LIMITS.reason),
  });
}

/**
 * Quoted text as it was stored: what {@link quotedText} returned then, checked
 * and frozen again; `undefined` for anything else.
 */
export function storedQuotedText(value: unknown): QuotedText | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return undefined;
  const { type, source, text, ...rest } = value as Record<string, unknown>;
  if (
    Object.keys(rest).length > 0 ||
    type !== 'quote' ||
    source !== 'requester' ||
    !isShownText(text, DISPLAY_LIMITS.reason)
  ) {
    return undefined;
  }
  return Object.freeze({ type, source, text });
}
