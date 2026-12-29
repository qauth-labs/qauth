/**
 * TEXT FROM THE SERVER, AS THE TERMINAL SHOWS IT.
 *
 * A string the server answers may come from a realm file or a request: a
 * client's `client_id`, a realm's name, a problem's detail. Printed as it
 * is, a line break in it could forge a line of the plan, and an escape
 * sequence could drive the terminal. {@link printable} shows such a code
 * point escaped, as `\u{XXXX}`, by the rules of the approval display
 * (ADR-019 Decision 6, `apps/auth-server/src/app/admin/approvals/display.ts`
 * `displayText`), so the operator reads the plan's lines exactly as an
 * approver is shown them, and nothing is cut.
 */

/**
 * Code points never printed as they are: controls (C0, DEL, C1, among them
 * ESC), format characters (the bidirectional marks, zero-width characters,
 * the byte order mark, tags), the line and paragraph separators, lone
 * surrogates, every other code point Unicode renders as nothing, the blank
 * Braille pattern and the object replacement character; private-use and
 * unassigned code points; and every space but U+0020.
 */
const UNSAFE_CODE_POINT =
  /^(?:[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Default_Ignorable_Code_Point}⠀￼]|\p{Cs}|(?! )\p{Zs})$/u;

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

/**
 * `value` as `qauth` prints it: each unsafe code point escaped, a backslash
 * doubled (so a text that spells an escape out cannot pass for one), and a
 * fourth and later combining mark on one character escaped.
 */
export function printable(value: string): string {
  let out = '';
  let marks = 0;
  for (const codePoint of value) {
    if (UNSAFE_CODE_POINT.test(codePoint)) {
      out += escaped(codePoint);
      marks = 0;
    } else if (COMBINING_MARK.test(codePoint)) {
      marks += 1;
      out += marks > MAX_COMBINING_MARKS ? escaped(codePoint) : codePoint;
    } else {
      out += codePoint === '\\' ? '\\\\' : codePoint;
      marks = 0;
    }
  }
  return out;
}
