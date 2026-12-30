import {
  deepFreeze,
  type OperationRegistry,
  type RenderedField,
  type RenderInput,
} from '../../helpers/admin-operations';
import { sealedMembersOf } from '../secrets/secret-members';

/**
 * WHAT AN APPROVER IS SHOWN (ADR-019 Decisions 6 and 7, issue #512).
 *
 * The approver sees the operation rendered from the request as it was filed,
 * never from text the requester wrote. Every security operation registers a
 * renderer (`render` in its definition), and {@link renderOperation} turns
 * its output into typed display data, never HTML, when the approval is filed.
 * An operation that reads state (`loadState`) is rendered against the state
 * read at filing, which the approval is bound to by its version (#517): the
 * value a change replaces (`before`, shown beside the new one, ADR-020 §5)
 * comes from that state, never from the request (#902). A renderer of any
 * other operation has no such state, so one that shows a `before` files
 * nothing: it could only repeat what the requester sent.
 * The approval stores that display data and never the request's body, which
 * may hold a secret (#901): every later reader is shown what was stored, read
 * back through {@link storedDisplay}. The requester's reason comes apart, as
 * quoted text attributed to the requester, and never as the operation.
 *
 * Every string, the renderer's and the reason, follows the display rules of
 * ADR-019 Decision 6: it is length-capped, and it shows no control,
 * bidirectional or other invisible character, nor one whose look the page
 * cannot vouch for (private use, unassigned, a space other than U+0020).
 * Each such character is shown escaped, as `\u{202E}`, so the approver sees
 * that the text held one and the text cannot reorder or hide what the page
 * shows around it. A backslash is shown doubled, so a text that spells an
 * escape out cannot pass for one, and combining marks past the third on one
 * character are shown escaped, so a pile of them cannot spill over the lines
 * around it.
 *
 * The display data goes to every reader of the approval, and is stored with
 * it: a renderer never shows a secret value of the request, such as a
 * password in its body. A security operation takes a secret only sealed
 * (#984), and shows a secret member by name only: an approval whose renderer
 * shows the sealed value of a member its operation declares secret is never
 * filed.
 */

/**
 * How much of a sealed value tells it apart in a rendered text: at its start,
 * its version, key id and IV; of its ciphertext, which follows the last `.`,
 * a run this long at either end (the shortest ciphertext, a tag alone, has 22
 * characters).
 */
const SEALED_VALUE_PREFIX = 40;
const SEALED_CIPHERTEXT_RUN = 20;

/**
 * The parts of a sealed value a renderer that shows any of it would show: its
 * start, as a renderer that caps a long value shows only that, and both ends
 * of its ciphertext, as one that shows a slice of it from either end would.
 */
function sealedValueParts(sealed: string): string[] {
  const ciphertext = sealed.slice(sealed.lastIndexOf('.') + 1);
  return [
    sealed.slice(0, SEALED_VALUE_PREFIX),
    ciphertext.slice(0, SEALED_CIPHERTEXT_RUN),
    ciphertext.slice(-SEALED_CIPHERTEXT_RUN),
  ];
}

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

/** A line of the display data. */
export interface DisplayField {
  readonly label: string;
  readonly value: string;
  readonly before?: string;
}

/** Text the requester wrote, shown as a quotation and never as the operation. */
export interface QuotedText {
  readonly type: 'quote';
  readonly source: 'requester';
  readonly text: string;
}

/** What the approval page shows of one approval: typed display data, never HTML. */
export interface OperationDisplay {
  /** The operation id. */
  readonly operation: string;
  readonly title: string;
  readonly fields: readonly DisplayField[];
  /** The requester's reason, quoted; `null` when there is none. */
  readonly reason: QuotedText | null;
}

/** A renderer that is missing, throws or returns anything but display data. */
export class ApprovalRenderError extends Error {
  override readonly name = 'ApprovalRenderError';
}

/** What {@link renderOperation} reads of a request an approval is filed for. */
export interface RenderableApproval {
  readonly operationId: string;
  /** The filed request, as the operation's route parsed it. */
  readonly request: {
    readonly method: string;
    readonly params: unknown;
    readonly query: unknown;
    readonly body: unknown;
  };
  readonly reason: string | null;
  /**
   * For an operation that reads state, the state it read when the approval
   * was filed, whose version the approval binds (`RenderInput.state`): the
   * only source of a `before`. Absent otherwise.
   */
  readonly state?: unknown;
}

const isString = (value: unknown): value is string => typeof value === 'string';

/** `field` checked and shown, or an error. */
function displayField(field: unknown, index: number): DisplayField {
  if (typeof field !== 'object' || field === null || Array.isArray(field)) {
    throw new ApprovalRenderError(`field ${index} is not an object`);
  }
  const { label, value, before, ...rest } = field as Partial<RenderedField> &
    Record<string, unknown>;
  if (
    Object.keys(rest).length > 0 ||
    !isString(label) ||
    label === '' ||
    !isString(value) ||
    (before !== undefined && !isString(before))
  ) {
    throw new ApprovalRenderError(
      `field ${index} has a label, a value and maybe a before, each a string`
    );
  }
  return Object.freeze({
    label: displayText(label, DISPLAY_LIMITS.label),
    value: displayText(value, DISPLAY_LIMITS.value),
    ...(before === undefined
      ? {}
      : { before: displayText(before, DISPLAY_LIMITS.value) }),
  });
}

/**
 * The display data of `approval`, from the renderer its operation registers in
 * `registry`, run on a frozen copy of the filed request. Every string follows
 * the display rules ({@link displayText}); the reason is quoted.
 *
 * An operation that reads state (`loadState`) gets the state of `approval`,
 * the one read when it is filed; any other gets none, and its renderer shows
 * no `before` (#902).
 *
 * @throws {ApprovalRenderError} when the operation has no renderer, or its
 *   renderer throws, returns anything but a title and fields of strings,
 *   shows the sealed value of a secret member (#984), or shows a `before`
 *   without a state to read it from (#902)
 */
export function renderOperation(
  approval: RenderableApproval,
  registry: Pick<OperationRegistry, 'get'>
): OperationDisplay {
  const operation = registry.get(approval.operationId);
  const render = operation?.render;
  if (render === undefined) {
    throw new ApprovalRenderError(
      `the operation ${approval.operationId} has no renderer`
    );
  }
  const { request } = approval;
  // Only an operation that reads state binds its approval to the version it
  // read (`stateVersion`, in the canonical request): only its renderer gets
  // that state, and only it may show a `before`.
  const rendersFromState =
    operation?.loadState !== undefined && approval.state !== undefined;
  const input: RenderInput = deepFreeze(
    structuredClone({
      operationId: approval.operationId,
      method: request.method,
      params: request.params,
      query: request.query,
      body: request.body,
      ...(rendersFromState ? { state: approval.state } : {}),
    })
  ) as RenderInput;

  let rendered: unknown;
  try {
    rendered = render(input);
  } catch (error) {
    throw new ApprovalRenderError(
      `the renderer of ${approval.operationId} threw: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  if (
    typeof rendered !== 'object' ||
    rendered === null ||
    Array.isArray(rendered)
  ) {
    throw new ApprovalRenderError(
      `the renderer of ${approval.operationId} returned no object`
    );
  }
  const { title, fields = [], ...rest } = rendered as Record<string, unknown>;
  if (
    Object.keys(rest).length > 0 ||
    !isString(title) ||
    title === '' ||
    !Array.isArray(fields)
  ) {
    throw new ApprovalRenderError(
      `the renderer of ${approval.operationId} returns a title and a list of fields, nothing else`
    );
  }
  if (fields.length > DISPLAY_LIMITS.fields) {
    throw new ApprovalRenderError(
      `the renderer of ${approval.operationId} returned more than ${DISPLAY_LIMITS.fields} fields`
    );
  }
  const shownFields = fields.map(displayField);
  // The value a change replaces comes from the state the approval is bound
  // to (#902). A renderer given no such state could only repeat what the
  // requester sent, and show it to the approver as the stored value. Judged
  // on the fields as they would be shown, so a `before` the renderer's object
  // inherits counts, and one left undefined does not.
  if (
    !rendersFromState &&
    shownFields.some((field) => field.before !== undefined)
  ) {
    throw new ApprovalRenderError(
      `the renderer of ${approval.operationId} shows a value the request replaces, but the operation reads no state it is bound to; only the state read at filing gives a before`
    );
  }
  // A secret member is shown by name only (#984): not its value, which the
  // body never holds, nor the value sealed for it, which every reader of the
  // approval would get.
  const shown = JSON.stringify({ title, fields });
  const sealed = sealedMembersOf(request.body, operation?.secretMembers ?? []);
  if (
    sealed.some(({ sealed: value }) =>
      sealedValueParts(value).some(
        (part) => part.length > 0 && shown.includes(part)
      )
    )
  ) {
    throw new ApprovalRenderError(
      `the renderer of ${approval.operationId} shows the sealed value of a secret member; it names a secret member only`
    );
  }

  return Object.freeze({
    operation: displayText(approval.operationId, DISPLAY_LIMITS.operation),
    title: displayText(title, DISPLAY_LIMITS.title),
    fields: Object.freeze(shownFields),
    reason:
      approval.reason === null
        ? null
        : Object.freeze({
            type: 'quote' as const,
            source: 'requester' as const,
            text: displayText(approval.reason, DISPLAY_LIMITS.reason),
          }),
  });
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Whether `value` is a string as {@link displayText} shows one: at most
 * `maxLength` code points, none of which is shown escaped.
 */
function isShownText(value: unknown, maxLength: number): value is string {
  if (!isString(value)) return false;
  let length = 0;
  for (const codePoint of value) {
    if (UNSAFE_CODE_POINT.test(codePoint)) return false;
    length += 1;
  }
  return length <= maxLength;
}

/**
 * The display data an approval stored when it was filed: what
 * {@link renderOperation} returned then, checked and frozen again. A stored
 * value of any other shape, or with a string the display rules would not
 * have let through as it is, is refused rather than shown.
 *
 * @throws {ApprovalRenderError} when `value` is not display data
 */
export function storedDisplay(value: unknown): OperationDisplay {
  const refused = () =>
    new ApprovalRenderError('the stored display data is not display data');
  if (!isRecord(value)) throw refused();
  const { operation, title, fields, reason, ...rest } = value;
  if (
    Object.keys(rest).length > 0 ||
    !isShownText(operation, DISPLAY_LIMITS.operation) ||
    !isShownText(title, DISPLAY_LIMITS.title) ||
    !Array.isArray(fields) ||
    fields.length > DISPLAY_LIMITS.fields
  ) {
    throw refused();
  }
  const shownFields = fields.map((field: unknown): DisplayField => {
    if (!isRecord(field)) throw refused();
    const { label, value: shown, before, ...more } = field;
    if (
      Object.keys(more).length > 0 ||
      !isShownText(label, DISPLAY_LIMITS.label) ||
      label === '' ||
      !isShownText(shown, DISPLAY_LIMITS.value) ||
      (before !== undefined && !isShownText(before, DISPLAY_LIMITS.value))
    ) {
      throw refused();
    }
    return Object.freeze({
      label,
      value: shown,
      ...(before === undefined ? {} : { before }),
    });
  });
  let quoted: QuotedText | null = null;
  if (reason !== null) {
    if (!isRecord(reason)) throw refused();
    const { type, source, text, ...more } = reason;
    if (
      Object.keys(more).length > 0 ||
      type !== 'quote' ||
      source !== 'requester' ||
      !isShownText(text, DISPLAY_LIMITS.reason)
    ) {
      throw refused();
    }
    quoted = Object.freeze({ type, source, text });
  }
  return Object.freeze({
    operation,
    title,
    fields: Object.freeze(shownFields),
    reason: quoted,
  });
}
