import {
  DISPLAY_LIMITS,
  displayText,
  isShownText,
  type QuotedText,
  quotedText,
  storedQuotedText,
} from '../../approvals/display-text';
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
 * ADR-019 Decision 6 that every kind of approval shares
 * (`app/approvals/display-text.ts`): it is length-capped, and a character
 * that could reorder or hide what the page shows is shown escaped.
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

/** A line of the display data. */
export interface DisplayField {
  readonly label: string;
  readonly value: string;
  readonly before?: string;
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
    reason: approval.reason === null ? null : quotedText(approval.reason),
  });
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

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
  const quoted = reason === null ? null : storedQuotedText(reason);
  if (quoted === undefined) throw refused();
  return Object.freeze({
    operation,
    title,
    fields: Object.freeze(shownFields),
    reason: quoted,
  });
}
