import type { AccountApprovalDisplay } from '@qauth-labs/fastify-plugin-db';

import {
  DISPLAY_LIMITS,
  displayText,
  isShownText,
} from '../approvals/display-text';
import { isPlainObject } from '../approvals/op-hash';

/**
 * WHAT A PERSON IS SHOWN OF THE OPERATION THEY APPROVE (ADR-019 Decisions 6 and
 * 7, #1665): the text of QAuth's own renderer, made from the request and the
 * stored row when the approval is filed, and stored then. No caller adds a word
 * to it: an account approval has no note.
 *
 * Every string follows the display rules each kind of approval shares
 * (`approvals/display-text.ts`), but one that does not fit is never cut: the person
 * would approve a rest they did not see. Nothing is filed for such a call. A renderer
 * never shows a secret of the request. One that shows a part of a member its operation
 * declares secret files nothing.
 */

/** A line a renderer shows. */
export interface RenderedAccountField {
  readonly label: string;
  readonly value: string;
  /** The value the operation replaces, read from the stored row and never from the request. */
  readonly before?: string;
}

/** What a renderer returns. */
export interface RenderedAccountOperation {
  /** What the operation does, in one line. */
  readonly title: string;
  readonly fields?: readonly RenderedAccountField[];
}

/** A renderer that returns anything but display data, or shows a secret: a fault of the server. */
export class AccountApprovalRenderError extends Error {
  override readonly name = 'AccountApprovalRenderError';
}

/** A call whose text does not fit the approval page whole, so that nobody can approve it. */
export class AccountApprovalTooLongError extends Error {
  override readonly name = 'AccountApprovalTooLongError';
}

/** `text` under the display rules, whole. */
function whole(text: string, maxLength: number): string {
  const shown = displayText(text, maxLength);
  if (shown !== displayText(text, Number.MAX_SAFE_INTEGER))
    throw new AccountApprovalTooLongError(
      'the call does not fit the approval page'
    );
  return shown;
}

/**
 * The shortest run of a secret a rendered text may not hold. A shorter string of a
 * secret member is no secret to tell by: a key's `use` is `sig`, which ordinary words
 * hold too.
 */
const SECRET_RUN = 8;

/** Whether `text` shows a run of `secret` long enough to tell it by. */
function shows(text: string, secret: string): boolean {
  for (let at = 0; at + SECRET_RUN <= text.length; at += 1) {
    if (secret.includes(text.slice(at, at + SECRET_RUN))) return true;
  }
  return false;
}

/** Every string in `value`, its members' names left out. */
function stringsOf(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.flatMap(stringsOf);
  return isPlainObject(value) ? Object.values(value).flatMap(stringsOf) : [];
}

const isString = (value: unknown): value is string => typeof value === 'string';

/**
 * `rendered` as the approval stores it: every string under the display rules.
 *
 * @param secrets - the values of the request's secret members, which no text
 *   may show a part of
 * @throws {AccountApprovalRenderError} for anything but a title and fields of
 *   strings, and for a text that shows a secret. The message quotes neither.
 * @throws {AccountApprovalTooLongError} for more fields or a longer text than the
 *   page shows
 */
export function accountApprovalDisplay(
  rendered: RenderedAccountOperation,
  secrets: readonly unknown[] = []
): AccountApprovalDisplay {
  const { title, fields = [] } = rendered;
  if (!isString(title) || title.trim() === '' || !Array.isArray(fields))
    throw new AccountApprovalRenderError(
      'a renderer returns a title and a list of fields'
    );
  if (fields.length > DISPLAY_LIMITS.fields)
    throw new AccountApprovalTooLongError(
      `the approval page shows at most ${DISPLAY_LIMITS.fields} fields`
    );
  for (const { label, value, before } of fields) {
    if (
      !isString(label) ||
      label.trim() === '' ||
      !isString(value) ||
      (before !== undefined && !isString(before))
    )
      throw new AccountApprovalRenderError(
        'a field has a label, a value and maybe a before, each a string'
      );
  }
  const secretTexts = secrets.flatMap(stringsOf);
  const texts = [
    title,
    ...fields.flatMap(({ label, value, before }) => [
      label,
      value,
      before ?? '',
    ]),
  ];
  if (secretTexts.some((secret) => texts.some((text) => shows(text, secret))))
    throw new AccountApprovalRenderError(
      'a renderer shows a part of a secret member of the request'
    );
  return {
    title: whole(title, DISPLAY_LIMITS.title),
    fields: fields.map(({ label, value, before }) => ({
      label: whole(label, DISPLAY_LIMITS.label),
      value: whole(value, DISPLAY_LIMITS.value),
      ...(before === undefined
        ? {}
        : { before: whole(before, DISPLAY_LIMITS.value) }),
    })),
  };
}

/**
 * The display data an approval stored, checked again before it is shown: a
 * value of another shape, or with a string the display rules would not have let
 * through, is refused rather than shown.
 *
 * @throws {AccountApprovalRenderError} when `value` is not display data
 */
export function storedAccountDisplay(value: unknown): AccountApprovalDisplay {
  const refused = () =>
    new AccountApprovalRenderError(
      'the stored display data is not display data'
    );
  if (!isPlainObject(value)) throw refused();
  const { title, fields } = value;
  if (
    !isShownText(title, DISPLAY_LIMITS.title) ||
    title === '' ||
    !Array.isArray(fields) ||
    fields.length > DISPLAY_LIMITS.fields
  )
    throw refused();
  return {
    title,
    fields: fields.map((field: unknown) => {
      if (!isPlainObject(field)) throw refused();
      const { label, value: shown, before } = field;
      if (
        !isShownText(label, DISPLAY_LIMITS.label) ||
        label === '' ||
        !isShownText(shown, DISPLAY_LIMITS.value) ||
        (before !== undefined && !isShownText(before, DISPLAY_LIMITS.value))
      )
        throw refused();
      return {
        label,
        value: shown,
        ...(before === undefined ? {} : { before }),
      };
    }),
  };
}
