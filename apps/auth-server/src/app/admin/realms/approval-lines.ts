import { isDeepStrictEqual } from 'node:util';

import type { PolicyChange } from '@qauth-labs/fastify-plugin-realm-policy';

import type { RenderedField } from '../../helpers/admin-operations';
import { fitsLine, lineParts, LINES_MAX } from '../clients/approval-lines';

/**
 * THE LINES AN APPROVER IS SHOWN OF A POLICY PATCH (#517): every change in
 * full, or no approval at all, as for a client change
 * (`admin/clients/approval-lines.ts`).
 *
 * - A list is shown by its entries, those the patch removes and those it
 *   adds: short text packed as `"a", "b"` into as few lines as hold it, any
 *   other entry on a line of its own. A list
 *   that only changes its order is shown whole, before and after.
 * - Any other value is shown whole beside the value it replaces, and an object
 *   too long for that by the members that change, each by its JSON Pointer.
 * - A value longer than one line shows goes on over the next ones, numbered.
 * - A secret is shown by whether it is set, never by a value.
 *
 * A patch that needs more lines than the display holds is refused before it is
 * filed ({@link policyLinesProblem}).
 */

const json = (value: unknown): string => JSON.stringify(value) ?? 'null';

/** The entries of `from` that `other` does not hold, each as often as it is missing. */
function missingFrom(
  other: readonly unknown[],
  from: readonly unknown[]
): unknown[] {
  const left = [...other];
  return from.filter((entry) => {
    const at = left.findIndex((candidate) =>
      isDeepStrictEqual(candidate, entry)
    );
    if (at === -1) return true;
    left.splice(at, 1);
    return false;
  });
}

/** `entries` as lines: text packed, anything else one entry a line. */
function entryLines(entries: readonly unknown[]): string[] {
  const lines: string[] = [];
  let packed = '';
  for (const entry of entries) {
    const text = json(entry);
    if (typeof entry !== 'string') {
      lines.push(text);
      continue;
    }
    const joined = packed === '' ? text : `${packed}, ${text}`;
    if (packed !== '' && !fitsLine(joined)) {
      lines.push(packed);
      packed = text;
    } else {
      packed = joined;
    }
  }
  if (packed !== '') lines.push(packed);
  return lines;
}

/** `text` under `label`, over as many lines as show it whole. */
function textLines(label: string, text: string): RenderedField[] {
  const parts = lineParts(text);
  return parts.map((value, index) => ({
    label:
      parts.length === 1 ? label : `${label} (${index + 1} of ${parts.length})`,
    value,
  }));
}

/** `before` beside `value`, or one after the other where a line holds not both whole. */
function besideLines(
  label: string,
  before: string,
  value: string
): RenderedField[] {
  if (fitsLine(before) && fitsLine(value)) return [{ label, before, value }];
  return [
    ...textLines(`${label} before`, before),
    ...textLines(`${label} after`, value),
  ];
}

function listLines(
  path: string,
  before: readonly unknown[],
  after: readonly unknown[]
): RenderedField[] {
  const lines = [
    ...entryLines(missingFrom(after, before)).flatMap((text) =>
      textLines(`${path} removed`, text)
    ),
    ...entryLines(missingFrom(before, after)).flatMap((text) =>
      textLines(`${path} added`, text)
    ),
  ];
  return lines.length > 0
    ? lines
    : besideLines(path, json(before), json(after));
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Every value in `value` that is no object with members, by its JSON Pointer. */
function leavesOf(value: unknown, pointer = ''): [string, unknown][] {
  if (!isObject(value) || Object.keys(value).length === 0)
    return [[pointer, value]];
  return Object.entries(value).flatMap(([key, member]) =>
    leavesOf(
      member,
      `${pointer}/${key.replace(/~/g, '~0').replace(/\//g, '~1')}`
    )
  );
}

/** The members that change between two objects, one a line. */
function memberLines(
  path: string,
  before: unknown,
  after: unknown
): RenderedField[] {
  const old = new Map(leavesOf(before));
  const now = new Map(leavesOf(after));
  const shown = (leaves: ReadonlyMap<string, unknown>, pointer: string) =>
    leaves.has(pointer) ? `${pointer}: ${json(leaves.get(pointer))}` : 'none';
  return [...new Set([...old.keys(), ...now.keys()])]
    .filter(
      (pointer) =>
        old.has(pointer) !== now.has(pointer) ||
        !isDeepStrictEqual(old.get(pointer), now.get(pointer))
    )
    .flatMap((pointer) =>
      besideLines(path, shown(old, pointer), shown(now, pointer))
    );
}

function changeLines(change: PolicyChange): RenderedField[] {
  const { path, before, after } = change;
  if (change.secret) {
    return [
      {
        label: path,
        before: before === true ? 'set (not shown)' : 'not set',
        value:
          after === true ? 'set to a new sealed value (not shown)' : 'cleared',
      },
    ];
  }
  if (Array.isArray(before) && Array.isArray(after))
    return listLines(path, before, after);
  const whole = besideLines(path, json(before), json(after));
  if (whole.length === 1 || !(isObject(before) || isObject(after)))
    return whole;
  return memberLines(path, before, after);
}

/** The lines of `changes`, every one, however many. */
export function policyChangeLines(
  changes: readonly PolicyChange[]
): RenderedField[] {
  return changes.flatMap(changeLines);
}

/** The lines a patch's approval starts with: the version it replaces. */
const POLICY_HEADER_LINES = 1;

/** Why the approver of `changes` could not be shown all of them, or `undefined`. */
export function policyLinesProblem(
  changes: readonly PolicyChange[]
): string | undefined {
  const lines = policyChangeLines(changes).length;
  const most = LINES_MAX - POLICY_HEADER_LINES;
  return lines <= most
    ? undefined
    : `the change needs ${lines} lines to show an approver, more than ${most}: file it as smaller changes, each shown in full`;
}
