import type { RenderedField } from '../../helpers/admin-operations';
import type { UnprocessableField } from '../../helpers/api-request-errors';
import { fitsLine, LINES_MAX } from '../clients/approval-lines';
import type { ImportPlan } from './plan';
import {
  baseLine,
  changeHeadLine,
  changeMemberLines,
  countsLine,
  needsLine,
  sectionsOf,
  sourceLine,
} from './plan-lines';

/**
 * WHAT AN APPROVER OF AN IMPORT IS SHOWN (ADR-019 Decision 11, issue #531):
 * the lines of the plan's text (`./plan-lines.ts`, which `renderPlan` prints),
 * as the fields of the approval's display. Every change is shown in full, or
 * the import is not filed.
 *
 * An approver sees only the display the approval stored, and the display
 * cuts a value longer than one line shows and keeps at most 50 lines
 * (`admin/approvals/display.ts`). A cut value could hide what the import
 * writes, so the import's display follows the client changes' rule
 * (`admin/clients/approval-lines.ts`): a plan whose lines do not all fit is
 * refused (422) before it is filed or applied, and the operator imports it
 * in smaller files.
 *
 * - The plan's base, digest, what it needs, its effects and its counts come
 *   first, each a `plan` line; a promotion's source (#555), with how many
 *   environment-bound values it selected and withheld, before them. A
 *   withheld value changes nothing, so the approver is shown its count, not
 *   each one, and a change that promotes a selected one is marked.
 * - An item only the realm has (#1839) is not shown: the import leaves it as
 *   it is, and the base line says that such items stay.
 * - Each change is one line, labelled with its section: its marks, its item,
 *   for a field the value before and after, and its annotation.
 * - The fields of an item a change creates or deletes follow it, packed as
 *   `member: value; member: value` into as few `fields` lines as hold them.
 * - The secrets the realm still needs set, and each warning, close it.
 */

/** The fields an approver of `plan` is shown, and what keeps them from being shown in full. */
export interface ImportApprovalFields {
  readonly fields: readonly RenderedField[];
  readonly problems: readonly UnprocessableField[];
}

/** The pointer of a problem of the display: the realm file, which the operator splits. */
const FILE_POINTER = '/file';

/** The fields of `plan`'s display. */
export function importApprovalFields(plan: ImportPlan): ImportApprovalFields {
  const fields: RenderedField[] = [];
  const problems: UnprocessableField[] = [];
  const add = (label: string, value: string, item: string) => {
    if (!fitsLine(value)) {
      problems.push({
        pointer: FILE_POINTER,
        message: `${item} holds a value too long to show an approver in full: an approval shows every value whole, so import it in a smaller file or change it through the client or policy API`,
      });
    }
    fields.push({ label, value });
  };

  const source = sourceLine(plan);
  if (source !== undefined) add('plan', source, 'the plan');
  add('plan', baseLine(plan), 'the plan');
  add('plan', `Digest: ${plan.digest}`, 'the plan');
  add('plan', needsLine(plan), 'the plan');
  if (plan.effects.length > 0)
    add('plan', `Effects: ${plan.effects.join(', ')}`, 'the plan');
  if (plan.changes.length > 0) add('plan', countsLine(plan), 'the plan');
  for (const [section, changes] of sectionsOf(plan)) {
    for (const change of changes) {
      const item =
        change.key === null
          ? `the ${section} change`
          : `the change of ${change.key}`;
      add(section, changeHeadLine(change), item);
      let packed = '';
      for (const member of changeMemberLines(change)) {
        const joined = packed === '' ? member : `${packed}; ${member}`;
        if (packed !== '' && !fitsLine(joined)) {
          add('fields', packed, item);
          packed = member;
        } else {
          packed = joined;
        }
      }
      if (packed !== '') add('fields', packed, item);
    }
  }
  if (plan.secretsToSet.length > 0) {
    add('secrets to set', plan.secretsToSet.join(', '), 'the plan');
  }
  for (const warning of plan.warnings)
    add('warning', warning, 'a warning of the plan');

  if (fields.length > LINES_MAX) {
    problems.push({
      pointer: FILE_POINTER,
      message: `the import needs ${fields.length} lines to show an approver, more than ${LINES_MAX}: import it in smaller files, each shown in full`,
    });
  }
  return { fields, problems };
}
