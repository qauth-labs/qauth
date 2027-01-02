import { displayText } from '../../approvals/display-text';
import type { ImportPlan } from './plan';
import {
  baseLine,
  changeHeadLine,
  changeMemberLines,
  countsLine,
  needsLine,
  noChangeLine,
  onlyInRealmLines,
  sectionsOf,
  sourceLine,
  withheldLines,
} from './plan-lines';

export { LOOSENING_MARK } from './plan-lines';

/**
 * THE TEXT OF AN IMPORT PLAN (ADR-019 Decision 11, issue #518): what the CLI
 * prints, one line per change, grouped by section in the plan's order; an
 * approver of the import is shown the same lines (#531). The lines are
 * `./plan-lines.ts`'s: the text never holds a secret. A control character or
 * a mark that reorders text, which a file's strings may hold, shows as a
 * `\u{XXXX}` escape, so no line can be forged.
 */

/**
 * `line` as the approval display shows a string (`displayText`): a control,
 * a line break, a mark that reorders text and every other code point that
 * renders as nothing or cannot be vouched for escaped as `\u{XXXX}`, a
 * backslash doubled, and nothing cut. A file's `client_id` or realm name
 * could otherwise forge a line of the plan.
 */
const printable = (line: string): string =>
  displayText(line, Number.POSITIVE_INFINITY);

/** The text of `plan`, lines joined by `\n`, with a final newline. */
export function renderPlan(plan: ImportPlan): string {
  const lines = [`Import plan for realm ${plan.realmId}`];
  const source = sourceLine(plan);
  if (source !== undefined) lines.push(source);
  lines.push(baseLine(plan), `Digest: ${plan.digest}`, needsLine(plan));
  if (plan.effects.length > 0)
    lines.push(`Effects: ${plan.effects.join(', ')}`);
  if (plan.changes.length === 0) {
    lines.push('', noChangeLine(plan));
  } else {
    lines.push(countsLine(plan));
    for (const [section, changes] of sectionsOf(plan)) {
      lines.push('', `${section} (${changes.length})`);
      for (const change of changes) {
        lines.push(changeHeadLine(change));
        for (const member of changeMemberLines(change))
          lines.push(`      ${member}`);
      }
    }
  }
  const onlyInRealm = onlyInRealmLines(plan);
  if (onlyInRealm.length > 0) {
    lines.push(
      '',
      `Only in the realm: the file leaves these out, and they stay (${onlyInRealm.length})`
    );
    for (const line of onlyInRealm) lines.push(`  ${line}`);
  }
  const withheld = withheldLines(plan);
  if (withheld.length > 0) {
    lines.push(
      '',
      `Withheld: environment-bound values not promoted (${withheld.length})`
    );
    for (const line of withheld) lines.push(`  ${line}`);
  }
  if (plan.secretsToSet.length > 0) {
    lines.push(
      '',
      `Secrets to set on the realm itself: ${plan.secretsToSet.join(', ')}`
    );
  }
  for (const warning of plan.warnings) lines.push('', `Warning: ${warning}`);
  return `${lines.map(printable).join('\n')}\n`;
}
