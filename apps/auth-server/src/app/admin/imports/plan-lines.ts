import {
  type ImportChange,
  type ImportPlan,
  maskPathCredentials,
  maskUrlCredentials,
} from './plan';

/**
 * THE LINES OF AN IMPORT PLAN (ADR-019 Decision 11, issues #518 and #531), as
 * written, before the display escapes them: what the plan's text
 * (`./render.ts`) prints and what an approver of an import is shown
 * (`./operations.ts`). Kept apart from both, with no import of the approval
 * display: the operation's definition draws its lines from here, and the
 * operation registry imports that definition.
 *
 * Each change line starts with two marks: `!` when it loosens (a change of
 * unknown direction counts as loosening), and `+` for an item created, `-`
 * for one deleted, `~` for a field changed. The line then names the item and
 * field, the value before and after, and in brackets its direction, its
 * class with its effects, and whether it describes the environment, was
 * selected in a promotion, or needs a secret. A created or deleted item lists
 * its fields below it. Every value is shown whole, as JSON; a secret field
 * shows only `set` or `not set`, and a URL's user name and password show as
 * `***`.
 *
 * An item only the realm has (#1839) is no change: it is named by its section
 * and its key, with no mark. A promotion (#555) also says its source, and
 * what it withheld.
 */

/** The mark of a change that loosens. */
export const LOOSENING_MARK = '!';

const OP_MARKS: Readonly<Record<ImportChange['op'], string>> = Object.freeze({
  create: '+',
  delete: '-',
  update: '~',
});

/** A value as the text shows it: JSON, a URL's credentials masked. */
export const shownPlanValue = (value: unknown): string =>
  JSON.stringify(maskUrlCredentials(value)) ?? 'null';

/** A secret field's value: whether one is set, never what it is. */
function shownSecret(value: unknown): string {
  return value === true || value === 'set' ? 'set' : 'not set';
}

/** What a change is, in brackets: its direction, class and effects, and its flags. */
function annotationOf(change: ImportChange): string {
  const parts = [
    change.direction,
    change.effects.length > 0
      ? `${change.class}: ${change.effects.join(', ')}`
      : change.class,
  ];
  if (change.environmentBound) parts.push('describes the environment');
  if (change.selected) parts.push('selected for promotion');
  if (change.needsSecret) parts.push('needs a secret');
  return `[${parts.join('; ')}]`;
}

/** The name of the item a change is about, within its section. */
const itemOf = (change: ImportChange): string =>
  change.key === null
    ? change.path
    : change.path === ''
      ? change.key
      : `${change.key} ${change.path}`;

/** The first line of a change: its marks, its item, and for a field its values. */
export function changeHeadLine(change: ImportChange): string {
  const marks = `${change.direction === 'loosening' ? LOOSENING_MARK : ' '} ${OP_MARKS[change.op]}`;
  if (change.op === 'update') {
    const before = change.secret
      ? shownSecret(change.before)
      : shownPlanValue(change.before);
    const after = change.secret
      ? shownSecret(change.after)
      : shownPlanValue(change.after);
    return `${marks} ${itemOf(change)}: ${before} → ${after}  ${annotationOf(change)}`;
  }
  return `${marks} ${itemOf(change)}  ${annotationOf(change)}`;
}

/** The fields of the item a change creates or deletes, each as `member: value`; none for an update. */
export function changeMemberLines(change: ImportChange): string[] {
  if (change.op === 'update') return [];
  const item = change.op === 'create' ? change.after : change.before;
  if (typeof item !== 'object' || item === null || Array.isArray(item))
    return [];
  return Object.entries(item).map(
    ([member, value]) => `${member}: ${shownPlanValue(value)}`
  );
}

/** The base the plan was made against, and whether it prunes. */
export function baseLine(plan: ImportPlan): string {
  return `Base: policies version ${plan.baseVersion}; prune: ${plan.prune ? 'yes, items the file leaves out are deleted' : 'no, items the file leaves out stay'}`;
}

/** Where a promotion's configuration comes from, in a line; `undefined` for a file. */
export function sourceLine(plan: ImportPlan): string | undefined {
  if (plan.source.type !== 'sandbox') return undefined;
  const selected = plan.source.select.length;
  return `Source: the paired sandbox realm ${plan.source.realmId ?? ''}; ${selected} environment-bound ${selected === 1 ? 'value' : 'values'} selected, ${plan.withheld.length} withheld`;
}

/** Each value a promotion withheld, a line each: its path, a URL's credentials masked, and why. */
export function withheldLines(plan: ImportPlan): string[] {
  return plan.withheld.map(
    (entry) => `${maskPathCredentials(entry.path)}  (${entry.reason})`
  );
}

/** The sentence of a plan with no change: whether the file matches the realm. */
export function noChangeLine(plan: ImportPlan): string {
  return plan.onlyInRealm.length === 0
    ? 'No change: the file matches the realm.'
    : 'No change, but the realm has items that the file leaves out.';
}

/** Each item only the realm has, a line each: its section and its key. */
export function onlyInRealmLines(plan: ImportPlan): string[] {
  return plan.onlyInRealm.map((item) => `${item.section}: ${item.key}`);
}

/** What applying the plan needs, in a line. */
export function needsLine(plan: ImportPlan): string {
  if (plan.changes.length === 0)
    return 'Needs: nothing; applying it changes nothing.';
  const approval = plan.approvalRequired
    ? ', with an approval'
    : ', with no approval';
  return `Needs: ${plan.class}${approval}; scopes ${plan.scopes.join(', ')}; permissions ${plan.permissions.join(', ')}`;
}

/** How many changes move each way. */
export function countsLine(plan: ImportPlan): string {
  const count = (direction: ImportChange['direction']) =>
    plan.changes.filter((change) => change.direction === direction).length;
  const total = plan.changes.length;
  return `${total} ${total === 1 ? 'change' : 'changes'}: ${count('loosening')} loosening (marked ${LOOSENING_MARK}), ${count('tightening')} tightening, ${count('neutral')} neutral`;
}

/** The sections the plan changes, in its order, each with its changes. */
export function sectionsOf(
  plan: ImportPlan
): [section: string, changes: ImportChange[]][] {
  const sections = [...new Set(plan.changes.map((change) => change.section))];
  return sections.map((section) => [
    section,
    plan.changes.filter((change) => change.section === section),
  ]);
}
