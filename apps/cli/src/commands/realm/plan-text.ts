import { printable } from '../../text';

/**
 * THE TEXT OF AN IMPORT PLAN (ADR-019 Decision 11, issues #518 and #532):
 * what `qauth realm diff` and `qauth realm import` print of the plan the dry
 * run answers (`AdminImportPlan`). It is the server's own text
 * (`apps/auth-server/src/app/admin/imports/render.ts`), line for line, so the
 * operator reads the plan as an approver of the import is shown it; a test of
 * the server's (`render.test.ts`) holds the two to the same output.
 *
 * Each change line starts with two marks: `!` when it loosens (a change of
 * unknown direction counts as loosening), and `+` for an item created, `-`
 * for one deleted, `~` for a field changed. The line then names the item and
 * field, the value before and after, and in brackets its direction
 * (tightening, loosening or neutral), its class with its effects, and
 * whether it describes the environment, was selected in a promotion, or
 * needs a secret. A created or deleted item lists its fields below it. An
 * item only the realm has (#1839) is no change: it is named by its section and
 * its key, with no mark. A promotion's plan (#555) also says its source and
 * what it withheld. The server masks a URL's user name and password and shows
 * a secret field only as set or not set; every line is shown
 * {@link printable}, so a file's strings cannot forge a line.
 */

/** One change of a plan, as the dry run answers it (`AdminImportChange`). */
export interface ImportChange {
  readonly section: string;
  readonly key: string | null;
  readonly path: string;
  readonly op: 'create' | 'update' | 'delete';
  readonly before: unknown;
  readonly after: unknown;
  readonly direction: 'tightening' | 'loosening' | 'neutral';
  readonly class: 'write' | 'security';
  readonly effects: readonly string[];
  readonly permissions: readonly string[];
  readonly scopes: readonly string[];
  readonly secret: boolean;
  readonly environmentBound: boolean;
  /** An environment-bound value a promotion selected (#555); absent from an earlier server's plan. */
  readonly selected?: boolean;
  readonly needsSecret: boolean;
}

/** Where a plan's configuration came from (`AdminImportPlan`'s `source`, #555). */
export interface ImportSource {
  readonly type: 'file' | 'sandbox';
  readonly realmId: string | null;
  readonly select: readonly string[];
}

/** A plan, as the dry run answers it (`AdminImportPlan`). */
export interface ImportPlan {
  readonly realmId: string;
  readonly baseVersion: number;
  readonly prune: boolean;
  readonly digest: string;
  readonly class: 'write' | 'security';
  readonly effects: readonly string[];
  readonly permissions: readonly string[];
  readonly scopes: readonly string[];
  readonly approvalRequired: boolean;
  readonly secretsToSet: readonly string[];
  readonly warnings: readonly string[];
  readonly changes: readonly ImportChange[];
  /** Absent from an earlier server's plan, which was a file's. */
  readonly source?: ImportSource;
  /** The items only the realm has (#1839); absent from an earlier server's plan. */
  readonly onlyInRealm?: readonly {
    readonly section: string;
    readonly key: string;
  }[];
  /** The environment-bound values a promotion withheld (#555); absent from an earlier server's plan. */
  readonly withheld?: readonly {
    readonly path: string;
    readonly reason: string;
  }[];
}

/** The mark of a change that loosens. */
export const LOOSENING_MARK = '!';

const OP_MARKS: Readonly<Record<ImportChange['op'], string>> = Object.freeze({
  create: '+',
  delete: '-',
  update: '~',
});

/** A value as the text shows it: JSON. */
const shownValue = (value: unknown): string => JSON.stringify(value) ?? 'null';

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
  if (change.selected === true) parts.push('selected for promotion');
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
function changeHeadLine(change: ImportChange): string {
  const marks = `${change.direction === 'loosening' ? LOOSENING_MARK : ' '} ${OP_MARKS[change.op]}`;
  if (change.op === 'update') {
    const before = change.secret
      ? shownSecret(change.before)
      : shownValue(change.before);
    const after = change.secret
      ? shownSecret(change.after)
      : shownValue(change.after);
    return `${marks} ${itemOf(change)}: ${before} → ${after}  ${annotationOf(change)}`;
  }
  return `${marks} ${itemOf(change)}  ${annotationOf(change)}`;
}

/** The fields of the item a change creates or deletes, each as `member: value`; none for an update. */
function changeMemberLines(change: ImportChange): string[] {
  if (change.op === 'update') return [];
  const item = change.op === 'create' ? change.after : change.before;
  if (typeof item !== 'object' || item === null || Array.isArray(item))
    return [];
  return Object.entries(item).map(
    ([member, value]) => `${member}: ${shownValue(value)}`
  );
}

/** The base the plan was made against, and whether it prunes. */
function baseLine(plan: ImportPlan): string {
  return `Base: policies version ${plan.baseVersion}; prune: ${plan.prune ? 'yes, items the file leaves out are deleted' : 'no, items the file leaves out stay'}`;
}

/** Where a promotion's configuration comes from, in a line; `undefined` for a file. */
function sourceLine(plan: ImportPlan): string | undefined {
  if (plan.source?.type !== 'sandbox') return undefined;
  const selected = plan.source.select.length;
  return `Source: the paired sandbox realm ${plan.source.realmId ?? ''}; ${selected} environment-bound ${selected === 1 ? 'value' : 'values'} selected, ${(plan.withheld ?? []).length} withheld`;
}

/** What a URL's user information is shown as, as the server shows it. */
const MASK = '***';

/** The usual form of a URL with user information: its scheme and `://`, then up to the `@`. */
const USER_INFO = /^([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/?#\s]*@/u;

/** Whether `value` is a URL that names a user or a password, read as the server reads it. */
function hasUrlCredentials(value: string): boolean {
  if (!value.includes('@')) return false;
  if (USER_INFO.test(value)) return true;
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return url.username !== '' || url.password !== '';
}

/** `value` with a URL's user information masked, as the server masks a plan's value. */
function maskUrl(value: string): string {
  if (!hasUrlCredentials(value)) return value;
  const masked = value.replace(USER_INFO, `$1${MASK}@`);
  return hasUrlCredentials(masked.replace(`${MASK}@`, '')) ? MASK : masked;
}

/**
 * A withheld path with the URL credentials in its segments masked, as the
 * server prints it: the path of a redirect URI stored before the realm file
 * refused credentials (#515) holds its user name or password.
 */
function maskedPath(path: string): string {
  if (!path.startsWith('/')) return path;
  const tokens = path.slice(1).split('/');
  if (tokens.some((token) => /~(?![01])/u.test(token))) return path;
  const segments = tokens.map((token) =>
    token.replaceAll('~1', '/').replaceAll('~0', '~')
  );
  if (!segments.some(hasUrlCredentials)) return path;
  return segments
    .map(
      (segment) =>
        `/${maskUrl(segment).replaceAll('~', '~0').replaceAll('/', '~1')}`
    )
    .join('');
}

/** Each value a promotion withheld, a line each: its path, a URL's credentials masked, and why. */
function withheldLines(plan: ImportPlan): string[] {
  return (plan.withheld ?? []).map(
    (entry) => `${maskedPath(entry.path)}  (${entry.reason})`
  );
}

/** The sentence of a plan with no change: whether the file matches the realm. */
function noChangeLine(plan: ImportPlan): string {
  return (plan.onlyInRealm ?? []).length === 0
    ? 'No change: the file matches the realm.'
    : 'No change, but the realm has items that the file leaves out.';
}

/** Each item only the realm has, a line each: its section and its key. */
function onlyInRealmLines(plan: ImportPlan): string[] {
  return (plan.onlyInRealm ?? []).map((item) => `${item.section}: ${item.key}`);
}

/** What applying the plan needs, in a line. */
function needsLine(plan: ImportPlan): string {
  if (plan.changes.length === 0)
    return 'Needs: nothing; applying it changes nothing.';
  const approval = plan.approvalRequired
    ? ', with an approval'
    : ', with no approval';
  return `Needs: ${plan.class}${approval}; scopes ${plan.scopes.join(', ')}; permissions ${plan.permissions.join(', ')}`;
}

/** How many changes move each way. */
function countsLine(plan: ImportPlan): string {
  const count = (direction: ImportChange['direction']) =>
    plan.changes.filter((change) => change.direction === direction).length;
  const total = plan.changes.length;
  return `${total} ${total === 1 ? 'change' : 'changes'}: ${count('loosening')} loosening (marked ${LOOSENING_MARK}), ${count('tightening')} tightening, ${count('neutral')} neutral`;
}

/** The sections the plan changes, in its order, each with its changes. */
function sectionsOf(
  plan: ImportPlan
): [section: string, changes: ImportChange[]][] {
  const sections = [...new Set(plan.changes.map((change) => change.section))];
  return sections.map((section) => [
    section,
    plan.changes.filter((change) => change.section === section),
  ]);
}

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
