import type { Finding, ReportLine } from './report';

/**
 * The converter's rules for a member it does not carry over by itself
 * (#1337): each says what became of the member, as data. The tables are
 * `realm-rules.ts` and `client-rules.ts`; `policies.ts` and `clients.ts` hold
 * the rules that write `realm.json`, and record their lines in a
 * {@link Ledger}, which then accounts for every member of the export.
 */

/** What becomes of a member, by its value. */
export interface MemberRule {
  (value: unknown): Finding;
  /** The values with which QAuth works as Keycloak does, for a rule that has some. */
  readonly same?: readonly unknown[];
}

/** The rule for a member by its name; `undefined` for a name no table holds. */
export type RuleLookup = (member: string) => MemberRule | undefined;

export type RuleTable = Readonly<Record<string, MemberRule>>;

/** The rule of `table` for `member`: an own entry only, since the name is the export's. */
export const ruleIn = (
  table: RuleTable,
  member: string
): MemberRule | undefined =>
  Object.hasOwn(table, member) ? table[member] : undefined;

/**
 * The first rule of `table` that `member` fits. Its keys stand for many names:
 * each has a `*` at its start or its end, such as `saml.*`.
 */
export function ruleByPattern(
  table: RuleTable,
  member: string
): MemberRule | undefined {
  const pattern = Object.keys(table).find((key) =>
    key.startsWith('*')
      ? member.endsWith(key.slice(1))
      : member.startsWith(key.slice(0, -1))
  );
  return pattern === undefined ? undefined : table[pattern];
}

/** Whether `value` is how Keycloak writes a setting that is off or not set. */
export function isOff(value: unknown): boolean {
  if (value === undefined || value === null || value === false || value === 0)
    return true;
  if (typeof value === 'string')
    return ['', 'false', '0', '{}', '[]'].includes(value.trim());
  if (Array.isArray(value)) return value.length === 0;
  return typeof value === 'object' && Object.keys(value).length === 0;
}

export const OFF: Finding = {
  status: 'dropped',
  detail: 'Off or not set: nothing to carry over.',
};

/** Not carried over, whatever its value. */
export const dropped =
  (detail: string): MemberRule =>
  () => ({ status: 'dropped', detail });

/** Nothing to carry over while the member is off, `finding` when it is set. */
export const whenSet =
  (finding: Finding): MemberRule =>
  (value) =>
    isOff(value) ? OFF : finding;

/** Dropped with `same` while the value is one of `values`, `finding` otherwise. */
export const unless = (
  values: readonly unknown[],
  same: string,
  finding: Finding
): MemberRule =>
  Object.assign(
    (value: unknown): Finding =>
      values.includes(value) ? { status: 'dropped', detail: same } : finding,
    { same: values }
  );

/** A member no table names: the reader learns its name, never its value, which may be a secret. */
export const UNKNOWN_MEMBER: Finding = {
  status: 'needs-operator',
  detail:
    'This converter does not know this setting. Check in Keycloak what it does, and whether your apps need it.',
};

/** The lines of an object of the export, kept by the member each speaks of. */
export class Ledger {
  readonly #lines = new Map<string, ReportLine[]>();

  /** Record what became of `member`, or of `element` within it. */
  add(member: string, finding: Finding, element = member): void {
    this.claim(member).push({ element, ...finding });
  }

  /** Record `lines`, which speak of `member`. */
  addAll(member: string, lines: readonly ReportLine[]): void {
    this.claim(member).push(...lines);
  }

  /** Say that `member` is accounted for, by the lines recorded here or elsewhere. */
  claim(member: string): ReportLine[] {
    let lines = this.#lines.get(member);
    if (lines === undefined) this.#lines.set(member, (lines = []));
    return lines;
  }

  /**
   * The lines of `source`, member by member in its own order: those recorded
   * here, or else the rule's, or else {@link UNKNOWN_MEMBER}, unless it is not
   * set. So no member is left out. Lines recorded for a member `source` does
   * not have come last.
   */
  settle(
    source: Readonly<Record<string, unknown>>,
    rules: RuleLookup,
    name: (member: string) => string = (member) => member
  ): ReportLine[] {
    const lines = Object.entries(source).flatMap(([member, value]) => {
      const recorded = this.#lines.get(member);
      if (recorded !== undefined) return recorded;
      const finding =
        rules(member)?.(value) ?? (value === null ? OFF : UNKNOWN_MEMBER);
      return [{ element: name(member), ...finding }];
    });
    for (const [member, recorded] of this.#lines) {
      if (!Object.hasOwn(source, member)) lines.push(...recorded);
    }
    return lines;
  }
}
