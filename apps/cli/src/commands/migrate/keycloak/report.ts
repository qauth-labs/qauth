import { printable } from '../../../text';

/**
 * The migration report (#1337): one line for each element of the export, with
 * what became of it. The realm's lines come first, then each client's, so an
 * app's lines can go to the people who run the app. What they need not know,
 * such as that an address of the app holds a secret of the realm, is in the
 * realm's lines. `report.json` is for a program, `report.md` for a person; both
 * hold the same lines.
 *
 * A line never holds a secret. Its `value` is one a rule names, never one read
 * from a member the converter does not know, and never a URL with a user name
 * or a password.
 */

/** The format `report.json` declares: a release candidate until QAuth 1.0.0 (ADR-018 §5). */
export const REPORT_FORMAT = 'urn:qauth:keycloak-migration-report:v1-rc.0';

/** What became of an element, with what each status asks of the reader: what needs a hand first. */
export const STATUSES = Object.freeze({
  'needs-operator':
    'You decide or do something before the realm works as it did.',
  unsupported:
    'QAuth cannot do this yet, or this converter cannot carry it over yet.',
  'needs-secret':
    'A secret. It stays in the export; set a new one, or this one, in QAuth.',
  changed: 'Carried over, but it works differently. The line says how.',
  mapped: 'Carried over, to realm.json or to users.jsonl.',
  dropped: 'Not carried over, on purpose. The line says why.',
} as const);

export type Status = keyof typeof STATUSES;

/** The statuses, what needs a hand first. */
export const STATUS_ORDER = Object.keys(STATUSES) as readonly Status[];

/** What became of an element. */
export interface Finding {
  readonly status: Status;
  /**
   * Why, or what changed, in a sentence or two: the converter's own words, as
   * Markdown, never text of the export, which goes in `value`.
   */
  readonly detail: string;
  /** The element's value in the export, when it helps the reader. Never a secret. */
  readonly value?: string | number | boolean;
  /** Where it went in `realm.json`, or `users.jsonl` for the people. */
  readonly target?: string;
  /** The issue of qauth-labs/qauth that would carry it over. */
  readonly issue?: number;
}

/** One line of the report. */
export interface ReportLine extends Finding {
  /** The element, by its path in the realm or the client: `smtpServer.host`, `redirectUris[0]`. */
  readonly element: string;
}

/** A client's lines. */
export interface ClientReport {
  /** Its `client_id`, or its place in the export, `clients[3]`, when that holds a password. */
  readonly client_id: string;
  /** Whether `realm.json` holds the client. */
  readonly converted: boolean;
  readonly lines: readonly ReportLine[];
}

export interface MigrationReport {
  readonly format: typeof REPORT_FORMAT;
  readonly source: {
    readonly realm: string;
    readonly keycloakVersion: string | null;
    /** `partial`: the admin console's export, with its secrets masked and no users. */
    readonly export: 'full' | 'partial';
  };
  readonly summary: Readonly<Record<Status, number>>;
  readonly realm: readonly ReportLine[];
  readonly clients: readonly ClientReport[];
}

/** How many of `lines` have each status. */
export function summaryOf(
  lines: readonly ReportLine[]
): Record<Status, number> {
  const summary = Object.fromEntries(
    STATUS_ORDER.map((status) => [status, 0])
  ) as Record<Status, number>;
  for (const line of lines) summary[line.status] += 1;
  return summary;
}

/** The report, with its lines counted. */
export function reportOf(
  source: MigrationReport['source'],
  realm: readonly ReportLine[],
  clients: readonly ClientReport[]
): MigrationReport {
  const all = [...realm, ...clients.flatMap((client) => client.lines)];
  return {
    format: REPORT_FORMAT,
    source,
    summary: summaryOf(all),
    realm,
    clients,
  };
}

/** Whether something of the export is left for the operator or for a later release: `--strict`. */
export const isIncomplete = (report: MigrationReport): boolean =>
  report.summary.unsupported > 0 || report.summary['needs-operator'] > 0;

/** An element under `member` that a name of the export picks out, such as `attributes["jwks.url"]`. */
export const elementOf = (member: string, key: string): string =>
  `${member}[${JSON.stringify(key)}]`;

/** `report.json`: the report as JSON. */
export function renderReportJson(report: MigrationReport): string {
  // The members of a line in one order, whatever order a rule wrote them in.
  const line = ({
    element,
    status,
    value,
    target,
    issue,
    detail,
  }: ReportLine) => ({
    element,
    status,
    value,
    target,
    issue,
    detail,
  });
  const ordered = {
    ...report,
    realm: report.realm.map(line),
    clients: report.clients.map((client) => ({
      ...client,
      lines: client.lines.map(line),
    })),
  };
  return `${JSON.stringify(ordered, null, 2)}\n`;
}

/**
 * `text` as a Markdown code span in a table cell. A name in an export is
 * anyone's who could register a client, so it must not end the span, the cell
 * or the line, and a character that shows as nothing is escaped.
 */
export function codeSpan(text: string): string {
  const shown = printable(text);
  const longest = Math.max(
    0,
    ...(shown.match(/`+/g) ?? []).map((run) => run.length)
  );
  const fence = '`'.repeat(longest + 1);
  // A space inside each end keeps a backtick, or a space, at the text's own ends.
  const pad = shown === '' || /^[` ]|[` ]$/.test(shown) ? ' ' : '';
  // A table reads `\|` as a bar of the cell, in a code span too.
  return `${fence}${pad}${shown.replaceAll('|', '\\|')}${pad}${fence}`;
}

const ISSUES_URL = 'https://github.com/qauth-labs/qauth/issues';

/** What a finding means, as Markdown, with a link to its issue. */
export const meaningOf = ({ detail, issue }: Finding): string =>
  issue === undefined
    ? detail
    : `${detail} ([#${issue}](${ISSUES_URL}/${issue}))`;

function table(lines: readonly ReportLine[]): string {
  const sorted = STATUS_ORDER.flatMap((status) =>
    lines.filter((line) => line.status === status)
  );
  return [
    '| Status | Keycloak | Value | QAuth | What it means |',
    '| --- | --- | --- | --- | --- |',
    ...sorted.map((line) => {
      const value =
        line.value === undefined ? '' : codeSpan(String(line.value));
      const target = line.target === undefined ? '' : codeSpan(line.target);
      return `| ${line.status} | ${codeSpan(line.element)} | ${value} | ${target} | ${meaningOf(line)} |`;
    }),
  ].join('\n');
}

/** `report.md`: the report as Markdown, what needs a hand first in each part. */
export function renderReportMarkdown(report: MigrationReport): string {
  const { source, summary } = report;
  const from =
    source.keycloakVersion === null
      ? 'Keycloak'
      : `Keycloak ${codeSpan(source.keycloakVersion)}`;
  const parts = [
    `# Keycloak migration report: ${codeSpan(source.realm)}`,
    source.export === 'partial'
      ? `From a partial export of ${from}, made in the admin console. It holds no users, and its secrets are masked.`
      : `From an export of ${from}.`,
    [
      '`realm.json` states every realm policy: the ones the export sets, and QAuth’s default for every other.',
      'Read `qauth realm diff` before you import it, since the import sets them all.',
      'Import it without `--prune`: that deletes what the realm has and the file leaves out, and the file leaves out what this report says is not in it.',
      'No client secret, password, hash or key of the export is in `realm.json` or in this report.',
      'Give the owner of an app the part of that client alone: the realm’s part can say that an address of an app holds a secret of the realm.',
      '`users.jsonl`, when the export has people QAuth can import, holds their addresses, the hashes of their passwords and the keys of their authenticator apps: guard it like a password, commit it nowhere, and delete it once `db:import-users` has read it.',
      'The converter cannot know a secret that somebody wrote in a text of their own, such as the description or an attribute of a group: read those before you commit `realm.json`.',
    ].join('\n'),
    [
      '| Status | Lines | Meaning |',
      '| --- | --- | --- |',
      ...STATUS_ORDER.map(
        (status) => `| ${status} | ${summary[status]} | ${STATUSES[status]} |`
      ),
    ].join('\n'),
    '## Realm',
    table(report.realm),
    '## Clients',
    ...(report.clients.length === 0 ? ['The export holds no client.'] : []),
    ...report.clients.flatMap((client) => [
      `### ${codeSpan(client.client_id)}`,
      client.converted ? 'In `realm.json`.' : 'Not in `realm.json`.',
      table(client.lines),
    ]),
  ];
  return `${parts.join('\n\n')}\n`;
}
