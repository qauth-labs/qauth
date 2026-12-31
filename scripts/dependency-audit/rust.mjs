/**
 * The Rust side of the dependency audit (#1812): the reports `cargo audit` and
 * `cargo deny` print about a lockfile, read, put together and rendered as
 * Markdown. `issue.mjs` keeps the issue that lists what is open on main.
 *
 * Both tools read the RustSec database, and neither replaces the other.
 * `cargo deny` reports an unsound crate only when the workspace itself depends
 * on it, and `cargo audit` every one. When `cargo audit --json` could not look a
 * crate up in the registry, its report does not say that the crate may be
 * yanked; that of `cargo deny` does. So a lockfile is checked only when both
 * reports can be read, and what either finds counts.
 *
 * As in `lib.mjs`, a report that does not have the shape below is refused
 * rather than read in part.
 */

import {
  advisoryLink,
  code,
  listWrites,
  markdown,
  ReportError,
} from './lib.mjs';

/** What the tools report a crate for, the most pressing first. */
export const RUST_KINDS = Object.freeze([
  'vulnerability',
  'unsound',
  'unmaintained',
  'notice',
  'yanked',
]);

const isRecord = (value) =>
  value !== null && typeof value === 'object' && !Array.isArray(value);
const isString = (value) => typeof value === 'string' && value.length > 0;
const isCount = (value) => Number.isInteger(value) && value > 0;

/**
 * @typedef {{
 *   kind: string,
 *   crate: string,
 *   versions: string[],
 *   id: string | null,
 *   title: string | null,
 *   patched: string[] | null,
 * }} RustFinding a crate and what it is reported for. A yanked version has no
 *   advisory, so no `id` and no `title`. `patched` is `null` when the report
 *   does not say which versions fix it.
 *
 * @typedef {{
 *   lockfile: string,
 *   packages: number,
 *   findings: RustFinding[],
 * }} RustAudit a lockfile, how many packages it holds, and what is found in them
 */

/**
 * Read what `cargo audit --json` printed: the report, on one line. When the
 * installed `cargo audit` has an advisory itself, that follows as plain text.
 * It is not about the lockfile, so it is left to the step's log, and to
 * crypto-native.yml's gate, which fails on it.
 *
 * @param {string} text the report, as printed
 * @returns {{ packages: number, findings: RustFinding[] }}
 * @throws {ReportError} when the text is not a report of a lockfile
 */
export function parseCargoAudit(text) {
  let report;
  try {
    report = JSON.parse(text.split('\n', 1)[0]);
  } catch {
    throw new ReportError('is not JSON');
  }
  if (!isRecord(report)) throw new ReportError('is not a JSON object');
  if (!isCount(report.database?.['advisory-count']))
    throw new ReportError('was made with no advisory in the database');
  const packages = report.lockfile?.['dependency-count'];
  if (!isCount(packages))
    throw new ReportError('was made with no package in the lockfile');
  if (!Array.isArray(report.vulnerabilities?.list))
    throw new ReportError('has no list of vulnerabilities');
  if (!isRecord(report.warnings))
    throw new ReportError('has no "warnings" object');

  const reported = [['vulnerability', report.vulnerabilities.list]];
  for (const [kind, list] of Object.entries(report.warnings)) {
    if (!RUST_KINDS.includes(kind) || !Array.isArray(list))
      throw new ReportError('has a kind of warning that is not known');
    reported.push([kind, list]);
  }
  return {
    packages,
    findings: reported.flatMap(([kind, list]) =>
      list.map((entry) => {
        const patched = entry?.versions?.patched;
        if (
          kind !== 'yanked' &&
          !(Array.isArray(patched) && patched.every(isString))
        )
          throw new ReportError(
            `has a finding (${kind}) without the versions that fix it`
          );
        return readFinding(kind, entry?.package, entry?.advisory, patched);
      })
    ),
  };
}

/**
 * Read what `cargo deny --format json check advisories` printed: a JSON object
 * a line, the last one a summary. It stops without a summary when it cannot
 * read the crate or fetch the database. When it cannot fetch the crates it goes
 * on with what the machine has, and logs an error.
 *
 * @param {string} text the report, as printed
 * @returns {RustFinding[]}
 * @throws {ReportError} when the text is not a report, or says that something
 *   could not be checked
 */
export function parseCargoDeny(text) {
  const lines = text
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => {
      let entry;
      try {
        entry = JSON.parse(line);
      } catch {
        throw new ReportError('has a line that is not JSON');
      }
      if (!isRecord(entry) || !isRecord(entry.fields))
        throw new ReportError('has a line that is not a message');
      return entry;
    });

  const failure = lines.find(
    ({ type, fields }) => type === 'log' && fields.level === 'ERROR'
  );
  if (failure)
    throw new ReportError(
      `is an error: ${code(String(failure.fields.message))}`
    );
  const summary = lines.at(-1);
  if (summary?.type !== 'summary' || !isRecord(summary.fields.advisories))
    throw new ReportError('does not end in a summary of the advisories check');

  return lines
    .filter(({ type }) => type === 'diagnostic')
    .flatMap(({ fields }) => {
      // An advisory that deny.toml accepts is a note.
      if (['note', 'help'].includes(fields.severity)) return [];
      const crate = fields.graphs?.[0]?.Krate;
      if (RUST_KINDS.includes(fields.code))
        return [readFinding(fields.code, crate, fields.advisory, null)];
      if (/^index-/.test(fields.code))
        throw new ReportError(
          `says that ${crate ? code(String(crate.name)) : 'a crate'} could not be checked for a yanked version`
        );
      // The rest is about deny.toml, such as an accepted advisory that no
      // longer applies: a warning unless deny.toml makes it an error.
      if (fields.severity === 'warning') return [];
      throw new ReportError(
        `has an error that is not about a crate: ${code(String(fields.message))}`
      );
    });
}

function readFinding(kind, crate, advisory, patched) {
  if (!isString(crate?.name) || !isString(crate.version))
    throw new ReportError(`has a finding (${kind}) with no crate`);
  const found = { kind, crate: crate.name, versions: [crate.version] };
  if (kind === 'yanked')
    return { ...found, id: null, title: null, patched: null };
  if (!isString(advisory?.id) || !isString(advisory.title))
    throw new ReportError(`has a finding (${kind}) with no advisory`);
  return { ...found, id: advisory.id, title: advisory.title, patched };
}

/**
 * Put together what the tools found in one lockfile. A crate reported for the
 * same thing twice, by both tools or at two versions, is one finding.
 *
 * @param {RustFinding[]} fromAudit
 * @param {RustFinding[]} fromDeny
 * @returns {RustFinding[]} the most pressing first
 */
export function mergeFindings(fromAudit, fromDeny) {
  /** @type {Map<string, RustFinding>} */
  const merged = new Map();
  for (const finding of [...fromAudit, ...fromDeny]) {
    const key = JSON.stringify([finding.kind, finding.crate, finding.id]);
    const { versions, ...first } = merged.get(key) ?? finding;
    merged.set(key, {
      ...first,
      versions: [...new Set([...versions, ...finding.versions])].sort(),
    });
  }
  return [...merged.values()].sort(
    (a, b) =>
      RUST_KINDS.indexOf(a.kind) - RUST_KINDS.indexOf(b.kind) ||
      compare(a.crate, b.crate) ||
      compare(a.id ?? '', b.id ?? '')
  );
}

const compare = (a, b) => (a < b ? -1 : Number(a > b));

const RUSTSEC_ID = /^RUSTSEC-\d{4}-\d{4}$/;

/** The advisory's id, linked to its page at RustSec when it is one of theirs. */
const rustAdvisory = ({ id }) =>
  id === null
    ? 'yanked by its publisher'
    : advisoryLink({
        id,
        url: RUSTSEC_ID.test(id) ? `https://rustsec.org/advisories/${id}` : '',
      });

/** How a finding's row starts, which also says whether a row is about it. */
const rowStart = ({ lockfile, crate, kind, ...finding }) =>
  `| ${code(lockfile)} | ${code(crate)} | ${kind} | ${rustAdvisory(finding)}`;

function fixedIn({ kind, patched }) {
  if (kind === 'yanked') return 'a version that is not yanked';
  if (patched === null) return 'see the advisory';
  return patched.length === 0 ? 'no release' : patched.map(code).join(' or ');
}

const everyFinding = (audits) =>
  audits.flatMap(({ lockfile, findings }) =>
    findings.map((finding) => ({ lockfile, ...finding }))
  );

/** The lockfiles that were checked, then what was found in them, one row each. */
function rustReportLines(audits) {
  const checked = audits.map(
    ({ lockfile, packages }) => `- ${code(lockfile)}, ${packages} packages`
  );
  const lines = [
    'Checked with `cargo audit` and `cargo deny`:',
    '',
    ...checked,
    '',
  ];
  const findings = everyFinding(audits);
  if (findings.length === 0)
    return [...lines, 'They report no advisory and no yanked crate.'];

  const kinds = RUST_KINDS.map((kind) => [
    findings.filter((finding) => finding.kind === kind).length,
    kind,
  ]).filter(([number]) => number > 0);
  return [
    ...lines,
    `They report ${findings.length} ${findings.length === 1 ? 'finding' : 'findings'}: ${kinds.map((pair) => pair.join(' ')).join(', ')}.`,
    '',
    '| Lockfile | Crate | Kind | Advisory | Installed | Fixed in |',
    '| --- | --- | --- | --- | --- | --- |',
    ...findings.map((finding) => {
      const title = finding.title === null ? '' : ` ${code(finding.title)}`;
      return `${rowStart(finding)}${title} | ${finding.versions.map(code).join(', ')} | ${fixedIn(finding)} |`;
    }),
  ];
}

const HEADING = '## Rust dependency audit';
const FIX =
  'Fix each one, or accept an advisory that no release fixes, with a reason, under `advisories.ignore` in the `deny.toml` beside the lockfile and in the `.cargo/audit.toml` there: `cargo deny` reads the first, `cargo audit` the second.';

/**
 * The job summary of the audit of main's Rust lockfiles.
 *
 * @param {RustAudit[]} audits one per lockfile
 * @returns {string} Markdown, ending in a newline
 */
export function renderRust(audits) {
  return markdown([HEADING, '', rustReportLines(audits)]);
}

/** The job summary when a lockfile could not be checked. */
export function renderRustUnread(reason) {
  return markdown([
    HEADING,
    '',
    `Not every lockfile could be checked, so the issue was left as it is: ${reason}.`,
  ]);
}

/** The first line of the Rust issue's text. The npm issue has its own. */
export const RUST_ISSUE_MARKER =
  '<!-- dependency-audit: open Rust advisories on main -->';

/**
 * What to write to the issue that lists what is open in main's Rust lockfiles.
 * A finding is new, and named in a comment, when the issue does not list that
 * crate for it in that lockfile yet, whatever the version.
 *
 * @param {RustAudit[]} audits one per lockfile
 * @param {string | null} body the open issue's text, or `null` when there is none
 * @returns {ReturnType<typeof listWrites>}
 */
export function rustIssueWrites(audits, body) {
  const findings = everyFinding(audits);
  return listWrites(findings, body, {
    title: 'fix(deps): open Rust advisories on main',
    text: markdown([
      RUST_ISSUE_MARKER,
      '## Summary',
      '',
      'The audit of the Rust lockfiles of `main` runs once a day. It rewrites this text and closes the issue when it finds nothing, so write notes in a comment.',
      '',
      rustReportLines(audits),
      '',
      '## Tasks',
      '',
      `- [${findings.length === 0 ? 'x' : ' '}] ${FIX}`,
    ]),
    lists: (row, finding) => row.startsWith(rowStart(finding)),
    news: 'New since the last audit:',
    item: (finding) =>
      `- ${finding.kind}: ${code(finding.crate)} ${finding.versions.map(code).join(', ')} in ${code(finding.lockfile)}, ${rustAdvisory(finding)}`,
  });
}
