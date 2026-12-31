/**
 * Dependency audit (#795, #1552): the reports `pnpm audit --json` prints, read,
 * compared and rendered as Markdown. This module holds the rules, so the tests
 * drive them on objects. Two CLIs use it: `gate.mjs` fails a change that brings
 * a high or critical advisory, and `issue.mjs` keeps the issue that lists what
 * is open on main. The rules for the Rust crates are in `rust.mjs`, which takes
 * the Markdown and the issue's life from here.
 *
 * An advisory accepted in `pnpm-workspace.yaml` (`audit.ignore`) is not in a
 * report, so it is neither compared nor listed. Every advisory is listed by
 * the paths it is reached through, never by a development or production label:
 * the paths say which code pulls it in.
 *
 * A report that does not have the shape below is refused rather than read in
 * part, so a change in pnpm's output shows up as a failed run and not as an
 * audit that quietly finds nothing.
 *
 * Zero runtime dependencies — no imports at all.
 */

/** Every severity pnpm reports, most severe first. */
export const SEVERITIES = Object.freeze([
  'critical',
  'high',
  'moderate',
  'low',
  'info',
]);

/** The severities a change may not bring. */
export const GATED_SEVERITIES = Object.freeze(['critical', 'high']);

/** A report that cannot be read; its message says why. */
export class ReportError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ReportError';
  }
}

const isRecord = (value) =>
  value !== null && typeof value === 'object' && !Array.isArray(value);
const isString = (value) => typeof value === 'string' && value.length > 0;

/**
 * Read the text `pnpm audit --json` printed.
 *
 * @param {string} text the report, as printed
 * @returns {Advisory[]} its advisories, most severe first
 * @throws {ReportError} when the text is not an audit report
 *
 * @typedef {{
 *   id: string,
 *   severity: string,
 *   packageName: string,
 *   title: string,
 *   url: string,
 *   vulnerableVersions: string,
 *   patchedVersions: string | null,
 *   installedVersions: string[],
 *   paths: string[],
 * }} Advisory
 */
export function parseReport(text) {
  let report;
  try {
    report = JSON.parse(text);
  } catch {
    throw new ReportError('is not JSON');
  }
  if (!isRecord(report)) throw new ReportError('is not a JSON object');
  if ('error' in report)
    throw new ReportError('is an error, not an audit report');
  if (!isRecord(report.advisories))
    throw new ReportError('has no "advisories" object');

  return Object.entries(report.advisories)
    .map(([key, advisory]) => readAdvisory(key, advisory))
    .sort(compareAdvisories);
}

function readAdvisory(key, advisory) {
  const where = `advisory ${key}`;
  if (!isRecord(advisory))
    throw new ReportError(`has an ${where} that is not an object`);

  const fields = [
    'github_advisory_id',
    'module_name',
    'title',
    'url',
    'vulnerable_versions',
  ];
  for (const field of fields) {
    if (!isString(advisory[field]))
      throw new ReportError(`has an ${where} with no "${field}"`);
  }
  if (!SEVERITIES.includes(advisory.severity)) {
    throw new ReportError(`has an ${where} with an unknown severity`);
  }
  const patched = advisory.patched_versions;
  if (patched !== null && patched !== undefined && !isString(patched)) {
    throw new ReportError(
      `has an ${where} whose "patched_versions" is not a string`
    );
  }
  if (!Array.isArray(advisory.findings) || advisory.findings.length === 0) {
    throw new ReportError(`has an ${where} with no findings`);
  }

  const versions = new Set();
  const paths = [];
  for (const finding of advisory.findings) {
    if (
      !isRecord(finding) ||
      !isString(finding.version) ||
      !Array.isArray(finding.paths)
    ) {
      throw new ReportError(
        `has an ${where} with a finding that is not a version and its paths`
      );
    }
    if (!finding.paths.every(isString)) {
      throw new ReportError(`has an ${where} with a path that is not a string`);
    }
    versions.add(finding.version);
    paths.push(...finding.paths);
  }

  return {
    id: advisory.github_advisory_id,
    severity: advisory.severity,
    packageName: advisory.module_name,
    title: advisory.title,
    url: advisory.url,
    vulnerableVersions: advisory.vulnerable_versions,
    patchedVersions: isString(patched) ? patched : null,
    installedVersions: Array.from(versions, String).sort(),
    paths,
  };
}

function compareAdvisories(a, b) {
  const bySeverity =
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);
  if (bySeverity !== 0) return bySeverity;
  if (a.packageName !== b.packageName)
    return a.packageName < b.packageName ? -1 : 1;
  if (a.id !== b.id) return a.id < b.id ? -1 : 1;
  return 0;
}

/**
 * The high and critical advisories a change brings: those its report holds and
 * its base's does not. An advisory is the same one when its id and its package
 * are, whatever the installed version and the paths: a change that moves a
 * package from one vulnerable version to another, or that uses it in one more
 * place, does not bring the advisory. It is main's to fix, for every copy.
 *
 * @param {Advisory[]} change the advisories of the tree with the change
 * @param {Advisory[]} base the advisories of the trees it is compared with
 * @returns {Advisory[]} what fails the change, in the order of its report
 */
export function broughtAdvisories(change, base) {
  const key = (advisory) => JSON.stringify([advisory.id, advisory.packageName]);
  const known = new Set(base.map(key));
  return change.filter(
    (advisory) =>
      GATED_SEVERITIES.includes(advisory.severity) && !known.has(key(advisory))
  );
}

/** Collapse whitespace, so a value from the registry cannot end a table row. */
const oneLine = (value) => value.replace(/\s+/g, ' ').trim();

/** Plain text in a table cell: every character Markdown or HTML reads escaped. */
const text = (value) => oneLine(value).replace(/[\\`*_[\]()<>|~!#&]/g, '\\$&');

/**
 * A code span in a table cell. A backtick would end the span, so it is
 * replaced; a pipe would end the cell even inside the span, so it is escaped.
 * A backslash is escaped first: the table reads `\\|` as an escaped backslash
 * and then a pipe that ends the cell.
 */
export const code = (value) =>
  `\`${oneLine(value).replace(/`/g, "'").replace(/\\/g, '\\\\').replace(/\|/g, '\\|')}\``;

const GHSA_ID = /^GHSA(-[a-z0-9]{4}){3}$/;

/** The advisory's id, linked to its page when it has an https URL. */
export function advisoryLink(advisory) {
  const label = GHSA_ID.test(advisory.id) ? advisory.id : text(advisory.id);
  let url;
  try {
    url = new URL(advisory.url);
  } catch {
    return label;
  }
  if (url.protocol !== 'https:') return label;
  // A parenthesis would close the link; a pipe, which the URL parser leaves as it is, would end the cell.
  const href = url.href
    .replace(/\(/g, '%28')
    .replace(/\)/g, '%29')
    .replace(/\|/g, '%7C');
  return `[${label}](${href})`;
}

function pathsCell(paths) {
  const shown = paths.length === 0 ? '' : `, e.g. ${code(paths[0])}`;
  return `${paths.length}${shown}`;
}

const count = (advisories) =>
  `${advisories.length} ${advisories.length === 1 ? 'advisory' : 'advisories'}`;

/** What `pnpm audit` reports: how many of each severity, then one row each. */
function reportLines(advisories) {
  if (advisories.length === 0) return ['`pnpm audit` reports no advisory.'];

  const severities = SEVERITIES.map((severity) => [
    advisories.filter((advisory) => advisory.severity === severity).length,
    severity,
  ]).filter(([number]) => number > 0);
  return [
    `\`pnpm audit\` reports ${count(advisories)}: ${severities.map((pair) => pair.join(' ')).join(', ')}.`,
    '',
    '| Severity | Package | Installed | Fixed in | Advisory | Paths |',
    '| --- | --- | --- | --- | --- | --- |',
    ...advisories.map((advisory) => {
      const cells = [
        advisory.severity,
        code(advisory.packageName),
        advisory.installedVersions.map(code).join(', '),
        advisory.patchedVersions === null
          ? 'no release'
          : code(advisory.patchedVersions),
        // A code span, so an `@name` or a `#123` in the title notifies and links nobody in an issue.
        `${advisoryLink(advisory)} ${code(advisory.title)}`,
        pathsCell(advisory.paths),
      ];
      return `| ${cells.join(' | ')} |`;
    }),
  ];
}

const HEADING = '## Dependency audit';
const ACCEPTED =
  'Advisories accepted in `pnpm-workspace.yaml` (`audit.ignore`) are left out; each entry there says why and until when.';
const FIX =
  'Fix each one, or accept it with a reason in `pnpm-workspace.yaml` under `audit.ignore` when no release fixes it.';

export const markdown = (blocks) => `${blocks.flat().join('\n')}\n`;

/**
 * The job summary of a change's audit.
 *
 * @param {Advisory[]} advisories the change's, as `parseReport` returns them
 * @param {Advisory[] | null} brought those that fail it, as `broughtAdvisories`
 *   returns them, or `null` when it touches no file the audit reads and so was
 *   compared with nothing
 * @returns {string} Markdown, ending in a newline
 */
export function renderChange(advisories, brought) {
  let verdict;
  if (brought === null) {
    verdict =
      'This change touches neither `pnpm-lock.yaml` nor `pnpm-workspace.yaml`, so it brings no advisory.';
  } else if (brought.length === 0) {
    verdict =
      'This change brings no high or critical advisory that its base does not have.';
  } else {
    const links = brought.map(advisoryLink).join(', ');
    verdict = `This change brings ${count(brought)} that its base does not have, high or critical: ${links}. ${FIX}`;
  }
  return markdown([
    HEADING,
    '',
    verdict,
    '',
    reportLines(advisories),
    '',
    ACCEPTED,
  ]);
}

/** The job summary of main's audit. */
export function renderMain(advisories) {
  return markdown([HEADING, '', reportLines(advisories), '', ACCEPTED]);
}

/** The job summary when a report could not be read. */
export function renderUnread(reason) {
  return markdown([
    HEADING,
    '',
    `The audit did not run: the report of \`pnpm audit --json\` ${reason}. The step's log says why.`,
  ]);
}

/** Finds the issue again: the first line of its text, which GitHub does not show. */
export const ISSUE_MARKER =
  '<!-- dependency-audit: open advisories on main -->';

/**
 * What to write to an issue that lists what is open on main. There is one of
 * its kind, rewritten by every audit and closed by the first that finds
 * nothing. A rewritten text notifies nobody, so a finding the issue does not
 * list yet is also named in a comment.
 *
 * @template Finding
 * @param {Finding[]} findings what is open on main
 * @param {string | null} body the open issue's text, or `null` when there is none
 * @param {{
 *   title: string,
 *   text: string,
 *   lists: (row: string, finding: Finding) => boolean,
 *   news: string,
 *   item: (finding: Finding) => string,
 * }} issue its title and new text, whether a line of its old text lists a
 *   finding, and the comment's first line and its line for a finding
 * @returns {{ create?: object, comment?: object, update?: object }} the request
 *   bodies of GitHub's REST API to send, in that order
 */
export function listWrites(findings, body, { title, text, lists, news, item }) {
  if (findings.length === 0) {
    if (body === null) return {};
    return {
      update: { body: text, state: 'closed', state_reason: 'completed' },
    };
  }
  if (body === null) return { create: { title, body: text } };
  const rows = body.split('\n');
  const unlisted = findings.filter(
    (finding) => !rows.some((row) => lists(row, finding))
  );
  const update = { body: text };
  if (unlisted.length === 0) return { update };
  return {
    comment: { body: markdown([news, '', unlisted.map(item)]) },
    update,
  };
}

/**
 * What to write to the issue that lists the advisories open on main. One is
 * new, and named in a comment, when the issue does not list it yet for that
 * package or lists it at another severity.
 *
 * @param {Advisory[]} advisories main's, as `parseReport` returns them
 * @param {string | null} body the open issue's text, or `null` when there is none
 * @returns {ReturnType<typeof listWrites>}
 */
export function issueWrites(advisories, body) {
  return listWrites(advisories, body, {
    title: 'fix(deps): open advisories on main',
    text: issueBody(advisories),
    lists: (row, advisory) =>
      row.startsWith(
        `| ${advisory.severity} | ${code(advisory.packageName)} |`
      ) && row.includes(advisoryLink(advisory)),
    news: 'New since the last audit, or now at another severity:',
    item: (advisory) =>
      `- ${advisory.severity}: ${advisoryLink(advisory)} in ${code(advisory.packageName)}`,
  });
}

function issueBody(advisories) {
  return markdown([
    ISSUE_MARKER,
    '## Summary',
    '',
    'The dependency audit of `main` runs once a day. It rewrites this text and closes the issue when it finds nothing, so write notes in a comment.',
    '',
    reportLines(advisories),
    '',
    ACCEPTED,
    '',
    '## Tasks',
    '',
    `- [${advisories.length === 0 ? 'x' : ' '}] ${FIX}`,
  ]);
}
