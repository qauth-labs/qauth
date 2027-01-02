/**
 * The rules that `docs/security/authority-tree-tests.md` and the Authority
 * Tree's part of `docs/security/threat-model.md` are held to (#1738). They take
 * the texts they compare as arguments, so that the tests can break each rule on
 * a copy; `authority-tree-coverage.test.ts` applies them to the repository.
 */

/** A test a line names: its file, from the repository root, and its title as the source has it. */
export interface NamedTest {
  readonly file: string;
  readonly title: string;
}

/** A numbered line of the page: what must hold, and what holds it. */
export interface CoverageLine {
  /** The id of its threat or decision and its own number: `T1.2`, `015-3.2`. */
  readonly id: string;
  readonly tests: readonly NamedTest[];
  /** The issues that bring what is missing. */
  readonly issues: readonly number[];
  /** Whether it says which risk stays, and nothing that must hold. */
  readonly residualRisk: boolean;
}

/** The start of the line that ends each section. */
const RESIDUAL_RISK = 'Residual risk: ';

const joined = (text: string): string => text.replace(/\s+/g, ' ').trim();

/** The part of `markdown` under `heading`, up to the next heading of its level or above. */
export function sectionOf(markdown: string, heading: string): string {
  const start = `\n${markdown}`.indexOf(`\n${heading}\n`);
  if (start === -1) throw new Error(`no heading "${heading}"`);
  const body = markdown.slice(start + heading.length);
  const level = heading.indexOf(' ');
  const end = body.search(new RegExp(`^#{1,${level}} `, 'm'));
  return end === -1 ? body : body.slice(0, end);
}

/** The ids of the threats that ADR-014's threat model defines: `T1`. */
export function threatIds(adr014: string): string[] {
  return [
    ...sectionOf(adr014, '### Threat model').matchAll(/^\*\*(T\d+) — /gm),
  ].map(([, id]) => id ?? '');
}

/** The ids of the decisions of `record`, ADR number `adr`: `015-1`. */
export function decisionIds(adr: string, record: string): string[] {
  return [...sectionOf(record, '## Decision').matchAll(/^### (\d+)\. /gm)].map(
    ([, number]) => `${adr}-${number}`
  );
}

/**
 * The sections of the page by the id of their threat or decision, each with its
 * lines, and what is wrong with how they are written.
 */
export function readCoverage(page: string): {
  readonly sections: ReadonlyMap<string, readonly CoverageLine[]>;
  readonly problems: readonly string[];
} {
  const sections = new Map<string, CoverageLine[]>();
  const problems: string[] = [];
  for (const section of page.split(/^(?=#{1,3} )/m)) {
    const heading =
      /^### (?:(?<threat>T\d+)|ADR-(?<adr>\d{3}) Decision (?<decision>\d+)): /.exec(
        section
      )?.groups;
    if (heading === undefined) continue;
    const key = heading['threat'] ?? `${heading['adr']}-${heading['decision']}`;
    if (sections.has(key)) problems.push(`${key} has two sections`);
    const lines: CoverageLine[] = [];
    sections.set(key, lines);

    for (const item of section.split(/^(?=- )/m).slice(1)) {
      const [claim = '', ...held] = item.split(/^ +- /m).map(joined);
      const [, id, text] = /^- \*\*(\S+)\*\* (.+)$/.exec(claim) ?? [];
      const expected = `${key}.${lines.length + 1}`;
      if (id !== expected || text === undefined) {
        problems.push(
          `${expected} is missing: "${claim.slice(0, 60)}" is there`
        );
      }
      const tests: NamedTest[] = [];
      const issues: number[] = [];
      for (const evidence of held) {
        const [, file, title] =
          /^Test: `([^`]+)`, "(.+)"$/.exec(evidence) ?? [];
        const [, issue] = /^Issue: #(\d+), .+$/.exec(evidence) ?? [];
        if (file !== undefined && title !== undefined)
          // Oxfmt escapes what Markdown would read as emphasis or as a tag.
          tests.push({ file, title: title.replace(/\\([\\*_<[\]])/g, '$1') });
        else if (issue !== undefined) issues.push(Number(issue));
        else
          problems.push(
            `${expected} names neither a test nor an issue in "${evidence}"`
          );
      }
      const residualRisk = text?.startsWith(RESIDUAL_RISK) === true;
      if (tests.length === 0 && issues.length === 0 && !residualRisk)
        problems.push(
          `${expected} has no test, and names neither an issue nor a residual risk`
        );
      lines.push({ id: expected, tests, issues, residualRisk });
    }
    if (lines.every(({ tests, issues }) => tests.length + issues.length === 0))
      problems.push(`${key} has neither a test nor an issue`);
    if (lines.at(-1)?.residualRisk !== true)
      problems.push(`${key} does not end with the residual risk`);
  }
  return { sections, problems };
}

/**
 * What is wrong with the page: a threat or a decision of `ids` without a
 * section, a section of none, a line that is missing or names nothing that
 * holds it, and a test that is not there. `titlesOf` gives the titles of the
 * tests of a file, or `undefined` when there is no such file.
 */
export function coverageProblems(
  page: string,
  ids: readonly string[],
  titlesOf: (file: string) => readonly string[] | undefined
): string[] {
  const { sections, problems: found } = readCoverage(page);
  const problems = [...found];
  for (const id of ids)
    if (!sections.has(id)) problems.push(`${id} has no section`);
  for (const [id, lines] of sections) {
    if (!ids.includes(id))
      problems.push(`${id} is no threat or decision of the records`);
    for (const line of lines)
      for (const { file, title } of line.tests) {
        const titles = titlesOf(file);
        const count = titles?.filter((each) => each === title).length;
        if (count === undefined)
          problems.push(`${line.id} names ${file}, which is no test file`);
        else if (count !== 1)
          problems.push(
            `${line.id} names "${title}", and ${file} has ${count} tests of that title`
          );
      }
  }
  return problems;
}

/** What this check reads of an OpenAPI document. */
export interface ApiDocument {
  readonly paths?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
}

const METHODS = ['get', 'put', 'post', 'delete', 'options', 'head', 'patch'];

/** The operations of an API document, as `POST /oauth/token`. */
function operationsOf(document: ApiDocument): string[] {
  return Object.entries(document.paths ?? {}).flatMap(([path, item]) =>
    Object.keys(item)
      .filter((key) => METHODS.includes(key))
      .map((method) => `${method.toUpperCase()} ${path}`)
  );
}

/** The cells of each row of the tables in `markdown`, their heads left out. */
function tableRows(markdown: string): string[][] {
  return markdown
    .split('\n')
    .filter((line, at, lines) => {
      const isRow = line.startsWith('|') && !/^\|[\s|:-]+\|$/.test(line);
      return isRow && !/^\|[\s|:-]+\|$/.test(lines[at + 1] ?? '');
    })
    .map((line) => line.split('|').slice(1, -1).map(joined));
}

const codeSpans = (text = ''): string[] =>
  [...text.matchAll(/`([^`]+)`/g)].map(([, span]) => span ?? '');

/** Whether `pattern`, `/ssf/*` or `GET /ssf/stream`, takes in `operation`. */
function takesIn(pattern: string, operation: string): boolean {
  const path = operation.slice(operation.indexOf(' ') + 1);
  const subject = pattern.startsWith('/') ? path : operation;
  return pattern.endsWith('/*')
    ? subject.startsWith(pattern.slice(0, -1))
    : subject === pattern;
}

/** The switch, as the configuration registry and the threat model name it. */
export const TREE_SWITCH = 'AUTHORITY_TREE_ENABLED';

/** The owner of the tree's settings in the configuration registry. */
export const TREE_OWNER = 'authority-tree';

/** A key of the configuration registry, as far as this check reads it. */
export interface Setting {
  readonly name: string;
  readonly owner: string;
  readonly default: unknown;
  readonly docs: string;
}

/**
 * What the threat model leaves out of the Authority Tree, or says of it that is
 * not so:
 *
 * - An operation that the maximal API document has and the default one has not
 *   is served only while a switch is on. Nothing in the documents says which
 *   switch, so each one must be named: in the table of the tree's routes, whole,
 *   or in the row of another switch, where a path may end in `/*`. A route that
 *   the tree adds then cannot hide behind a pattern of an API that is always on.
 * - An operation in the table of the tree's routes must be such an operation.
 * - Every setting of the tree, one whose owner is the tree or whose text names
 *   {@link TREE_SWITCH}, must be named in the tree's section. One that is off by
 *   default must be in the table of the surfaces that are, too, and the export of
 *   the maximal API document must turn it on: else the routes behind it are in
 *   neither document, and nothing above sees them.
 *
 * The admin API has a document of its own, and the default deployment serves
 * none of it, so a comparison cannot tell which of its operations the tree adds.
 * Those, and what is in no API document, are written by hand. So is a route of
 * the tree under the pattern of another switch, such as one below `/ssf/`.
 */
export function threatModelProblems(input: {
  readonly threatModel: string;
  readonly maximal: ApiDocument;
  readonly byDefault: ApiDocument;
  readonly settings: readonly Setting[];
  /** The source of the script that writes both documents. */
  readonly exporter: string;
}): string[] {
  const { threatModel, settings } = input;
  const always = new Set(operationsOf(input.byDefault));
  const switched = operationsOf(input.maximal).filter((op) => !always.has(op));

  const ofTree = tableRows(
    sectionOf(threatModel, '### The routes of the tree')
  ).flatMap(([route]) => codeSpans(route));
  const rows = tableRows(
    sectionOf(threatModel, '## Default-off surfaces are in scope when enabled')
  ).map(([name, , surface]) => ({
    switches: codeSpans(name),
    patterns: codeSpans(surface).filter((span) => /^(?:[A-Z]+ )?\//.test(span)),
  }));
  const ofOthers = rows
    .filter(({ switches }) => !switches.includes(TREE_SWITCH))
    .flatMap(({ patterns }) => patterns);

  const named = new Set(
    codeSpans(sectionOf(threatModel, '## The Authority Tree'))
  );
  const listed = new Set(rows.flatMap(({ switches }) => switches));
  const keys = settings.filter(
    ({ owner, docs }) =>
      owner === TREE_OWNER || docs.includes(`\`${TREE_SWITCH}\``)
  );
  const switches = keys.filter((key) => key.default === 'false');

  return [
    ...switched
      .filter(
        (op) =>
          !ofTree.includes(op) &&
          !ofOthers.some((pattern) => takesIn(pattern, op))
      )
      .map(
        (op) => `${op} is served only while a switch is on, and is not named`
      ),
    ...ofTree
      .filter((op) => !switched.includes(op))
      .map((op) => `${op} is named, and no switch turns it on`),
    ...keys
      .filter(({ name }) => !named.has(name))
      .map(({ name }) => `${name} is a setting of the tree, and is not named`),
    ...switches
      .filter(({ name }) => !listed.has(name))
      .map(({ name }) => `${name} is off by default, and is in no row`),
    ...switches
      .filter(({ name }) => !input.exporter.includes(`    ${name}: 'true',`))
      .map(({ name }) => `${name} is not on in the maximal API document`),
  ];
}
