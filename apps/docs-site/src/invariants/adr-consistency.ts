import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * The decision records under `docs/adr` cite each other by number and part
 * ("ADR-019 Decision 5", "ADR-018 §3"), say that another record was amended
 * on a date, quote each other's sentences, and are listed in
 * `docs/adr/README.md`. Nothing but these checks holds those statements to
 * the records they name.
 */

/** One decision record, read from `docs/adr/NNN-*.md`. */
export interface AdrRecord {
  /** The number in the file name, e.g. `19`. */
  readonly number: number;
  /** The file name, e.g. `019-deployment-topology-and-trust-boundaries.md`. */
  readonly file: string;
  /** The number in the `# ADR-NNN:` heading, or `undefined` without one. */
  readonly headingNumber: number | undefined;
  /** The H1 title after `ADR-NNN:`. */
  readonly title: string;
  /** The value of the `**Status:**` line. */
  readonly status: string;
  /** The first date of the `**Date:**` line (YYYY-MM-DD). */
  readonly date: string;
  /** The numbers a reference may cite as `§N` or `Decision N`. */
  readonly parts: ReadonlySet<number>;
  /** The record's paragraphs, in order. */
  readonly paragraphs: readonly AdrParagraph[];
  /** All of the record's text, flattened as the paragraphs are. */
  readonly flat: string;
}

/** A paragraph of a record, and the amendment it belongs to. */
export interface AdrParagraph {
  /** The text, blockquote markers removed and lines joined. */
  readonly text: string;
  /**
   * The date of the amendment the paragraph is part of: the paragraph opens
   * with an amendment marker (`**Amended D**`, `**Amendment (D…`,
   * `_Amended D`), or it continues one in the same blockquote.
   */
  readonly amendment: string | undefined;
}

export interface AdrViolation {
  /** The file the statement is in. */
  readonly file: string;
  /** The statement, as it reads in the file. */
  readonly statement: string;
  readonly reason: string;
}

const DATE = String.raw`\d{4}-\d{2}-\d{2}`;
/** The link target after an `[ADR-NNN](./NNN-….md)` link, if the number is a link. */
const LINK = String.raw`(?:\]\([^)]*\))?`;

function flatten(text: string): string {
  return text
    .split('\n')
    .map((line) => line.replace(/^\s*>\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * The numbered parts of a record: its `### N.` (or `### Decision N`)
 * headings, or, for a record whose decision is one ordered list (ADR-007),
 * the top-level items of its `## Decision` section.
 */
function numberedParts(content: string): Set<number> {
  const headings = [
    ...content.matchAll(/^###\s+(?:Decision\s+)?(\d+)[.\s]/gm),
  ].map((m) => Number(m[1]));
  if (headings.length > 0) return new Set(headings);
  const decision = content.match(
    /^## Decision\b[^\n]*\n([\s\S]*?)(?=^## |(?![\s\S]))/m
  )?.[1];
  if (decision === undefined) return new Set();
  return new Set(
    [...decision.matchAll(/^(\d+)\.\s/gm)].map((m) => Number(m[1]))
  );
}

/**
 * Splits a record into paragraphs and dates each one that is part of an
 * amendment. An amendment opens with its marker and may run over several
 * paragraphs of one blockquote (ADR-022's amendments do); it ends at the
 * blockquote's end or at the next paragraph that opens with a dated marker
 * of its own (`**Status (D)…`, `**Correction (D)…`, another amendment).
 */
function splitParagraphs(content: string): AdrParagraph[] {
  const paragraphs: AdrParagraph[] = [];
  let amendment: string | undefined;
  for (const raw of content.split(/\n[ \t]*>?[ \t]*\n/)) {
    const text = flatten(raw);
    if (text.length === 0) continue;
    const quoted = raw
      .split('\n')
      .filter((line) => line.trim().length > 0)
      .every((line) => /^\s*>/.test(line));
    const opening = text.match(
      new RegExp(
        String.raw`^(?:\*\*|_)(?:(Amended|Amendment)\s+\(?(${DATE})|[^*_]{0,60}?${DATE})`
      )
    );
    if (opening) amendment = opening[1] ? opening[2] : undefined;
    else if (!quoted) amendment = undefined;
    paragraphs.push({ text, amendment });
    if (!quoted) amendment = undefined;
  }
  return paragraphs;
}

export function parseAdr(file: string, content: string): AdrRecord {
  const heading = content.match(/^# ADR-(\d{3}):\s*(.+?)\s*$/m);
  const status = content.match(/^\*\*Status:\*\*\s*(.+?)\s*$/m);
  const date = content.match(
    new RegExp(String.raw`^\*\*Date:\*\*\s*(${DATE})`, 'm')
  );
  const paragraphs = splitParagraphs(content);
  return {
    number: Number(file.slice(0, 3)),
    file,
    headingNumber: heading ? Number(heading[1]) : undefined,
    title: heading?.[2] ?? '',
    status: status?.[1] ?? '',
    date: date?.[1] ?? '',
    parts: numberedParts(content),
    paragraphs,
    flat: paragraphs.map((paragraph) => paragraph.text).join(' '),
  };
}

/** Every `docs/adr/NNN-*.md` record under the repository root, in file order. */
export function loadAdrs(repoRoot: string): AdrRecord[] {
  const dir = join(repoRoot, 'docs', 'adr');
  return readdirSync(dir)
    .filter((file) => /^\d{3}-.+\.md$/.test(file))
    .sort()
    .map((file) => parseAdr(file, readFileSync(join(dir, file), 'utf8')));
}

function byNumber(adrs: readonly AdrRecord[]): Map<number, AdrRecord> {
  return new Map(adrs.map((adr) => [adr.number, adr]));
}

/**
 * Whether a record carries an amendment (or update) dated `date`: an
 * `Amended <date>`, `amended <date>`, `amended on <date>`,
 * `Amendment (<date>`, `Updated <date>` or `Changed <date>` marker of its
 * own. A marker in a clause that cites another record ("ADR-005, as amended
 * on D", "(ADR-009 §2, amended D)") is that record's amendment, not this
 * one's, and does not count.
 */
export function carriesAmendment(adr: AdrRecord, date: string): boolean {
  const marker = new RegExp(
    String.raw`(?:\b(?:Amended|amended|Updated|Changed)(?::\*\*)?(?:\s+on)?\s+|\bAmendment \()${date}\b`,
    'g'
  );
  for (const match of adr.flat.matchAll(marker)) {
    const clause = adr.flat
      .slice(Math.max(0, match.index - 120), match.index)
      .replace(/\]\([^)]*\)/g, ']');
    if (!/ADR-\d{3}[^.;:()]*$/.test(clause)) return true;
  }
  return false;
}

function numbersIn(spec: string): number[] {
  return [...spec.matchAll(/\d+(?:\.\d+)*/g)].map((m) =>
    Number(m[0].split('.')[0])
  );
}

/**
 * References to another record: `ADR-NNN` names a record that exists, and
 * `ADR-NNN §M`, `ADR-NNN Decision M` (or `Decisions M and K`) a numbered part
 * that record has.
 */
export function findCrossReferenceViolations(adrs: readonly AdrRecord[]): {
  violations: AdrViolation[];
  checked: number;
} {
  const records = byNumber(adrs);
  const violations: AdrViolation[] = [];
  let checked = 0;
  const partReference = new RegExp(
    String.raw`ADR-(\d{3})${LINK}(?:'s)?,?\s+(?:§\s*(\d+(?:\.\d+)*(?:\s*(?:,|and|to|–)\s*§?\s*\d+)*)|Decisions?\s+(\d+(?:\s*(?:,|and|to|–)\s*\d+)*))`,
    'g'
  );
  for (const adr of adrs) {
    for (const match of adr.flat.matchAll(/ADR-(\d{3})/g)) {
      if (!records.has(Number(match[1]))) {
        violations.push({
          file: adr.file,
          statement: match[0],
          reason: `there is no ADR-${match[1]}`,
        });
      }
    }
    for (const match of adr.flat.matchAll(partReference)) {
      const target = records.get(Number(match[1]));
      if (!target) continue;
      checked += 1;
      for (const part of numbersIn(match[2] ?? match[3] ?? '')) {
        if (!target.parts.has(part)) {
          violations.push({
            file: adr.file,
            statement: match[0],
            reason: `${target.file} has no numbered part ${part}`,
          });
        }
      }
    }
  }
  return { violations, checked };
}

/**
 * A record that says another record was amended on a date names an
 * amendment that record carries:
 *
 * - "the D amendment to ADR-N", "ADR-N's amendment of D";
 * - "ADR-N §M, amended D", "ADR-N, as amended on D";
 * - "ADR-N's amendment of that date" (or "of that day"), and "ADR-N §M,
 *   amended the same day", inside an amendment dated D.
 */
export function findAmendmentClaimViolations(adrs: readonly AdrRecord[]): {
  violations: AdrViolation[];
  checked: number;
} {
  const records = byNumber(adrs);
  const violations: AdrViolation[] = [];
  let checked = 0;
  const claims: { pattern: RegExp; adr: number; date: number }[] = [
    {
      pattern: new RegExp(
        String.raw`the (${DATE}) amendments? (?:to|of) \[?ADR-(\d{3})`,
        'g'
      ),
      adr: 2,
      date: 1,
    },
    {
      pattern: new RegExp(
        String.raw`ADR-(\d{3})${LINK}(?:'s)? amendments? (?:of|on|dated) (${DATE})`,
        'g'
      ),
      adr: 1,
      date: 2,
    },
    {
      pattern: new RegExp(
        String.raw`ADR-(\d{3})${LINK}(?:'s)?(?: (?:§\s*|Decisions? )[\d.]+(?:(?:, | and )§?[\d.]+)*)?,? (?:as )?amended (?:on )?(${DATE})`,
        'g'
      ),
      adr: 1,
      date: 2,
    },
  ];
  const sameDay = new RegExp(
    String.raw`ADR-(\d{3})${LINK}(?:'s amendment of that (?:date|day)|(?: (?:§\s*|Decisions? )[\d.]+)?,? amended the same day)`,
    'g'
  );
  const check = (
    adr: AdrRecord,
    statement: string,
    targetNumber: number,
    date: string
  ) => {
    const target = records.get(targetNumber);
    if (!target || target.number === adr.number) return;
    checked += 1;
    if (!carriesAmendment(target, date)) {
      violations.push({
        file: adr.file,
        statement,
        reason: `${target.file} carries no amendment dated ${date}`,
      });
    }
  };
  for (const adr of adrs) {
    for (const { pattern, adr: adrGroup, date: dateGroup } of claims) {
      for (const match of adr.flat.matchAll(pattern)) {
        check(adr, match[0], Number(match[adrGroup]), match[dateGroup] ?? '');
      }
    }
    for (const { text, amendment } of adr.paragraphs) {
      if (!amendment) continue;
      for (const match of text.matchAll(sameDay)) {
        check(adr, match[0], Number(match[1]), amendment);
      }
    }
  }
  return { violations, checked };
}

/**
 * A record that quotes another record's words (`ADR-N's "…"`,
 * `ADR-N Decision M's "…"`, `ADR-N §M's "…"`):
 *
 * - quotes words that record still holds;
 * - if the quote is in an amendment dated D, and the quoted record is older
 *   than D, reads that record anew, so the quoted record carries an
 *   amendment of the same date. A reader of the quoted record alone must
 *   not miss the new reading. ADR-020's amendment of 2026-12-16 read ADR-019
 *   Decision 5 narrowly, and ADR-019 did not say so until #1434.
 */
export function findQuoteViolations(adrs: readonly AdrRecord[]): {
  violations: AdrViolation[];
  checked: number;
} {
  const records = byNumber(adrs);
  const violations: AdrViolation[] = [];
  let checked = 0;
  const quote = new RegExp(
    String.raw`ADR-(\d{3})${LINK}(?: (?:§\s*[\d.]+|Decisions? \d+))?'s\s+["“]([^"”]{3,300})["”]`,
    'g'
  );
  for (const adr of adrs) {
    for (const { text, amendment: date } of adr.paragraphs) {
      for (const match of text.matchAll(quote)) {
        const target = records.get(Number(match[1]));
        if (!target || target.number === adr.number) continue;
        checked += 1;
        if (match[2] === undefined || !target.flat.includes(match[2])) {
          violations.push({
            file: adr.file,
            statement: match[0],
            reason: `${target.file} does not contain "${match[2]}"`,
          });
        }
        if (date && target.date < date && !carriesAmendment(target, date)) {
          violations.push({
            file: adr.file,
            statement: match[0],
            reason: `the amendment of ${date} reads ${target.file} anew, and ${target.file} carries no amendment dated ${date}`,
          });
        }
      }
    }
  }
  return { violations, checked };
}

/** A row of the index table in `docs/adr/README.md`. */
export interface AdrIndexRow {
  readonly number: string;
  readonly file: string;
  readonly title: string;
  readonly status: string;
  readonly date: string;
}

export function parseAdrIndex(readme: string): AdrIndexRow[] {
  return [
    ...readme.matchAll(
      new RegExp(
        String.raw`^\|\s*\[(\d{3})\]\(\./([^)]+)\)\s*\|\s*(.+?)\s*\|\s*(.+?)\s*\|\s*(${DATE})\s*\|\s*$`,
        'gm'
      )
    ),
  ].map(([, number = '', file = '', title = '', status = '', date = '']) => ({
    number,
    file,
    title,
    status,
    date,
  }));
}

/** The first word of a status: Accepted, Proposed, Deprecated, Superseded or Rejected. */
function statusWord(status: string): string | undefined {
  return status.match(
    /^(Accepted|Proposed|Deprecated|Superseded|Rejected)\b/
  )?.[1];
}

/**
 * The index in `docs/adr/README.md` lists every record once, under its own
 * number, with its heading's title, its status and its date, and lists no
 * file that does not exist. Each record's heading carries its file's number.
 */
export function findIndexViolations(
  readme: string,
  adrs: readonly AdrRecord[]
): AdrViolation[] {
  const violations: AdrViolation[] = [];
  const rows = parseAdrIndex(readme);
  const byFile = new Map(adrs.map((adr) => [adr.file, adr]));
  const listed = new Set<string>();
  for (const row of rows) {
    const statement = `| [${row.number}](./${row.file}) | ${row.title} | ${row.status} | ${row.date} |`;
    const adr = byFile.get(row.file);
    if (!adr) {
      violations.push({
        file: 'README.md',
        statement,
        reason: `${row.file} does not exist`,
      });
      continue;
    }
    if (listed.has(row.file)) {
      violations.push({
        file: 'README.md',
        statement,
        reason: `${row.file} is listed twice`,
      });
    }
    listed.add(row.file);
    if (row.file.slice(0, 3) !== row.number) {
      violations.push({
        file: 'README.md',
        statement,
        reason: `the row's number is not the file's`,
      });
    }
    if (row.title !== adr.title) {
      violations.push({
        file: 'README.md',
        statement,
        reason: `${adr.file}'s heading reads "${adr.title}"`,
      });
    }
    const word = statusWord(adr.status);
    if (!word || statusWord(row.status) !== word) {
      violations.push({
        file: 'README.md',
        statement,
        reason: `${adr.file}'s status reads "${adr.status}"`,
      });
    }
    if (row.date !== adr.date) {
      violations.push({
        file: 'README.md',
        statement,
        reason: `${adr.file}'s date is ${adr.date}`,
      });
    }
  }
  for (const adr of adrs) {
    if (!listed.has(adr.file)) {
      violations.push({
        file: 'README.md',
        statement: adr.file,
        reason: 'not in the index',
      });
    }
    if (adr.headingNumber !== adr.number) {
      violations.push({
        file: adr.file,
        statement: `# ADR-${String(adr.headingNumber ?? '???').padStart(3, '0')}: ${adr.title}`,
        reason: `the heading's number is not the file's (${adr.file.slice(0, 3)})`,
      });
    }
  }
  return violations;
}
