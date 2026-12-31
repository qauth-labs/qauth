import { existsSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Freshness check for `docs/spec-pin-log.md` (#401).
 *
 * The pin log is itself a status surface, and status surfaces decay. Adding one
 * to fix status drift is only defensible if it fails LOUDLY — a table of dates
 * that looks maintained and is not is worse than no table, because a reader
 * trusts it. So this is a hard failure, never a warning, and the log says so in
 * its own header.
 *
 * Three things are checkable without a network:
 *
 *   1. A `Re-check by` date that has passed. The whole point of the column.
 *   2. A `latest` row whose `Re-check by` is later than its `Expires` (#1661):
 *      the pinned revision would lapse with nothing flagged. A revision that
 *      lapses with no successor is re-checked within a month instead, and an
 *      `Expires` cell in no known form is refused, so neither slips past.
 *   3. A `Consumers` path that no longer exists. A pin nothing consumes is a
 *      pin nobody will notice going stale — and a moved file is the ordinary
 *      way that happens.
 *
 * What is NOT checkable here, and is left to the human pass: whether a pinned
 * revision still exists upstream, and whether a `derived` row's basis document
 * still references that revision. Those are the questions the quarterly pass
 * exists to answer.
 */

export type PinBasis = 'derived' | 'latest' | 'deliberate';

export interface SpecPinRow {
  spec: string;
  revision: string;
  /** An ISO date, or a note such as `—` or `expired 2026-05-10`. */
  expires: string;
  basis: string;
  lastVerified: string;
  recheckBy: string;
  verdict: string;
  consumers: string[];
  /** 1-indexed line in the source document, for the failure message. */
  line: number;
}

export interface SpecPinViolation {
  spec: string;
  line: number;
  reason: string;
}

const VALID_BASES: readonly string[] = ['derived', 'latest', 'deliberate'];

/** `2026-11-22`, optionally wrapped in the backticks the table uses. */
function parseDate(cell: string): string | null {
  const match = cell.match(/(\d{4})-(\d{2})-(\d{2})/);
  return match ? match[0] : null;
}

/** `Expires` as a date to compare with: an ISO date and nothing else. */
const EXPIRES_DATE = /^\d{4}-\d{2}-\d{2}$/;

/** `Expires` of a revision that lapsed, or is about to, with no newer one. */
const EXPIRES_LAPSED =
  /^(?:expired \d{4}-\d{2}-\d{2}|\d{4}-\d{2}-\d{2}, no successor)$/;

/** `Expires` of a revision that has no expiry. */
const EXPIRES_NONE = /^(?:—|not yet posted|none: RFC Ed Queue)$/;

/** The longest month, for "one month after the check". */
const MONTH_DAYS = 31;

function daysBetween(from: string, to: string): number {
  return (Date.parse(to) - Date.parse(from)) / 86_400_000;
}

/** What is wrong with a row's `Expires`, or null. */
function expiryProblem(row: SpecPinRow): string | null {
  const rule = 'see "How `Re-check by` is set"';
  const isDate = EXPIRES_DATE.test(row.expires);
  const isLapsed = EXPIRES_LAPSED.test(row.expires);
  if (!isDate && !isLapsed && !EXPIRES_NONE.test(row.expires)) {
    return `"Expires" has no known form (${row.expires || 'empty'}) — ${rule}`;
  }

  // Only `latest`: the document that names a `derived` or `deliberate` revision
  // keeps it alive past its expiry.
  const recheck = parseDate(row.recheckBy);
  const verified = parseDate(row.lastVerified);
  if (row.basis !== 'latest' || !recheck || !verified) return null;

  if (isDate && recheck > row.expires) {
    return `"Re-check by" ${recheck} is later than "Expires" ${row.expires} — ${rule}`;
  }
  // Negated, so that a date that does not exist (NaN) is refused.
  if (isLapsed && !(daysBetween(verified, recheck) <= MONTH_DAYS)) {
    return `"Re-check by" ${recheck} is more than a month after "Last verified" ${verified}, and the revision has no successor — ${rule}`;
  }
  return null;
}

function stripCode(cell: string): string {
  return cell.replace(/`/g, '').trim();
}

/**
 * Parse the pin table out of the log.
 *
 * Reads the FIRST table whose header row names both `Pin basis` and
 * `Re-check by`, so the "three bases" explainer table above it and the pass
 * ledger below cannot be mistaken for it. Returns `[]` when no such table
 * exists — which the caller must treat as a failure, not a clean bill.
 */
export function parseSpecPinTable(markdown: string): SpecPinRow[] {
  const lines = markdown.split(/\r?\n/);

  const headerIndex = lines.findIndex(
    (line) =>
      line.includes('|') &&
      line.includes('Pin basis') &&
      line.includes('Re-check by')
  );
  const header = lines[headerIndex];
  if (header === undefined) return [];

  const columns = header
    .split('|')
    .slice(1, -1)
    .map((cell) => cell.trim().toLowerCase());
  const indexOf = (name: string) =>
    columns.findIndex((column) => column === name);

  const at = {
    spec: indexOf('spec'),
    revision: indexOf('pinned revision'),
    expires: indexOf('expires'),
    basis: indexOf('pin basis'),
    lastVerified: indexOf('last verified'),
    recheckBy: indexOf('re-check by'),
    verdict: indexOf('verdict'),
    consumers: indexOf('consumers'),
  };
  if (Object.values(at).some((index) => index === -1)) return [];

  const rows: SpecPinRow[] = [];
  // +2 skips the header and the `|---|---|` separator.
  for (const [offset, line] of lines.slice(headerIndex + 2).entries()) {
    if (!line.trim().startsWith('|')) break; // the table ended
    const cells = line.split('|').slice(1, -1);
    if (cells.length < columns.length) continue;
    const cell = (index: number) => cells[index] ?? '';

    rows.push({
      spec: stripCode(cell(at.spec)),
      revision: stripCode(cell(at.revision)),
      expires: stripCode(cell(at.expires)),
      basis: stripCode(cell(at.basis)),
      lastVerified: stripCode(cell(at.lastVerified)),
      recheckBy: stripCode(cell(at.recheckBy)),
      verdict: cell(at.verdict).trim(),
      consumers: cell(at.consumers)
        .split(',')
        .map((consumer) => stripCode(consumer))
        // Drop markdown links and prose fragments — a consumer is a path.
        .filter((consumer) => consumer.length > 0 && !consumer.startsWith('[')),
      line: headerIndex + 2 + offset + 1,
    });
  }

  return rows;
}

/**
 * Every reason this log is not currently trustworthy.
 *
 * `today` is a parameter rather than `new Date()` so the tests can pin it: a
 * freshness check whose own tests drift with the wall clock is the joke that
 * writes itself.
 */
export function findStaleSpecPins(
  rows: SpecPinRow[],
  repoRoot: string,
  today: string
): SpecPinViolation[] {
  const violations: SpecPinViolation[] = [];

  for (const row of rows) {
    if (!VALID_BASES.includes(row.basis)) {
      violations.push({
        spec: row.spec,
        line: row.line,
        reason: `pin basis "${row.basis}" is not one of ${VALID_BASES.join(', ')} — a row without a basis cannot be re-checked correctly`,
      });
    }

    const recheck = parseDate(row.recheckBy);
    if (!recheck) {
      violations.push({
        spec: row.spec,
        line: row.line,
        reason: `"Re-check by" is not an ISO date (${row.recheckBy || 'empty'})`,
      });
    } else if (recheck < today) {
      // ISO-8601 strings compare correctly as strings; no Date parsing, no
      // timezone surprises.
      violations.push({
        spec: row.spec,
        line: row.line,
        reason: `re-check was due ${recheck} — run the pass and update this row (see the Method section)`,
      });
    }

    const expiry = expiryProblem(row);
    if (expiry) {
      violations.push({ spec: row.spec, line: row.line, reason: expiry });
    }

    if (!parseDate(row.lastVerified)) {
      violations.push({
        spec: row.spec,
        line: row.line,
        reason: `"Last verified" is not an ISO date (${row.lastVerified || 'empty'})`,
      });
    }

    if (row.consumers.length === 0) {
      violations.push({
        spec: row.spec,
        line: row.line,
        reason:
          'no consumers listed — a pin nothing consumes is one nobody will notice going stale',
      });
    }

    for (const consumer of row.consumers) {
      if (!existsSync(join(repoRoot, consumer))) {
        violations.push({
          spec: row.spec,
          line: row.line,
          reason: `consumer path "${consumer}" no longer exists`,
        });
      }
    }
  }

  return violations;
}
