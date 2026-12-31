import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { findStaleSpecPins, parseSpecPinTable } from './spec-pins';
import { resolveWorkspaceRoot } from './workspace-root';

/**
 * The freshness check for `docs/spec-pin-log.md` (#401).
 *
 * The log's main risk is that it becomes another decaying document — a table of
 * dates is itself a status surface, and one that looks maintained and is not is
 * worse than none, because a reader trusts it. That risk is only managed if this
 * check fails HARD. Every case below therefore asserts a failure, not a warning,
 * and the real-tree case at the end is a plain `toEqual([])`.
 */

const REPO_ROOT = resolveWorkspaceRoot();
const LOG_PATH = join(REPO_ROOT, 'docs', 'spec-pin-log.md');

/**
 * A pinned "today" for the FIXTURE cases below, so their behaviour does not
 * drift with the wall clock.
 *
 * The real-tree case deliberately does NOT use it — see `realToday()`.
 */
const TODAY = '2026-08-31';

/**
 * The actual date, used only by the real-tree case.
 *
 * This is the whole point of the gate and it must not be pinned: a freshness
 * check frozen at a fixed date passes forever and enforces nothing. When the
 * earliest `Re-check by` in the log passes, this test goes red and someone runs
 * the pass — which is the mechanism ADR-007 asked for and has never had.
 *
 * Yes, that means the suite can fail on a day nobody changed any code. That is
 * the design, not a flake: the tree really has become stale on that day, and a
 * check that only fires when someone happens to touch the log would be exactly
 * the warn-only version the log's own header says to delete it over.
 */
function realToday(): string {
  return new Date().toISOString().slice(0, 10);
}

function table(rows: string): string {
  return [
    '| Spec | Pinned revision | Expires | Pin basis | Last verified | Re-check by | Verdict | Consumers |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
    rows,
  ].join('\n');
}

describe('parseSpecPinTable', () => {
  it('reads the pin table and nothing else', () => {
    // The document also contains a "three bases" explainer table and a pass
    // ledger. Only the table whose header names both `Pin basis` and
    // `Re-check by` is the pin table.
    const rows = parseSpecPinTable(readFileSync(LOG_PATH, 'utf8'));
    expect(rows.length).toBeGreaterThanOrEqual(8);
    expect(rows.map((r) => r.spec).join(' ')).toContain('SD-JWT VC');
    for (const row of rows) {
      expect(row.basis, `${row.spec} has no basis`).toBeTruthy();
      expect(row.recheckBy, `${row.spec} has no re-check date`).toMatch(
        /\d{4}-\d{2}-\d{2}/
      );
    }
  });

  it('returns nothing when there is no pin table', () => {
    // The caller must treat an empty parse as a failure rather than a clean
    // bill — see the real-tree non-vacuity assertion below.
    expect(parseSpecPinTable('# Just prose\n\nNo table here.')).toEqual([]);
  });

  it('returns nothing when the pin table has no Expires column (#1661)', () => {
    // Without the column the expiry comparison would check nothing, silently.
    expect(
      parseSpecPinTable(
        table(
          '| ID-JAG | `-04` | — | `latest` | `2026-08-06` | `2026-11-22` | Current | `package.json` |'
        ).replace('Expires', 'Until')
      )
    ).toEqual([]);
  });
});

describe('findStaleSpecPins — the gate', () => {
  it('FAILS on a past Re-check by date', () => {
    const rows = parseSpecPinTable(
      table(
        '| ID-JAG | `-04` | — | `latest` | `2026-08-06` | `2026-08-30` | Current | `package.json` |'
      )
    );
    const violations = findStaleSpecPins(rows, REPO_ROOT, TODAY);

    expect(violations).toHaveLength(1);
    expect(violations[0]?.reason).toContain('re-check was due 2026-08-30');
  });

  it('PASSES on a future Re-check by date — the mutation pair', () => {
    const rows = parseSpecPinTable(
      table(
        '| ID-JAG | `-04` | — | `latest` | `2026-08-06` | `2026-11-22` | Current | `package.json` |'
      )
    );
    expect(findStaleSpecPins(rows, REPO_ROOT, TODAY)).toEqual([]);
  });

  it('treats the due date itself as still in date, not overdue', () => {
    const rows = parseSpecPinTable(
      table(
        `| ID-JAG | \`-04\` | — | \`latest\` | \`2026-08-06\` | \`${TODAY}\` | Current | \`package.json\` |`
      )
    );
    expect(findStaleSpecPins(rows, REPO_ROOT, TODAY)).toEqual([]);
  });

  it('FAILS on a consumer path that no longer exists', () => {
    const rows = parseSpecPinTable(
      table(
        '| ID-JAG | `-04` | — | `latest` | `2026-08-06` | `2026-11-22` | Current | `libs/gone/away.ts` |'
      )
    );
    const violations = findStaleSpecPins(rows, REPO_ROOT, TODAY);

    expect(violations).toHaveLength(1);
    expect(violations[0]?.reason).toContain('libs/gone/away.ts');
    expect(violations[0]?.reason).toContain('no longer exists');
  });

  it('FAILS on a row with no consumers at all', () => {
    const rows = parseSpecPinTable(
      table(
        '| Orphan | `-01` | — | `latest` | `2026-08-06` | `2026-11-22` | Current |  |'
      )
    );
    expect(findStaleSpecPins(rows, REPO_ROOT, TODAY)[0]?.reason).toContain(
      'no consumers'
    );
  });

  it('FAILS on a pin basis outside the three the log defines', () => {
    // The column is load-bearing: without a basis, an "update to latest" pass
    // cannot tell a derived pin (bumping it breaks conformance) from a tracked
    // one. A row that opts out of the vocabulary opts out of that protection.
    const rows = parseSpecPinTable(
      table(
        '| ID-JAG | `-04` | — | `current-ish` | `2026-08-06` | `2026-11-22` | Current | `package.json` |'
      )
    );
    expect(findStaleSpecPins(rows, REPO_ROOT, TODAY)[0]?.reason).toContain(
      'pin basis'
    );
  });

  it('FAILS on a malformed date rather than reading it as "not yet due"', () => {
    const rows = parseSpecPinTable(
      table(
        '| ID-JAG | `-04` | — | `latest` | `soon` | `whenever` | Current | `package.json` |'
      )
    );
    const reasons = findStaleSpecPins(rows, REPO_ROOT, TODAY).map(
      (v) => v.reason
    );

    expect(
      reasons.some((r) => r.includes('"Re-check by" is not an ISO date'))
    ).toBe(true);
    expect(
      reasons.some((r) => r.includes('"Last verified" is not an ISO date'))
    ).toBe(true);
  });

  it('FAILS on a `latest` row re-checked after its revision expires (#1661)', () => {
    const rows = parseSpecPinTable(
      table(
        '| Txn | `-11` | 2027-01-31 | `latest` | `2026-08-31` | `2027-02-28` | Current | `package.json` |'
      )
    );
    const violations = findStaleSpecPins(rows, REPO_ROOT, TODAY);

    expect(violations).toHaveLength(1);
    expect(violations[0]?.spec).toBe('Txn');
    expect(violations[0]?.reason).toContain(
      '"Re-check by" 2027-02-28 is later than "Expires" 2027-01-31'
    );
  });

  it('PASSES on a `latest` row re-checked on the day its revision expires — the mutation pair', () => {
    const rows = parseSpecPinTable(
      table(
        '| Txn | `-11` | 2027-01-31 | `latest` | `2026-08-31` | `2027-01-31` | Current | `package.json` |'
      )
    );
    expect(findStaleSpecPins(rows, REPO_ROOT, TODAY)).toEqual([]);
  });

  it.each(['derived', 'deliberate'])(
    'PASSES on a `%s` row re-checked after its revision expires',
    (basis) => {
      // The document that names the revision keeps it alive (ID-JAG `-04`).
      const rows = parseSpecPinTable(
        table(
          `| ID-JAG | \`-04\` | 2026-11-22 | \`${basis}\` | \`2026-08-06\` | \`2027-02-28\` | Current | \`package.json\` |`
        )
      );
      expect(findStaleSpecPins(rows, REPO_ROOT, TODAY)).toEqual([]);
    }
  );

  const lapsing = (expires: string, recheckBy: string) =>
    parseSpecPinTable(
      table(
        `| FiPA | \`-04\` | ${expires} | \`latest\` | \`2026-08-06\` | \`${recheckBy}\` | Current | \`package.json\` |`
      )
    );

  it.each(['—', 'not yet posted', 'none: RFC Ed Queue'])(
    'PASSES on a `latest` row whose revision has no expiry: "%s"',
    (expires) => {
      expect(
        findStaleSpecPins(lapsing(expires, '2027-02-28'), REPO_ROOT, TODAY)
      ).toEqual([]);
    }
  );

  it.each(['expired 2026-05-10', '2026-09-02, no successor'])(
    'gives a `latest` row with no successor a month from the check, no more: "%s"',
    (expires) => {
      expect(
        findStaleSpecPins(lapsing(expires, '2026-09-06'), REPO_ROOT, TODAY)
      ).toEqual([]);

      const violations = findStaleSpecPins(
        lapsing(expires, '2026-09-07'),
        REPO_ROOT,
        TODAY
      );
      expect(violations).toHaveLength(1);
      expect(violations[0]?.reason).toContain('more than a month after');
    }
  );

  it.each([
    '',
    '**2027-01-31**',
    '2027-01-31 (Datatracker)',
    '2027-1-31',
    '31 Jan 2027',
    '2027-01-31, successor',
  ])('FAILS on an Expires cell in no known form: "%s"', (expires) => {
    // Read as a note, each of these would switch the comparison off in silence.
    const violations = findStaleSpecPins(
      lapsing(expires, '2027-02-28'),
      REPO_ROOT,
      TODAY
    );
    expect(violations).toHaveLength(1);
    expect(violations[0]?.reason).toContain('"Expires" has no known form');
  });

  it('names the line, so a failure points at the row to edit', () => {
    const rows = parseSpecPinTable(
      table(
        '| ID-JAG | `-04` | — | `latest` | `2026-08-06` | `2026-08-01` | Current | `package.json` |'
      )
    );
    expect(findStaleSpecPins(rows, REPO_ROOT, TODAY)[0]?.line).toBe(3);
  });
});

describe('docs/spec-pin-log.md — real tree', () => {
  it('every pin is in date TODAY and every consumer path exists', () => {
    const rows = parseSpecPinTable(readFileSync(LOG_PATH, 'utf8'));

    // Non-vacuity, asserted first: zero violations looks identical whether this
    // parsed ten rows or none. A reformatted table that stopped parsing would
    // otherwise report a clean bill forever.
    expect(rows.length).toBeGreaterThanOrEqual(8);
    expect(rows.flatMap((row) => row.consumers).length).toBeGreaterThanOrEqual(
      10
    );

    // `realToday()`, not the pinned TODAY — this assertion is the gate.
    expect(findStaleSpecPins(rows, REPO_ROOT, realToday())).toEqual([]);
  });

  it('parses every row of the pin table, with none skipped (#1661)', () => {
    // A blank line inside the table ends it, and a row that lost a cell is
    // passed over. Either would take rows out of the gate with nothing said.
    const log = readFileSync(LOG_PATH, 'utf8');
    const section = log.slice(
      log.indexOf('\n## Pin table'),
      log.indexOf('\n### Row notes')
    );
    const tableLines = section
      .split('\n')
      .filter((line) => line.startsWith('|'));

    // The header and the separator are not rows.
    expect(parseSpecPinTable(log)).toHaveLength(tableLines.length - 2);
  });

  it('stays in date through 2027-01-28, the day before the next fuse (#465, #466, #666, #1661)', () => {
    // The rfc7523bis row used to fall due on 2026-10-30, the date Datatracker
    // computes for `-11`; it left the RFC Editor queue as RFC 10070, and the
    // 2026-12-03 pass took the row out. The ID-JAG row is `derived` (#466), so
    // `-04`'s expiry on 2026-11-22 was never its re-check date. The next fuse
    // is 2027-01-29, the monthly re-check of four rows: security-topics-update
    // `-03` and the FiPA draft `-04` (#666), which expire on 2027-01-07 and
    // 2027-01-02 with no successor, and the two watched lattice rows (#1190).
    // Of ADR-014's watch list (#1661) only transaction tokens `-11` falls due
    // before the quarterly pass, on its expiry of 2027-01-31, two days later.
    // The quarterly pass follows on 2027-02-28. A row added later that falls
    // due sooner fails here first; then move this date to the day before that
    // row's `Re-check by`.
    const rows = parseSpecPinTable(readFileSync(LOG_PATH, 'utf8'));

    expect(rows.length).toBeGreaterThanOrEqual(8);
    expect(findStaleSpecPins(rows, REPO_ROOT, '2027-01-28')).toEqual([]);
  });

  it('reads the real Expires column: a `latest` row moved past its expiry is refused (#1661)', () => {
    // Non-vacuity for the comparison: the log passes above because its dates
    // are right, not because the column stopped parsing.
    const expiring = parseSpecPinTable(readFileSync(LOG_PATH, 'utf8')).filter(
      (row) => row.basis === 'latest' && /^\d{4}-\d{2}-\d{2}$/.test(row.expires)
    );
    expect(expiring.length).toBeGreaterThanOrEqual(1);

    const moved = expiring.map((row) => ({ ...row, recheckBy: '9999-12-31' }));
    expect(
      findStaleSpecPins(moved, REPO_ROOT, TODAY).map((v) => v.spec)
    ).toEqual(expiring.map((row) => row.spec));
  });

  it('pins ID-JAG on a DERIVED basis and re-checks it at the quarterly pass (#466)', () => {
    // `-04` expires on 2026-11-22; `-05` and `-06` are published, but the MCP
    // `ext-auth` EMA file the log pins (dated revision `2026-07-28`) still
    // names `-04`, and QAuth follows that extension (ADR-018 §3), so the row is
    // `derived` and the expiry is not its re-check date. The maintainer chose
    // this on 2026-10-19.
    const rows = parseSpecPinTable(readFileSync(LOG_PATH, 'utf8'));
    const idJag = rows.find((row) => row.spec.includes('ID-JAG'));
    expect(idJag?.revision).toBe('-04');
    expect(idJag?.basis).toBe('derived');
    expect(idJag?.recheckBy).toBe('2027-02-28');
  });

  it('keeps the ID-JAG row in date past the draft expiry, to the day before the pass (#466)', () => {
    // Only the ID-JAG row: another row falling due first is that row's pass.
    const rows = parseSpecPinTable(readFileSync(LOG_PATH, 'utf8')).filter(
      (row) => row.spec.includes('ID-JAG')
    );

    expect(rows).toHaveLength(1);
    expect(findStaleSpecPins(rows, REPO_ROOT, '2027-02-27')).toEqual([]);
  });

  it('pins SD-JWT VC at draft-13 on a DERIVED basis, not as a latest-published pin', () => {
    // The row the Pin basis column exists for. `-28` is current (2026-12-03);
    // HAIP 1.0 §9.4 requires `-13`. An "update to latest" pass that bumped this
    // would break EUDI conformance while making the docs look more current.
    const rows = parseSpecPinTable(readFileSync(LOG_PATH, 'utf8'));
    const sdJwt = rows.find((row) => row.spec.includes('SD-JWT VC'));
    expect(sdJwt?.revision).toBe('-13');
    expect(sdJwt?.basis).toBe('derived');
  });
});
