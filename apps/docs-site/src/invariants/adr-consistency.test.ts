import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  type AdrRecord,
  findAmendmentClaimViolations,
  findCrossReferenceViolations,
  findIndexViolations,
  findQuoteViolations,
  loadAdrs,
  parseAdr,
  parseAdrIndex,
} from './adr-consistency';
import { resolveWorkspaceRoot } from './workspace-root';

/**
 * The decision records cite, amend and quote each other, and the README
 * indexes them. If this test is deleted, a record can cite a part another
 * record does not have, claim an amendment that was never written, quote
 * words that were since changed, or reread another record without that
 * record saying so, and nothing will notice.
 */

const REPO_ROOT = resolveWorkspaceRoot();

function adr(
  number: number,
  body: string,
  { title = `Record ${number}`, status = 'Accepted', date = '2026-01-01' } = {}
): AdrRecord {
  const id = String(number).padStart(3, '0');
  return parseAdr(
    `${id}-record.md`,
    `# ADR-${id}: ${title}\n\n**Status:** ${status}\n**Date:** ${date}\n**Authors:** QAuth Team\n\n${body}\n`
  );
}

const DECISIONS =
  '## Decision\n\n### 1. One\n\nText.\n\n### 2. Two\n\nText.\n\n## Consequences\n';

describe('findCrossReferenceViolations — fixtures', () => {
  it('passes references to parts that exist, as headings or as list items', () => {
    const listed = adr(
      3,
      '## Decision\n\n1. **First.** Text.\n2. **Second.** Text.\n\n## Consequences\n'
    );
    const citing = adr(
      2,
      'See ADR-001 §2, [ADR-001](./001-record.md) Decision 1, ADR-001 Decisions 1 and 2 and ADR-003 §2.'
    );
    expect(
      findCrossReferenceViolations([adr(1, DECISIONS), citing, listed])
        .violations
    ).toEqual([]);
  });

  it('MUTATION: fails a reference to a part the record does not have', () => {
    const { violations } = findCrossReferenceViolations([
      adr(1, DECISIONS),
      adr(2, 'As ADR-001 Decision 3 says.'),
    ]);
    expect(violations).toEqual([
      expect.objectContaining({
        file: '002-record.md',
        reason: '001-record.md has no numbered part 3',
      }),
    ]);
  });

  it('MUTATION: fails a reference to a record that does not exist', () => {
    const { violations } = findCrossReferenceViolations([
      adr(1, 'See ADR-009.'),
    ]);
    expect(violations).toEqual([
      expect.objectContaining({ reason: 'there is no ADR-009' }),
    ]);
  });
});

describe('findAmendmentClaimViolations — fixtures', () => {
  const amended = adr(
    1,
    `> **Amended 2026-05-01:** §1 changes.\n\n${DECISIONS}`
  );

  it('passes a claim the cited record carries, in each form', () => {
    const citing = adr(
      2,
      [
        'See the 2026-05-01 amendment to [ADR-001](./001-record.md).',
        'ADR-001 §1, amended 2026-05-01, holds.',
        "ADR-001's amendment of 2026-05-01 applies.",
        '',
        "> **Amended 2026-05-01:** this record follows ADR-001's amendment of that date",
        "> and [ADR-001](./001-record.md)'s amendment of that day.",
        '>',
        '> - A later paragraph of the same amendment: ADR-001 §1, amended the same day.',
      ].join('\n')
    );
    const { violations, checked } = findAmendmentClaimViolations([
      amended,
      citing,
    ]);
    expect(violations).toEqual([]);
    expect(checked).toBe(6);
  });

  it('MUTATION: fails a claim whose only match in the cited record is that record citing another', () => {
    const citingOnly = adr(
      1,
      'See ADR-003, as amended on 2026-05-01, and (ADR-003 §1, amended 2026-05-01).'
    );
    const { violations } = findAmendmentClaimViolations([
      citingOnly,
      adr(2, 'ADR-001, as amended on 2026-05-01, holds.'),
      adr(3, `> **Amended 2026-05-01:** §1 changes.\n\n${DECISIONS}`),
    ]);
    expect(violations).toEqual([
      expect.objectContaining({
        file: '002-record.md',
        reason: '001-record.md carries no amendment dated 2026-05-01',
      }),
    ]);
  });

  it("MUTATION: fails 'the same day' in a later paragraph of an amendment the cited record lacks", () => {
    const { violations } = findAmendmentClaimViolations([
      amended,
      adr(
        2,
        '> **Amended 2026-07-01** with these decisions:\n>\n> - ADR-001 Decision 1, amended the same day.'
      ),
    ]);
    expect(violations).toEqual([
      expect.objectContaining({
        reason: '001-record.md carries no amendment dated 2026-07-01',
      }),
    ]);
  });

  it('MUTATION: fails a claim of an amendment the cited record does not carry', () => {
    const { violations } = findAmendmentClaimViolations([
      amended,
      adr(2, 'ADR-001 Decision 2, as amended on 2026-06-01, holds.'),
    ]);
    expect(violations).toEqual([
      expect.objectContaining({
        reason: '001-record.md carries no amendment dated 2026-06-01',
      }),
    ]);
  });

  it("MUTATION: fails 'that date' when the cited record has no amendment of the paragraph's date", () => {
    const { violations } = findAmendmentClaimViolations([
      amended,
      adr(
        2,
        "> **Amended 2026-07-01:** this record follows ADR-001's amendment of that date."
      ),
    ]);
    expect(violations).toEqual([
      expect.objectContaining({
        reason: '001-record.md carries no amendment dated 2026-07-01',
      }),
    ]);
  });
});

describe('findQuoteViolations — fixtures', () => {
  const quoted = adr(
    1,
    `## Decision\n\n### 5. Keys\n\nThe console holds no keys.\n`,
    {
      date: '2026-01-01',
    }
  );

  it('passes a quote outside an amendment whose words the quoted record holds', () => {
    const { violations, checked } = findQuoteViolations([
      quoted,
      adr(
        2,
        'ADR-001 Decision 5\'s "console holds no keys" is about the signer.'
      ),
    ]);
    expect(violations).toEqual([]);
    expect(checked).toBe(1);
  });

  it('passes a quote in an amendment when the quoted record carries one of the same date', () => {
    const answered = adr(
      1,
      "> **Amended 2026-05-01** with ADR-002's amendment.\n\n## Decision\n\n### 5. Keys\n\nThe console holds no keys.\n"
    );
    const reading = adr(
      2,
      '> **Amended 2026-05-01:** ADR-001 Decision 5\'s "console holds no keys" is about the signer.'
    );
    expect(findQuoteViolations([answered, reading]).violations).toEqual([]);
  });

  it('MUTATION: fails a rereading in a later paragraph of the amendment, and not after the blockquote ends', () => {
    const { violations } = findQuoteViolations([
      quoted,
      adr(
        2,
        [
          '> **Amended 2026-05-01** with two changes.',
          '>',
          '> **Keys.** ADR-001 Decision 5\'s "console holds no keys" is about the signer.',
          '',
          'Body text: ADR-001 Decision 5\'s "console holds no keys" is quoted again.',
        ].join('\n')
      ),
    ]);
    expect(violations).toEqual([
      expect.objectContaining({
        reason:
          'the amendment of 2026-05-01 reads 001-record.md anew, and 001-record.md carries no amendment dated 2026-05-01',
      }),
    ]);
  });

  it('MUTATION: fails a quote of words the quoted record no longer holds', () => {
    const { violations } = findQuoteViolations([
      quoted,
      adr(2, 'ADR-001 Decision 5\'s "Authority Tree dashboard" is a section.'),
    ]);
    expect(violations).toEqual([
      expect.objectContaining({
        reason: '001-record.md does not contain "Authority Tree dashboard"',
      }),
    ]);
  });

  it('MUTATION: fails an amendment that rereads an older record which says nothing of that day', () => {
    const { violations } = findQuoteViolations([
      quoted,
      adr(
        2,
        '> **Amended 2026-05-01:** ADR-001 Decision 5\'s "console holds no keys" is about the signer.'
      ),
    ]);
    expect(violations).toEqual([
      expect.objectContaining({
        reason:
          'the amendment of 2026-05-01 reads 001-record.md anew, and 001-record.md carries no amendment dated 2026-05-01',
      }),
    ]);
  });
});

describe('findIndexViolations — fixtures', () => {
  const records = [
    adr(1, 'Text.', { title: 'First', date: '2026-01-01' }),
    adr(2, 'Text.', {
      title: 'Second',
      status: 'Accepted 2026-02-02 — with notes.',
      date: '2026-02-01',
    }),
  ];
  const row = (number: string, title: string, status: string, date: string) =>
    `| [${number}](./${number}-record.md) | ${title} | ${status} | ${date} |`;
  const index = (...rows: string[]) =>
    [
      '| ID | Title | Status | Date |',
      '| --- | --- | --- | --- |',
      ...rows,
    ].join('\n');

  it('passes an index that lists every record with its title, status and date', () => {
    const readme = index(
      row('001', 'First', 'Accepted', '2026-01-01'),
      row('002', 'Second', 'Accepted ⚠️', '2026-02-01')
    );
    expect(parseAdrIndex(readme)).toHaveLength(2);
    expect(findIndexViolations(readme, records)).toEqual([]);
  });

  it('MUTATION: fails a row whose title, status or date differs from the record', () => {
    const readme = index(
      row('001', 'First - renamed', 'Proposed', '2026-01-02'),
      row('002', 'Second', 'Accepted', '2026-02-01')
    );
    expect(
      findIndexViolations(readme, records).map((violation) => violation.reason)
    ).toEqual([
      '001-record.md\'s heading reads "First"',
      '001-record.md\'s status reads "Accepted"',
      "001-record.md's date is 2026-01-01",
    ]);
  });

  it('MUTATION: fails a record missing from the index and a row for a file that does not exist', () => {
    const readme = index(
      row('001', 'First', 'Accepted', '2026-01-01'),
      row('003', 'Third', 'Accepted', '2026-03-01')
    );
    expect(findIndexViolations(readme, records)).toEqual([
      expect.objectContaining({ reason: '003-record.md does not exist' }),
      expect.objectContaining({
        statement: '002-record.md',
        reason: 'not in the index',
      }),
    ]);
  });

  it("MUTATION: fails a heading whose number is not the file's", () => {
    const misnumbered = parseAdr(
      '001-record.md',
      '# ADR-010: First\n\n**Status:** Accepted\n**Date:** 2026-01-01\n'
    );
    const readme = index(row('001', 'First', 'Accepted', '2026-01-01'));
    expect(findIndexViolations(readme, [misnumbered])).toEqual([
      expect.objectContaining({
        reason: "the heading's number is not the file's (001)",
      }),
    ]);
  });
});

describe('the decision records in docs/adr', () => {
  const adrs = loadAdrs(REPO_ROOT);

  // Non-vacuity: a wrong path or a broken reader would leave every check
  // below with nothing to look at, and an empty list of violations.
  it('reads every record', () => {
    expect(adrs.length).toBeGreaterThanOrEqual(22);
    expect(adrs.map((record) => record.file)).toContain(
      '019-deployment-topology-and-trust-boundaries.md'
    );
    for (const record of adrs) {
      expect(record.title, record.file).not.toBe('');
      expect(record.date, record.file).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    }
  });

  it('cite only records and numbered parts that exist', () => {
    const { violations, checked } = findCrossReferenceViolations(adrs);
    expect(violations).toEqual([]);
    expect(checked).toBeGreaterThanOrEqual(100);
  });

  it('claim only amendments the cited record carries', () => {
    const { violations, checked } = findAmendmentClaimViolations(adrs);
    expect(violations).toEqual([]);
    expect(checked).toBeGreaterThanOrEqual(10);
  });

  it("quote only words the quoted record holds, and answer an amendment's rereading in the record it rereads", () => {
    const { violations, checked } = findQuoteViolations(adrs);
    expect(violations).toEqual([]);
    expect(checked).toBeGreaterThanOrEqual(2);
  });

  it('are listed in docs/adr/README.md with their titles, statuses and dates', () => {
    const readme = readFileSync(
      join(REPO_ROOT, 'docs', 'adr', 'README.md'),
      'utf8'
    );
    expect(parseAdrIndex(readme)).toHaveLength(adrs.length);
    expect(findIndexViolations(readme, adrs)).toEqual([]);
  });
});
