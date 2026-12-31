/**
 * Guard for the Rust side of the dependency audit (#1812): the reports `cargo
 * audit` and `cargo deny` print about a lockfile, read, put together and
 * rendered. Driven on objects here, in the shape cargo-audit 0.23 and
 * cargo-deny 0.22 print them; `issue.test.ts` runs the CLI the way CI does.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { ISSUE_MARKER, ReportError } from './lib.mjs';
import {
  mergeFindings,
  parseCargoAudit,
  parseCargoDeny,
  renderRust,
  RUST_ISSUE_MARKER,
  rustIssueWrites,
} from './rust.mjs';

const ROOT = join(import.meta.dirname, '../..');
const LOCKFILE = 'libs/core/crypto-native/Cargo.lock';

const CC = { name: 'cc', version: '1.2.67' };
const CC_ADVISORY = {
  id: 'RUSTSEC-2026-0101',
  package: 'cc',
  title: 'cc: a flag can carry a command',
};
const NAPI = { name: 'napi-build', version: '2.6.0' };
const NAPI_ADVISORY = {
  id: 'RUSTSEC-2026-0102',
  package: 'napi-build',
  title: 'napi-build is unmaintained',
};
const ONCE_CELL = { name: 'once_cell', version: '1.20.0' };

/** What `cargo audit --json` prints, with `overrides` on top. */
function cargoAudit(
  vulnerabilities: object[] = [],
  warnings: Record<string, object[]> = {},
  overrides: Record<string, unknown> = {}
) {
  return JSON.stringify({
    database: { 'advisory-count': 900 },
    lockfile: { 'dependency-count': 45 },
    settings: { ignore: [] },
    vulnerabilities: {
      found: vulnerabilities.length > 0,
      count: vulnerabilities.length,
      list: vulnerabilities,
    },
    warnings,
    ...overrides,
  });
}

const vulnerability = (overrides: object = {}) => ({
  advisory: CC_ADVISORY,
  versions: { patched: ['>=1.3.0'], unaffected: [] },
  affected: null,
  package: CC,
  ...overrides,
});

const line = (type: string, fields: object) => JSON.stringify({ type, fields });
const diagnostic = (code: string, krate: object | null, fields: object = {}) =>
  line('diagnostic', {
    code,
    severity: 'error',
    message: `${code} detected`,
    ...(krate && { graphs: [{ Krate: krate, parents: [] }] }),
    ...fields,
  });
const SUMMARY = line('summary', {
  advisories: { errors: 0, warnings: 0, notes: 0, helps: 0 },
});
/** What `cargo deny --format json check advisories` prints. */
const cargoDeny = (...lines: string[]) => `${[...lines, SUMMARY].join('\n')}\n`;

const audited = (
  audit: string,
  deny = cargoDeny(),
  lockfile: string = LOCKFILE
) => {
  const { packages, findings } = parseCargoAudit(audit);
  return {
    lockfile,
    packages,
    findings: mergeFindings(findings, parseCargoDeny(deny)),
  };
};

const CLEAN = audited(cargoAudit());
const ONE = audited(cargoAudit([vulnerability()]));

const rows = (markdown: string) =>
  markdown.split('\n').filter((row) => row.startsWith('| `'));

describe('parseCargoAudit', () => {
  it('reads vulnerabilities, warnings and yanked crates', () => {
    const report = cargoAudit([vulnerability()], {
      unmaintained: [
        {
          kind: 'unmaintained',
          package: NAPI,
          advisory: NAPI_ADVISORY,
          versions: { patched: [], unaffected: [] },
        },
      ],
      yanked: [
        { kind: 'yanked', package: ONCE_CELL, advisory: null, versions: null },
      ],
    });

    expect(parseCargoAudit(report)).toEqual({
      packages: 45,
      findings: [
        {
          kind: 'vulnerability',
          crate: 'cc',
          versions: ['1.2.67'],
          id: 'RUSTSEC-2026-0101',
          title: 'cc: a flag can carry a command',
          patched: ['>=1.3.0'],
        },
        {
          kind: 'unmaintained',
          crate: 'napi-build',
          versions: ['2.6.0'],
          id: 'RUSTSEC-2026-0102',
          title: 'napi-build is unmaintained',
          patched: [],
        },
        {
          kind: 'yanked',
          crate: 'once_cell',
          versions: ['1.20.0'],
          id: null,
          title: null,
          patched: null,
        },
      ],
    });
  });

  // An advisory against the tool must not hide those against the crates.
  it('reads the report when an advisory for cargo-audit itself follows', () => {
    const report = cargoAudit([vulnerability()]);
    const own = 'Title:     a defect\nID:        RUSTSEC-2026-0199\n\n';

    expect(parseCargoAudit(`${report}\n${own}`)).toEqual(
      parseCargoAudit(report)
    );
  });

  it.each([
    // What a failed fetch of the database leaves: nothing on stdout.
    ['nothing', '', 'is not JSON'],
    ['text that is not JSON', 'error: not found', 'is not JSON'],
    ['a JSON list', '[]', 'is not a JSON object'],
    [
      'an empty database',
      cargoAudit([], {}, { database: { 'advisory-count': 0 } }),
      'no advisory in the database',
    ],
    [
      'an empty lockfile',
      cargoAudit([], {}, { lockfile: { 'dependency-count': 0 } }),
      'no package in the lockfile',
    ],
    [
      'no vulnerabilities',
      cargoAudit([], {}, { vulnerabilities: {} }),
      'no list of vulnerabilities',
    ],
    ['no warnings', cargoAudit([], {}, { warnings: null }), '"warnings"'],
    ['an unknown warning', cargoAudit([], { haunted: [] }), 'not known'],
    [
      'a finding without a crate',
      cargoAudit([vulnerability({ package: null })]),
      'with no crate',
    ],
    [
      'a finding without an advisory',
      cargoAudit([vulnerability({ advisory: null })]),
      'with no advisory',
    ],
    [
      'a finding without versions',
      cargoAudit([vulnerability({ versions: null })]),
      'without the versions that fix it',
    ],
  ])('refuses %s', (_label, text, reason) => {
    expect(() => parseCargoAudit(text)).toThrow(ReportError);
    expect(() => parseCargoAudit(text)).toThrow(reason);
  });
});

describe('parseCargoDeny', () => {
  it('reads advisories and yanked crates', () => {
    const report = cargoDeny(
      diagnostic('vulnerability', CC, { advisory: CC_ADVISORY }),
      diagnostic('yanked', ONCE_CELL, { severity: 'warning' })
    );

    expect(parseCargoDeny(report)).toEqual([
      {
        kind: 'vulnerability',
        crate: 'cc',
        versions: ['1.2.67'],
        id: 'RUSTSEC-2026-0101',
        title: 'cc: a flag can carry a command',
        patched: null,
      },
      {
        kind: 'yanked',
        crate: 'once_cell',
        versions: ['1.20.0'],
        id: null,
        title: null,
        patched: null,
      },
    ]);
  });

  // `ignore` in deny.toml turns the advisory into a note; the warning says that
  // a release now fixes it.
  it('leaves out an advisory that deny.toml accepts', () => {
    const report = cargoDeny(
      diagnostic('advisory-ignored', CC, { severity: 'note' }),
      diagnostic('patched', CC, { severity: 'warning' }),
      diagnostic('vulnerability', CC, {
        advisory: CC_ADVISORY,
        severity: 'note',
      })
    );

    expect(parseCargoDeny(report)).toEqual([]);
  });

  it.each([
    ['nothing', '', 'does not end in a summary'],
    ['a line that is not JSON', `error: no\n${SUMMARY}`, 'is not JSON'],
    ['a line that is no message', `1\n${SUMMARY}`, 'is not a message'],
    [
      'a report cut short',
      diagnostic('vulnerability', CC, { advisory: CC_ADVISORY }),
      'does not end in a summary',
    ],
    [
      'a database that could not be fetched',
      line('log', { level: 'ERROR', message: 'failed to\nfetch it' }),
      'is an error: `failed to fetch it`',
    ],
    // `cargo deny` goes on, and its summary counts no error.
    [
      'crates that could not be fetched',
      cargoDeny(
        line('log', { level: 'ERROR', message: 'failed to fetch crates' })
      ),
      'is an error: `failed to fetch crates`',
    ],
    [
      'a crate that could not be looked up in the registry',
      cargoDeny(diagnostic('index-failure', CC, { severity: 'warning' })),
      '`cc` could not be checked for a yanked version',
    ],
    [
      'an error that is not about a crate',
      cargoDeny(diagnostic('advisory-not-detected', null)),
      'not about a crate: `advisory-not-detected detected`',
    ],
    [
      'a finding without a crate',
      cargoDeny(diagnostic('yanked', null)),
      'with no crate',
    ],
  ])('refuses %s', (_label, text, reason) => {
    expect(() => parseCargoDeny(text)).toThrow(ReportError);
    expect(() => parseCargoDeny(text)).toThrow(reason);
  });
});

describe('mergeFindings', () => {
  it('counts what both tools report once, and keeps what one does', () => {
    const { findings } = audited(
      cargoAudit([
        vulnerability(),
        vulnerability({ package: { ...CC, version: '1.1.0' } }),
      ]),
      cargoDeny(
        diagnostic('yanked', ONCE_CELL),
        diagnostic('vulnerability', CC, { advisory: CC_ADVISORY })
      )
    );

    expect(findings).toMatchObject([
      {
        kind: 'vulnerability',
        crate: 'cc',
        versions: ['1.1.0', '1.2.67'],
        patched: ['>=1.3.0'],
      },
      { kind: 'yanked', crate: 'once_cell', versions: ['1.20.0'] },
    ]);
  });
});

describe('renderRust', () => {
  it('names each lockfile it checked when nothing is found', () => {
    const other = audited(cargoAudit(), cargoDeny(), 'Cargo.lock');

    expect(renderRust([CLEAN, other])).toBe(
      [
        '## Rust dependency audit',
        '',
        'Checked with `cargo audit` and `cargo deny`:',
        '',
        `- \`${LOCKFILE}\`, 45 packages`,
        '- `Cargo.lock`, 45 packages',
        '',
        'They report no advisory and no yanked crate.',
        '',
      ].join('\n')
    );
  });

  it('lists every finding with its lockfile, version and fix', () => {
    const summary = renderRust([
      audited(
        cargoAudit([
          vulnerability({ versions: { patched: ['^1.2.70', '>=1.3.0'] } }),
        ]),
        cargoDeny(
          diagnostic('unmaintained', NAPI, { advisory: NAPI_ADVISORY }),
          diagnostic('yanked', ONCE_CELL)
        )
      ),
    ]);

    expect(summary).toContain(
      'They report 3 findings: 1 vulnerability, 1 unmaintained, 1 yanked.'
    );
    expect(rows(summary)).toEqual([
      `| \`${LOCKFILE}\` | \`cc\` | vulnerability | [RUSTSEC-2026-0101](https://rustsec.org/advisories/RUSTSEC-2026-0101) \`cc: a flag can carry a command\` | \`1.2.67\` | \`^1.2.70\` or \`>=1.3.0\` |`,
      `| \`${LOCKFILE}\` | \`napi-build\` | unmaintained | [RUSTSEC-2026-0102](https://rustsec.org/advisories/RUSTSEC-2026-0102) \`napi-build is unmaintained\` | \`2.6.0\` | see the advisory |`,
      `| \`${LOCKFILE}\` | \`once_cell\` | yanked | yanked by its publisher | \`1.20.0\` | a version that is not yanked |`,
    ]);
  });

  // The database's text lands in Markdown: none of it may end a row or a cell,
  // open a link or notify anyone.
  it('keeps text from a report inside its cell', () => {
    const summary = renderRust([
      audited(
        cargoAudit([
          vulnerability({
            advisory: {
              id: 'X-1](https://evil.test)',
              title: 'a | b\n| `x` | @someone #12',
            },
          }),
        ])
      ),
    ]);

    expect(rows(summary)).toEqual([
      `| \`${LOCKFILE}\` | \`cc\` | vulnerability | X-1\\]\\(https://evil.test\\) \`a \\| b \\| 'x' \\| @someone #12\` | \`1.2.67\` | \`>=1.3.0\` |`,
    ]);
  });
});

describe('rustIssueWrites', () => {
  const bodyListing = (...audits: Parameters<typeof rustIssueWrites>[0]) =>
    (rustIssueWrites(audits, null).create as { body: string }).body;

  it('writes nothing when main is clean and no issue is open', () => {
    expect(rustIssueWrites([CLEAN], null)).toEqual({});
  });

  it('opens the issue, which names the crate, version, advisory and lockfile', () => {
    const writes = rustIssueWrites([ONE], null);

    expect(Object.keys(writes)).toEqual(['create']);
    const { title, body } = writes.create as { title: string; body: string };
    expect(title).toBe('fix(deps): open Rust advisories on main');
    expect(body.startsWith(`${RUST_ISSUE_MARKER}\n`)).toBe(true);
    const [row] = rows(body);
    for (const name of [LOCKFILE, 'cc', '1.2.67', 'RUSTSEC-2026-0101'])
      expect(row).toContain(name);
    expect(body).toContain('- [ ] Fix each one');
  });

  it('closes the open issue when the reports are empty', () => {
    const { update, ...others } = rustIssueWrites([CLEAN], bodyListing(ONE));

    expect(others).toEqual({});
    expect(update).toMatchObject({
      state: 'closed',
      state_reason: 'completed',
    });
    expect((update as { body: string }).body).toContain(
      'They report no advisory and no yanked crate.'
    );
  });

  it('rewrites the open issue without a comment when it lists everything', () => {
    const moved = audited(
      cargoAudit([vulnerability({ package: { ...CC, version: '1.2.68' } })])
    );

    expect(rustIssueWrites([moved], bodyListing(ONE))).toEqual({
      update: { body: bodyListing(moved) },
    });
  });

  it('names what the open issue does not list in a comment', () => {
    const two = audited(
      cargoAudit([vulnerability()]),
      cargoDeny(diagnostic('yanked', ONCE_CELL))
    );

    expect(rustIssueWrites([two], bodyListing(ONE))).toEqual({
      comment: {
        body: `New since the last audit:\n\n- yanked: \`once_cell\` \`1.20.0\` in \`${LOCKFILE}\`, yanked by its publisher\n`,
      },
      update: { body: bodyListing(two) },
    });
  });

  it('comments when a listed advisory reaches another lockfile', () => {
    const other = { ...ONE, lockfile: 'Cargo.lock' };
    const { comment } = rustIssueWrites([ONE, other], bodyListing(ONE));

    expect((comment as { body: string }).body).toBe(
      'New since the last audit:\n\n- vulnerability: `cc` `1.2.67` in `Cargo.lock`, [RUSTSEC-2026-0101](https://rustsec.org/advisories/RUSTSEC-2026-0101)\n'
    );
  });

  it('marks its issue apart from the npm one', () => {
    expect(RUST_ISSUE_MARKER.startsWith(ISSUE_MARKER)).toBe(false);
    expect(ISSUE_MARKER.startsWith(RUST_ISSUE_MARKER)).toBe(false);
  });
});

// A lockfile that is not there turns the daily run red, a day after the merge.
describe('rust-lockfiles.txt', () => {
  it('names lockfiles that are there, each with its deny.toml', () => {
    const list = join(import.meta.dirname, 'rust-lockfiles.txt');
    const lockfiles = readFileSync(list, 'utf8').trimEnd().split('\n');

    expect(lockfiles).toContain(LOCKFILE);
    for (const lockfile of lockfiles) {
      const directory = dirname(join(ROOT, lockfile));
      expect(existsSync(join(directory, 'Cargo.lock')), lockfile).toBe(true);
      expect(existsSync(join(directory, 'deny.toml')), lockfile).toBe(true);
    }
  });
});
