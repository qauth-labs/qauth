/**
 * Guard for `scripts/spec-matrix.mjs`, the spec-conformance gate (issue #400).
 *
 * The gate's single most important property is that it FAILS CLOSED. A missing,
 * empty or shape-changed Vitest report must exit non-zero and must not render a
 * matrix at all — because a matrix rendered from an empty report says every
 * requirement is unproven, and a matrix rendered from a report the joiner can
 * no longer parse says nothing while looking like evidence. Certification
 * evidence that fails open is worse than no evidence.
 *
 * That property was protected by nothing until this file existed.
 *
 * The joiner is a CLI whose module body ends in `process.exitCode = main()`, so
 * it cannot be imported without running it. It is therefore exercised the way
 * CI runs it: spawned as a child process, with fixture conformance data and
 * fixture reports written to a temp directory. That also means v8 records no
 * coverage for it — the assertions here are on exit codes, on the `::error`
 * annotations, and on which files the run did or did not write.
 */
import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, assert, describe, expect, it } from 'vitest';

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, 'spec-matrix.mjs');

const EXIT_OK = 0;
const EXIT_GATE = 1;
const EXIT_INPUT = 2;

const workspaces: string[] = [];

afterAll(() => {
  for (const dir of workspaces) rmSync(dir, { recursive: true, force: true });
});

/** A registry with exactly one unsealed fixture spec. */
const SPECS = {
  version: 1,
  specs: [
    {
      id: 'rfc9999',
      name: 'RFC 9999 — Fixture Spec',
      url: 'https://example.invalid/rfc9999',
      aliases: ['RFC 9999'],
      sealed: false,
    },
  ],
};

type Row = Record<string, unknown>;

/** A `covered` row at §2 unless the caller overrides it. */
function row(overrides: Row = {}): Row {
  return {
    id: 'fixture-row',
    section: '2',
    level: 'MUST',
    quote: 'The fixture server MUST do the fixture thing.',
    status: 'covered',
    ...overrides,
  };
}

interface FixtureTest {
  fullName: string;
  status?: string;
}

/** A Vitest JSON report in the shape the joiner reads. */
function report(tests: FixtureTest[]): unknown {
  return {
    numTotalTests: tests.length,
    testResults: [
      {
        name: '/fixture/repo/fixture.test.ts',
        assertionResults: tests.map((test) => ({
          ancestorTitles: [],
          title: test.fullName,
          fullName: test.fullName,
          status: test.status ?? 'passed',
        })),
      },
    ],
  };
}

interface RunResult {
  status: number;
  stdout: string;
  stderr: string;
  outDir: string;
  rendered: boolean;
}

/**
 * Write a fixture workspace and run the joiner against it.
 *
 * `reportBody` is written verbatim when it is a string, so a test can hand the
 * joiner something that is not JSON at all; pass `null` to write no report file
 * and exercise the missing-report path.
 */
function run(options: {
  rows?: Row[];
  reportBody?: unknown;
  /**
   * Further reports, each passed with its own `--vitest-report` after the
   * first. Same conventions as `reportBody`: a string is written verbatim and
   * `null` passes the argument without writing the file.
   */
  extraReports?: unknown[];
  specs?: unknown;
  omitReportArg?: boolean;
}): RunResult {
  const dir = mkdtempSync(join(tmpdir(), 'spec-matrix-'));
  workspaces.push(dir);

  const conformanceDir = join(dir, 'conformance');
  mkdirSync(join(conformanceDir, 'requirements'), { recursive: true });
  writeFileSync(
    join(conformanceDir, 'specs.json'),
    JSON.stringify(options.specs ?? SPECS)
  );
  writeFileSync(
    join(conformanceDir, 'requirements', 'rfc9999.json'),
    JSON.stringify({ specId: 'rfc9999', requirements: options.rows ?? [row()] })
  );

  const reportPath = join(dir, 'report.json');
  if (options.reportBody !== null && options.reportBody !== undefined) {
    writeFileSync(
      reportPath,
      typeof options.reportBody === 'string'
        ? options.reportBody
        : JSON.stringify(options.reportBody)
    );
  }

  const outDir = join(dir, 'out');
  const args = [
    '--conformance-dir',
    conformanceDir,
    '--out-dir',
    outDir,
    '--no-summary',
  ];
  (options.extraReports ?? []).forEach((body, index) => {
    const path = join(dir, `report-${index + 2}.json`);
    if (body !== null) {
      writeFileSync(
        path,
        typeof body === 'string' ? body : JSON.stringify(body)
      );
    }
    args.push('--vitest-report', path);
  });
  if (!options.omitReportArg) args.unshift('--vitest-report', reportPath);

  const proc = spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    // GITHUB_STEP_SUMMARY would otherwise be honoured from the ambient env.
    env: { ...process.env, GITHUB_STEP_SUMMARY: '' },
  });

  return {
    status: proc.status ?? -1,
    stdout: proc.stdout ?? '',
    stderr: proc.stderr ?? '',
    outDir,
    rendered: existsSync(join(outDir, 'matrix.md')),
  };
}

/** The citation grammar the joiner extracts, for a row declared at §2. */
const CITING = 'the fixture server does the fixture thing (RFC 9999 §2)';

describe('spec-matrix — fail-closed on the Vitest report', () => {
  // Each of these must exit 2 (input error, distinct from a gate failure) AND
  // must not render a matrix, because a rendered matrix is read as evidence.
  const cases: Array<
    [string, { reportBody?: unknown; omitReportArg?: boolean }]
  > = [
    ['no report file at the given path', { reportBody: null }],
    ['an empty file', { reportBody: '' }],
    ['whitespace only', { reportBody: '   \n  ' }],
    ['a file that is not JSON', { reportBody: 'not json at all' }],
    ['a JSON array at the top level', { reportBody: [] }],
    ['JSON null', { reportBody: 'null' }],
    ['an object with no testResults', { reportBody: {} }],
    ['testResults present but empty', { reportBody: { testResults: [] } }],
    [
      'every suite carrying a null assertionResults',
      {
        reportBody: {
          testResults: [{ name: 'a.test.ts', assertionResults: null }],
        },
      },
    ],
    [
      'suites present but zero assertions between them',
      {
        reportBody: {
          testResults: [{ name: 'a.test.ts', assertionResults: [] }],
        },
      },
    ],
    [
      'a first assertion with no fullName',
      {
        reportBody: {
          testResults: [
            { name: 'a.test.ts', assertionResults: [{ status: 'passed' }] },
          ],
        },
      },
    ],
    [
      'a first assertion with no status',
      {
        reportBody: {
          testResults: [
            { name: 'a.test.ts', assertionResults: [{ fullName: CITING }] },
          ],
        },
      },
    ],
    ['no --vitest-report argument at all', { omitReportArg: true }],
  ];

  it.each(cases)('exits 2 and renders nothing on %s', (_label, options) => {
    const result = run(options);

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.rendered).toBe(false);
    expect(result.stderr).toMatch(/spec-matrix:/);
  });

  it('never reports a row as proven when the report is empty', () => {
    // The regression this whole file exists for: an empty report must not be
    // read as "no citations found, nothing to complain about".
    const result = run({ reportBody: { testResults: [] } });

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stdout).not.toMatch(/covered/);
    expect(existsSync(join(result.outDir, 'matrix.json'))).toBe(false);
  });

  it('separates an input error from a gate failure by exit code', () => {
    const input = run({ reportBody: '{}' });
    const gate = run({ reportBody: report([{ fullName: 'an uncited test' }]) });

    expect(input.status).toBe(EXIT_INPUT);
    expect(gate.status).toBe(EXIT_GATE);
  });
});

describe('spec-matrix — several reports (the unit and the wire suite, #450)', () => {
  const unit = report([{ fullName: 'an uncited unit test' }]);

  // The second report is the wire suite's. A wire job that wrote nothing, or
  // half a file, must fail the gate exactly like a broken first report — never
  // leave the matrix green on the unit report alone.
  const broken: Array<[string, unknown]> = [
    ['no file at the given path', null],
    ['an empty file', ''],
    ['whitespace only', '  \n '],
    ['a file that is not JSON', '{"testResults": ['],
    ['an object with no testResults', {}],
    ['testResults present but empty', { testResults: [] }],
    [
      'suites present but zero assertions',
      { testResults: [{ name: 'w', assertionResults: [] }] },
    ],
  ];

  it.each(broken)(
    'exits 2 and renders nothing when the second report is %s',
    (_label, body) => {
      const result = run({
        reportBody: report([{ fullName: CITING }]),
        extraReports: [body],
      });

      expect(result.status).toBe(EXIT_INPUT);
      expect(result.rendered).toBe(false);
      expect(result.stderr).toMatch(/spec-matrix:/);
    }
  );

  it('exits 2 when the first report is broken and the second is fine', () => {
    const result = run({
      reportBody: '',
      extraReports: [report([{ fullName: CITING }])],
    });

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.rendered).toBe(false);
  });

  it('counts a citing test in the second report as evidence for the row', () => {
    const wire = report([{ fullName: CITING }]);
    const result = run({ reportBody: unit, extraReports: [wire] });

    expect(result.status).toBe(EXIT_OK);
    expect(readFileSync(join(result.outDir, 'matrix.md'), 'utf8')).toContain(
      CITING
    );
    expect(result.stdout).toContain('2 assertions read from');
    expect(result.stdout).toMatch(
      /report\.json \(1\) and .*report-2\.json \(1\)/
    );
  });

  it('still fails the row when neither report proves it', () => {
    const result = run({
      reportBody: unit,
      extraReports: [report([{ fullName: 'uncited' }])],
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain('unproven: rfc9999 §2');
  });

  it('says how many of a row’s proving tests ran over the wire, by their *.wire.test.ts file', () => {
    const wire = {
      testResults: [
        {
          name: '/fixture/repo/apps/wire-suite/src/suites/fixture.wire.test.ts',
          assertionResults: [
            {
              ancestorTitles: [],
              title: CITING,
              fullName: CITING,
              status: 'passed',
            },
          ],
        },
      ],
    };

    const result = run({
      reportBody: report([{ fullName: CITING }]),
      extraReports: [wire],
    });

    expect(result.status).toBe(EXIT_OK);
    const markdown = readFileSync(join(result.outDir, 'matrix.md'), 'utf8');
    expect(markdown).toContain('2 test(s), 1 over the wire, e.g. ');
    const json = JSON.parse(
      readFileSync(join(result.outDir, 'matrix.json'), 'utf8')
    );
    const proving = json.specs[0].rows[0].provingTests as {
      file: string;
      wire: boolean;
    }[];
    expect(proving.map((test) => test.wire).sort()).toEqual([false, true]);
  });

  it('names every report in the rendered matrix', () => {
    const result = run({
      reportBody: unit,
      extraReports: [report([{ fullName: CITING }])],
    });

    const markdown = readFileSync(join(result.outDir, 'matrix.md'), 'utf8');
    expect(markdown).toMatch(
      /Vitest reports: `.*report\.json` \(1 assertions\), `.*report-2\.json`/
    );
    const json = JSON.parse(
      readFileSync(join(result.outDir, 'matrix.json'), 'utf8')
    );
    expect(json.meta.reports).toHaveLength(2);
    expect(json.meta.assertionCount).toBe(2);
  });

  it('exits 2 when the same report is given twice, which would count it twice', () => {
    const dir = mkdtempSync(join(tmpdir(), 'spec-matrix-'));
    workspaces.push(dir);
    const path = join(dir, 'report.json');
    writeFileSync(path, JSON.stringify(report([{ fullName: CITING }])));

    // `--no-summary` keeps an ambient job-summary path from being written to.
    const proc = spawnSync(
      process.execPath,
      [
        SCRIPT,
        '--vitest-report',
        path,
        '--vitest-report',
        path,
        '--no-summary',
      ],
      { encoding: 'utf8' }
    );

    expect(proc.status).toBe(EXIT_INPUT);
    expect(proc.stderr).toContain('is given more than once');
  });
});

describe('spec-matrix — the gate on `covered` rows', () => {
  it('exits 0 and renders the matrix when a passing test cites the row', () => {
    const result = run({ reportBody: report([{ fullName: CITING }]) });

    expect(result.status).toBe(EXIT_OK);
    expect(result.rendered).toBe(true);
    const markdown = readFileSync(join(result.outDir, 'matrix.md'), 'utf8');
    expect(markdown).toContain('The fixture server MUST do the fixture thing.');
    expect(markdown).toContain(CITING);
  });

  it('exits 1 naming the row file and section when no test cites the row', () => {
    const result = run({
      reportBody: report([{ fullName: 'an unrelated test' }]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toMatch(
      /::error file=.*requirements\/rfc9999\.json,line=\d+/
    );
    expect(result.stderr).toContain('unproven: rfc9999 §2');
    expect(result.stderr).toContain('no passing test in the report cites it');
  });

  it('exits 1 when the only citing test is skipped — a skipped test proves nothing', () => {
    const result = run({
      reportBody: report([{ fullName: CITING, status: 'skipped' }]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain('its only citing tests did not pass');
    expect(result.stderr).toContain('skipped: ' + CITING);
  });

  it('exits 1 when the only citing test failed', () => {
    const result = run({
      reportBody: report([{ fullName: CITING, status: 'failed' }]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain('its only citing tests did not pass');
  });

  it('matches sections hierarchically — §2.4 proves a row at §2, §2.4.1 does not', () => {
    const deeper = run({
      reportBody: report([{ fullName: 'a deeper citation (RFC 9999 §2.4)' }]),
    });
    const shallower = run({
      rows: [row({ section: '2.4.1' })],
      reportBody: report([
        { fullName: 'a shallower citation (RFC 9999 §2.4)' },
      ]),
    });

    expect(deeper.status).toBe(EXIT_OK);
    expect(shallower.status).toBe(EXIT_GATE);
  });

  it('reads past a wire test’s operation tag, whose path would otherwise anchor the section (#535)', () => {
    // `/oauth/userinfo` holds `oauth`, a foreign anchor: unblanked, it would
    // take the bare §2 away from RFC 9999 and drop it.
    const tagged =
      'RFC 9999 §1 — the endpoint [POST /oauth/userinfo] answers POST (§2)';
    const result = run({ reportBody: report([{ fullName: tagged }]) });

    expect(result.status).toBe(EXIT_OK);
    expect(readFileSync(join(result.outDir, 'matrix.md'), 'utf8')).toContain(
      tagged
    );
  });

  it('keeps a bare FiPA § off a registered spec named before it: FiPA is a foreign anchor (#666)', () => {
    // `oauth-first-party-apps` is registered under `FiPA draft-04` only. A bare
    // `FiPA §2` names no revision: without the anchor it would prove RFC 9999 §2.
    const bare = run({
      reportBody: report([
        { fullName: 'RFC 9999 — the endpoint answers (FiPA §2)' },
      ]),
    });

    expect(bare.status).toBe(EXIT_GATE);
  });
});

describe('spec-matrix — evidenceMatch narrows what counts as proof', () => {
  it('exits 1 when the citing test matches the section but not the pattern', () => {
    // The #400 defect in miniature: a test that cites §2 for an unrelated
    // requirement in the same section must not stand in as this row's proof.
    const result = run({
      rows: [row({ evidenceMatch: 'does the fixture thing' })],
      reportBody: report([
        { fullName: 'something else entirely (RFC 9999 §2)' },
      ]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain(
      'matches its evidenceMatch `does the fixture thing`'
    );
  });

  it('exits 0 when a citing test matches both the section and the pattern', () => {
    const result = run({
      rows: [row({ evidenceMatch: 'does the fixture thing' })],
      reportBody: report([
        { fullName: 'something else entirely (RFC 9999 §2)' },
        { fullName: CITING },
      ]),
    });

    expect(result.status).toBe(EXIT_OK);
    const markdown = readFileSync(join(result.outDir, 'matrix.md'), 'utf8');
    // The Evidence column must name the test that actually proves the row.
    expect(markdown).toContain(CITING);
    expect(markdown).not.toContain('something else entirely');
  });

  it('can only remove evidence, never add it — a pattern cannot cross sections', () => {
    const result = run({
      rows: [row({ section: '3', evidenceMatch: 'fixture' })],
      reportBody: report([{ fullName: CITING }]),
    });

    expect(result.status).toBe(EXIT_GATE);
  });

  it('exits 1 on an evidenceMatch that will not compile, and proves nothing with it', () => {
    const result = run({
      rows: [row({ evidenceMatch: '([unterminated' })],
      reportBody: report([{ fullName: CITING }]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain('not a valid regular expression');
    // Fail-closed: a broken pattern must not fall back to "everything matches".
    expect(result.stderr).toContain('unproven: rfc9999 §2');
  });

  it('wants a passing test for each pattern of a list, and names the one it lacks (#1753)', () => {
    const here = 'does it at the first endpoint (RFC 9999 §2)';
    const there = 'does it at the second endpoint (RFC 9999 §2)';
    const rows = [
      row({ evidenceMatch: ['first endpoint', 'second endpoint'] }),
    ];

    const one = run({
      rows,
      reportBody: report([{ fullName: here }, { fullName: here }]),
    });
    expect(one.status).toBe(EXIT_GATE);
    expect(one.stderr).toContain('unproven: rfc9999 §2');
    expect(one.stderr).toContain('matches its evidenceMatch `second endpoint`');
    expect(one.stderr).not.toContain('`first endpoint`');
    // Nor does the matrix show the row as proven.
    expect(readFileSync(join(one.outDir, 'matrix.md'), 'utf8')).toContain(
      `2 test(s), e.g. ${here}; **none** for \`second endpoint\` |`
    );

    const skipped = run({
      rows,
      reportBody: report([
        { fullName: here },
        { fullName: there, status: 'skipped' },
      ]),
    });
    expect(skipped.status).toBe(EXIT_GATE);
    expect(skipped.stderr).toContain(
      `its only citing tests did not pass (skipped: ${there})`
    );

    // A skipped test of one place hides no other that has none.
    const two = run({
      rows: [
        row({ evidenceMatch: ['first', 'second endpoint', 'third endpoint'] }),
      ],
      reportBody: report([
        { fullName: here },
        { fullName: there, status: 'skipped' },
      ]),
    });
    expect(two.stderr).toContain(
      `did not pass (skipped: ${there}), and no passing test in the report cites it and matches its evidenceMatch \`third endpoint\``
    );

    const both = run({
      rows,
      reportBody: report([{ fullName: here }]),
      extraReports: [report([{ fullName: there }])],
    });
    expect(both.status).toBe(EXIT_OK);
    // The Evidence column names a test of each place.
    expect(readFileSync(join(both.outDir, 'matrix.md'), 'utf8')).toContain(
      `2 test(s), e.g. ${here}; ${there} |`
    );
  });

  it.each([
    ['an empty list', [], 'must be a non-empty regular-expression'],
    ['an empty pattern', ['fixture', ''], 'must be a non-empty'],
    ['a number', ['fixture', 9999], 'must be a non-empty'],
    [
      'a pattern that will not compile',
      ['fixture', '([unterminated'],
      'not a valid regular expression',
    ],
  ])(
    'exits 1 on a list that holds or is %s, though a test matches the rest of it',
    (_what, evidenceMatch, problem) => {
      const result = run({
        rows: [row({ evidenceMatch })],
        reportBody: report([{ fullName: CITING }]),
      });

      expect(result.status).toBe(EXIT_GATE);
      expect(result.stderr).toContain(problem);
    }
  );

  it('exits 1 when evidenceMatch is put on a row that is not `covered`', () => {
    const result = run({
      rows: [
        row({
          status: 'n/a',
          reason: 'never applied',
          evidenceMatch: 'anything',
        }),
      ],
      reportBody: report([{ fullName: CITING }]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain('only means anything on a "covered" row');
  });
});

describe('spec-matrix — waived and n/a rows must carry their justification', () => {
  const waived = {
    status: 'waived',
    reason: 'in profile, knowingly not satisfied',
    decision: '#400',
    revisit: '2027-02-28',
  };

  it('accepts a complete waiver without any citing test', () => {
    const result = run({
      rows: [row(waived)],
      reportBody: report([{ fullName: 'an unrelated test' }]),
    });

    expect(result.status).toBe(EXIT_OK);
    const markdown = readFileSync(join(result.outDir, 'matrix.md'), 'utf8');
    expect(markdown).toContain('### Waived');
    expect(markdown).toContain('in profile, knowingly not satisfied');
  });

  it.each([
    ['reason', 'must carry a "reason"'],
    ['decision', 'must carry a "decision"'],
    ['revisit', 'must carry a "revisit"'],
  ])('exits 1 when a waived row omits %s', (field, message) => {
    const incomplete: Record<string, unknown> = { ...waived };
    delete incomplete[field];
    const result = run({
      rows: [row(incomplete)],
      reportBody: report([{ fullName: 'an unrelated test' }]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain(message);
  });

  it('exits 1 on a revisit that is not an ISO date or "never"', () => {
    const result = run({
      rows: [row({ ...waived, revisit: 'soon' })],
      reportBody: report([{ fullName: 'an unrelated test' }]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain('must carry a "revisit"');
  });

  it('exits 1 on a decision that is neither an issue reference nor a resolvable path', () => {
    const result = run({
      rows: [row({ ...waived, decision: 'docs/does-not-exist.md' })],
      reportBody: report([{ fullName: 'an unrelated test' }]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain(
      '"decision" is neither an issue reference nor a resolvable'
    );
  });

  it('exits 1 when an n/a row carries no reason, and 0 when it does', () => {
    const bare = run({
      rows: [row({ status: 'n/a' })],
      reportBody: report([{ fullName: 'an unrelated test' }]),
    });
    const justified = run({
      rows: [row({ status: 'n/a', reason: 'a client-side obligation' })],
      reportBody: report([{ fullName: 'an unrelated test' }]),
    });

    expect(bare.status).toBe(EXIT_GATE);
    expect(bare.stderr).toContain('must carry a "reason"');
    expect(justified.status).toBe(EXIT_OK);
    expect(readFileSync(join(justified.outDir, 'matrix.md'), 'utf8')).toContain(
      '### Not applicable'
    );
  });

  it('keeps waived and n/a in separate sections — collapsing them destroys the document', () => {
    const result = run({
      rows: [
        row(waived),
        row({ id: 'fixture-na', status: 'n/a', reason: 'outside the profile' }),
      ],
      reportBody: report([{ fullName: 'an unrelated test' }]),
    });

    expect(result.status).toBe(EXIT_OK);
    const markdown = readFileSync(join(result.outDir, 'matrix.md'), 'utf8');
    expect(markdown.indexOf('### Waived')).toBeLessThan(
      markdown.indexOf('### Not applicable')
    );
  });

  it('escapes a backslash before a pipe, so a quote cannot split its own row', () => {
    // Incomplete sanitization: escaping `|` alone turns an input that already
    // reads `\|` into `\\|`, which GFM renders as a literal backslash followed
    // by a LIVE cell separator — the row silently gains a column and every
    // later cell shifts. Requirement quotes are verbatim spec text, so this
    // input is not under the joiner's control.
    const result = run({
      rows: [row({ quote: 'The server MUST treat a\\|b as one token.' })],
      reportBody: report([{ fullName: CITING }]),
    });

    expect(result.status).toBe(EXIT_OK);
    const markdown = readFileSync(join(result.outDir, 'matrix.md'), 'utf8');

    // The backslash is escaped first, so the pipe stays escaped after it.
    expect(markdown).toContain('a\\\\\\|b');
    // MUTATION: with `\` unescaped the cell would carry `a\|b`, whose pipe is
    // live once the preceding backslash is consumed as an escape.
    expect(markdown).not.toContain('a\\|b as one token');

    // The row still has exactly the columns the header declares.
    const dataRow = markdown
      .split('\n')
      .find((line) => line.includes('as one token'))
      ?.trim();
    assert.isDefined(dataRow);
    const cells = dataRow.split(/(?<!\\)\|/).slice(1, -1);
    expect(cells).toHaveLength(5);
  });
});

describe('spec-matrix — the sealed ratchet', () => {
  it('reports an orphan citation without failing while the spec is unsealed', () => {
    const result = run({
      reportBody: report([
        { fullName: CITING },
        { fullName: 'an orphan (RFC 9999 §7)' },
      ]),
    });

    expect(result.status).toBe(EXIT_OK);
    expect(readFileSync(join(result.outDir, 'matrix.md'), 'utf8')).toContain(
      '## Citations with no row'
    );
  });

  it('fails on the same orphan once the spec is sealed', () => {
    const sealed = { ...SPECS, specs: [{ ...SPECS.specs[0], sealed: true }] };
    const result = run({
      specs: sealed,
      reportBody: report([
        { fullName: CITING },
        { fullName: 'an orphan (RFC 9999 §7)' },
      ]),
    });

    expect(result.status).toBe(EXIT_GATE);
    expect(result.stderr).toContain('orphan citation: rfc9999 §7');
  });
});

describe('spec-matrix — the citation-coverage figures it derives', () => {
  it('reports how much of the report carries a registered citation, so no document has to', () => {
    const result = run({
      reportBody: report([
        { fullName: CITING },
        { fullName: 'uncited' },
        { fullName: 'cites an unregistered spec (HAIP §4.5.1)' },
      ]),
    });

    expect(result.status).toBe(EXIT_OK);
    expect(result.stdout).toContain('3 assertions read from');
    expect(result.stdout).toContain(
      '1 of them citing a registered spec across 1 file(s)'
    );
    expect(readFileSync(join(result.outDir, 'matrix.md'), 'utf8')).toContain(
      'Joinable corpus'
    );
  });
});

/**
 * The sections of the RFCs whose rows #1753 wrote or changed, as each one's table
 * of contents numbers them. An RFC never changes, so neither does its list. A row
 * of a section that is not there could be cited, and proven, all the same: the
 * joiner compares numbers and reads no specification.
 */
const SECTIONS: Record<string, string> = {
  rfc7009:
    '1 1.1 2 2.1 2.2 2.2.1 2.3 3 4 4.1 4.1.1 4.1.2 4.1.2.1 4.1.2.2 5 6 7 7.1 7.2',
  rfc7662: '1 1.1 1.2 2 2.1 2.2 2.3 3 3.1 3.1.1 3.1.2 4 5 6 6.1 6.2',
  rfc8693:
    '1 1.1 1.2 1.3 2 2.1 2.1.1 2.2 2.2.1 2.2.2 2.3 3 4 4.1 4.2 4.3 4.4 5 6 7 7.1 7.2 7.3 7.4 7.5 8 8.1 8.2',
  rfc9396:
    '1 1.1 2 2.1 2.2 3 3.1 3.2 4 5 6 6.1 7 7.1 8 9 9.1 9.2 10 11 11.1 11.2 11.3 11.4 12 13 14 14.1 14.2 14.3 14.4 14.5 14.6 15 15.1 15.2',
  rfc9449:
    '1 1.1 2 3 4 4.1 4.2 4.3 5 5.1 5.2 6 6.1 6.2 7 7.1 7.2 7.3 8 8.1 8.2 9 10 10.1 11 11.1 11.2 11.3 11.4 11.5 11.6 11.7 11.8 11.9 11.10 11.11 12 12.1 12.2 12.3 12.4 12.5 12.6 12.7 12.7.1 12.8 12.9 12.10 13 13.1 13.2',
};

describe('the requirement rows of this repository', () => {
  const rowsOf = (specId: string) =>
    (
      JSON.parse(
        readFileSync(
          join(HERE, `../docs/conformance/requirements/${specId}.json`),
          'utf8'
        )
      ) as { requirements: { id: string; section: string }[] }
    ).requirements;

  it.each(Object.entries(SECTIONS))(
    'name only sections that %s has (#1753)',
    (specId, sections) => {
      const rows = rowsOf(specId);
      expect(rows.length).toBeGreaterThan(0);

      const known = new Set(sections.split(' '));
      expect(
        rows.filter(({ section }) => !known.has(section)).map(({ id }) => id)
      ).toEqual([]);
      // The id of a row carries its section, and no two rows share one.
      for (const { id, section } of rows)
        expect(id).toMatch(
          new RegExp(`^${specId}-${section.replaceAll('.', '_')}-`)
        );
      expect(new Set(rows.map(({ id }) => id)).size).toBe(rows.length);
    }
  );
});
