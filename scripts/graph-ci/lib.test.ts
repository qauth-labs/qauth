/**
 * The rules of CI's `graphs-coverage` job (#568), on plain values, and the parts of the workflow they
 * rely on. `cli.test.ts` runs the commands.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { readYaml } from '@delurio/cli/yaml';
import { describe, expect, it } from 'vitest';

import {
  changedGraphs,
  flowsOfReport,
  missingFlows,
  readCoverage,
  shortened,
  summaryOf,
} from './lib.mjs';

const ROOT = join(import.meta.dirname, '../..');

const report = (flows: object) =>
  JSON.stringify({ schema: 'delurio-coverage/0', flows });

describe('flowsOfReport', () => {
  it('names the flows of a report', () => {
    const reached = { states: ['idle'], transitions: [] };

    expect(flowsOfReport(report({ one: reached, two: reached }))).toEqual([
      'one',
      'two',
    ]);
  });

  it.each([
    ['an empty file', '', 'empty'],
    [
      'a cut-off file',
      report({ one: { states: [], transitions: [] } }).slice(0, -5),
      'JSON',
    ],
    ['another file', '{"flows":{}}', 'schema'],
    ['null', 'null', 'schema'],
    ['a report that names no flow', report({}), 'names no flow'],
    [
      'a flow without its lists',
      report({ one: { states: ['idle'] } }),
      'for one',
    ],
  ])('refuses %s', (_label, text, why) => {
    expect(() => flowsOfReport(text)).toThrow(why);
  });
});

describe('missingFlows', () => {
  const flows = [
    { id: 'core.a', replay: 'http' },
    { id: 'core.b', replay: 'http' },
    { id: 'ui.c', replay: 'browser' },
    { id: 'ui.unbound', replay: undefined },
  ];

  it('names a bound flow no report of its own replay names, and no unbound one', () => {
    const reported = {
      http: new Set(['core.a', 'ui.c']),
      browser: new Set<string>(),
    };

    expect(missingFlows(flows, reported)).toEqual([
      'core.b has a binding, and no report of the http replay names it',
      'ui.c has a binding, and no report of the browser replay names it',
    ]);
  });
});

const PRINTED = `core.a: 2 of 2 states, 1 of 1 transitions reached
core.b: 1 of 3 states, 0 of 2 transitions reached
  not reached: state gone
  not reached: state pending
  not reached: transition idle|ASK|0
  not reached: transition pending|DONE|0
ui.c: 0 of 1 states, 0 of 0 transitions reached (no report names it)
  not reached: state shown
7 states or transitions of 2 flows not reached by any walk
`;

describe('readCoverage', () => {
  it('reads each flow with what is not reached', () => {
    expect(readCoverage(PRINTED)).toEqual([
      { id: 'core.a', states: [2, 2], transitions: [1, 1], notReached: [] },
      {
        id: 'core.b',
        states: [1, 3],
        transitions: [0, 2],
        notReached: [
          'state gone',
          'state pending',
          'transition idle|ASK|0',
          'transition pending|DONE|0',
        ],
      },
      {
        id: 'ui.c',
        states: [0, 1],
        transitions: [0, 0],
        notReached: ['state shown'],
      },
    ]);
  });
});

describe('summaryOf', () => {
  const [a, b, c] = readCoverage(PRINTED);
  const flows = [
    { ...a, replay: 'http' },
    { ...c, replay: undefined },
    { ...b, replay: 'http' },
  ];

  it('has one row per flow, the replayed ones first, and names what they left out', () => {
    const summary = summaryOf({ flows, problems: [], skipped: 0 });
    const rows = summary.split('\n').filter((line) => line.startsWith('| `'));

    expect(rows).toEqual([
      '| `core.a` | HTTP | 2 / 2 | 1 / 1 |',
      '| `core.b` | HTTP | 1 / 3 | 0 / 2 |',
      '| `ui.c` | none yet | 0 / 1 | 0 / 0 |',
    ]);
    expect(summary).toContain(
      'reached 3 of 6 states and 1 of 3 transitions. 1 of 3 flows'
    );
    expect(summary).toContain('- `transition pending|DONE|0`');
    expect(summary).not.toContain('- `state shown`');
    expect(summary).not.toContain('skipped');
  });

  it("says which flows QAuth's own tests walk, beside a replay or alone", () => {
    const summary = summaryOf({
      flows: [
        { ...c, replay: undefined, tested: true },
        { ...b, replay: 'browser', tested: true },
      ],
      problems: [],
      skipped: 0,
    });

    expect(summary).toContain('| `ui.c` | tests | 0 / 1 | 0 / 0 |');
    expect(summary).toContain('| `core.b` | browser, tests | 1 / 3 | 0 / 2 |');
    expect(summary).toContain('- `state shown`');
  });

  it('says that UI flows were skipped, and what is wrong with the reports', () => {
    const summary = summaryOf({ flows, problems: ['x is empty'], skipped: 93 });

    expect(summary).toContain('**UI flows were skipped.**');
    expect(summary).toContain('93 flows with screens are not checked');
    expect(summary).toContain('- x is empty');
  });
});

describe('changedGraphs', () => {
  const graphs = [
    'graphs/domain',
    'graphs/flows/core/token',
    'graphs/nav/console',
  ];
  const changed = (...files: string[]) =>
    changedGraphs(files, (folder: string) => graphs.includes(folder));

  it('takes the folder of each graph once, whichever of its files changed', () => {
    expect(
      changed(
        'graphs/flows/core/token/ui.yaml',
        'graphs/flows/core/token/flow.yaml',
        'graphs/flows/core/token/locales/tr.yaml',
        'graphs/domain/entities.yaml',
        'graphs/nav/console/nav.yaml'
      )
    ).toEqual(graphs);
  });

  it('takes no binding, and no file that is in no graph', () => {
    expect(
      changed(
        'graphs/flows/core/token/binding.yaml',
        'graphs/README.md',
        'graphs/kits/a/kit.yaml'
      )
    ).toEqual([]);
  });
});

describe('shortened', () => {
  it('leaves a short text as it is', () => {
    expect(shortened('one\ntwo\n', 8)).toBe('one\ntwo\n');
  });

  it('cuts a long one at the end of a line, and says so', () => {
    expect(shortened('one\ntwo\nthree\n', 9)).toMatch(/^one\ntwo\n\n_Cut here/);
  });
});

describe('graphs:verify', () => {
  type Input = string | { externalDependencies: string[] };
  const { targets } = JSON.parse(
    readFileSync(join(ROOT, 'graphs/project.json'), 'utf8')
  ) as {
    targets: Record<string, { inputs?: Input[]; dependsOn?: string[] }>;
  };
  const inputsOf = (target: string) =>
    (targets[target]?.inputs ?? []).flatMap((input) =>
      typeof input === 'string' ? [input] : input.externalDependencies
    );
  const checks = targets['verify']?.dependsOn ?? [];

  it('runs the four checks that need no server', () => {
    expect(checks).toEqual(['check', 'kit-check', 'domain-drift', 'claims']);
  });

  it('holds the registry before it reads the change', () => {
    expect(targets['claims']?.dependsOn).toEqual(['check']);
  });

  // `nx affected -t verify` selects it by its own inputs alone.
  it.each(checks)('is selected by every input of %s', (check) => {
    expect(inputsOf(check)).not.toHaveLength(0);
    // The whole of graphs/ holds its folders.
    const missing = inputsOf(check).filter(
      (input) =>
        !input.startsWith('{projectRoot}/') &&
        !inputsOf('verify').includes(input)
    );
    expect(missing).toEqual([]);
    expect(inputsOf('verify')).toContain('{projectRoot}/**/*');
  });
});

describe('the wire-suite job', () => {
  const ci = readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  const vars = (flow: string) =>
    (
      readYaml(
        readFileSync(
          join(ROOT, `graphs/flows/core/${flow}/binding.yaml`),
          'utf8'
        )
      ) as {
        vars: Record<string, string | number>;
      }
    ).vars;

  it('starts the server with the limits the walks spend', () => {
    expect(ci).toContain(
      ` -e TOKEN_RATE_LIMIT=${vars('token')['tokenRateLimit']} `
    );
    expect(ci).toContain(
      ` -e REGISTER_CLIENT_RATE_LIMIT=${vars('registration-dcr')['registerRateLimit']} `
    );
  });
});
