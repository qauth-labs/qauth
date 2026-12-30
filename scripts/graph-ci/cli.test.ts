/**
 * The commands of CI's `graphs-coverage` job (#568), run as the job runs them, with the pinned delurio:
 * the coverage check on the two fixture flows of the HTTP replay and the fixture page of the browser
 * replay, the diff in a repository of its own, and the problem matcher on what delurio prints.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { FIXTURE_TEST, flowTests } from './flow-tests.mjs';

const ROOT = join(import.meta.dirname, '../..');
const HTTP_FLOWS = join(ROOT, 'graphs/fixtures/flows');
const PAGE = join(ROOT, 'apps/ui-checks/fixtures/replay/graphs');
/** delurio walks each flow again, which a busy runner takes seconds for. */
const TIMEOUT = 60_000;

let directory = '';

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'graph-ci-'));
});

afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
});

function write(path: string, text: string) {
  mkdirSync(dirname(join(directory, path)), { recursive: true });
  writeFileSync(join(directory, path), text);
}

describe('coverage.mjs', () => {
  const HEALTH = {
    states: ['idle', 'routing', 'alive', 'not_found.route'],
    transitions: ['idle|ASK|0', 'routing|always|0', 'routing|always|1'],
  };
  const CONSENT = {
    states: ['idle', 'asking', 'pending', 'revoked'],
    transitions: [
      'idle|REVOKE|0',
      'asking|CONFIRM|0',
      'asking|CANCEL|0',
      'pending|DONE|0',
      'pending|FAIL.server|0',
    ],
  };

  /** A replay's report of one flow, where the replay leaves it. */
  const report = (replay: string, id: string, reached: object) =>
    write(
      `${replay}/${id}/coverage.json`,
      JSON.stringify({ schema: 'delurio-coverage/0', flows: { [id]: reached } })
    );

  const check = (...browser: string[]) => {
    const summary = join(directory, 'summary.md');
    writeFileSync(summary, '');
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [
        join(import.meta.dirname, 'coverage.mjs'),
        ...['--http', join(directory, 'http'), ...browser],
        ...['--graphs', join(HTTP_FLOWS, 'health'), '--graphs', PAGE],
        ...['--output', join(directory, 'output')],
      ],
      {
        cwd: ROOT,
        encoding: 'utf8',
        env: { PATH: process.env['PATH'] ?? '', GITHUB_STEP_SUMMARY: summary },
      }
    );
    return {
      status,
      output: stdout + stderr,
      summary: readFileSync(summary, 'utf8'),
    };
  };
  const both = () => check('--browser', join(directory, 'browser'));

  it(
    'passes when the two replays reached every state and transition',
    () => {
      report('http', 'fixtures.health', HEALTH);
      report('browser', 'fixture.revoke-consent', CONSENT);

      const { status, output, summary } = both();

      expect(status, output).toBe(0);
      expect(summary).toContain('| `fixtures.health` | HTTP | 4 / 4 | 3 / 3 |');
      expect(summary).toContain(
        '| `fixture.revoke-consent` | browser | 4 / 4 | 5 / 5 |'
      );
      expect(readFileSync(join(directory, 'output/coverage.md'), 'utf8')).toBe(
        summary
      );
    },
    TIMEOUT
  );

  it(
    'fails on one transition no replay reached, and names it with its flow',
    () => {
      const transitions = CONSENT.transitions.filter(
        (id) => id !== 'asking|CANCEL|0'
      );
      report('http', 'fixtures.health', HEALTH);
      report('browser', 'fixture.revoke-consent', { ...CONSENT, transitions });

      const { status, output, summary } = both();

      expect(status).toBe(2);
      expect(output).toMatch(
        /fixture\.revoke-consent: .* 4 of 5 transitions reached\n {2}not reached: transition asking\|CANCEL\|0/
      );
      expect(output).toContain(
        '::error::graphs-coverage: 1 states or transitions of 1 flows'
      );
      expect(summary).toContain('- `transition asking|CANCEL|0`');

      const reported = check(
        '--browser',
        join(directory, 'browser'),
        '--report-only'
      );

      expect(reported.status, reported.output).toBe(0);
      expect(reported.output).toContain(
        '::warning::graphs-coverage: 1 states or transitions of 1 flows'
      );
      expect(reported.output).not.toContain('::error::');
      expect(reported.summary).toBe(summary);
    },
    TIMEOUT
  );

  it(
    'counts what the flow tests reached beside the replays',
    () => {
      const without = CONSENT.transitions.filter(
        (id) => id !== 'asking|CANCEL|0'
      );
      report('http', 'fixtures.health', HEALTH);
      report('browser', 'fixture.revoke-consent', {
        ...CONSENT,
        transitions: without,
      });
      report('tests', 'fixture.revoke-consent', {
        states: ['asking', 'idle'],
        transitions: ['asking|CANCEL|0'],
      });
      const folders = [
        '--browser',
        join(directory, 'browser'),
        '--tests',
        join(directory, 'tests'),
      ];

      const { status, output, summary } = check(...folders);

      expect(status, output).toBe(0);
      expect(summary).toContain(
        '| `fixture.revoke-consent` | browser, tests | 4 / 4 | 5 / 5 |'
      );

      rmSync(join(directory, 'tests'), { recursive: true });
      expect(check(...folders)).toMatchObject({
        status: 1,
        output: expect.stringContaining(
          'the flow tests left no coverage report'
        ),
      });
    },
    TIMEOUT
  );

  it(
    'checks the flows without screens alone when no browser replay ran, and says so',
    () => {
      report('http', 'fixtures.health', HEALTH);

      const { status, output, summary } = check('--no-browser');

      expect(status, output).toBe(0);
      expect(output).toContain('UI flows were skipped');
      expect(summary).toContain('**UI flows were skipped.**');
      expect(summary).not.toContain('`fixture.revoke-consent`');
    },
    TIMEOUT
  );

  it.each([
    ['is missing', undefined, 'the browser replay left no coverage report'],
    ['is empty', '', 'the file is empty'],
    [
      'is cut off',
      '{"schema":"delurio-coverage/0","flows":{',
      'is no coverage report',
    ],
    [
      'names no flow',
      '{"schema":"delurio-coverage/0","flows":{}}',
      'it names no flow',
    ],
  ])(
    'fails when a report %s',
    (_label, text, why) => {
      report('http', 'fixtures.health', HEALTH);
      if (text !== undefined) write('browser/a/coverage.json', text);

      const { status, output, summary } = both();

      expect(status).toBe(1);
      expect(output).toContain(why);
      expect(output).toContain(
        'fixture.revoke-consent has a binding, and no report of the browser replay names it'
      );
      expect(summary).toContain('### The reports are not complete');
      expect(
        check('--browser', join(directory, 'browser'), '--report-only').status
      ).toBe(1);
    },
    TIMEOUT
  );

  it.each([[[]], [['--no-browser', '--browser', 'x']]])(
    'refuses the arguments %j',
    (browser) => {
      const { status, output } = check(...browser);

      expect(status).toBe(1);
      expect(output).toContain('usage: coverage.mjs');
    }
  );
});

describe('flow-tests.mjs', () => {
  it('finds every test that walks a flow, by the configuration that runs it', () => {
    const tests = flowTests();

    expect(tests['vitest.config.mts']).toContain(
      'libs/server/sign-in-engine/src/lib/required-actions.flow.test.ts'
    );
    expect(tests['vitest.integration.config.mts']).toContain(
      'apps/auth-server/src/app/token.flow.integration.test.ts'
    );
    expect(tests['vitest.unit.config.mts']).toEqual(
      expect.arrayContaining([
        'apps/developer-portal/src/routes/_authed/clients.new.flow.browser.test.tsx',
      ])
    );
  });

  it('runs the one test that walks the fixture page', () => {
    const [file = '', , grep = ''] = FIXTURE_TEST;
    const text = readFileSync(join(ROOT, 'apps/ui-checks', file), 'utf8');

    expect(text.split(grep.replace('--grep=', ''))).toHaveLength(2);
  });

  it('is what the target runs', () => {
    const { targets } = JSON.parse(
      readFileSync(join(ROOT, 'graphs/project.json'), 'utf8')
    );
    expect(targets['flow-tests'].options.command).toBe(
      'node scripts/graph-ci/flow-tests.mjs'
    );
  });
});

describe('the problem matcher', () => {
  const [{ pattern }] = JSON.parse(
    readFileSync(join(ROOT, '.github/problem-matchers/delurio.json'), 'utf8')
  ).problemMatcher;
  const matched = (line: string) =>
    new RegExp(pattern[0].regexp).exec(line)?.slice(1);

  it(
    'reads the line, the message and the rule of a finding of delurio check',
    () => {
      cpSync(HTTP_FLOWS, join(directory, 'graphs'), { recursive: true });
      const flow = join(directory, 'graphs/health/flow.yaml');
      const lines = readFileSync(flow, 'utf8').split('\n');
      // The finding names the line its branch starts on.
      const at = lines.findIndex((line) =>
        line.includes("- guard: path == 'health'")
      );
      expect(lines[at + 1]).toContain('target: alive');
      lines[at + 1] = lines[at + 1]?.replace('alive', 'gone') ?? '';
      writeFileSync(flow, lines.join('\n'));

      const { status, stdout, stderr } = spawnSync(
        join(ROOT, 'node_modules/.bin/delurio'),
        ['check', 'graphs/health', '--strict'],
        { cwd: directory, encoding: 'utf8' }
      );
      const findings = (stdout + stderr)
        .split('\n')
        .map(matched)
        .filter(Boolean);

      expect(status).not.toBe(0);
      expect(findings).toContainEqual([
        'graphs/health/flow.yaml',
        String(at + 1),
        expect.stringMatching(/^\d+$/),
        'error',
        expect.stringMatching(/gone.* \[[\w-]+\]$/),
      ]);
    },
    TIMEOUT
  );

  it('passes over a note and a summary', () => {
    expect(
      matched('graphs/a/flow.yaml:3:5: note: the path is idle, routing')
    ).toBeUndefined();
    expect(matched('134 graphs, 0 errors, 3 warnings')).toBeUndefined();
  });

  it('is the file the verify leg adds', () => {
    expect(
      readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8')
    ).toContain('echo "::add-matcher::.github/problem-matchers/delurio.json"');
  });
});

describe('diff.mjs', () => {
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args],
      {
        cwd: directory,
        encoding: 'utf8',
      }
    );
  const diff = (...args: string[]) => {
    const summary = join(directory, 'summary.md');
    writeFileSync(summary, '');
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [join(import.meta.dirname, 'diff.mjs'), ...args],
      {
        cwd: directory,
        encoding: 'utf8',
        env: { PATH: process.env['PATH'] ?? '', GITHUB_STEP_SUMMARY: summary },
      }
    );
    return { status, stdout, stderr, summary: readFileSync(summary, 'utf8') };
  };
  const edit = (path: string, from: string, to: string) => {
    const text = readFileSync(join(directory, path), 'utf8');
    expect(text).toContain(from);
    writeFileSync(join(directory, path), text.replace(from, to));
  };

  beforeEach(() => {
    for (const flow of ['health', 'callers']) {
      cpSync(join(HTTP_FLOWS, flow), join(directory, 'graphs', flow), {
        recursive: true,
      });
    }
    git('init', '--quiet');
    git('add', 'graphs');
    git('commit', '--quiet', '--no-verify', '--message', 'base');
  });

  it(
    'compares each changed graph, and says of a new and a removed one what they are',
    () => {
      edit('graphs/health/flow.yaml', 'title: Answer that', 'title: Say that');
      cpSync(join(HTTP_FLOWS, 'health'), join(directory, 'graphs/again'), {
        recursive: true,
      });
      git('add', '--intent-to-add', 'graphs/again');
      rmSync(join(directory, 'graphs/callers'), { recursive: true });

      const { status, stdout, stderr, summary } = diff('--base', 'HEAD');

      expect(status, stderr).toBe(0);
      expect(summary).toBe(stdout);
      expect(stdout).toContain('Say that the process serves');
      expect(stdout).toContain('### `graphs/again`\n\nA new graph');
      expect(stdout).toContain('### `graphs/callers`\n\nRemoved.');
      expect(stdout).not.toContain('Not compared');
    },
    TIMEOUT
  );

  it('says when a change touches no graph, a binding included', () => {
    edit(
      'graphs/health/binding.yaml',
      'kind: binding',
      'kind: binding # changed'
    );

    expect(diff('--base', 'HEAD').stdout).toContain('It changes no graph.');
  });

  it(
    'passes over a graph delurio cannot read, and says why',
    () => {
      edit('graphs/health/flow.yaml', 'states:', 'states: [');

      const { status, stdout } = diff('--base', 'HEAD');

      expect(status).toBe(0);
      expect(stdout).toMatch(/### `graphs\/health`\n\nNot compared: /);
    },
    TIMEOUT
  );

  it('refuses to run without a base', () => {
    const { status, stderr } = diff();

    expect(status).not.toBe(0);
    expect(stderr).toContain('usage: diff.mjs --base <revision>');
  });
});
