/**
 * The rules of CI's gate (#1543), and the repository's own workflow held to
 * them: a job added to `ci.yml` and not to the `needs` of `ci-ok` fails here,
 * in the pull request that adds it.
 */
import { existsSync, globSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  CHANGES_JOB,
  CHECKED_WITH_CODE,
  DOCS_ONLY_OUTPUT,
  isProse,
  jobProblems,
  jobsOf,
  MAY_SKIP,
  notProse,
  otherWorkflows,
  PROTOCOL_REPLAY_OUTPUT,
  PULL_REQUEST_ONLY,
  REPLAY_PLAN_JOB,
  REPORTED_ONLY,
  runsToCancel,
  SKIPPED_FOR_DOCS,
  SKIPPED_WITHOUT_REPLAY,
  waitForOtherWorkflows,
} from './lib.mjs';

const ROOT = join(import.meta.dirname, '../..');
const CI = readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8');

/** The lines of one job. */
function jobText(workflow: string, job: string): string {
  const rest = workflow.split(new RegExp(`^  ${job}:$`, 'm'))[1] ?? '';
  return rest.split(/^ {2}\S/m)[0] ?? '';
}

/** The ids a job's `needs:` list names, one per line. */
function needsOf(workflow: string, job: string): string[] {
  const block = workflow.split(new RegExp(`^  ${job}:$`, 'm'))[1] ?? '';
  const list = /^ {4}needs:\n((?: {6}- [\w-]+\n)+)/m.exec(block)?.[1] ?? '';
  return [...list.matchAll(/- ([\w-]+)/g)].map(([, id]) => id as string);
}

describe('ci.yml', () => {
  it('has every job but the gate in the needs of ci-ok', () => {
    const jobs = jobsOf(CI);

    expect(jobs).toContain('ci-ok');
    expect(needsOf(CI, 'ci-ok').sort()).toEqual(
      jobs.filter((job) => job !== 'ci-ok').sort()
    );
  });

  it('lets only jobs it has be skipped', () => {
    expect(jobsOf(CI)).toEqual(
      expect.arrayContaining([
        ...MAY_SKIP,
        ...PULL_REQUEST_ONLY,
        ...REPORTED_ONLY,
        ...SKIPPED_FOR_DOCS,
        CHANGES_JOB,
      ])
    );
  });

  it('skips for prose the jobs the gate lets be skipped, and no other', () => {
    const condition = `    needs: ${CHANGES_JOB}\n    if: needs.${CHANGES_JOB}.outputs.${DOCS_ONLY_OUTPUT} != 'true'\n`;
    const conditional = jobsOf(CI).filter((job) =>
      jobText(CI, job).includes(condition)
    );

    // These have no condition of their own: each needs one of the others.
    expect(jobText(CI, 'coverage')).toContain('    needs: coverage-shard\n');
    expect(jobText(CI, 'conformance-matrix')).toContain(
      '    needs: [coverage, wire-suite]\n'
    );
    // This one also waits for the plan of the replays.
    expect(jobText(CI, 'wire-suite')).toContain(
      `    needs: [${CHANGES_JOB}, ${REPLAY_PLAN_JOB}]\n    if: needs.${CHANGES_JOB}.outputs.${DOCS_ONLY_OUTPUT} != 'true'\n`
    );
    expect(jobText(CI, 'flow-tests')).toContain(
      `    needs: [${CHANGES_JOB}, ${REPLAY_PLAN_JOB}]\n    if: needs.${CHANGES_JOB}.outputs.${DOCS_ONLY_OUTPUT} != 'true' && needs.${REPLAY_PLAN_JOB}.outputs.${PROTOCOL_REPLAY_OUTPUT} != 'false'\n`
    );
    // This one runs whatever the replays ended as, unless none is due.
    expect(jobText(CI, 'graphs-coverage')).toContain(
      `    if: \${{ !cancelled() && needs.${CHANGES_JOB}.outputs.${DOCS_ONLY_OUTPUT} != 'true' && needs.${REPLAY_PLAN_JOB}.outputs.${PROTOCOL_REPLAY_OUTPUT} != 'false' }}\n`
    );
    expect(
      [
        ...conditional,
        'coverage',
        'conformance-matrix',
        'wire-suite',
        ...SKIPPED_WITHOUT_REPLAY,
      ].sort()
    ).toEqual([...SKIPPED_FOR_DOCS].sort());
  });

  it('lets the run pass over the failure of the jobs the gate only reports, and no other', () => {
    const passedOver = jobsOf(CI).filter((job) =>
      /^ {4}continue-on-error:/m.test(jobText(CI, job))
    );

    expect(passedOver).toEqual([...REPORTED_ONLY]);
    // Counted by the gate, a check that only warns would pass whatever it finds.
    expect(jobText(CI, 'graphs-coverage').includes(' --report-only\n')).toBe(
      REPORTED_ONLY.includes('graphs-coverage')
    );
  });

  it('repeats every checkout once, with the same inputs, when the first did not succeed', () => {
    const step = '      - uses: actions/checkout@v7.0.1\n';
    const inputs = (text: string) =>
      (/^ {8}with:\n((?: {10}.*\n)+)/m.exec(text)?.[1] ?? '').replace(
        /^ *#.*\n/gm,
        ''
      );

    for (const job of jobsOf(CI).filter((id) =>
      jobText(CI, id).includes('actions/checkout@')
    )) {
      const [, first = '', second = '', ...more] = jobText(CI, job).split(step);

      expect(more, job).toEqual([]);
      expect(first, job).toMatch(
        /^ {8}id: checkout\n {8}timeout-minutes: 2\n {8}continue-on-error: true\n/
      );
      expect(second, job).toMatch(
        /^ {8}if: steps\.checkout\.outcome != 'success'\n/
      );
      expect(inputs(first), job).not.toBe('');
      expect(inputs(second), job).toBe(inputs(first));
    }
  });

  it('names tests that exist in the docs checks', () => {
    const command = /vitest run [^\n]*\n((?: {10}\S+\n)+)/.exec(
      jobText(CI, 'docs-checks')
    )?.[1];
    const paths = (command ?? '').trim().split(/\s+/);

    expect(paths).toContain('apps/docs-checks/src/');
    expect(paths.filter((path) => !existsSync(join(ROOT, path)))).toEqual([]);
  });
});

describe('isProse', () => {
  it.each([
    'README.md',
    'CHANGELOG.md',
    'docs/adr/018-1-0-scope-and-stability.md',
    'apps/docs-site/src/content/docs/index.mdx',
    'apps/docs-site/src/content/docs/operate/images.md',
    '.claude/skills/api-design/SKILL.md',
  ])('takes %s', (path) => {
    expect(isProse(path)).toBe(true);
  });

  it.each([
    'apps/auth-server/src/main.ts',
    'package.json',
    '.github/workflows/ci.yml',
    '.github/pull_request_template.md',
    // Generated, or compared with the code.
    'stable-surface/openapi.json',
    'apps/docs-site/public/openapi.json',
    'docs/api-baseline/openapi-admin.json',
    'docs/conformance/specs.json',
    'libs/sdk/node/api-report.md',
    // Packed with the package, or read by its tests.
    'libs/sdk/node/README.md',
    'apps/ceremony-app/README.md',
    // The docs site's own code, its status record included.
    'apps/docs-site/src/lib/status.ts',
    'apps/docs-site/src/components/Note.astro',
    'docs/tool.md.ts',
    ...CHECKED_WITH_CODE,
  ])('leaves out %s', (path) => {
    expect(isProse(path)).toBe(false);
  });

  it('leaves out only pages that exist', () => {
    expect(
      CHECKED_WITH_CODE.filter((path) => !existsSync(join(ROOT, path)))
    ).toEqual([]);
  });

  // Nx runs a project's targets when a file its inputs name changes: a page
  // among them is read by that project, whose tests run in `coverage`.
  it('leaves out every page a project other than the docs ones names as its input', () => {
    const projects = globSync('{apps,libs,deploy,tools}/**/project.json', {
      cwd: ROOT,
      exclude: (path) => /(?:^|\/)(?:node_modules|dist)$/.test(path),
    }).filter((path) => !/^apps\/docs-(?:site|checks)\//.test(path));
    const pages = projects.flatMap((path) =>
      [
        ...readFileSync(join(ROOT, path), 'utf8').matchAll(
          /"\{workspaceRoot\}\/([^"]+\.mdx?)"/g
        ),
      ].map(([, page]) => page as string)
    );

    expect(pages).toContain(
      'apps/docs-site/src/content/docs/reference/events.md'
    );
    expect(pages.filter(isProse)).toEqual([]);
  });
});

describe('notProse', () => {
  const BLOBS = `${'a'.repeat(9)} ${'b'.repeat(9)}`;
  const edit = (path: string) => `:100644 100644 ${BLOBS} M\0${path}\0`;

  it('finds nothing against edited and new prose', () => {
    const added = `:000000 100644 ${BLOBS} A\0docs/new page.md\0`;

    expect(notProse(edit('README.md') + added)).toEqual([]);
  });

  it('names the one code file among the prose', () => {
    const raw =
      edit('README.md') +
      edit('libs/server/jwt/src/index.ts') +
      edit('docs/docker.md');

    expect(notProse(raw)).toEqual([
      'libs/server/jwt/src/index.ts is not on the list of prose',
    ]);
  });

  it.each([
    ['a deleted page', `:100644 000000 ${BLOBS} D\0docs/docker.md\0`],
    [
      'a page turned into a link',
      `:100644 120000 ${BLOBS} T\0docs/docker.md\0`,
    ],
    ['a new link', `:000000 120000 ${BLOBS} A\0docs/docker.md\0`],
    ['a page made executable', `:100644 100755 ${BLOBS} M\0docs/docker.md\0`],
  ])('does not take %s', (_label, raw) => {
    expect(notProse(raw)).toHaveLength(1);
  });

  it.each([
    ['no change', ''],
    ['a cut-off list', edit('README.md').slice(0, -1)],
    ['an entry without its path', `:100644 100644 ${BLOBS} M\0`],
    ['another form', 'M\0README.md\0'],
    [
      'a rename, which has two paths',
      `:100644 100644 ${BLOBS} R100\0a.md\0b.md\0`,
    ],
  ])('refuses %s', (_label, raw) => {
    expect(() => notProse(raw)).toThrow();
  });
});

describe('jobsOf', () => {
  it('reads the keys under jobs, not comments, steps or what follows', () => {
    const text = [
      'on:',
      '  push:',
      'jobs:',
      '  # a comment',
      '  one:',
      '    steps:',
      '      - run: x',
      '',
      '  two: # why',
      '    needs: one',
      'defaults:',
      '  run:',
    ].join('\n');

    expect(jobsOf(text)).toEqual(['one', 'two']);
  });

  it.each([
    ['no jobs', 'on: push\n'],
    ['an empty jobs', 'jobs:\n'],
    ['a job it cannot read', 'jobs:\n  one: { runs-on: x }\n'],
    ['a quoted key', "jobs:\n  'one':\n"],
  ])('refuses %s', (_label, text) => {
    expect(() => jobsOf(text)).toThrow();
  });
});

describe('jobProblems', () => {
  const jobs = ['lint', 'ui-checks-project', 'ci-ok'];
  const passed = {
    lint: { result: 'success' },
    'ui-checks-project': { result: 'success' },
  };

  it('passes when every job did', () => {
    expect(jobProblems(passed, jobs, 'ci-ok', 'pull_request')).toEqual([]);
  });

  it.each(['failure', 'cancelled', 'skipped'])(
    'refuses a job that ended as %s',
    (result) => {
      expect(
        jobProblems({ ...passed, lint: { result } }, jobs, 'ci-ok', 'push')
      ).toEqual([`\`lint\` ended as ${result}`]);
    }
  );

  it('takes a skipped ui-checks-project, and no failed one', () => {
    const with_ = (result: string) => ({
      ...passed,
      'ui-checks-project': { result },
    });

    expect(
      jobProblems(with_('skipped'), jobs, 'ci-ok', 'pull_request')
    ).toEqual([]);
    expect(
      jobProblems(with_('cancelled'), jobs, 'ci-ok', 'pull_request')
    ).toHaveLength(1);
  });

  it('takes a failed graphs-coverage, and no cancelled or skipped one', () => {
    const problems = (result: string) =>
      jobProblems(
        { ...passed, 'graphs-coverage': { result } },
        [...jobs, 'graphs-coverage'],
        'ci-ok',
        'pull_request'
      );

    expect(problems('success')).toEqual([]);
    expect(problems('failure')).toEqual([]);
    expect(problems('cancelled')).toEqual([
      '`graphs-coverage` ended as cancelled',
    ]);
    expect(problems('skipped')).toEqual(['`graphs-coverage` ended as skipped']);
  });

  it('takes a skipped graphs-coverage only on a pull request whose plan says no replay is due', () => {
    const problems = (
      plan: { result: string; outputs?: Record<string, string> },
      event: string
    ) =>
      jobProblems(
        {
          ...passed,
          [REPLAY_PLAN_JOB]: plan,
          'graphs-coverage': { result: 'skipped' },
        },
        [...jobs, REPLAY_PLAN_JOB, 'graphs-coverage'],
        'ci-ok',
        event
      );
    const said = (value: string) => ({
      result: 'success',
      outputs: { [PROTOCOL_REPLAY_OUTPUT]: value },
    });
    const refused = ['`graphs-coverage` ended as skipped'];

    expect(problems(said('false'), 'pull_request')).toEqual([]);
    expect(problems(said('false'), 'push')).toEqual(refused);
    expect(problems(said('true'), 'pull_request')).toEqual(refused);
    expect(problems(said(''), 'pull_request')).toEqual(refused);
    expect(problems({ result: 'success' }, 'pull_request')).toEqual(refused);
    expect(
      problems({ ...said('false'), result: 'failure' }, 'pull_request')
    ).toHaveLength(2);
  });

  it('takes a skipped gitleaks on a push, and not on a pull request', () => {
    const needs = { ...passed, gitleaks: { result: 'skipped' } };

    expect(jobProblems(needs, [...jobs, 'gitleaks'], 'ci-ok', 'push')).toEqual(
      []
    );
    expect(
      jobProblems(needs, [...jobs, 'gitleaks'], 'ci-ok', 'pull_request')
    ).toEqual(['`gitleaks` ended as skipped']);
  });

  describe('with the skip of a job that reads no prose', () => {
    const all = ['changes', 'lint', 'coverage', 'ci-ok'];
    const needs = (output: string | undefined, change: object = {}) => ({
      changes: {
        result: 'success',
        outputs: output === undefined ? {} : { 'docs-only': output },
      },
      lint: { result: 'success' },
      coverage: { result: 'skipped' },
      ...change,
    });
    const problems = (
      given: Parameters<typeof jobProblems>[0],
      event = 'pull_request'
    ) => jobProblems(given, all, 'ci-ok', event);

    it('takes it when the pull request changes prose alone', () => {
      expect(problems(needs('true'))).toEqual([]);
    });

    it.each([
      ['code changed', needs('false')],
      ['the deciding job said nothing', needs(undefined)],
      [
        'the deciding job failed',
        needs('true', { changes: { result: 'failure', outputs: {} } }),
      ],
      [
        'the deciding job failed after it answered',
        needs('true', {
          changes: { result: 'failure', outputs: { 'docs-only': 'true' } },
        }),
      ],
    ])('refuses it when %s', (_label, given) => {
      expect(problems(given)).toContain('`coverage` ended as skipped');
    });

    it('refuses it on a push', () => {
      expect(problems(needs('true'), 'push')).toEqual([
        '`coverage` ended as skipped',
      ]);
    });

    it('refuses the skip of any other job, and a failed one', () => {
      expect(
        problems(needs('true', { lint: { result: 'skipped' } }))
      ).toHaveLength(1);
      expect(
        problems(needs('true', { coverage: { result: 'failure' } }))
      ).toHaveLength(1);
    });
  });

  it('refuses a job the gate does not wait for', () => {
    expect(
      jobProblems(passed, [...jobs, 'new-job'], 'ci-ok', 'pull_request')
    ).toEqual(['`new-job` is not in the `needs` of `ci-ok`: add it there']);
  });

  it('refuses a workflow without the gate', () => {
    expect(jobProblems(passed, ['lint'], 'ci-ok', 'pull_request')).toHaveLength(
      1
    );
  });
});

const OWN = {
  id: 1,
  workflow_id: 10,
  run_number: 5,
  path: '.github/workflows/ci.yml',
  status: 'in_progress',
  conclusion: null,
};

function other(change: Partial<Record<keyof typeof OWN, unknown>> = {}) {
  return {
    ...OWN,
    id: 2,
    workflow_id: 20,
    path: 'upgrade-test.yml',
    status: 'completed',
    conclusion: 'success',
    ...change,
  } as typeof OWN;
}

describe('otherWorkflows', () => {
  it('sorts the latest run of each other workflow by how it stands', () => {
    const runs = [
      OWN,
      // An older CI run on the same commit.
      {
        ...OWN,
        id: 9,
        run_number: 4,
        status: 'completed',
        conclusion: 'cancelled',
      } as never,
      other({ id: 3, run_number: 1, conclusion: 'cancelled' }),
      other({ run_number: 2 }),
      other({
        workflow_id: 30,
        path: 'crypto-native.yml',
        conclusion: 'failure',
      }),
      other({
        workflow_id: 40,
        path: 'release-npm.yml',
        status: 'queued',
        conclusion: null,
      }),
      other({
        workflow_id: 50,
        path: 'all-skipped.yml',
        conclusion: 'skipped',
      }),
    ];

    expect(otherWorkflows(runs, OWN.id)).toEqual({
      pending: ['release-npm.yml'],
      failed: ['crypto-native.yml ended as failure'],
      passed: ['upgrade-test.yml', 'all-skipped.yml'],
    });
  });

  it.each([
    'cancelled',
    'timed_out',
    'action_required',
    'startup_failure',
    'stale',
    null,
  ])('counts a run that ended as %s as failed', (conclusion) => {
    expect(
      otherWorkflows([OWN, other({ conclusion })], OWN.id).failed
    ).toHaveLength(1);
  });

  it('refuses a list without this CI run', () => {
    expect(() => otherWorkflows([other()], OWN.id)).toThrow(
      'does not hold this run'
    );
  });
});

describe('waitForOtherWorkflows', () => {
  /** Run the wait on a clock of its own; each read takes the next answer, the last one again and again. */
  async function wait(answers: readonly ((typeof OWN)[] | Error)[]) {
    let time = 0;
    let reads = 0;
    const problems = await waitForOtherWorkflows({
      list: async () => {
        const answer = answers[Math.min(reads, answers.length - 1)] as
          | (typeof OWN)[]
          | Error;
        reads += 1;
        if (answer instanceof Error) throw answer;
        return answer;
      },
      ownRunId: OWN.id,
      maxWaitMs: 100,
      intervalMs: 10,
      sleep: async (ms: number) => {
        time += ms;
      },
      now: () => time,
      log: () => undefined,
    });
    return { problems, reads };
  }
  const running = other({ status: 'in_progress', conclusion: null });

  it('passes at once when no other workflow ran', async () => {
    expect(await wait([[OWN]])).toEqual({ problems: [], reads: 1 });
  });

  it('waits for a running workflow, and through a list it could not read', async () => {
    expect(
      await wait([[OWN, running], new Error('502'), [OWN, other()]])
    ).toEqual({
      problems: [],
      reads: 3,
    });
  });

  it('fails at the first failed workflow, while another still runs', async () => {
    const failed = other({
      workflow_id: 30,
      path: 'pqc-interop.yml',
      conclusion: 'failure',
    });

    expect(await wait([[OWN, running, failed]])).toEqual({
      problems: ['pqc-interop.yml ended as failure'],
      reads: 1,
    });
  });

  it.each([
    ['a workflow never ends', [OWN, running], 'upgrade-test.yml to end'],
    [
      'the list cannot be read',
      new Error('GitHub answered 403'),
      'GitHub answered 403',
    ],
  ])('fails when %s in time', async (_label, answer, named) => {
    const { problems } = await wait([answer]);

    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain(named);
  });
});

describe('runsToCancel', () => {
  const closed = {
    branches: ['refs/pull/5/head', 'docs/a'],
    repository: 'some-org/some-repo',
    closedAt: '2026-12-25T10:00:00Z',
    ownRunId: 1,
  };
  const run = (change: object = {}) => ({
    id: 2,
    event: 'pull_request',
    status: 'queued',
    created_at: '2026-12-25T09:00:00Z',
    head_branch: 'docs/a',
    head_repository: { full_name: 'some-org/some-repo' },
    ...change,
  });

  it.each([
    ['queued', {}],
    ['running', { status: 'in_progress' }],
    ["CodeQL's", { event: 'dynamic', head_branch: 'refs/pull/5/head' }],
  ])('ends a %s run', (_label, change) => {
    expect(runsToCancel([run(change)], closed)).toEqual([2]);
  });

  it.each([
    ['itself', { id: 1 }],
    ['a run that ended', { status: 'completed' }],
    ['a push to main', { event: 'push', head_branch: 'main' }],
    ['a push to the same branch', { event: 'push' }],
    ["another pull request's run", { head_branch: 'docs/b' }],
    [
      "a fork's run on a branch of that name",
      { head_repository: { full_name: 'x/some-repo' } },
    ],
    ['a run of a deleted fork', { head_repository: null }],
    [
      'a run started after the pull request opened again',
      { created_at: '2026-12-25T10:00:01Z' },
    ],
  ])('leaves %s alone', (_label, change) => {
    expect(runsToCancel([run(change)], closed)).toEqual([]);
  });

  it('refuses a close without a time', () => {
    expect(() => runsToCancel([run()], { ...closed, closedAt: '' })).toThrow(
      'is no time'
    );
  });
});
