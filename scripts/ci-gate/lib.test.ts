/**
 * The rules of CI's gate (#1543), and the repository's own workflow held to
 * them: a job added to `ci.yml` and not to the `needs` of `ci-ok` fails here,
 * in the pull request that adds it.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  jobProblems,
  jobsOf,
  MAY_SKIP,
  otherWorkflows,
  PULL_REQUEST_ONLY,
  waitForOtherWorkflows,
} from './lib.mjs';

const CI = readFileSync(join(import.meta.dirname, '../../.github/workflows/ci.yml'), 'utf8');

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
    expect(needsOf(CI, 'ci-ok').sort()).toEqual(jobs.filter((job) => job !== 'ci-ok').sort());
  });

  it('lets only jobs it has be skipped', () => {
    expect(jobsOf(CI)).toEqual(expect.arrayContaining([...MAY_SKIP, ...PULL_REQUEST_ONLY]));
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
  const passed = { lint: { result: 'success' }, 'ui-checks-project': { result: 'success' } };

  it('passes when every job did', () => {
    expect(jobProblems(passed, jobs, 'ci-ok', 'pull_request')).toEqual([]);
  });

  it.each(['failure', 'cancelled', 'skipped'])('refuses a job that ended as %s', (result) => {
    expect(jobProblems({ ...passed, lint: { result } }, jobs, 'ci-ok', 'push')).toEqual([
      `\`lint\` ended as ${result}`,
    ]);
  });

  it('takes a skipped ui-checks-project, and no failed one', () => {
    const with_ = (result: string) => ({ ...passed, 'ui-checks-project': { result } });

    expect(jobProblems(with_('skipped'), jobs, 'ci-ok', 'pull_request')).toEqual([]);
    expect(jobProblems(with_('cancelled'), jobs, 'ci-ok', 'pull_request')).toHaveLength(1);
  });

  it('takes a skipped gitleaks on a push, and not on a pull request', () => {
    const needs = { ...passed, gitleaks: { result: 'skipped' } };

    expect(jobProblems(needs, [...jobs, 'gitleaks'], 'ci-ok', 'push')).toEqual([]);
    expect(jobProblems(needs, [...jobs, 'gitleaks'], 'ci-ok', 'pull_request')).toEqual([
      '`gitleaks` ended as skipped',
    ]);
  });

  it('refuses a job the gate does not wait for', () => {
    expect(jobProblems(passed, [...jobs, 'new-job'], 'ci-ok', 'pull_request')).toEqual([
      '`new-job` is not in the `needs` of `ci-ok`: add it there',
    ]);
  });

  it('refuses a workflow without the gate', () => {
    expect(jobProblems(passed, ['lint'], 'ci-ok', 'pull_request')).toHaveLength(1);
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
      { ...OWN, id: 9, run_number: 4, status: 'completed', conclusion: 'cancelled' } as never,
      other({ id: 3, run_number: 1, conclusion: 'cancelled' }),
      other({ run_number: 2 }),
      other({ workflow_id: 30, path: 'crypto-native.yml', conclusion: 'failure' }),
      other({ workflow_id: 40, path: 'release-npm.yml', status: 'queued', conclusion: null }),
      other({ workflow_id: 50, path: 'all-skipped.yml', conclusion: 'skipped' }),
    ];

    expect(otherWorkflows(runs, OWN.id)).toEqual({
      pending: ['release-npm.yml'],
      failed: ['crypto-native.yml ended as failure'],
      passed: ['upgrade-test.yml', 'all-skipped.yml'],
    });
  });

  it.each(['cancelled', 'timed_out', 'action_required', 'startup_failure', 'stale', null])(
    'counts a run that ended as %s as failed',
    (conclusion) => {
      expect(otherWorkflows([OWN, other({ conclusion })], OWN.id).failed).toHaveLength(1);
    }
  );

  it('refuses a list without this CI run', () => {
    expect(() => otherWorkflows([other()], OWN.id)).toThrow('does not hold this run');
  });
});

describe('waitForOtherWorkflows', () => {
  /** Run the wait on a clock of its own; each read takes the next answer, the last one again and again. */
  async function wait(answers: readonly ((typeof OWN)[] | Error)[]) {
    let time = 0;
    let reads = 0;
    const problems = await waitForOtherWorkflows({
      list: async () => {
        const answer = answers[Math.min(reads, answers.length - 1)] as (typeof OWN)[] | Error;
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
    expect(await wait([[OWN, running], new Error('502'), [OWN, other()]])).toEqual({
      problems: [],
      reads: 3,
    });
  });

  it('fails at the first failed workflow, while another still runs', async () => {
    const failed = other({ workflow_id: 30, path: 'pqc-interop.yml', conclusion: 'failure' });

    expect(await wait([[OWN, running, failed]])).toEqual({
      problems: ['pqc-interop.yml ended as failure'],
      reads: 1,
    });
  });

  it.each([
    ['a workflow never ends', [OWN, running], 'upgrade-test.yml to end'],
    ['the list cannot be read', new Error('GitHub answered 403'), 'GitHub answered 403'],
  ])('fails when %s in time', async (_label, answer, named) => {
    const { problems } = await wait([answer]);

    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain(named);
  });
});
