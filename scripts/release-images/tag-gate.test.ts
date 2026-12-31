/**
 * When a release sets its tags (#1546), on the committed workflows: the image
 * scan may be missing only while it is switched off, and the signatures (#1858)
 * and every other check have to be there. The conditions are workflow expressions; the few operators they use
 * mean the same in JavaScript on these strings, so they are evaluated as such.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';

import { describe, expect, it } from 'vitest';

import { CHECK_JOBS, jobCondition, neededJobs } from './lib.mjs';

const read = (name: string) =>
  readFileSync(
    join(import.meta.dirname, '../../.github/workflows', name),
    'utf8'
  );
const release = read('release-images.yml');
const imageScan = read('image-scan.yml');

type Result = 'success' | 'failure' | 'cancelled' | 'skipped';

interface Run {
  /** The repository variable; unset is an empty string in an expression. */
  enabled?: string;
  results?: Record<string, Result>;
  publish?: string;
  cancelled?: boolean;
  event?: string;
}

function evaluate(
  condition: string,
  {
    enabled = '',
    results = {},
    publish = 'true',
    cancelled = false,
    event = 'push',
  }: Run
): boolean {
  expect(condition).not.toBe('');
  // Only what the tag job waits for: a job that is not in its `needs` has no
  // result there, and a condition that reads one fails here.
  const needs = Object.fromEntries(
    neededJobs(release, 'tag').map((job) => [
      job,
      {
        result: results[job] ?? 'success',
        outputs: job === 'plan' ? { publish } : {},
      },
    ])
  );
  return Boolean(
    runInNewContext(condition, {
      needs,
      vars: { IMAGE_SCAN_ENABLED: enabled },
      github: { event_name: event },
      cancelled: () => cancelled,
    })
  );
}

const tags = (run: Run) => evaluate(jobCondition(release, 'tag'), run);
const notSuccess: Result[] = ['failure', 'cancelled', 'skipped'];

describe('the tag job', () => {
  it('waits for the job that signs, which waits for the ones that build', () => {
    expect(neededJobs(release, 'tag')).toContain('sign');
    expect(neededJobs(release, 'sign')).toEqual(['plan', 'publish', 'sbom']);
  });

  it('sets the tags without a scan while the scan is off', () => {
    expect(tags({ results: { scan: 'skipped' } })).toBe(true);
    expect(tags({ enabled: 'false', results: { scan: 'skipped' } })).toBe(true);
  });

  it('sets the tags after a scan that passed', () => {
    expect(tags({ enabled: 'true' })).toBe(true);
  });

  it.each(notSuccess)(
    'sets no tag when the scan is on and its result is %s',
    (scan) => {
      expect(tags({ enabled: 'true', results: { scan } })).toBe(false);
    }
  );

  it.each(['failure', 'cancelled'] as const)(
    'sets no tag after a scan with the result %s, even if it was switched off since',
    (scan) => {
      expect(tags({ results: { scan } })).toBe(false);
    }
  );

  it.each(
    ['plan', ...CHECK_JOBS.filter((job) => job !== 'scan')].flatMap((job) =>
      notSuccess.map((result) => ({ job, result }))
    )
  )('sets no tag when the result of $job is $result', ({ job, result }) => {
    expect(tags({ results: { scan: 'skipped', [job]: result } })).toBe(false);
    expect(tags({ enabled: 'true', results: { [job]: result } })).toBe(false);
  });

  it('sets no tag on a dry run or a cancelled one', () => {
    expect(tags({ publish: 'false', results: { scan: 'skipped' } })).toBe(
      false
    );
    expect(tags({ cancelled: true, results: { scan: 'skipped' } })).toBe(false);
  });

  // The condition replaces the default check of `needs`, so a job that is
  // added there and not in the condition would stop nothing.
  it('names the result of every job it waits for', () => {
    const condition = jobCondition(release, 'tag');
    for (const job of neededJobs(release, 'tag')) {
      expect(condition).toContain(`needs.${job}.result == 'success'`);
    }
  });
});

describe('the image scan', () => {
  it('runs in a release only while it is on', () => {
    const scans = (run: Run) => evaluate(jobCondition(release, 'scan'), run);

    expect(scans({})).toBe(false);
    expect(scans({ enabled: 'true' })).toBe(true);
    expect(scans({ enabled: 'true', publish: 'false' })).toBe(false);
  });

  it('waits for the switch on its weekly and manual runs, and never skips a call', () => {
    const plans = (run: Run) => evaluate(jobCondition(imageScan, 'plan'), run);

    for (const event of ['schedule', 'workflow_dispatch']) {
      expect(plans({ event })).toBe(false);
      expect(plans({ event, enabled: 'true' })).toBe(true);
    }
    for (const event of ['push', 'pull_request'])
      expect(plans({ event })).toBe(true);
  });

  it('names its environment only in the job that waits for the plan', () => {
    expect(imageScan.match(/^ {4}environment:/gm)).toHaveLength(1);
    expect(imageScan).toMatch(/^ {2}scan:\n(?: {4}.*\n)*? {4}needs: plan\n/m);
    expect(jobCondition(imageScan, 'scan')).toBe('');
  });
});
