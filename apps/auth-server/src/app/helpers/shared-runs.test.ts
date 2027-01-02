import { describe, expect, it } from 'vitest';

import { sharedRuns } from './shared-runs';

/** A run per call, each of which ends when the test says so. */
function runs() {
  const started: { end: (value: string) => void; fail: () => void }[] = [];
  const run = () =>
    new Promise<string>((resolve, reject) => {
      started.push({
        end: resolve,
        fail: () => reject(new Error('the run failed')),
      });
    });
  return { started, run };
}

const turn = () => new Promise((resolve) => setImmediate(resolve));

describe('sharedRuns', () => {
  it('runs one at a time for a key, and once for everybody who came during it', async () => {
    const shared = sharedRuns<string>();
    const { started, run } = runs();

    const first = shared('ada', run);
    const others = [shared('ada', run), shared('ada', run), shared('ada', run)];
    await turn();
    expect(started).toHaveLength(1);

    started[0]?.end('first');
    expect(await first).toBe('first');
    await turn();
    expect(started).toHaveLength(2);

    // It began after the others asked, and this one asks after it began.
    const late = shared('ada', run);
    started[1]?.end('second');
    expect(await Promise.all(others)).toEqual(['second', 'second', 'second']);
    await turn();
    expect(started).toHaveLength(3);
    started[2]?.end('third');
    expect(await late).toBe('third');
  });

  it('lets each key run on its own', async () => {
    const shared = sharedRuns<string>();
    const { started, run } = runs();
    const both = [shared('ada', run), shared('bob', run)];
    expect(started).toHaveLength(2);
    for (const { end } of started) end('done');
    expect(await Promise.all(both)).toEqual(['done', 'done']);
  });

  it('goes on after a run that failed, whose failure is for who shared it alone', async () => {
    const shared = sharedRuns<string>();
    const { started, run } = runs();
    const first = shared('ada', run);
    const second = shared('ada', run);
    started[0]?.fail();
    await expect(first).rejects.toThrow('the run failed');
    await turn();
    started[1]?.end('second');
    expect(await second).toBe('second');

    const third = shared('ada', run);
    expect(started).toHaveLength(3);
    started[2]?.end('third');
    expect(await third).toBe('third');
  });
});
