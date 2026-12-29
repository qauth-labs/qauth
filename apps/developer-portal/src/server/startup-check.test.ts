import { describe, expect, it, vi } from 'vitest';

import type { ClientRowCheck } from './portal-auth';
import { awaitClientRow } from './startup-check';

/** A check that answers `answers` in turn, on a clock that `sleep` moves. */
function checking(answers: readonly ClientRowCheck[]) {
  let time = 0;
  const checkClientRow = vi.fn(
    async () =>
      answers[
        Math.min(checkClientRow.mock.calls.length - 1, answers.length - 1)
      ] as ClientRowCheck
  );
  return {
    auth: { checkClientRow },
    options: {
      windowMs: 10_000,
      intervalMs: 2_000,
      now: () => time,
      sleep: async (ms: number) => {
        time += ms;
      },
    },
  };
}

const unavailable: ClientRowCheck = {
  status: 'unavailable',
  reason: 'not yet',
};

describe('awaitClientRow (#710)', () => {
  it('ends at the first ok or refused answer', async () => {
    const ok = checking([{ status: 'ok' }]);
    expect(await awaitClientRow(ok.auth, ok.options)).toEqual({ status: 'ok' });
    expect(ok.auth.checkClientRow).toHaveBeenCalledOnce();

    const refused = checking([{ status: 'refused', reason: 'wrong row' }]);
    expect(await awaitClientRow(refused.auth, refused.options)).toMatchObject({
      status: 'refused',
    });
    expect(refused.auth.checkClientRow).toHaveBeenCalledOnce();
  });

  it('asks a realm it cannot reach again, until it answers', async () => {
    const later = checking([unavailable, unavailable, { status: 'ok' }]);
    expect(await awaitClientRow(later.auth, later.options)).toEqual({
      status: 'ok',
    });
    expect(later.auth.checkClientRow).toHaveBeenCalledTimes(3);
  });

  it('gives up when the window ends, with the last answer', async () => {
    const never = checking([unavailable]);
    expect(await awaitClientRow(never.auth, never.options)).toEqual(
      unavailable
    );
    // 0, 2, 4, 6, 8 and 10 seconds: six checks in a ten-second window.
    expect(never.auth.checkClientRow).toHaveBeenCalledTimes(6);
  });
});
