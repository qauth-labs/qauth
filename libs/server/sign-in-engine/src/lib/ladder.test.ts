import { describe, expect, it } from 'vitest';

import {
  checkLadderPolicy,
  type LadderPolicy,
  ladderWaitMs,
  PASSWORD_LADDER_POLICY,
  realmPasswordLadder,
} from './ladder';

const DAY = 86_400_000;

describe('the password ladder’s retentions (#969, ADR-017 Decision 7)', () => {
  it('keeps a run 2 days below the free failures and 30 days from the first wait', () => {
    expect(PASSWORD_LADDER_POLICY).toMatchObject({
      freeFailures: 5,
      maxWaitMs: 15 * 60_000,
      hardCeiling: 100,
      freeRetentionMs: 2 * DAY,
      retentionMs: 30 * DAY,
    });
    expect(checkLadderPolicy(PASSWORD_LADDER_POLICY)).toBe(
      PASSWORD_LADDER_POLICY
    );
  });
});

describe('the password ladder’s known-IP bound (#968, ADR-017 Decision 7)', () => {
  it('lets a known IP skip the wait for 20 counted failures of a run', () => {
    expect(PASSWORD_LADDER_POLICY).toMatchObject({
      knownIpMs: 30 * DAY,
      knownIpFreeFailures: 20,
    });
  });
});

describe('realmPasswordLadder (#1603, ADR-017 Decision 7)', () => {
  const MINUTE = 60_000;

  it('is the password ladder exactly for a realm that keeps its numbers', () => {
    const { freeFailures, maxWaitMs } = PASSWORD_LADDER_POLICY;
    expect(realmPasswordLadder({ freeFailures, maxWaitMs })).toEqual(
      PASSWORD_LADDER_POLICY
    );
  });

  it('starts to wait at the realm’s number, and doubles up to the realm’s longest wait', () => {
    const ladder = realmPasswordLadder({
      freeFailures: 3,
      maxWaitMs: 60 * MINUTE,
    });
    expect(
      [1, 2, 3, 4, 5].map((failures) => ladderWaitMs(failures, ladder))
    ).toEqual([0, 0, 1_000, 2_000, 4_000]);
    expect(ladderWaitMs(50, ladder)).toBe(60 * MINUTE);
  });

  it('leaves the ceiling, the first wait and the known-IP exemption as they are', () => {
    const {
      firstWaitMs,
      hardCeiling,
      knownIpMs,
      knownIpFreeFailures,
      retentionMs,
      onSuccess,
    } = PASSWORD_LADDER_POLICY;
    expect(hardCeiling).toBe(100);
    expect(
      realmPasswordLadder({ freeFailures: 1, maxWaitMs: DAY })
    ).toMatchObject({
      firstWaitMs,
      hardCeiling,
      knownIpMs,
      knownIpFreeFailures,
      retentionMs,
      onSuccess,
    });
  });

  it('keeps a short run long enough that staying short does not pay', () => {
    // 2 days covers four waits of 12 hours; four of a day need 4 days.
    const kept = (freeFailures: number, maxWaitMs: number) =>
      realmPasswordLadder({ freeFailures, maxWaitMs }).freeRetentionMs;
    expect(kept(5, DAY / 2)).toBe(2 * DAY);
    expect(kept(5, DAY)).toBe(4 * DAY);
    expect(kept(1, DAY)).toBe(4 * DAY);
  });

  it('keeps a run long from its 5th failure, not from an earlier first wait (#969)', () => {
    for (const freeFailures of [1, 3, 5]) {
      expect(
        realmPasswordLadder({ freeFailures, maxWaitMs: 15 * MINUTE })
      ).toMatchObject({
        longRetentionFrom: 5,
        freeRetentionMs: 2 * DAY,
        retentionMs: 30 * DAY,
      });
    }
  });

  it('holds for every number a realm may set', () => {
    for (let freeFailures = 1; freeFailures <= 5; freeFailures += 1) {
      for (const maxWaitMs of [
        15 * MINUTE,
        16 * MINUTE,
        60 * MINUTE,
        DAY / 2,
        DAY,
      ]) {
        const policy = realmPasswordLadder({ freeFailures, maxWaitMs });
        expect(policy).toMatchObject({
          freeFailures,
          maxWaitMs,
          hardCeiling: 100,
        });
      }
    }
  });

  it.each([
    ['more free failures', { freeFailures: 6, maxWaitMs: 15 * MINUTE }],
    ['a shorter longest wait', { freeFailures: 5, maxWaitMs: 15 * MINUTE - 1 }],
    [
      'no number of failures',
      { freeFailures: Number.NaN, maxWaitMs: 15 * MINUTE },
    ],
    ['no longest wait', { freeFailures: 5, maxWaitMs: Number.NaN }],
  ])('refuses %s than the floor', (_, thresholds) => {
    expect(() => realmPasswordLadder(thresholds)).toThrow(
      /looser than the floor/
    );
  });

  it('refuses a ladder with no free failure at all', () => {
    expect(() =>
      realmPasswordLadder({ freeFailures: 0, maxWaitMs: 15 * MINUTE })
    ).toThrow(/freeFailures below 1/);
  });
});

describe('checkLadderPolicy', () => {
  const policy = (overrides: Partial<LadderPolicy>): LadderPolicy => ({
    ...PASSWORD_LADDER_POLICY,
    ...overrides,
  });

  it('refuses to keep a run long from before its first wait', () => {
    expect(() => checkLadderPolicy(policy({ longRetentionFrom: 4 }))).toThrow(
      /longRetentionFrom below freeFailures/
    );
    expect(() => checkLadderPolicy(policy({ freeFailures: 4 }))).not.toThrow();
  });

  it('refuses a free retention shorter than the longest wait', () => {
    expect(() =>
      checkLadderPolicy(
        policy({
          freeFailures: 1,
          longRetentionFrom: 1,
          freeRetentionMs: 15 * 60_000 - 1,
        })
      )
    ).toThrow(/freeRetentionMs shorter/);
    expect(() =>
      checkLadderPolicy(
        policy({
          freeFailures: 1,
          longRetentionFrom: 1,
          freeRetentionMs: 15 * 60_000,
        })
      )
    ).not.toThrow();
  });

  it('refuses a free retention that lets a guesser below the ladder outpace its longest waits', () => {
    // No hard ceiling: 4 free failures an hour are one per 15 minutes, the ladder's steady pace.
    const noCeiling = { hardCeiling: null };
    expect(() =>
      checkLadderPolicy(
        policy({ ...noCeiling, freeRetentionMs: 60 * 60_000 - 1 })
      )
    ).toThrow(/freeRetentionMs shorter/);
    expect(() =>
      checkLadderPolicy(policy({ ...noCeiling, freeRetentionMs: 60 * 60_000 }))
    ).not.toThrow();
  });

  it('refuses a free retention that gives a guesser below the ladder more tries than the hard ceiling', () => {
    // 4 tries per free retention against 99 per 30 days: at least 120/99 days.
    expect(() => checkLadderPolicy(policy({ freeRetentionMs: DAY }))).toThrow(
      /more tries below the hard ceiling/
    );
    expect(() =>
      checkLadderPolicy(policy({ freeRetentionMs: 104_727_272 }))
    ).toThrow(/more tries below the hard ceiling/);
    expect(() =>
      checkLadderPolicy(policy({ freeRetentionMs: 104_727_273 }))
    ).not.toThrow();
  });

  it('refuses a free retention longer than the retention, or not a whole number of ms', () => {
    expect(() =>
      checkLadderPolicy(policy({ freeRetentionMs: 30 * DAY + 1 }))
    ).toThrow(/longer than retentionMs/);
    expect(() =>
      checkLadderPolicy(policy({ freeRetentionMs: 30 * DAY }))
    ).not.toThrow();
    expect(() =>
      checkLadderPolicy(policy({ freeRetentionMs: Number.NaN }))
    ).toThrow(/freeRetentionMs/);
    expect(() =>
      checkLadderPolicy(policy({ freeRetentionMs: 2 * DAY + 0.5 }))
    ).toThrow(/freeRetentionMs/);
  });

  it('refuses a known-IP bound that is not a whole count', () => {
    expect(() =>
      checkLadderPolicy(policy({ knownIpFreeFailures: -1 }))
    ).toThrow(/knownIpFreeFailures is not a count/);
    // 0: the exemption skips no wait.
    expect(() =>
      checkLadderPolicy(policy({ knownIpFreeFailures: 0 }))
    ).not.toThrow();
    expect(() =>
      checkLadderPolicy(policy({ knownIpFreeFailures: 20.5 }))
    ).toThrow(/knownIpFreeFailures/);
    expect(() =>
      checkLadderPolicy(policy({ knownIpFreeFailures: Number.NaN }))
    ).toThrow(/knownIpFreeFailures/);
  });

  it('refuses a known-IP bound that skips more than half the waits before the hard ceiling', () => {
    // A run's known-IP failures skip at most the B waits of 15 minutes just below the 100th; it
    // still meets the 1,023 s of doubling waits and (85 − B) waits of 15 minutes before them.
    const tooMany = /skips more than half the waits before the hard ceiling/;
    expect(() =>
      checkLadderPolicy(policy({ knownIpFreeFailures: 43 }))
    ).not.toThrow();
    expect(() =>
      checkLadderPolicy(policy({ knownIpFreeFailures: 44 }))
    ).toThrow(tooMany);
    // At or past the ceiling a known IP would fire the hard action with no wait at all.
    expect(() =>
      checkLadderPolicy(policy({ knownIpFreeFailures: 100 }))
    ).toThrow(tooMany);
    expect(() =>
      checkLadderPolicy(policy({ knownIpFreeFailures: 10 ** 12 }))
    ).toThrow(tooMany);
    // With no hard ceiling there is none to reach, and with no exemption nothing is skipped.
    expect(() =>
      checkLadderPolicy(
        policy({ hardCeiling: null, knownIpFreeFailures: 1_000 })
      )
    ).not.toThrow();
    expect(() =>
      checkLadderPolicy(
        policy({ knownIpMs: 0, hardCeiling: 10, freeRetentionMs: 30 * DAY })
      )
    ).not.toThrow();
    expect(() =>
      checkLadderPolicy(
        policy({ knownIpMs: 1, hardCeiling: 10, freeRetentionMs: 30 * DAY })
      )
    ).toThrow(tooMany);
  });
});
