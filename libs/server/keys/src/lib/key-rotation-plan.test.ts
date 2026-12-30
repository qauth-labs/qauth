import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import {
  ROTATING_KEY_ALGORITHMS,
  ROTATING_KEY_PURPOSES,
} from '@qauth-labs/shared-events';
import { describe, expect, it } from 'vitest';

import {
  DEFAULT_KEY_PREPUBLISH_DAYS,
  DEFAULT_KEY_RETIRED_RETENTION_DAYS,
  DEFAULT_KEY_ROTATION_PERIOD_DAYS,
  KEY_PURPOSES,
} from './key-purposes';
import {
  AUTOMATIC_ROTATION_PURPOSES,
  DEFAULT_KEY_ROTATION_SETTINGS,
  KEY_ACTIVATION_DELAY_MS,
  keyMoveOf,
  keyPlacesOf,
  keyRotationSettingsFromDays,
  keySignedSince,
  planKeyRetirement,
  planKeyRotation,
  type PlanKeyRotationInput,
  planKeyRotationNow,
  plannedKeyRotation,
  resolveKeyRotationSettings,
} from './key-rotation-plan';
import type { StoredKeySummary } from './key-store';
import { DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS } from './published-keys';

const DAY = 86_400_000;
const T0 = 1_800_000_000_000;
const SETTINGS = resolveKeyRotationSettings(DEFAULT_KEY_ROTATION_SETTINGS);

/** A stored key, active since `T0` unless the overrides say otherwise. */
function key(
  overrides: Partial<StoredKeySummary> & { kid: string }
): StoredKeySummary {
  return {
    algorithm: 'EdDSA',
    status: 'active',
    pairId: null,
    publishAt: T0,
    activateAt: T0,
    retireAt: null,
    unpublishAt: null,
    createdAt: T0,
    ...overrides,
  };
}

function plan(overrides: Partial<PlanKeyRotationInput> & { now: number }) {
  return planKeyRotation({
    purpose: 'token_signing',
    algorithm: 'EdDSA',
    keys: [key({ kid: 'old' })],
    settings: SETTINGS,
    hybridSigning: false,
    ...overrides,
  });
}

describe('rotation settings', () => {
  it('defaults to 90, 7 and 14 days, and a switch two key-cache intervals ahead', () => {
    expect(SETTINGS).toEqual({
      periodMs: DEFAULT_KEY_ROTATION_PERIOD_DAYS * DAY,
      prepublishMs: DEFAULT_KEY_PREPUBLISH_DAYS * DAY,
      retiredRetentionMs: DEFAULT_KEY_RETIRED_RETENTION_DAYS * DAY,
      activationDelayMs: KEY_ACTIVATION_DELAY_MS,
    });
    expect(KEY_ACTIVATION_DELAY_MS).toBe(
      2 * DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS
    );
  });

  it("counts the windows in the test's day when one is given (#543), and in real days otherwise", () => {
    const days = { periodDays: 2, prepublishDays: 1, retiredRetentionDays: 1 };
    expect(keyRotationSettingsFromDays(days)).toEqual({
      periodMs: 2 * DAY,
      prepublishMs: DAY,
      retiredRetentionMs: DAY,
    });
    expect(keyRotationSettingsFromDays({ ...days, dayMs: 30_000 })).toEqual({
      periodMs: 60_000,
      prepublishMs: 30_000,
      retiredRetentionMs: 30_000,
    });
    // The activation delay stays the key caches' real interval.
    expect(
      resolveKeyRotationSettings(
        keyRotationSettingsFromDays({ ...days, dayMs: 30_000 })
      ).activationDelayMs
    ).toBe(KEY_ACTIVATION_DELAY_MS);
  });

  it('refuses a period shorter than the pre-publication window', () => {
    expect(() =>
      resolveKeyRotationSettings(
        keyRotationSettingsFromDays({
          periodDays: 6,
          prepublishDays: 7,
          retiredRetentionDays: 14,
        })
      )
    ).toThrow(InvalidConfigurationError);
    // As long as the window is allowed: the next key is created as the old one starts.
    expect(() =>
      resolveKeyRotationSettings(
        keyRotationSettingsFromDays({
          periodDays: 7,
          prepublishDays: 7,
          retiredRetentionDays: 0,
        })
      )
    ).not.toThrow();
  });

  it.each([
    ['a zero period', { periodMs: 0, prepublishMs: 0, retiredRetentionMs: 0 }],
    [
      'a negative window',
      { periodMs: DAY, prepublishMs: -1, retiredRetentionMs: 0 },
    ],
    [
      'a fraction of a ms',
      { periodMs: DAY, prepublishMs: 0.5, retiredRetentionMs: 0 },
    ],
    [
      'a NaN',
      { periodMs: DAY, prepublishMs: 0, retiredRetentionMs: Number.NaN },
    ],
    [
      'a negative activation delay',
      {
        periodMs: DAY,
        prepublishMs: 0,
        retiredRetentionMs: 0,
        activationDelayMs: -1,
      },
    ],
  ])('refuses %s', (_name, settings) => {
    expect(() => resolveKeyRotationSettings(settings)).toThrow(
      InvalidConfigurationError
    );
  });
});

describe('the rotating purposes', () => {
  it('are the automatic, unscoped purposes', () => {
    expect(AUTOMATIC_ROTATION_PURPOSES).toEqual([
      'token_signing',
      'ml_dsa_token_signing',
      'event_signing',
      'oid4vp_response_encryption',
      'data_at_rest',
      'cookie_hmac',
      'agent_wrap',
    ]);
  });

  it('are the purposes and algorithms the key events name', () => {
    expect([...AUTOMATIC_ROTATION_PURPOSES].sort()).toEqual(
      [...ROTATING_KEY_PURPOSES].sort()
    );
    const algorithms = new Set(
      AUTOMATIC_ROTATION_PURPOSES.flatMap(
        (purpose) => KEY_PURPOSES[purpose].algorithms
      )
    );
    expect([...algorithms].sort()).toEqual([...ROTATING_KEY_ALGORITHMS].sort());
  });
});

describe('planKeyRotation', () => {
  it('does nothing before the active key has served its period less the window', () => {
    expect(plan({ now: T0 + 83 * DAY - 1 })).toEqual({ action: 'none' });
  });

  it('creates the next key once the active key has served its period less the window', () => {
    expect(plan({ now: T0 + 83 * DAY })).toEqual({
      action: 'create',
      activatesAt: T0 + 90 * DAY,
      algorithm: 'EdDSA',
      move: false,
    });
  });

  it('counts the period from the activation, not the creation', () => {
    const keys = [
      key({ kid: 'old', createdAt: T0 - 50 * DAY, activateAt: T0 }),
    ];
    expect(plan({ keys, now: T0 + 83 * DAY - 1 })).toEqual({ action: 'none' });
  });

  it('after a missed due date, creates the next key now and puts the switch a full window ahead', () => {
    expect(plan({ now: T0 + 100 * DAY })).toEqual({
      action: 'create',
      activatesAt: T0 + 107 * DAY,
      algorithm: 'EdDSA',
      move: false,
    });
  });

  it('waits for the next key to have been published for the whole window', () => {
    const next = key({
      kid: 'new',
      status: 'next',
      activateAt: null,
      publishAt: T0 + 100 * DAY,
      createdAt: T0 + 100 * DAY,
    });
    const keys = [key({ kid: 'old' }), next];
    expect(plan({ keys, now: T0 + 107 * DAY - 1 })).toEqual({ action: 'none' });
    expect(plan({ keys, now: T0 + 107 * DAY })).toEqual({
      action: 'activate',
      incoming: [next],
      outgoing: [keys[0]],
    });
  });

  it('waits for the period even when the next key has been published long enough', () => {
    // A next key the job made, or one an operator made by hand: no approval cut the period short.
    const next = key({
      kid: 'new',
      status: 'next',
      activateAt: null,
      publishAt: T0,
    });
    const keys = [key({ kid: 'old' }), next];
    expect(plan({ keys, now: T0 + 90 * DAY - 1 })).toEqual({ action: 'none' });
    expect(plan({ keys, now: T0 + 90 * DAY }).action).toBe('activate');
  });

  it('switches to the next key of a manual rotation once its window has run, before the period has (#544)', () => {
    // A manual rotation on day 10 writes the moment its key may sign, a window later.
    const next = key({
      kid: 'new',
      status: 'next',
      activateAt: T0 + 17 * DAY,
      publishAt: T0 + 10 * DAY,
      createdAt: T0 + 10 * DAY,
    });
    const keys = [key({ kid: 'old' }), next];
    expect(plan({ keys, now: T0 + 17 * DAY - 1 })).toEqual({ action: 'none' });
    expect(plan({ keys, now: T0 + 17 * DAY })).toEqual({
      action: 'activate',
      incoming: [next],
      outgoing: [keys[0]],
    });
  });

  it('keeps the window of a manual rotation’s key, whatever moment it carries', () => {
    const early = key({
      kid: 'new',
      status: 'next',
      activateAt: T0 + 11 * DAY,
      publishAt: T0 + 10 * DAY,
      createdAt: T0 + 10 * DAY,
    });
    const keys = [key({ kid: 'old' }), early];
    expect(plan({ keys, now: T0 + 17 * DAY - 1 })).toEqual({ action: 'none' });
    expect(plan({ keys, now: T0 + 17 * DAY }).action).toBe('activate');
    // A hybrid pair switches early only when both keys carry the moment.
    const pair = [
      key({ kid: 'old-ed', pairId: 'p1' }),
      key({ kid: 'old-ml', algorithm: 'ML-DSA-65', pairId: 'p1' }),
      key({
        kid: 'new-ed',
        status: 'next',
        activateAt: T0 + 7 * DAY,
        pairId: 'p2',
      }),
      key({
        kid: 'new-ml',
        algorithm: 'ML-DSA-65',
        status: 'next',
        activateAt: null,
        pairId: 'p2',
      }),
    ];
    expect(
      plan({ keys: pair, hybridSigning: true, now: T0 + 89 * DAY })
    ).toEqual({
      action: 'none',
    });
    expect(
      plan({ keys: pair, hybridSigning: true, now: T0 + 90 * DAY }).action
    ).toBe('activate');
  });

  it('does nothing while a written switch is still ahead', () => {
    const keys = [
      key({
        kid: 'old',
        status: 'retired',
        retireAt: T0 + DAY,
        unpublishAt: T0 + 15 * DAY,
      }),
      key({ kid: 'new', activateAt: T0 + DAY }),
    ];
    expect(plan({ keys, now: T0 + DAY - 1 })).toEqual({ action: 'none' });
  });

  it('does nothing for a realm without an active key of the algorithm', () => {
    expect(plan({ keys: [], now: T0 + 400 * DAY })).toEqual({ action: 'none' });
    expect(plan({ algorithm: 'RS256', now: T0 + 400 * DAY })).toEqual({
      action: 'none',
    });
  });

  it('measures a key without an activation time from its creation', () => {
    const keys = [key({ kid: 'old', activateAt: null, createdAt: T0 })];
    expect(plan({ keys, now: T0 + 83 * DAY }).action).toBe('create');
  });

  it('moves a hybrid pair together, and the old pair with it', () => {
    const keys = [
      key({ kid: 'old-ed', pairId: 'p1' }),
      key({ kid: 'old-ml', algorithm: 'ML-DSA-65', pairId: 'p1' }),
      key({ kid: 'new-ed', status: 'next', activateAt: null, pairId: 'p2' }),
      key({
        kid: 'new-ml',
        algorithm: 'ML-DSA-65',
        status: 'next',
        activateAt: null,
        pairId: 'p2',
      }),
    ];
    const result = plan({ keys, hybridSigning: true, now: T0 + 90 * DAY });
    expect(result).toEqual({
      action: 'activate',
      incoming: [keys[2], keys[3]],
      outgoing: [keys[0], keys[1]],
    });
  });

  it('refuses a next key that would split a hybrid pair', () => {
    const keys = [
      key({ kid: 'old', pairId: 'p1' }),
      key({ kid: 'old-ml', algorithm: 'ML-DSA-65', pairId: 'p1' }),
      key({ kid: 'new', status: 'next', activateAt: null }),
    ];
    expect(
      plan({ keys, hybridSigning: true, now: T0 + 90 * DAY })
    ).toMatchObject({
      action: 'refuse',
      reason: 'SPLIT_HYBRID_PAIR',
    });
  });

  // #1195: a realm whose classical key has no partner yet, such as one hybrid
  // signing was just turned on for, loses nothing by a switch to another
  // lone key, and moves to a set after it.
  it('switches a lone classical key to a lone next key while hybrid signing is on', () => {
    const keys = [
      key({ kid: 'old' }),
      key({ kid: 'new', status: 'next', activateAt: null }),
    ];
    expect(
      plan({ keys, hybridSigning: true, now: T0 + 90 * DAY })
    ).toMatchObject({
      action: 'activate',
      incoming: [keys[1]],
      outgoing: [keys[0]],
    });
  });

  it('retires a lone active key of an incoming algorithm, which the one-active index would refuse', () => {
    const keys = [
      key({ kid: 'old-ed' }),
      key({ kid: 'stray-ml', algorithm: 'ML-DSA-65' }),
      key({ kid: 'new-ed', status: 'next', activateAt: null, pairId: 'p2' }),
      key({
        kid: 'new-ml',
        algorithm: 'ML-DSA-65',
        status: 'next',
        activateAt: null,
        pairId: 'p2',
      }),
    ];
    const result = plan({ keys, hybridSigning: true, now: T0 + 90 * DAY });
    expect(result).toMatchObject({
      action: 'activate',
      outgoing: [keys[0], keys[1]],
    });
  });

  it.each([
    ['two active keys', [key({ kid: 'a' }), key({ kid: 'b' })]],
    [
      'two next keys',
      [
        key({ kid: 'old' }),
        key({ kid: 'n1', status: 'next', activateAt: null }),
        key({ kid: 'n2', status: 'next', activateAt: null }),
      ],
    ],
  ])('refuses %s rather than choose', (_name, keys) => {
    expect(plan({ keys, now: T0 + 90 * DAY })).toMatchObject({
      action: 'refuse',
      reason: 'AMBIGUOUS_KEYS',
    });
  });

  it("holds a cookie key's switch until the previous cookie key's retention has run", () => {
    const keys = [
      key({
        kid: 'older',
        algorithm: 'HS256',
        status: 'retired',
        publishAt: null,
        retireAt: T0,
        unpublishAt: T0 + 120 * DAY,
      }),
      key({ kid: 'old', algorithm: 'HS256', publishAt: null }),
      key({
        kid: 'new',
        algorithm: 'HS256',
        status: 'next',
        publishAt: null,
        activateAt: null,
      }),
    ];
    const cookie = {
      purpose: 'cookie_hmac' as const,
      algorithm: 'HS256' as const,
      keys,
    };
    expect(plan({ ...cookie, now: T0 + 120 * DAY - 1 })).toEqual({
      action: 'none',
    });
    expect(plan({ ...cookie, now: T0 + 120 * DAY }).action).toBe('activate');
    // The next key's planned activation names the hold already.
    expect(
      plan({ ...cookie, keys: keys.slice(0, 2), now: T0 + 83 * DAY })
    ).toEqual({
      action: 'create',
      activatesAt: T0 + 120 * DAY,
      algorithm: 'HS256',
      move: false,
    });
    // A data-at-rest key decrypts with any retired key it keeps: no hold.
    const data = keys.map((stored) => ({ ...stored, algorithm: 'A256GCM' }));
    expect(
      plan({
        purpose: 'data_at_rest',
        algorithm: 'A256GCM',
        keys: data,
        now: T0 + 90 * DAY,
      }).action
    ).toBe('activate');
  });
});

describe('planKeyRotationNow', () => {
  function now(overrides: Partial<PlanKeyRotationInput> & { now: number }) {
    return planKeyRotationNow({
      purpose: 'token_signing',
      algorithm: 'EdDSA',
      keys: [key({ kid: 'old' })],
      settings: SETTINGS,
      hybridSigning: false,
      ...overrides,
    });
  }

  it('creates the next key at once, long before the rotation is due, to sign a window later', () => {
    expect(now({ now: T0 + DAY })).toEqual({
      action: 'create',
      activatesAt: T0 + 8 * DAY,
      algorithm: 'EdDSA',
      move: false,
    });
  });

  it('keeps the next key that waits already, and names when it may sign', () => {
    // The key of an earlier manual rotation signs at the moment it carries.
    const manual = key({
      kid: 'new',
      status: 'next',
      activateAt: T0 + 9 * DAY,
      publishAt: T0 + 2 * DAY,
      createdAt: T0 + 2 * DAY,
    });
    expect(
      now({ keys: [key({ kid: 'old' }), manual], now: T0 + 3 * DAY })
    ).toEqual({
      action: 'keep',
      keys: [manual],
      activatesAt: T0 + 9 * DAY,
    });
    // One the job or an operator made keeps its own schedule: the end of the period.
    const byHand = { ...manual, activateAt: null };
    expect(
      now({ keys: [key({ kid: 'old' }), byHand], now: T0 + 3 * DAY })
    ).toEqual({
      action: 'keep',
      keys: [byHand],
      activatesAt: T0 + 90 * DAY,
    });
  });

  it('keeps both keys of a waiting hybrid pair', () => {
    const keys = [
      key({ kid: 'old-ed', pairId: 'p1' }),
      key({ kid: 'old-ml', algorithm: 'ML-DSA-65', pairId: 'p1' }),
      key({ kid: 'new-ed', status: 'next', activateAt: null, pairId: 'p2' }),
      key({
        kid: 'new-ml',
        algorithm: 'ML-DSA-65',
        status: 'next',
        activateAt: null,
        pairId: 'p2',
      }),
    ];
    expect(now({ keys, hybridSigning: true, now: T0 + DAY })).toEqual({
      action: 'keep',
      keys: [keys[2], keys[3]],
      activatesAt: T0 + 90 * DAY,
    });
  });

  it('does nothing for an algorithm the realm holds no active key of', () => {
    expect(now({ keys: [], now: T0 })).toEqual({ action: 'none' });
    expect(now({ algorithm: 'RS256', now: T0 })).toEqual({ action: 'none' });
  });

  it('signs no earlier than a switch still ahead, or the previous cookie key’s retention', () => {
    const switching = [
      key({
        kid: 'older',
        status: 'retired',
        retireAt: T0 + 30 * DAY,
        unpublishAt: T0 + 44 * DAY,
      }),
      key({ kid: 'old', activateAt: T0 + 30 * DAY }),
    ];
    expect(now({ keys: switching, now: T0 + 25 * DAY })).toEqual({
      action: 'create',
      activatesAt: T0 + 32 * DAY,
      algorithm: 'EdDSA',
      move: false,
    });
    const cookies = [
      key({
        kid: 'older',
        algorithm: 'HS256',
        status: 'retired',
        publishAt: null,
        retireAt: T0,
        unpublishAt: T0 + 30 * DAY,
      }),
      key({ kid: 'old', algorithm: 'HS256', publishAt: null }),
    ];
    expect(
      now({
        purpose: 'cookie_hmac',
        algorithm: 'HS256',
        keys: cookies,
        now: T0 + DAY,
      })
    ).toEqual({
      action: 'create',
      activatesAt: T0 + 30 * DAY,
      algorithm: 'HS256',
      move: false,
    });
  });

  it.each([
    [
      'two active keys',
      [key({ kid: 'a' }), key({ kid: 'b' })],
      'AMBIGUOUS_KEYS',
    ],
    [
      'two next keys',
      [
        key({ kid: 'old' }),
        key({ kid: 'n1', status: 'next', activateAt: null }),
        key({ kid: 'n2', status: 'next', activateAt: null }),
      ],
      'AMBIGUOUS_KEYS',
    ],
    [
      'a next key that would split a hybrid pair',
      [
        key({ kid: 'old', pairId: 'p1' }),
        key({ kid: 'old-ml', algorithm: 'ML-DSA-87', pairId: 'p1' }),
        key({ kid: 'new', status: 'next', activateAt: null }),
      ],
      'SPLIT_HYBRID_PAIR',
    ],
  ])('refuses %s', (_name, keys, reason) => {
    expect(now({ keys, hybridSigning: true, now: T0 + DAY })).toMatchObject({
      action: 'refuse',
      reason,
    });
  });
});

describe('plannedKeyRotation: when the next rotation comes, for a page that shows it (#1510)', () => {
  function planned(overrides: Partial<PlanKeyRotationInput> & { now: number }) {
    return plannedKeyRotation({
      purpose: 'token_signing',
      algorithm: 'EdDSA',
      keys: [key({ kid: 'old' })],
      settings: SETTINGS,
      hybridSigning: false,
      ...overrides,
    });
  }

  it('names the dates planKeyRotation keeps, before the rotation begins and while the next key waits', () => {
    const dates = { publishAt: T0 + 83 * DAY, switchAt: T0 + 90 * DAY };
    expect(planned({ now: T0 + DAY })).toEqual({ next: [], ...dates });
    expect(plan({ now: dates.publishAt - 1 })).toEqual({ action: 'none' });
    expect(plan({ now: dates.publishAt })).toMatchObject({
      action: 'create',
      activatesAt: dates.switchAt,
    });

    const next = key({
      kid: 'new',
      status: 'next',
      activateAt: null,
      publishAt: dates.publishAt,
      createdAt: dates.publishAt,
    });
    const keys = [key({ kid: 'old' }), next];
    expect(planned({ keys, now: T0 + 84 * DAY })).toEqual({
      next: [next],
      ...dates,
    });
    expect(plan({ keys, now: dates.switchAt - 1 })).toEqual({ action: 'none' });
    expect(plan({ keys, now: dates.switchAt })).toMatchObject({
      action: 'activate',
    });
  });

  it('keeps the whole window when the rotation is overdue', () => {
    expect(planned({ now: T0 + 200 * DAY })).toEqual({
      next: [],
      publishAt: T0 + 200 * DAY,
      switchAt: T0 + 207 * DAY,
    });
  });

  it('waits for the previous cookie key, as the switch does', () => {
    const cookies = [
      key({
        kid: 'older',
        algorithm: 'HS256',
        status: 'retired',
        publishAt: null,
        retireAt: T0,
        unpublishAt: T0 + 120 * DAY,
      }),
      key({ kid: 'old', algorithm: 'HS256', publishAt: null }),
    ];
    expect(
      planned({
        purpose: 'cookie_hmac',
        algorithm: 'HS256',
        keys: cookies,
        now: T0,
      })
    ).toMatchObject({ switchAt: T0 + 120 * DAY });
  });

  it('is null where the job rotates nothing', () => {
    expect(planned({ keys: [], now: T0 })).toBeNull();
    expect(
      planned({ keys: [key({ kid: 'a' }), key({ kid: 'b' })], now: T0 })
    ).toBeNull();
    expect(
      planned({
        purpose: 'webhook_signing',
        algorithm: 'HS256',
        keys: [key({ kid: 'old', algorithm: 'HS256' })],
        now: T0,
      })
    ).toBeNull();
  });
});

describe('planKeyRetirement: what an emergency retirement takes out (#551, #1510)', () => {
  const lead = key({ kid: 'ed', pairId: 'p1', activateAt: T0 + DAY });
  const partner = key({
    kid: 'ml',
    algorithm: 'ML-DSA-87',
    pairId: 'p1',
    activateAt: T0 + DAY,
  });
  const other = key({ kid: 'rs', algorithm: 'RS256' });

  it('takes the whole hybrid set, whichever of its keys is named, and no other key', () => {
    const keys = [lead, partner, other];
    const at = T0 + 2 * DAY;
    const signedSince = T0 + DAY - KEY_ACTIVATION_DELAY_MS;
    expect(planKeyRetirement(partner, keys, at)).toEqual({
      retiring: [partner, lead],
      signedSince,
    });
    expect(planKeyRetirement(other, keys, at)).toEqual({
      retiring: [other],
      signedSince: T0,
    });
  });

  it('leaves a partner retired in an emergency already', () => {
    const gone = { ...partner, status: 'compromised' as const };
    expect(
      planKeyRetirement(lead, [lead, gone], T0 + 2 * DAY).retiring
    ).toEqual([lead]);
  });

  it('never bounds later than now, and ends nothing for a key that never signed', () => {
    const ahead = key({ kid: 'ed', activateAt: T0 + 30 * DAY, createdAt: T0 });
    expect(planKeyRetirement(ahead, [ahead], T0 + DAY).signedSince).toBe(
      T0 + DAY
    );
    const next = key({ kid: 'next', status: 'next', activateAt: T0 + DAY });
    expect(
      planKeyRetirement(next, [next], T0 + 2 * DAY).signedSince
    ).toBeNull();
  });
});

describe('keySignedSince (#551)', () => {
  const CREATED = 1_790_000_000_000;

  it('starts the activation delay before the key was to sign, never before it was made', () => {
    const activateAt = CREATED + 10 * KEY_ACTIVATION_DELAY_MS;
    expect(keySignedSince({ activateAt, createdAt: CREATED })).toBe(
      activateAt - KEY_ACTIVATION_DELAY_MS
    );
    expect(
      keySignedSince({ activateAt: CREATED + 1, createdAt: CREATED })
    ).toBe(CREATED);
    expect(keySignedSince({ activateAt, createdAt: CREATED }, 0)).toBe(
      activateAt
    );
  });

  it('is the moment the key was made for a key with no activation time', () => {
    expect(keySignedSince({ activateAt: null, createdAt: CREATED })).toBe(
      CREATED
    );
  });
});

// #1195: a realm whose token key set is not the one the mode gives a new
// realm moves to it once (ADR-005 and ADR-022, the 2026-12-05 amendments).
describe('keyMoveOf and the move it plans (#1195)', () => {
  /** The enabled lists of the default modes (`SIGNING_ALGORITHM_MODES`). */
  const HYBRID = [
    'ES384',
    'ML-DSA-87',
    'SLH-DSA-SHA2-128f',
    'ML-DSA-65',
    'ML-DSA-44',
    'EdDSA',
  ];
  const HYBRID_NO_HBS = [
    'ES384',
    'ML-DSA-87',
    'ML-DSA-65',
    'ML-DSA-44',
    'EdDSA',
    'SLH-DSA-SHA2-128f',
  ];
  const CLASSICAL = ['ES384', 'EdDSA'];
  const move = (
    keys: readonly StoredKeySummary[],
    enabledSignatureAlgorithms: readonly string[] = HYBRID,
    hybridSigning = true
  ) =>
    keyMoveOf({
      purpose: 'token_signing',
      keys,
      enabledSignatureAlgorithms,
      hybridSigning,
    });

  it('moves an Ed25519 key alone to a P-384, ML-DSA-87 and SLH-DSA set', () => {
    const from = key({ kid: 'ed' });
    expect(move([from])).toEqual({
      from,
      algorithm: 'ES384',
      companion: 'ML-DSA-87',
      hashBased: true,
      reasons: ['classical_algorithm', 'hybrid_set'],
    });
  });

  it('moves an Ed25519 and ML-DSA-65 pair to the default set, never keeping a key', () => {
    const from = key({ kid: 'ed', pairId: 'p1' });
    const keys = [
      from,
      key({ kid: 'ml', algorithm: 'ML-DSA-65', pairId: 'p1' }),
    ];
    expect(move(keys)).toEqual({
      from,
      algorithm: 'ES384',
      companion: 'ML-DSA-87',
      hashBased: true,
      reasons: ['classical_algorithm', 'hash_based_key'],
    });
  });

  it('moves an Ed25519 key to a P-384 key alone with hybrid signing off', () => {
    const from = key({ kid: 'ed', pairId: 'p1' });
    const keys = [
      from,
      key({ kid: 'ml', algorithm: 'ML-DSA-65', pairId: 'p1' }),
    ];
    expect(move(keys, CLASSICAL, false)).toEqual({
      from,
      algorithm: 'ES384',
      companion: undefined,
      hashBased: undefined,
      reasons: ['classical_algorithm'],
    });
  });

  it("keeps a P-384 realm's own ML-DSA set when only its SLH-DSA key is missing", () => {
    const from = key({ kid: 'ec', algorithm: 'ES384', pairId: 'p1' });
    const keys = [
      from,
      key({ kid: 'ml', algorithm: 'ML-DSA-65', pairId: 'p1' }),
    ];
    expect(move(keys)).toMatchObject({
      algorithm: 'ES384',
      companion: 'ML-DSA-65',
      hashBased: true,
      reasons: ['hash_based_key'],
    });
  });

  it('leaves a realm on the set the mode gives a new realm', () => {
    const set = [
      key({ kid: 'ec', algorithm: 'ES384', pairId: 'p1' }),
      key({ kid: 'ml', algorithm: 'ML-DSA-87', pairId: 'p1' }),
      key({ kid: 'slh', algorithm: 'SLH-DSA-SHA2-128f', pairId: 'p1' }),
    ];
    expect(move(set)).toBeUndefined();
    // A mode without the hash-based set asks for none.
    expect(move(set.slice(0, 2), HYBRID_NO_HBS)).toBeUndefined();
    // A P-384 key alone with hybrid signing off.
    expect(
      move([key({ kid: 'ec', algorithm: 'ES384' })], CLASSICAL, false)
    ).toBeUndefined();
    // A fresh realm, and two active classical keys, are not the move's.
    expect(move([])).toBeUndefined();
    expect(
      move([key({ kid: 'a' }), key({ kid: 'b', algorithm: 'ES384' })])
    ).toBeUndefined();
    // The RS256 key is a place of its own: the lead place does not see it.
    expect(
      move([...set, key({ kid: 'rsa', algorithm: 'RS256' })])
    ).toBeUndefined();
  });

  describe('the RS256 token key and the event key (#1235)', () => {
    const placeMove = (
      purpose: 'token_signing' | 'event_signing',
      place: 'RS256' | 'ES384',
      keys: readonly StoredKeySummary[],
      enabledSignatureAlgorithms: readonly string[] = HYBRID,
      hybridSigning = true
    ) =>
      keyMoveOf({
        purpose,
        place,
        keys,
        enabledSignatureAlgorithms,
        hybridSigning,
      });

    it('moves an RS256 key alone to a new RS256 set, never pairing it with a key that exists', () => {
      const realmSet = [
        key({ kid: 'ec', algorithm: 'ES384', pairId: 'p1' }),
        key({ kid: 'ml', algorithm: 'ML-DSA-87', pairId: 'p1' }),
        key({ kid: 'slh', algorithm: 'SLH-DSA-SHA2-128f', pairId: 'p1' }),
      ];
      const rsa = key({ kid: 'rsa', algorithm: 'RS256' });
      expect(placeMove('token_signing', 'RS256', [...realmSet, rsa])).toEqual({
        from: rsa,
        algorithm: 'RS256',
        companion: 'ML-DSA-87',
        hashBased: true,
        reasons: ['hybrid_set'],
      });
      // Under a mode that names ML-DSA-65 and no hash-based set, a pair.
      expect(
        placeMove('token_signing', 'RS256', [rsa], HYBRID_NO_HBS)
      ).toMatchObject({
        algorithm: 'RS256',
        companion: expect.stringMatching(/^ML-DSA-/),
        hashBased: false,
        reasons: ['hybrid_set'],
      });
    });

    it('leaves an RS256 key in a complete set, and every RS256 key with hybrid signing off', () => {
      const rsaSet = [
        key({ kid: 'rsa', algorithm: 'RS256', pairId: 'p2' }),
        key({ kid: 'ml', algorithm: 'ML-DSA-87', pairId: 'p2' }),
        key({ kid: 'slh', algorithm: 'SLH-DSA-SHA2-128f', pairId: 'p2' }),
      ];
      expect(placeMove('token_signing', 'RS256', rsaSet)).toBeUndefined();
      expect(
        placeMove(
          'token_signing',
          'RS256',
          [key({ kid: 'rsa', algorithm: 'RS256' })],
          CLASSICAL,
          false
        )
      ).toBeUndefined();
      // A set without the hash-based key moves to one that has it.
      expect(
        placeMove('token_signing', 'RS256', rsaSet.slice(0, 2))
      ).toMatchObject({
        algorithm: 'RS256',
        companion: 'ML-DSA-87',
        hashBased: true,
        reasons: ['hash_based_key'],
      });
    });

    it('moves the event key to the mode set with its partners, and not with hybrid signing off', () => {
      const ed = key({ kid: 'ed' });
      expect(placeMove('event_signing', 'ES384', [ed])).toEqual({
        from: ed,
        algorithm: 'ES384',
        companion: 'ML-DSA-87',
        hashBased: true,
        reasons: ['classical_algorithm', 'hybrid_set'],
      });
      expect(
        placeMove('event_signing', 'ES384', [ed], CLASSICAL, false)
      ).toBeUndefined();
      expect(
        placeMove('event_signing', 'ES384', [
          key({ kid: 'ec', algorithm: 'ES384', pairId: 'p3' }),
          key({ kid: 'ml', algorithm: 'ML-DSA-87', pairId: 'p3' }),
          key({ kid: 'slh', algorithm: 'SLH-DSA-SHA2-128f', pairId: 'p3' }),
        ])
      ).toBeUndefined();
    });

    it('switches the RS256 set alone, leaving the realm set with its partners', () => {
      const keys = [
        key({ kid: 'ec', algorithm: 'ES384', pairId: 'p1' }),
        key({ kid: 'ml1', algorithm: 'ML-DSA-87', pairId: 'p1' }),
        key({ kid: 'rsa', algorithm: 'RS256', pairId: 'p2' }),
        key({ kid: 'ml2', algorithm: 'ML-DSA-87', pairId: 'p2' }),
        key({
          kid: 'rsa-next',
          algorithm: 'RS256',
          pairId: 'p3',
          status: 'next',
        }),
        key({
          kid: 'ml3',
          algorithm: 'ML-DSA-87',
          pairId: 'p3',
          status: 'next',
        }),
      ];
      const result = planKeyRotation({
        purpose: 'token_signing',
        algorithm: 'RS256',
        keys,
        settings: SETTINGS,
        hybridSigning: true,
        now: T0 + 90 * DAY,
      });
      expect(result).toMatchObject({ action: 'activate' });
      if (result.action !== 'activate') return;
      expect(result.incoming.map((incoming) => incoming.kid)).toEqual([
        'rsa-next',
        'ml3',
      ]);
      expect(result.outgoing.map((outgoing) => outgoing.kid).sort()).toEqual([
        'ml2',
        'rsa',
      ]);
    });
  });

  it('plans EdDSA and ES384 as one key place', () => {
    expect(keyPlacesOf(KEY_PURPOSES.token_signing)).toEqual(['EdDSA', 'RS256']);
    expect(keyPlacesOf(KEY_PURPOSES.event_signing)).toEqual(['EdDSA', 'RS256']);
    expect(keyPlacesOf(KEY_PURPOSES.cookie_hmac)).toEqual(['HS256']);
  });

  it('creates the set a realm moves to at once, published for the whole window', () => {
    const keys = [key({ kid: 'ed' })];
    const moving = move(keys);
    expect(moving).toBeDefined();
    // Long before the period ends, whichever lead names the place.
    for (const algorithm of ['EdDSA', 'ES384'] as const) {
      expect(
        plan({
          keys,
          algorithm,
          hybridSigning: true,
          now: T0 + DAY,
          move: moving,
        })
      ).toEqual({
        action: 'create',
        activatesAt: T0 + 8 * DAY,
        algorithm: 'ES384',
        move: true,
      });
    }
    // A manual rotation rotates to it too.
    expect(
      planKeyRotationNow({
        purpose: 'token_signing',
        algorithm: 'EdDSA',
        keys,
        settings: SETTINGS,
        hybridSigning: true,
        now: T0 + DAY,
        ...(moving === undefined ? {} : { move: moving }),
      })
    ).toEqual({
      action: 'create',
      activatesAt: T0 + 8 * DAY,
      algorithm: 'ES384',
      move: true,
    });
  });

  it('switches from the Ed25519 pair to the planned set once its window has run, retiring the pair', () => {
    const keys = [
      key({ kid: 'ed', pairId: 'p1' }),
      key({ kid: 'ml65', algorithm: 'ML-DSA-65', pairId: 'p1' }),
      key({
        kid: 'ec',
        algorithm: 'ES384',
        status: 'next',
        pairId: 'p2',
        publishAt: T0 + DAY,
        activateAt: T0 + 8 * DAY,
      }),
      key({
        kid: 'ml87',
        algorithm: 'ML-DSA-87',
        status: 'next',
        pairId: 'p2',
        publishAt: T0 + DAY,
        activateAt: T0 + 8 * DAY,
      }),
      key({
        kid: 'slh',
        algorithm: 'SLH-DSA-SHA2-128f',
        status: 'next',
        pairId: 'p2',
        publishAt: T0 + DAY,
        activateAt: T0 + 8 * DAY,
      }),
    ];
    // The move's set waits for its window, not the active key's period.
    expect(plan({ keys, hybridSigning: true, now: T0 + 8 * DAY - 1 })).toEqual({
      action: 'none',
    });
    const result = plan({ keys, hybridSigning: true, now: T0 + 8 * DAY });
    expect(result).toEqual({
      action: 'activate',
      incoming: keys.slice(2),
      outgoing: keys.slice(0, 2),
    });
  });

  it('switches from an Ed25519 key alone to a P-384 key, retiring the old key', () => {
    const keys = [
      key({ kid: 'ed' }),
      key({
        kid: 'ec',
        algorithm: 'ES384',
        status: 'next',
        publishAt: T0 + DAY,
        activateAt: T0 + 8 * DAY,
      }),
    ];
    expect(plan({ keys, now: T0 + 8 * DAY })).toEqual({
      action: 'activate',
      incoming: [keys[1]],
      outgoing: [keys[0]],
    });
  });
});
