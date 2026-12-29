import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  createMemoryInteractionRedis,
  type MemoryInteractionRedis,
} from '../../testing/interaction-redis';
import { REDIS_KEYS } from '../constants';
import {
  claimDeviceDecision,
  decideDeviceAuthorization,
  DEFAULT_DEVICE_CODE_LIFETIME_SECONDS,
  DEFAULT_DEVICE_CODE_POLL_INTERVAL_SECONDS,
  DEVICE_AUTHORIZATION_RECORD_GRACE_MS,
  type DeviceAuthorizationApproval,
  deviceCodeHash,
  deviceReplayMarked,
  findDeviceAuthorization,
  findDeviceAuthorizationByUserCode,
  generateDeviceCode,
  generateUserCode,
  isDeviceCode,
  markDeviceRedemptionSpent,
  markDeviceReplay,
  normalizeUserCode,
  pollDeviceAuthorization,
  readDeviceDecision,
  readDeviceRedemption,
  recordDeviceDecision,
  redeemDeviceAuthorization,
  releaseDeviceDecision,
  spendDeviceAuthorization,
  startDeviceAuthorization,
  USER_CODE_ALPHABET,
  USER_CODE_LENGTH,
  userCodeHash,
  withoutEmptyParameters,
} from './device-authorization';

/**
 * The device authorization store (RFC 8628, #659) against the in-memory Redis
 * of the interaction store's tests: the codes, their alphabet and lifetime,
 * the hashes that are all Redis holds of them, the single decision, the
 * polling interval and its `slow_down`, and the single redemption.
 * `device-grant.integration.test.ts` runs the grant end to end against a
 * real Redis and Postgres.
 */

type Redis = FastifyInstance['redis'];

const REALM = '0199a000-0000-7000-8000-000000000001';
const OTHER_REALM = '0199a000-0000-7000-8000-000000000002';
const CLIENT_ROW = '0199a000-0000-7000-8000-0000000000c1';
const T0 = Date.parse('2026-12-17T09:00:00Z');

const APPROVAL: DeviceAuthorizationApproval = {
  grantId: '0199a000-0000-7000-8000-0000000000d1',
  userId: '0199a000-0000-7000-8000-0000000000a1',
  authTime: T0 - 60_000,
  amr: ['pwd'],
  upstream: null,
  assuranceLevel: null,
  sessionExpiresAt: null,
  remembered: true,
  agentClient: false,
};

let memory: MemoryInteractionRedis;
let redis: Redis;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(T0);
  memory = createMemoryInteractionRedis();
  redis = memory as unknown as Redis;
});

afterEach(() => {
  vi.useRealTimers();
});

function start(realmId = REALM) {
  return startDeviceAuthorization(redis, {
    realmId,
    clientRowId: CLIENT_ROW,
    clientId: 'tv-app',
    scopes: ['openid', 'notes:read'],
    resources: [],
    lifetimeSeconds: DEFAULT_DEVICE_CODE_LIFETIME_SECONDS,
    intervalSeconds: DEFAULT_DEVICE_CODE_POLL_INTERVAL_SECONDS,
    ipAddress: '198.51.100.23',
    userAgent: 'TV/1.0',
  });
}

describe('the user code (RFC 8628 §6.1, unit acceptance)', () => {
  it('uses the base-20 consonant alphabet: no vowel, no digit, nothing that reads as another', () => {
    expect(USER_CODE_ALPHABET).toBe('BCDFGHJKLMNPQRSTVWXZ');
    expect(USER_CODE_ALPHABET).toHaveLength(20);
    for (const excluded of ['A', 'E', 'I', 'O', 'U', 'Y', '0', '1', '5', '8']) {
      expect(USER_CODE_ALPHABET).not.toContain(excluded);
    }
  });

  it('is 8 characters of the alphabet, shown in two groups of four', () => {
    for (let i = 0; i < 500; i++) {
      const code = generateUserCode();
      expect(code).toMatch(
        /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/
      );
      expect(code.replace('-', '')).toHaveLength(USER_CODE_LENGTH);
    }
  });

  it('draws every character of the alphabet', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 400; i++)
      for (const c of generateUserCode().replace('-', '')) seen.add(c);
    expect([...seen].sort().join('')).toBe(USER_CODE_ALPHABET);
  });

  it('is compared without case, spaces or dashes', () => {
    expect(normalizeUserCode('WDJB-MJHT')).toBe('WDJBMJHT');
    expect(normalizeUserCode('wdjbmjht')).toBe('WDJBMJHT');
    expect(normalizeUserCode(' wdjb - mjht ')).toBe('WDJBMJHT');
  });

  it('names no code when what is left is not 8 characters of the alphabet', () => {
    expect(normalizeUserCode('WDJB-MJH')).toBeNull();
    expect(normalizeUserCode('WDJB-MJHTB')).toBeNull();
    expect(normalizeUserCode('WAJB-MJHT')).toBeNull();
    expect(normalizeUserCode('WDJB_MJHT')).toBeNull();
    expect(normalizeUserCode('W'.repeat(65))).toBeNull();
  });
});

describe('the device code (RFC 8628 §5.2)', () => {
  it('is 32 CSPRNG bytes as 43 base64url characters, different every time', () => {
    const codes = new Set(
      Array.from({ length: 64 }, () => generateDeviceCode())
    );
    expect(codes.size).toBe(64);
    for (const code of codes) {
      expect(isDeviceCode(code)).toBe(true);
      expect(Buffer.from(code, 'base64url')).toHaveLength(32);
    }
    expect(isDeviceCode('a'.repeat(42))).toBe(false);
    expect(isDeviceCode(undefined)).toBe(false);
  });
});

describe('startDeviceAuthorization', () => {
  it('stores both codes as hashes only, in every key and every value', async () => {
    const started = await start();
    const normalized = normalizeUserCode(started.userCode) as string;
    const everything = [...memory.strings.entries()].map(
      ([key, { value }]) => `${key} ${value}`
    );
    expect(everything.length).toBeGreaterThan(0);
    for (const entry of everything) {
      expect(entry).not.toContain(started.deviceCode);
      expect(entry).not.toContain(started.userCode);
      expect(entry).not.toContain(normalized);
    }
    expect(
      memory.strings.has(
        REDIS_KEYS.DEVICE_AUTHORIZATION(
          REALM,
          deviceCodeHash(started.deviceCode)
        )
      )
    ).toBe(true);
    expect(
      memory.strings.get(
        REDIS_KEYS.DEVICE_USER_CODE(REALM, userCodeHash(normalized))
      )
    ).toEqual({
      value: deviceCodeHash(started.deviceCode),
      deadline: started.record.expiresAt,
    });
  });

  it('lives 5 minutes by default and records the request context (unit acceptance)', async () => {
    const started = await start();
    expect(DEFAULT_DEVICE_CODE_LIFETIME_SECONDS).toBe(300);
    expect(started.record.createdAt).toBe(T0);
    expect(started.record.expiresAt).toBe(T0 + 300_000);
    expect(started.record.interval).toBe(5);
    expect(started.record.request).toEqual({
      ipAddress: '198.51.100.23',
      userAgent: 'TV/1.0',
    });

    // The user code works until its expiry, and names nothing after it.
    vi.setSystemTime(T0 + 299_999);
    expect(
      await findDeviceAuthorizationByUserCode(redis, REALM, started.userCode)
    ).toBeDefined();
    vi.setSystemTime(T0 + 300_000);
    expect(
      await findDeviceAuthorizationByUserCode(redis, REALM, started.userCode)
    ).toBeUndefined();

    // The record outlives the codes by the grace period, so a late poll is
    // told `expired_token`, then goes.
    expect(
      await findDeviceAuthorization(redis, REALM, started.deviceCode)
    ).toBeDefined();
    vi.setSystemTime(T0 + 300_000 + DEVICE_AUTHORIZATION_RECORD_GRACE_MS);
    expect(
      await findDeviceAuthorization(redis, REALM, started.deviceCode)
    ).toBeUndefined();
  });

  it('is found only in its own realm', async () => {
    const started = await start();
    expect(
      await findDeviceAuthorization(redis, OTHER_REALM, started.deviceCode)
    ).toBeUndefined();
    expect(
      await findDeviceAuthorizationByUserCode(
        redis,
        OTHER_REALM,
        started.userCode
      )
    ).toBeUndefined();
  });

  it('keeps at most 1024 characters of the User-Agent', async () => {
    const started = await startDeviceAuthorization(redis, {
      realmId: REALM,
      clientRowId: CLIENT_ROW,
      clientId: 'tv-app',
      scopes: [],
      resources: [],
      lifetimeSeconds: 300,
      intervalSeconds: 5,
      ipAddress: null,
      userAgent: 'x'.repeat(5000),
    });
    expect(started.record.request.userAgent).toHaveLength(1024);
  });
});

describe('decideDeviceAuthorization', () => {
  it('records the first decision only, and burns the user code with it', async () => {
    const started = await start();
    const found = await findDeviceAuthorizationByUserCode(
      redis,
      REALM,
      started.userCode
    );
    expect(found).toBeDefined();
    const codeHash = found?.codeHash as string;

    expect(
      await decideDeviceAuthorization(redis, REALM, codeHash, {
        kind: 'approved',
        approval: APPROVAL,
      })
    ).toBe('decided');
    expect(
      await decideDeviceAuthorization(redis, REALM, codeHash, {
        kind: 'denied',
      })
    ).toBe('already_decided');
    expect(await readDeviceDecision(redis, REALM, codeHash)).toEqual({
      kind: 'approved',
      decidedAt: T0,
      approval: APPROVAL,
    });
    // Used: the user code names nothing any more.
    expect(
      await findDeviceAuthorizationByUserCode(redis, REALM, started.userCode)
    ).toBeUndefined();
  });

  it('records nothing once the codes expired', async () => {
    const started = await start();
    const codeHash = deviceCodeHash(started.deviceCode);
    vi.setSystemTime(T0 + 300_000);
    expect(
      await decideDeviceAuthorization(redis, REALM, codeHash, {
        kind: 'denied',
      })
    ).toBe('expired');
    expect(await readDeviceDecision(redis, REALM, codeHash)).toBeUndefined();
  });
});

describe('claimDeviceDecision', () => {
  it('lets one answer hold the decision, and shows the device none until it is published', async () => {
    const started = await start();
    const codeHash = deviceCodeHash(started.deviceCode);

    expect(await claimDeviceDecision(redis, REALM, codeHash)).toBe('claimed');
    expect(await claimDeviceDecision(redis, REALM, codeHash)).toBe(
      'already_decided'
    );
    // Held, not decided: the device still waits, and the code still names it.
    expect(await readDeviceDecision(redis, REALM, codeHash)).toBeUndefined();
    expect(
      await findDeviceAuthorizationByUserCode(redis, REALM, started.userCode)
    ).toBeDefined();

    expect(
      await decideDeviceAuthorization(redis, REALM, codeHash, {
        kind: 'denied',
      })
    ).toBe('decided');
    expect(await readDeviceDecision(redis, REALM, codeHash)).toEqual({
      kind: 'denied',
      decidedAt: T0,
    });
    expect(await claimDeviceDecision(redis, REALM, codeHash)).toBe(
      'already_decided'
    );
  });

  it('may be claimed again once a claim whose writes failed is given back', async () => {
    const started = await start();
    const codeHash = deviceCodeHash(started.deviceCode);

    expect(await claimDeviceDecision(redis, REALM, codeHash)).toBe('claimed');
    await releaseDeviceDecision(redis, REALM, codeHash);
    expect(await readDeviceDecision(redis, REALM, codeHash)).toBeUndefined();
    expect(await claimDeviceDecision(redis, REALM, codeHash)).toBe('claimed');
  });

  it('claims nothing once the codes expired', async () => {
    const started = await start();
    const codeHash = deviceCodeHash(started.deviceCode);
    vi.setSystemTime(T0 + 300_000);
    expect(await claimDeviceDecision(redis, REALM, codeHash)).toBe('expired');
  });
});

describe('recordDeviceDecision', () => {
  it('publishes the decision only once its records are written', async () => {
    const started = await start();
    const codeHash = deviceCodeHash(started.deviceCode);
    const seenWhileWriting: unknown[] = [];

    expect(
      await recordDeviceDecision(
        redis,
        REALM,
        codeHash,
        async () => {
          seenWhileWriting.push(
            await readDeviceDecision(redis, REALM, codeHash)
          );
        },
        { kind: 'approved', approval: APPROVAL }
      )
    ).toBe('decided');
    expect(seenWhileWriting).toEqual([undefined]);
    expect(await readDeviceDecision(redis, REALM, codeHash)).toEqual({
      kind: 'approved',
      decidedAt: T0,
      approval: APPROVAL,
    });
  });

  it('publishes nothing when its records fail, and lets another answer decide', async () => {
    const started = await start();
    const codeHash = deviceCodeHash(started.deviceCode);

    await expect(
      recordDeviceDecision(
        redis,
        REALM,
        codeHash,
        async () => {
          throw new Error('the database is down');
        },
        { kind: 'approved', approval: APPROVAL }
      )
    ).rejects.toThrow('the database is down');
    expect(await readDeviceDecision(redis, REALM, codeHash)).toBeUndefined();
    expect(
      await findDeviceAuthorizationByUserCode(redis, REALM, started.userCode)
    ).toBeDefined();

    expect(
      await recordDeviceDecision(
        redis,
        REALM,
        codeHash,
        async () => undefined,
        { kind: 'denied' }
      )
    ).toBe('decided');
  });

  it('lets one of two answers at once write and decide, and the other write nothing', async () => {
    const started = await start();
    const codeHash = deviceCodeHash(started.deviceCode);
    const writes: string[] = [];

    const outcomes = await Promise.all(
      (['approved', 'denied'] as const).map((kind) =>
        recordDeviceDecision(
          redis,
          REALM,
          codeHash,
          async () => {
            writes.push(kind);
          },
          kind === 'approved' ? { kind, approval: APPROVAL } : { kind }
        )
      )
    );
    expect([...outcomes].sort()).toEqual(['already_decided', 'decided']);
    expect(writes).toHaveLength(1);
    expect((await readDeviceDecision(redis, REALM, codeHash))?.kind).toBe(
      writes[0]
    );
  });

  it('publishes a decision claimed in time, even when the codes expire while it is written', async () => {
    const started = await start();
    const codeHash = deviceCodeHash(started.deviceCode);

    expect(
      await recordDeviceDecision(
        redis,
        REALM,
        codeHash,
        async () => {
          vi.setSystemTime(T0 + 300_000);
        },
        { kind: 'denied' }
      )
    ).toBe('decided');
    expect(await readDeviceDecision(redis, REALM, codeHash)).toEqual({
      kind: 'denied',
      decidedAt: T0,
    });
  });

  it('writes nothing once the codes expired', async () => {
    const started = await start();
    const codeHash = deviceCodeHash(started.deviceCode);
    const write = vi.fn(async () => undefined);
    vi.setSystemTime(T0 + 300_000);

    expect(
      await recordDeviceDecision(redis, REALM, codeHash, write, {
        kind: 'denied',
      })
    ).toBe('expired');
    expect(write).not.toHaveBeenCalled();
  });
});

describe('pollDeviceAuthorization (RFC 8628 §3.5)', () => {
  it('lets a poll through once per interval, and slows a faster one down by 5 seconds', async () => {
    const started = await start();
    const found = await findDeviceAuthorization(
      redis,
      REALM,
      started.deviceCode
    );
    if (found === undefined) throw new Error('expected the authorization');

    expect(await pollDeviceAuthorization(redis, found)).toEqual({
      kind: 'pending',
      interval: 5,
    });
    // Too fast: slow_down, and the interval is 10 s from now on.
    vi.setSystemTime(T0 + 1_000);
    expect(await pollDeviceAuthorization(redis, found)).toEqual({
      kind: 'slow_down',
      interval: 10,
      slowDowns: 1,
    });
    // Five seconds after the slow_down is still too soon for the new interval.
    vi.setSystemTime(T0 + 6_000);
    expect(await pollDeviceAuthorization(redis, found)).toEqual({
      kind: 'slow_down',
      interval: 15,
      slowDowns: 2,
    });
    // A device that waits the whole interval is let through, at that interval.
    vi.setSystemTime(T0 + 21_000);
    expect(await pollDeviceAuthorization(redis, found)).toEqual({
      kind: 'pending',
      interval: 15,
    });
  });
});

describe('redeemDeviceAuthorization', () => {
  it('records the first redemption only', async () => {
    const started = await start();
    const found = await findDeviceAuthorization(
      redis,
      REALM,
      started.deviceCode
    );
    if (found === undefined) throw new Error('expected the authorization');
    const family = '0199a000-0000-7000-8000-0000000000f1';

    expect(await redeemDeviceAuthorization(redis, found, family)).toBe(true);
    expect(await redeemDeviceAuthorization(redis, found, null)).toBe(false);
    expect(await readDeviceRedemption(redis, found)).toEqual({
      redeemedAt: T0,
      refreshFamilyId: family,
      spent: false,
    });

    expect(await deviceReplayMarked(redis, found)).toBe(false);
    await markDeviceReplay(redis, found);
    expect(await deviceReplayMarked(redis, found)).toBe(true);
  });

  it('spends a code once a refusal ends it, so it is never redeemed after', async () => {
    const started = await start();
    const found = await findDeviceAuthorization(
      redis,
      REALM,
      started.deviceCode
    );
    if (found === undefined) throw new Error('expected the authorization');

    expect(await spendDeviceAuthorization(redis, found)).toBe(true);
    expect(await redeemDeviceAuthorization(redis, found, null)).toBe(false);
    expect(await spendDeviceAuthorization(redis, found)).toBe(false);
    expect(await readDeviceRedemption(redis, found)).toEqual({
      redeemedAt: T0,
      refreshFamilyId: null,
      spent: true,
    });
  });

  it('marks a redemption spent once issuing failed, and writes no redemption where there is none', async () => {
    const started = await start();
    const found = await findDeviceAuthorization(
      redis,
      REALM,
      started.deviceCode
    );
    if (found === undefined) throw new Error('expected the authorization');

    await markDeviceRedemptionSpent(redis, found);
    expect(await readDeviceRedemption(redis, found)).toBeUndefined();

    await redeemDeviceAuthorization(
      redis,
      found,
      '0199a000-0000-7000-8000-0000000000f2'
    );
    await markDeviceRedemptionSpent(redis, found);
    expect(await readDeviceRedemption(redis, found)).toEqual({
      redeemedAt: T0,
      refreshFamilyId: null,
      spent: true,
    });
  });
});

describe('withoutEmptyParameters', () => {
  it('drops a parameter sent without a value, as if omitted (RFC 8628 §3.1)', () => {
    expect(
      withoutEmptyParameters({ client_id: 'tv-app', scope: '', resource: '' })
    ).toEqual({
      client_id: 'tv-app',
    });
  });

  it('drops the empty values of a repeated parameter, and the parameter once none is left (RFC 8628 §3.1)', () => {
    expect(
      withoutEmptyParameters({
        resource: ['', 'https://api.example'],
        scope: ['', ''],
      })
    ).toEqual({ resource: ['https://api.example'] });
  });

  it('keeps a repeated parameter an array, so one that may appear once is still refused', () => {
    expect(withoutEmptyParameters({ scope: ['', 'openid', 'email'] })).toEqual({
      scope: ['openid', 'email'],
    });
  });

  it('keeps every parameter with a value, a repeated one included', () => {
    const body = {
      scope: 'openid',
      resource: ['https://a.example', 'https://b.example'],
    };

    expect(withoutEmptyParameters(body)).toEqual(body);
  });

  it('passes a body that is not a form object through, for validation to refuse', () => {
    expect(withoutEmptyParameters(undefined)).toBeUndefined();
    expect(withoutEmptyParameters('scope=')).toBe('scope=');
    expect(withoutEmptyParameters([''])).toEqual(['']);
  });
});
