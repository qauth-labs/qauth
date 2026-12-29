import { createHash } from 'node:crypto';

import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { emitUserEvent } = vi.hoisted(() => ({
  emitUserEvent: vi.fn<(...args: unknown[]) => Promise<string>>(
    async () => 'event-id'
  ),
}));
// The helpers' modules read the environment at import; these rules read none of it.
vi.mock('../../config/env', () => ({ env: { NODE_ENV: 'test' } }));
vi.mock('./user-events', () => ({ emitUserEvent }));
// Starting an interaction needs the cookie keys; what the entry decides does not.
vi.mock('./interaction', async (load) => ({
  ...(await load<typeof import('./interaction')>()),
  startDeviceInteraction: vi.fn(async () => ({ id: 'a'.repeat(43) })),
}));

import { createMemoryInteractionRedis } from '../../testing/interaction-redis';
import {
  decideDeviceAuthorization,
  deviceCodeHash,
  startDeviceAuthorization,
  type StartedDeviceAuthorization,
  USER_CODE_ALPHABET,
} from './device-authorization';
import {
  decideDeviceAnswer,
  DEVICE_CODE_STEP,
  DEVICE_CONFIRM_STEP,
  DEVICE_ENTRY_LIMITS,
  DEVICE_ENTRY_WINDOW_SECONDS,
  deviceCodeStep,
  deviceConfirmPersonal,
  deviceConfirmStep,
  type DeviceOutcome,
  finishDeviceInteraction,
  startDeviceEntry,
} from './device-entry';
import type { InteractionFinished, InteractionState } from './interaction';

/**
 * The rules of the device code entry (#660; ADR-020 §3, RFC 8628 §5.4) that
 * need no server: the steps it shows, the same answer for a user code that
 * is unknown, expired or used, the hard stops of code entry, and the
 * confirmation's personal data without a location database.
 * `device-grant.integration.test.ts` runs the entry end to end.
 */

type Redis = FastifyInstance['redis'];
type DeviceState = Extract<InteractionState, { readonly purpose: 'device' }>;

const REALM = '0199a000-0000-7000-8000-000000000001';
const CLIENT_ROW = '0199a000-0000-7000-8000-0000000000c1';
const USER = '0199a000-0000-7000-8000-0000000000a1';
const T0 = Date.parse('2026-12-17T09:00:00Z');
const INVALID = { kind: 'step', step: deviceCodeStep('invalid_user_code') };

/** The `i`-th of many accounts, apart from {@link USER}. */
function userOf(i: number): string {
  return `0199a000-0000-7000-8000-${(0xb00 + i).toString(16).padStart(12, '0')}`;
}

/** The SHA-256 of `value`, as hex: how a count names what it counts. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

/** The window of the code-entry limits that `at` falls in. */
function windowAt(at: number): number {
  return Math.floor(at / (DEVICE_ENTRY_WINDOW_SECONDS * 1000));
}

/** When the window `window` of the code-entry limits starts. */
function windowStart(window: number): number {
  return window * DEVICE_ENTRY_WINDOW_SECONDS * 1000;
}

/** The `i`-th of many well-formed user codes no device authorization holds. */
function unknownCode(i: number): string {
  const letter = (n: number) =>
    USER_CODE_ALPHABET[n % USER_CODE_ALPHABET.length] as string;
  return `ZZZZ-Z${letter(i)}${letter(Math.floor(i / USER_CODE_ALPHABET.length))}Z`;
}

/** The in-memory Redis, with the counters the code-entry limits use. */
function entryRedis(): Redis {
  const redis = createMemoryInteractionRedis();
  const live = (key: string) => {
    const entry = redis.strings.get(key);
    if (entry === undefined) return undefined;
    if (entry.deadline !== undefined && entry.deadline <= Date.now()) {
      redis.strings.delete(key);
      return undefined;
    }
    return entry;
  };
  return Object.assign(redis, {
    incr: vi.fn(async (key: string) => {
      const entry = live(key);
      const value = Number(entry?.value ?? 0) + 1;
      redis.strings.set(key, {
        value: String(value),
        ...(entry?.deadline === undefined ? {} : { deadline: entry.deadline }),
      });
      return value;
    }),
    expire: vi.fn(async (key: string, seconds: number) => {
      const entry = live(key);
      if (entry === undefined) return 0;
      entry.deadline = Date.now() + seconds * 1000;
      return 1;
    }),
    decr: vi.fn(async (key: string) => {
      const entry = live(key);
      const value = Number(entry?.value ?? 0) - 1;
      redis.strings.set(key, {
        value: String(value),
        ...(entry?.deadline === undefined ? {} : { deadline: entry.deadline }),
      });
      return value;
    }),
    ttl: vi.fn(async (key: string) => {
      const entry = live(key);
      if (entry === undefined) return -2;
      if (entry.deadline === undefined) return -1;
      return Math.ceil((entry.deadline - Date.now()) / 1000);
    }),
  }) as unknown as Redis;
}

let redis: Redis;

function request(ip = '192.0.2.10'): FastifyRequest {
  return {
    server: { redis },
    ip,
    realm: { id: REALM },
    log: { warn: vi.fn(), error: vi.fn() },
  } as unknown as FastifyRequest;
}

function reply(): FastifyReply & { header: ReturnType<typeof vi.fn> } {
  const headers = vi.fn();
  return { header: headers } as unknown as FastifyReply & {
    header: typeof headers;
  };
}

/** The `device_code` step's state, for the session `sid` of `userId`. */
function entryState(sid = 'session-a', userId = USER): DeviceState {
  return {
    purpose: 'device',
    request: { phase: 'entry' },
    step: deviceCodeStep(),
    personal: {},
    transaction: { userId, sid, authTime: T0 - 60_000, amr: [] },
    signInTransaction: null,
    revision: 0,
  };
}

async function start(): Promise<StartedDeviceAuthorization> {
  return startDeviceAuthorization(redis, {
    realmId: REALM,
    clientRowId: CLIENT_ROW,
    clientId: 'device-tv-app',
    scopes: ['openid'],
    resources: [],
    lifetimeSeconds: 300,
    intervalSeconds: 5,
    ipAddress: '198.51.100.7',
    userAgent: 'QAuthDeviceTest/1.0',
  });
}

/** Enter `userCode` at the `device_code` step, as the session `sid` of `userId` from `ip`. */
async function enter(
  userCode: string,
  options: { sid?: string; ip?: string; userId?: string } = {}
) {
  const decided = vi.fn<(outcome: DeviceOutcome) => void>();
  const answer = reply();
  const result = decideDeviceAnswer(
    request(options.ip),
    answer,
    entryState(options.sid, options.userId),
    { step: 'device_code', userCode },
    decided
  );
  return { result, decided, reply: answer };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(T0);
  redis = entryRedis();
  emitUserEvent.mockClear();
});

afterEach(() => {
  vi.useRealTimers();
});

describe('the steps of the code entry (RFC 8628 §3.3)', () => {
  it('asks for a code of 8 characters, with invalid_user_code after one that named nothing', () => {
    expect(deviceCodeStep()).toEqual({
      name: DEVICE_CODE_STEP,
      params: { length: 8 },
      alternatives: [],
    });
    expect(deviceCodeStep('invalid_user_code')).toMatchObject({
      error: 'invalid_user_code',
    });
  });

  it('shows the code as the device does, and when the device asked (§3.3.1, §5.4)', () => {
    expect(deviceConfirmStep({ createdAt: T0 }, 'BCDFGHJK')).toEqual({
      name: DEVICE_CONFIRM_STEP,
      params: {
        user_code: 'BCDF-GHJK',
        requested_at: '2026-12-17T09:00:00.000Z',
      },
      alternatives: [],
    });
  });

  it('without a location database, shows no location: the screen says it is unknown', () => {
    expect(
      deviceConfirmPersonal(
        { request: { ipAddress: '198.51.100.7', userAgent: null } },
        {}
      )
    ).toEqual({});
    expect(
      deviceConfirmPersonal(
        {
          request: {
            ipAddress: '198.51.100.7',
            userAgent: 'QAuthDeviceTest/1.0 (TV)',
          },
        },
        {}
      )
    ).toEqual({ user_agent: 'QAuthDeviceTest/1.0 (TV)' });
  });

  it('shows the location and the network the databases hold (§5.4)', () => {
    expect(
      deviceConfirmPersonal(
        { request: { ipAddress: '198.51.100.7', userAgent: null } },
        {
          location: { country: 'NL', region: 'North Holland' },
          network: { asn: 64_500, name: 'Example Networks' },
        }
      )
    ).toEqual({
      location: { country: 'NL', region: 'North Holland' },
      network: { asn: 64_500, name: 'Example Networks' },
    });
  });
});

describe('a user code that names nothing', () => {
  it('answers an unknown, an expired and a used code alike', async () => {
    const expired = await start();
    const used = await start();
    expect(
      await decideDeviceAuthorization(
        redis,
        REALM,
        deviceCodeHash(used.deviceCode),
        {
          kind: 'denied',
        }
      )
    ).toBe('decided');

    const unknown = await enter('ZZZZ-ZZZZ', {
      sid: 'session-1',
      ip: '192.0.2.1',
    });
    const afterUse = await enter(used.userCode, {
      sid: 'session-2',
      ip: '192.0.2.2',
    });
    vi.setSystemTime(T0 + 301_000);
    const afterExpiry = await enter(expired.userCode, {
      sid: 'session-3',
      ip: '192.0.2.3',
    });

    for (const attempt of [unknown, afterUse, afterExpiry]) {
      expect(await attempt.result).toEqual(INVALID);
      expect(attempt.decided).not.toHaveBeenCalled();
      expect(attempt.reply.header).not.toHaveBeenCalled();
    }
    // The audit trail tells them apart no more than the answer does.
    expect(emitUserEvent.mock.calls.map((call) => call.slice(1, 3))).toEqual([
      [
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_request', reason: 'user_code_invalid' },
      ],
      [
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_request', reason: 'user_code_invalid' },
      ],
      [
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_request', reason: 'user_code_invalid' },
      ],
    ]);
  });

  it('answers a malformed code as an unknown one', async () => {
    expect(await (await enter('AEIOU')).result).toEqual(INVALID);
    expect(await (await enter('12345678')).result).toEqual(INVALID);
  });

  it('finds a pending code typed in any case, with or without its hyphen', async () => {
    const started = await start();
    const attempt = await enter(
      started.userCode.toLowerCase().replace('-', ' ')
    );
    expect(await attempt.result).toEqual({ kind: 'finished' });
    expect(attempt.decided).toHaveBeenCalledWith({
      kind: 'found',
      found: {
        codeHash: deviceCodeHash(started.deviceCode),
        record: started.record,
      },
      userCode: started.userCode.replace('-', ''),
    });
  });
});

describe('the hard stops of code entry (RFC 8628 §5.1)', () => {
  /** Expect `attempt` to be refused with 429 and the window's Retry-After. */
  async function expectThrottled(attempt: Awaited<ReturnType<typeof enter>>) {
    await expect(attempt.result).rejects.toMatchObject({ statusCode: 429 });
    expect(attempt.reply.header).toHaveBeenCalledWith(
      'Retry-After',
      expect.any(String)
    );
    const seconds = Number(attempt.reply.header.mock.calls[0]?.[1]);
    expect(seconds).toBeGreaterThan(0);
    expect(seconds).toBeLessThanOrEqual(DEVICE_ENTRY_WINDOW_SECONDS);
    expect(attempt.decided).not.toHaveBeenCalled();
  }

  it('stops one browser session after its failed entries, even for the right code', async () => {
    const started = await start();
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.session; i++) {
      expect(
        await (
          await enter(unknownCode(i), { ip: `192.0.2.${i}` })
        ).result
      ).toEqual(INVALID);
    }
    await expectThrottled(await enter(started.userCode, { ip: '192.0.2.200' }));
    expect(emitUserEvent).toHaveBeenLastCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'slow_down', reason: 'user_code_entry_throttled' },
      expect.objectContaining({ userId: USER })
    );
    // Another session from another address is not stopped by it.
    expect(
      await (
        await enter(started.userCode, { sid: 'session-b', ip: '192.0.2.201' })
      ).result
    ).toEqual({ kind: 'finished' });
  });

  it('stops one address after its failed entries, whatever the session and the account', async () => {
    const started = await start();
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.address; i++) {
      expect(
        await (
          await enter(unknownCode(i), {
            sid: `session-${i}`,
            userId: userOf(i),
          })
        ).result
      ).toEqual(INVALID);
    }
    await expectThrottled(
      await enter(started.userCode, { sid: 'session-new', userId: userOf(99) })
    );
    expect(
      await (
        await enter(started.userCode, {
          sid: 'session-new',
          userId: userOf(99),
          ip: '192.0.2.77',
        })
      ).result
    ).toEqual({ kind: 'finished' });
  });

  it('counts an IPv6 address by its /64, as one address', async () => {
    const started = await start();
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.address; i++) {
      const entry = await enter(unknownCode(i), {
        sid: `session-${i}`,
        userId: userOf(i),
        ip: `2001:db8:0:7::${(i + 1).toString(16)}`,
      });
      expect(await entry.result).toEqual(INVALID);
    }
    await expectThrottled(
      await enter(started.userCode, {
        sid: 'session-new',
        userId: userOf(99),
        ip: '2001:db8:0:7:ffff:ffff:ffff:ffff',
      })
    );
    expect(
      await (
        await enter(started.userCode, {
          sid: 'session-new',
          userId: userOf(99),
          ip: '2001:db8:0:8::1',
        })
      ).result
    ).toEqual({ kind: 'finished' });
  });

  it('stops one account after its failed entries, whatever session it signs in with', async () => {
    const started = await start();
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.account; i++) {
      const sid = `session-${Math.floor(i / DEVICE_ENTRY_LIMITS.session)}`;
      expect(
        await (
          await enter(unknownCode(i), { sid, ip: `192.0.2.${i}` })
        ).result
      ).toEqual(INVALID);
    }
    await expectThrottled(
      await enter(started.userCode, { sid: 'session-new', ip: '192.0.2.200' })
    );
    expect(
      await (
        await enter(started.userCode, {
          sid: 'session-other',
          userId: userOf(99),
          ip: '192.0.2.200',
        })
      ).result
    ).toEqual({ kind: 'finished' });
  });

  it('lets no more entries through than a limit allows, however many come at once', async () => {
    const entries = await Promise.all(
      Array.from({ length: DEVICE_ENTRY_LIMITS.session + 5 }, (_, i) =>
        enter(unknownCode(i), { ip: `192.0.2.${i}` })
      )
    );
    const outcomes = await Promise.allSettled(
      entries.map((entry) => entry.result)
    );
    expect(
      outcomes.filter((outcome) => outcome.status === 'fulfilled')
    ).toHaveLength(DEVICE_ENTRY_LIMITS.session);
    expect(
      outcomes.filter((outcome) => outcome.status === 'rejected')
    ).toHaveLength(5);
  });

  it('ends a stop with its window, and gives a count left without its expiry one', async () => {
    const sessionKey = `device-entry:${REALM}:session:${sha256Hex('session-a')}:${windowAt(T0)}`;
    const strings = (
      redis as unknown as { strings: Map<string, { value: string }> }
    ).strings;
    strings.set(sessionKey, { value: String(DEVICE_ENTRY_LIMITS.session) });
    await expectThrottled(await enter(unknownCode(1)));
    expect(await redis.ttl(sessionKey)).toBe(2 * DEVICE_ENTRY_WINDOW_SECONDS);
    vi.setSystemTime(windowStart(windowAt(T0) + 1));
    expect(await (await enter(unknownCode(2))).result).toEqual(INVALID);
  });

  it('gives a count back to the window that took it, never to the next one', async () => {
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.session; i++) {
      await (
        await enter(unknownCode(i), { ip: `192.0.2.${i}` })
      ).result;
    }
    // A refused entry whose window ends after its last count, before its
    // counts are given back.
    const incr = vi.mocked(redis.incr).getMockImplementation();
    if (incr === undefined)
      throw new Error('the in-memory Redis counts with incr');
    vi.mocked(redis.incr).mockImplementation(async (key) => {
      const count = await incr(key);
      if (String(key).includes(':code:'))
        vi.setSystemTime(windowStart(windowAt(T0) + 1));
      return count;
    });
    await expectThrottled(await enter(unknownCode(50), { ip: '192.0.2.50' }));
    vi.mocked(redis.incr).mockImplementation(incr);

    // The next window allows its limit, and not one entry more.
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.session; i++) {
      expect(
        await (
          await enter(unknownCode(100 + i), { ip: `192.0.2.${100 + i}` })
        ).result
      ).toEqual(INVALID);
    }
    await expectThrottled(await enter(unknownCode(150), { ip: '192.0.2.150' }));
  });

  it('answers the seconds left in the window with a refusal', async () => {
    vi.setSystemTime(windowStart(windowAt(T0) + 1) - 90_500);
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.session; i++) {
      await (
        await enter(unknownCode(i), { ip: `192.0.2.${i}` })
      ).result;
    }
    const refused = await enter(unknownCode(50), { ip: '192.0.2.50' });
    await expectThrottled(refused);
    expect(refused.reply.header).toHaveBeenCalledWith('Retry-After', '91');
  });

  it('stops entries of one user code, from any session and address', async () => {
    const started = await start();
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.code; i++) {
      expect(
        await (
          await enter(started.userCode, {
            sid: `session-${i}`,
            ip: `192.0.2.${i}`,
          })
        ).result
      ).toEqual({ kind: 'finished' });
    }
    await expectThrottled(
      await enter(started.userCode, { sid: 'session-x', ip: '192.0.2.99' })
    );
  });

  it('lets the person type a code after links brought more than their limit', async () => {
    const started = await start();
    const visit = (userCode: string) =>
      startDeviceEntry({} as FastifyInstance, request(), reply(), {
        session: { userId: USER, sid: 'session-a', authTime: T0 },
        userCode,
      });
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.address + 5; i++)
      await visit(unknownCode(i));
    expect(emitUserEvent).toHaveBeenLastCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'slow_down', reason: 'user_code_entry_throttled' },
      expect.objectContaining({ userId: USER })
    );

    expect(await (await enter(started.userCode)).result).toEqual({
      kind: 'finished',
    });
  });

  it('lets entries through again once the window has passed', async () => {
    const started = await start();
    for (let i = 0; i < DEVICE_ENTRY_LIMITS.session; i++) {
      await (
        await enter(unknownCode(i), { ip: `192.0.2.${i}` })
      ).result;
    }
    await expectThrottled(await enter(unknownCode(99), { ip: '192.0.2.250' }));
    vi.setSystemTime(T0 + DEVICE_ENTRY_WINDOW_SECONDS * 1000 + 1000);
    // The device authorization expired meanwhile: the code names nothing now.
    expect(
      await (
        await enter(started.userCode, { ip: '192.0.2.251' })
      ).result
    ).toEqual(INVALID);
  });

  it('counts by hashes, never by the address, the session, the account or the code', async () => {
    const started = await start();
    await (
      await enter(started.userCode)
    ).result;
    const strings = (
      redis as unknown as { strings: Map<string, { value: string }> }
    ).strings;
    const counts = [...strings.entries()]
      .filter(([key]) => key.startsWith('device-entry:'))
      .map(([key, { value }]) => [key, value] as const);
    expect(counts).toHaveLength(4);
    for (const [key] of counts) {
      expect(key).toMatch(
        new RegExp(
          `^device-entry:${REALM}:(address|session|account|code):[0-9a-f]{64}:${windowAt(T0)}$`
        )
      );
    }
    // A code that found its device authorization counts against the code
    // alone: the other counts were given back.
    expect(counts.filter(([, value]) => value !== '0')).toEqual([
      [expect.stringContaining(':code:'), '1'],
    ]);
  });
});

describe('an answer the interaction does not hold', () => {
  it('refuses a confirmation before a code named a device authorization', async () => {
    await expect(
      decideDeviceAnswer(
        request(),
        reply(),
        {
          ...entryState(),
          step: deviceConfirmStep({ createdAt: T0 }, 'BCDFGHJK'),
        },
        { step: 'device_confirm', decision: 'confirm' },
        vi.fn()
      )
    ).rejects.toMatchObject({ name: 'InteractionExpiredError' });
  });
});

describe('an answer given after the codes expired', () => {
  /** Finish the interaction that found `started`'s code with `outcome`, five minutes and a second later. */
  async function finishLate(outcome: DeviceOutcome): Promise<string> {
    const { deviceCode, userCode, record } = await start();
    vi.setSystemTime(T0 + 301_000);
    const fastify = {
      redis,
      policyStore: {
        ofRealm: () => ({ policies: { ceremonyApp: { errorPage: null } } }),
      },
    } as unknown as FastifyInstance;
    const realm = { id: REALM, issuer: 'https://auth.example.com' };
    const finished = {
      kind: 'finished',
      purpose: 'device',
      request: {
        phase: 'found',
        client_id: 'device-tv-app',
        userCode,
        codeHash: deviceCodeHash(deviceCode),
        authorizationId: record.id,
      },
      transaction: {
        userId: USER,
        sid: 'session-a',
        authTime: T0 - 60_000,
        amr: [],
      },
      continuation: { secrets: [], expiresAt: T0 + 1_800_000 },
    } as unknown as Extract<
      InteractionFinished,
      { readonly purpose: 'device' }
    >;
    return finishDeviceInteraction(
      fastify,
      { ...request(), realm } as unknown as FastifyRequest,
      reply(),
      finished,
      outcome,
      vi.fn()
    );
  }

  const step = deviceCodeStep();
  it.each<[string, DeviceOutcome]>([
    ['confirmation', { kind: 'confirmed' }],
    ['denial', { kind: 'denied' }],
    ['consent', { kind: 'consent', step, decision: 'allow', remember: true }],
    [
      'refused consent',
      { kind: 'consent', step, decision: 'deny', remember: false },
    ],
  ])('decides nothing and ends as expired: a %s', async (_, outcome) => {
    expect(await finishLate(outcome)).toBe(
      'https://auth.example.com/device/status?result=expired'
    );
    expect(emitUserEvent).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'expired_token', reason: 'device_authorization_ended' },
      expect.objectContaining({ actor: 'user' })
    );
  });
});
