import { createHash, createHmac } from 'node:crypto';

import {
  type LadderPolicy,
  type LadderReservation,
  type LadderVerdict,
  PASSWORD_LADDER_POLICY,
  realmPasswordLadder,
  RECOVERY_CODE_LADDER_POLICY,
  TOTP_LADDER_POLICY,
} from '@qauth-labs/server-sign-in-engine';
import { describe, expect, it, vi } from 'vitest';

import {
  createRedisFailureLadder,
  knownEndUserIp,
  LADDER_MAX_KNOWN_IPS,
  ladderAccountCounterKey,
  ladderCounterKey,
  ladderKnownIpsKey,
  ladderNetworkKey,
  type LadderRedis,
  REMEMBER_IP_SCRIPT_SHA,
  RESERVE_SCRIPT,
  RESERVE_SCRIPT_SHA,
  SETTLE_SUCCESS_SCRIPT,
  SETTLE_SUCCESS_SCRIPT_SHA,
  SKIP_WAIT_SCRIPT_SHA,
} from './failure-ladder';

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const IDENTIFIER = 'alice@example.com';
const IP = '203.0.113.7';
const OTHER_IP = '198.51.100.9';
const DAY = 86_400_000;
/** The password ladder's retention of a run that has not reached a wait: 2 days. */
const FREE = PASSWORD_LADDER_POLICY.freeRetentionMs;

/** A keyed HMAC as the digests make it: base64url, never the input. */
const hmacOf = (label: string, value: string) =>
  createHmac('sha256', `key:${label}`)
    .update(`${REALM}\u0000${value}`)
    .digest('base64url');
const IDENTIFIER_HMAC = hmacOf('identifier', IDENTIFIER);
const COUNTER = ladderCounterKey(REALM, IDENTIFIER_HMAC, 'password');
const KNOWN_IPS = ladderKnownIpsKey(REALM, IDENTIFIER_HMAC);
const ipDigest = vi.fn(
  async ({ identifier }: { realmId: string; identifier: string }) =>
    hmacOf('ip', identifier)
);

/**
 * Redis in memory, for the four scripts and the two plain commands the ladder
 * sends. The scripts are modelled on their Lua (Redis runs Lua 5.1): every
 * value is stored as a string, every number a script returns is an integer
 * reply. The container suite runs the Lua itself.
 */
class FakeRedis implements LadderRedis {
  private readonly now: () => number;
  readonly hashes = new Map<string, Map<string, string>>();
  readonly sets = new Map<string, Map<string, number>>();
  readonly expiries = new Map<string, number>();
  /** Every key and argument the ladder sent, in order. */
  readonly sent: string[] = [];
  readonly loaded = new Set<string>();

  constructor(now: () => number) {
    this.now = now;
  }

  clock(): number {
    return this.now();
  }

  /** Drop `key` once its expiry passed, as Redis does on access. */
  expire(key: string) {
    const at = this.expiries.get(key);
    if (at !== undefined && at <= this.now()) {
      this.hashes.delete(key);
      this.sets.delete(key);
      this.expiries.delete(key);
    }
  }

  private record(args: readonly (string | number)[]) {
    for (const arg of args) this.sent.push(String(arg));
  }

  async evalsha(
    sha: string,
    numKeys: number,
    ...args: (string | number)[]
  ): Promise<unknown> {
    this.record(args);
    if (!this.loaded.has(sha))
      throw new Error('NOSCRIPT No matching script. Please use EVAL.');
    return this.run(
      sha,
      args.slice(0, numKeys).map(String),
      args.slice(numKeys).map(String)
    );
  }

  async eval(
    script: string,
    numKeys: number,
    ...args: (string | number)[]
  ): Promise<unknown> {
    this.record(args);
    const sha = createHash('sha1').update(script).digest('hex');
    this.loaded.add(sha);
    return this.run(
      sha,
      args.slice(0, numKeys).map(String),
      args.slice(numKeys).map(String)
    );
  }

  async hget(key: string, field: string): Promise<string | null> {
    this.record([key, field]);
    this.expire(key);
    return this.hashes.get(key)?.get(field) ?? null;
  }

  async del(...keys: string[]): Promise<number> {
    this.record(keys);
    let removed = 0;
    for (const key of keys) {
      this.expire(key);
      if (this.hashes.delete(key) || this.sets.delete(key)) removed += 1;
      this.expiries.delete(key);
    }
    return removed;
  }

  private run(sha: string, keys: string[], argv: string[]): unknown {
    for (const key of keys) this.expire(key);
    if (sha === RESERVE_SCRIPT_SHA) return this.reserve(keys, argv);
    if (sha === SETTLE_SUCCESS_SCRIPT_SHA)
      return this.settleSuccess(keys, argv);
    if (sha === REMEMBER_IP_SCRIPT_SHA) return this.remember(keys, argv);
    if (sha === SKIP_WAIT_SCRIPT_SHA) return this.skipWait(keys, argv);
    throw new Error('ERR unknown script');
  }

  private remember([key = '']: string[], argv: string[]): unknown {
    const hash = this.hashes.get(key) ?? new Map<string, string>();
    hash.set('seen', argv[0] ?? '');
    this.hashes.set(key, hash);
    this.expiries.set(key, this.now() + Number(argv[1]));
    return 1;
  }

  private skipWait([key = '']: string[], argv: string[]): unknown {
    const [now = 0, knownMs = 0, limit = 0, window = 0] = argv
      .slice(0, 4)
      .map(Number);
    const hash = this.hashes.get(key);
    if (hash === undefined || now - Number(hash.get('seen')) >= knownMs)
      return 0;
    let n = Number(hash.get(`${argv[4]}:n`) ?? 0);
    let since = Number(
      hash.get(`${argv[4]}:since`) ?? Number.NEGATIVE_INFINITY
    );
    if (now - since >= window) {
      n = 0;
      since = now;
    }
    if (n >= limit) return 0;
    hash.set(`${argv[4]}:n`, String(n + 1));
    hash.set(`${argv[4]}:since`, String(since));
    return 1;
  }

  private reserve([counter = '']: string[], argv: string[]): unknown {
    const [
      now = 0,
      free = 0,
      first = 0,
      longest = 0,
      retention = 0,
      freeRetention = 0,
      known = 0,
      knownFree = 0,
    ] = argv.slice(0, 8).map(Number);
    const knownIp = known === 1;
    const longFrom = Number(argv[10]);
    const state = this.hashes.get(counter);
    let n = Number(state?.get('n') ?? 0);
    const excess = Number(state?.get('w') ?? 0) - longest;
    const waitUntil = Number(state?.get('until') ?? 0) - Math.max(excess, 0);
    const run = state?.get('run') ?? argv[9] ?? '';
    const k = Number(state?.get('k') ?? 0);
    if (waitUntil > now) {
      if (!(knownIp && k < knownFree)) return [0, Math.trunc(waitUntil - now)];
      if (argv[8] !== '1') return [2, Math.trunc(waitUntil - now)];
    }
    n += 1;
    let wait = 0;
    if (n >= free) {
      const doublings = n - free;
      wait =
        doublings >= 40 ? longest : Math.min(first * 2 ** doublings, longest);
    }
    const nextUntil = Math.max(now + wait, waitUntil);
    const hash = new Map([
      ['n', String(n)],
      ['until', String(nextUntil)],
      ['run', run],
      ['w', String(nextUntil - now)],
    ]);
    // HSET leaves `k` as it was; HINCRBY adds this attempt when its IP is known.
    if (state?.has('k') || knownIp)
      hash.set('k', String(k + (knownIp ? 1 : 0)));
    this.hashes.set(counter, hash);
    this.expiries.set(
      counter,
      now + (n >= longFrom ? retention : freeRetention)
    );
    return [1, n, run];
  }

  private settleSuccess(
    [counter = '', known = '']: string[],
    argv: string[]
  ): unknown {
    const now = Number(argv[0]);
    if (this.hashes.get(counter)?.get('run') !== argv[2]) {
      // Another run: nothing to settle on it.
    } else if (argv[1] === 'clear') {
      this.hashes.delete(counter);
      this.expiries.delete(counter);
    } else {
      const state = this.hashes.get(counter) as Map<string, string>;
      const n = Number(state.get('n')) - 1;
      state.set('n', String(n));
      if (n <= 0) {
        this.hashes.delete(counter);
        this.expiries.delete(counter);
      }
    }
    const knownMs = Number(argv[3]);
    if (knownMs > 0 && argv[4] !== '') {
      const set = this.sets.get(known) ?? new Map<string, number>();
      set.set(argv[4] ?? '', now);
      for (const [member, score] of set)
        if (score <= now - knownMs) set.delete(member);
      const excess = set.size - Number(argv[5]);
      if (excess > 0) {
        const oldest = [...set].sort((a, b) => a[1] - b[1]).slice(0, excess);
        for (const [member] of oldest) set.delete(member);
      }
      this.sets.set(known, set);
      this.expiries.set(known, now + knownMs);
    }
    return 1;
  }
}

function setup(policy: LadderPolicy = PASSWORD_LADDER_POLICY) {
  let clock = Date.UTC(2026, 10, 1);
  const now = () => clock;
  const redis = new FakeRedis(now);
  const ladder = createRedisFailureLadder(redis, {
    ipDigest,
    now,
    policies: { password: policy },
  });
  const attempt = (
    endUserIp: string | undefined = IP
  ): Promise<LadderVerdict> =>
    ladder.reserve({
      realmId: REALM,
      identifierHmac: IDENTIFIER_HMAC,
      factor: 'password',
      ...(endUserIp === undefined ? {} : { endUserIp }),
    });
  const reserved = async (endUserIp?: string): Promise<LadderReservation> => {
    const verdict = await attempt(endUserIp);
    if (verdict.kind !== 'reserved')
      throw new Error(`expected a reservation, got ${verdict.kind}`);
    return verdict;
  };
  const fail = async (times: number, endUserIp?: string) => {
    const settled = [];
    for (let i = 0; i < times; i += 1) {
      settled.push(await (await reserved(endUserIp)).settle('failure'));
    }
    return settled;
  };
  /** `times` failures a quarter of an hour apart, so no wait holds one back. */
  const failSpaced = async (times: number, endUserIp?: string) => {
    const settled = [];
    for (let i = 0; i < times; i += 1) {
      settled.push(...(await fail(1, endUserIp)));
      clock += 15 * 60_000;
    }
    return settled;
  };
  const counter = () => {
    const key = ladderCounterKey(REALM, IDENTIFIER_HMAC, 'password');
    redis.expire(key);
    return redis.hashes.get(key);
  };
  return {
    redis,
    ladder,
    attempt,
    reserved,
    fail,
    failSpaced,
    counter,
    advance: (ms: number) => {
      clock += ms;
    },
    now,
  };
}

describe('the Redis failure ladder', () => {
  it('lets 5 consecutive failures through, then makes the next attempt wait 2^(n-5) seconds', async () => {
    const { attempt, fail, advance, counter } = setup();
    await fail(4);
    expect(await attempt()).toMatchObject({ kind: 'reserved' });
    // The 5th failure set a 1 s wait: the 6th attempt is refused, and not counted.
    expect(await attempt()).toEqual({ kind: 'wait', retryAfterSeconds: 1 });
    expect(counter()?.get('n')).toBe('5');
    advance(1_000);
    await fail(1);
    expect(await attempt()).toEqual({ kind: 'wait', retryAfterSeconds: 2 });
    advance(2_000);
    await fail(1);
    expect(await attempt()).toEqual({ kind: 'wait', retryAfterSeconds: 4 });
    expect(counter()?.get('n')).toBe('7');
  });

  it('caps the wait at 15 minutes', async () => {
    const { attempt, fail, advance } = setup();
    for (let n = 1; n <= 20; n += 1) {
      await fail(1);
      advance(15 * 60_000);
    }
    await fail(1);
    expect(await attempt()).toEqual({
      kind: 'wait',
      retryAfterSeconds: 15 * 60,
    });
  });

  it('counts parallel attempts one at a time: past the free failures every one waits', async () => {
    const { attempt } = setup();
    const verdicts = await Promise.all(
      Array.from({ length: 50 }, () => attempt())
    );
    expect(
      verdicts.filter((verdict) => verdict.kind === 'reserved')
    ).toHaveLength(5);
  });

  it('clears the password counter on a success and touches no other key', async () => {
    const { redis, fail, reserved, counter } = setup();
    const otp = ladderCounterKey(REALM, IDENTIFIER_HMAC, 'totp');
    redis.hashes.set(otp, new Map([['n', '3']]));
    await fail(3);
    const success = await reserved();
    await success.settle('success');
    expect(counter()).toBeUndefined();
    expect(redis.hashes.get(otp)?.get('n')).toBe('3');
    expect([...redis.sets.keys()]).toEqual([
      ladderKnownIpsKey(REALM, IDENTIFIER_HMAC),
    ]);
  });

  it('takes back an attempt whose credential was never checked, and makes no IP known', async () => {
    const { redis, fail, reserved, counter } = setup();
    await fail(2);
    const before = counter()?.get('n');
    await (await reserved(IP)).settle('withdrawn');
    expect(counter()?.get('n')).toBe(before);
    expect([...redis.sets.keys()]).toEqual([]);
  });

  it('lets a known IP skip the wait below 20 counted failures, every one counted (#968)', async () => {
    const { attempt, fail, reserved, counter } = setup();
    await (await reserved(IP)).settle('success');
    expect(PASSWORD_LADDER_POLICY.knownIpFreeFailures).toBe(20);
    const settled = await fail(20, IP);
    expect(counter()?.get('n')).toBe('20');
    expect(settled.every((result) => !result.ceilingReached)).toBe(true);
    // Another IP has been waiting since the 5th failure.
    expect(await attempt(OTHER_IP)).toMatchObject({ kind: 'wait' });
  });

  it('makes a known IP wait from its 20th counted failure on, as any other address (#968)', async () => {
    const { attempt, fail, reserved, counter, advance } = setup();
    await (await reserved(IP)).settle('success');
    await fail(20, IP);
    for (let n = 20; n < 23; n += 1) {
      const fromKnown = await attempt(IP);
      expect(fromKnown).toEqual({ kind: 'wait', retryAfterSeconds: 15 * 60 });
      expect(await attempt(OTHER_IP)).toEqual(fromKnown);
      // Refused, so not counted.
      expect(counter()?.get('n')).toBe(String(n));
      advance(15 * 60_000 - 1);
      expect(await attempt(IP)).toEqual({ kind: 'wait', retryAfterSeconds: 1 });
      advance(1);
      await fail(1, IP);
    }
  });

  it('lets a known IP reach the hard ceiling only through the waits (#968)', async () => {
    const { attempt, reserved, advance } = setup();
    await (await reserved(IP)).settle('success');
    let waited = 0;
    const settled: { ceilingReached: boolean }[] = [];
    while (settled.length < 100) {
      const verdict = await attempt(IP);
      if (verdict.kind === 'wait') {
        advance(verdict.retryAfterSeconds * 1000);
        waited += verdict.retryAfterSeconds * 1000;
        continue;
      }
      settled.push(await verdict.settle('failure'));
    }
    expect(settled.slice(0, 99).every((result) => !result.ceilingReached)).toBe(
      true
    );
    expect(settled[99]).toEqual({ ceilingReached: true });
    // The waits the 20th to the 99th failures set, 15 minutes each: 20 hours.
    expect(waited).toBe(80 * 15 * 60_000);
  });

  it('counts parallel attempts from a known IP one at a time: past 20 every one waits (#968)', async () => {
    const { attempt, reserved, counter } = setup();
    await (await reserved(IP)).settle('success');
    const verdicts = await Promise.all(
      Array.from({ length: 50 }, () => attempt(IP))
    );
    expect(
      verdicts.filter((verdict) => verdict.kind === 'reserved')
    ).toHaveLength(20);
    expect(counter()?.get('n')).toBe('20');
  });

  it('counts only known IPs’ failures toward the bound, in `k` (#968)', async () => {
    const { attempt, fail, failSpaced, reserved, counter } = setup();
    await (await reserved(IP)).settle('success');
    // A guesser elsewhere: no `k` is written.
    await failSpaced(29, OTHER_IP);
    await fail(1, OTHER_IP);
    expect(counter()?.has('k')).toBe(false);
    expect(await attempt(OTHER_IP)).toMatchObject({ kind: 'wait' });
    // The owner's known IP still skips the wait for its 20.
    await fail(20, IP);
    expect(counter()?.get('n')).toBe('50');
    expect(counter()?.get('k')).toBe('20');
    expect(await attempt(IP)).toMatchObject({ kind: 'wait' });
    expect(counter()?.get('k')).toBe('20');
  });

  it('still clears the run on a success from a known IP, which then skips the wait again (#968)', async () => {
    const { attempt, fail, reserved, counter, advance } = setup();
    await (await reserved(IP)).settle('success');
    await fail(20, IP);
    expect(await attempt(IP)).toMatchObject({ kind: 'wait' });
    advance(15 * 60_000);
    await (await reserved(IP)).settle('success');
    expect(counter()).toBeUndefined();
    // Its 20 skipped waits a day are counted over every run.
    advance(DAY);
    await fail(20, IP);
    expect(counter()?.get('n')).toBe('20');
  });

  it('gives an identifier the IP never signed in to the same verdicts as the one it did, 20 skipped waits a day over all of them', async () => {
    const { redis, ladder, reserved, now, advance } = setup();
    await (await reserved(IP)).settle('success');
    const kinds = async (
      identifierHmac: string,
      times: number,
      factor = 'password' as const
    ) => {
      const seen: string[] = [];
      for (let i = 0; i < times; i += 1) {
        const verdict = await ladder.reserve({
          realmId: REALM,
          identifierHmac,
          factor,
          endUserIp: IP,
        });
        seen.push(verdict.kind);
      }
      return seen;
    };
    const held = await kinds(IDENTIFIER_HMAC, 10);
    expect(held).toEqual(Array.from({ length: 10 }, () => 'reserved'));
    expect(await kinds('nobody', 10)).toEqual(held);
    // 5 waits skipped by each: 10 are left, 5 of them for each of the next two.
    await kinds('third', 10);
    await kinds('fourth', 10);
    const last = await kinds('fifth', 6);
    expect(last).toEqual([
      'reserved',
      'reserved',
      'reserved',
      'reserved',
      'reserved',
      'wait',
    ]);
    expect(await kinds(IDENTIFIER_HMAC, 1)).toEqual(['wait']);
    const network = redis.hashes.get(ladderNetworkKey(REALM, hmacOf('ip', IP)));
    expect(network?.get('password:n')).toBe('20');
    expect(network?.get('seen')).toBe(String(now()));
    // A success gives none back; a day does.
    advance(16 * 60_000);
    await (await reserved(IP)).settle('success');
    expect(network?.get('password:n')).toBe('20');
    advance(DAY);
    expect((await kinds('sixth', 6)).at(-1)).toBe('reserved');
  });

  it('forgets a known IP after 30 days', async () => {
    const { attempt, fail, reserved, advance } = setup();
    await (await reserved(IP)).settle('success');
    advance(30 * 86_400_000);
    await fail(5, IP);
    expect(await attempt(IP)).toMatchObject({ kind: 'wait' });
  });

  it('keeps at most 16 known IPs, the most recent', async () => {
    const { redis, reserved, advance } = setup();
    for (let i = 0; i < LADDER_MAX_KNOWN_IPS + 4; i += 1) {
      await (await reserved(`192.0.2.${i}`)).settle('success');
      advance(1_000);
    }
    const known = redis.sets.get(ladderKnownIpsKey(REALM, IDENTIFIER_HMAC));
    expect(known?.size).toBe(LADDER_MAX_KNOWN_IPS);
    expect(known?.has(hmacOf('ip', '192.0.2.0'))).toBe(false);
    expect(
      known?.has(hmacOf('ip', `192.0.2.${LADDER_MAX_KNOWN_IPS + 3}`))
    ).toBe(true);
  });

  it('says the hard action is due at the 100th counted failure and every one after it', async () => {
    const { fail, advance } = setup();
    const settled: { ceilingReached: boolean }[] = [];
    for (let n = 1; n <= 101; n += 1) {
      settled.push(...(await fail(1)));
      advance(15 * 60_000);
    }
    expect(settled.slice(0, 99).every((result) => !result.ceilingReached)).toBe(
      true
    );
    expect(settled[99]).toEqual({ ceilingReached: true });
    expect(settled[100]).toEqual({ ceilingReached: true });
  });

  it('says nothing is due for a failure whose run a success ended meanwhile', async () => {
    const { failSpaced, reserved, advance } = setup();
    await failSpaced(99);
    const hundredth = await reserved();
    // The owner signs in, once the wait the 100th set is over, before the 100th settles: the run ends.
    advance(15 * 60_000);
    await (await reserved(IP)).settle('success');
    expect(await hundredth.settle('failure')).toEqual({
      ceilingReached: false,
    });
  });

  it('leaves a run begun after it alone when a success settles late', async () => {
    const { fail, reserved, counter } = setup();
    const late = await reserved();
    // Another success of the owner ends the run; a new run starts.
    await (await reserved()).settle('success');
    await fail(4);
    await late.settle('success');
    expect(counter()?.get('n')).toBe('4');
  });

  it('takes the attempt back on a success for a counter of failures alone', async () => {
    const { fail, reserved, counter } = setup({
      ...PASSWORD_LADDER_POLICY,
      onSuccess: 'withdraw',
    });
    await fail(3);
    await (await reserved()).settle('success');
    expect(counter()?.get('n')).toBe('3');
  });

  it('ends a run 30 days after its last counted failure', async () => {
    const { attempt, fail, advance, counter } = setup();
    await fail(5);
    advance(30 * 86_400_000);
    expect(counter()).toBeUndefined();
    expect(await attempt()).toMatchObject({ kind: 'reserved' });
  });

  it('ends a run that never reached a wait 2 days after its last counted failure (#969)', async () => {
    const { redis, attempt, fail, advance, counter, now } = setup();
    expect(FREE).toBe(2 * DAY);
    await fail(3);
    advance(FREE - 1);
    await fail(1);
    const run = counter()?.get('run');
    expect(redis.expiries.get(COUNTER)).toBe(now() + FREE);
    advance(FREE - 1);
    expect(counter()?.get('n')).toBe('4');
    advance(1);
    expect(counter()).toBeUndefined();
    // The next failure starts another run, from the first free failure.
    expect(await attempt()).toMatchObject({ kind: 'reserved' });
    expect(counter()?.get('n')).toBe('1');
    expect(counter()?.get('run')).not.toBe(run);
  });

  it('keeps a run 30 days from the failure that sets its first wait, in the same run (#969)', async () => {
    const { redis, attempt, fail, advance, counter, now } = setup();
    await fail(4);
    const run = counter()?.get('run');
    advance(FREE - 1);
    await fail(1);
    expect(counter()).toEqual(
      new Map([
        ['n', '5'],
        ['until', String(now() + 1_000)],
        ['w', '1000'],
        ['run', run],
      ])
    );
    expect(redis.expiries.get(COUNTER)).toBe(now() + 30 * DAY);
    advance(30 * DAY - 1);
    expect(counter()?.get('n')).toBe('5');
    // A later failure keeps it 30 days more; an attempt refused inside the wait leaves it.
    await fail(1);
    expect(await attempt()).toMatchObject({ kind: 'wait' });
    expect(redis.expiries.get(COUNTER)).toBe(now() + 30 * DAY);
    advance(30 * DAY);
    expect(counter()).toBeUndefined();
  });

  it('keeps a known IP 30 days from its last successful sign-in, whatever the counter’s retention', async () => {
    const { redis, reserved, fail, now } = setup();
    await fail(2, IP);
    await (await reserved(IP)).settle('success');
    expect(redis.expiries.get(KNOWN_IPS)).toBe(now() + 30 * DAY);
    await fail(1, IP);
    expect(redis.expiries.get(COUNTER)).toBe(now() + FREE);
    expect(redis.expiries.get(KNOWN_IPS)).toBe(now() + 30 * DAY);
  });

  it('sends both retentions and the known-IP bound to the script, in its argument order', async () => {
    // Every time and count a distinct value, so no two arguments can trade places unseen.
    const { redis, attempt, reserved, now } = setup({
      ...PASSWORD_LADDER_POLICY,
      longRetentionFrom: 6,
      knownIpMs: 7 * DAY,
      knownIpFreeFailures: 17,
    });
    await (await reserved(IP)).settle('success');
    await attempt();
    const sent = redis.sent.slice(-12);
    expect(sent).toEqual([
      COUNTER,
      String(now()),
      '5',
      '1000',
      String(15 * 60_000),
      String(30 * DAY),
      String(2 * DAY),
      '1',
      '17',
      '0',
      expect.stringMatching(/^[A-Za-z0-9_-]{16}$/),
      '6',
    ]);
  });

  it('keeps no address in a key or an argument, nor its unkeyed SHA-256', async () => {
    const { redis, fail, reserved, attempt, ladder } = setup();
    await (await reserved(IP)).settle('success');
    await fail(5, OTHER_IP);
    expect(await attempt(OTHER_IP)).toMatchObject({ kind: 'wait' });
    await ladder.reset({
      realmId: REALM,
      identifierHmac: IDENTIFIER_HMAC,
      factor: 'password',
    });
    const forbidden = [IDENTIFIER, 'alice', IP, OTHER_IP].flatMap((value) => [
      value,
      createHash('sha256').update(value).digest('hex'),
      createHash('sha256').update(value).digest('base64url'),
    ]);
    const stored = [
      ...redis.hashes.keys(),
      ...redis.sets.keys(),
      ...[...redis.sets.values()].flatMap((set) => [...set.keys()]),
      ...[...redis.hashes.values()].flatMap((hash) => [...hash.values()]),
    ];
    expect(redis.sent.length).toBeGreaterThan(0);
    for (const text of [...redis.sent, ...stored]) {
      for (const value of forbidden) expect(text).not.toContain(value);
    }
    // Keys are the realm and the HMAC, in one hash slot per account.
    expect(ladderCounterKey(REALM, IDENTIFIER_HMAC, 'password')).toBe(
      `sign-in-ladder:{${REALM}:${IDENTIFIER_HMAC}}:password`
    );
  });

  it('loads a script Redis does not hold with the call itself', async () => {
    const { redis, attempt } = setup();
    const evalSpy = vi.spyOn(redis, 'eval');
    await attempt();
    await attempt();
    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(evalSpy.mock.calls[0]?.[0]).toBe(RESERVE_SCRIPT);
    expect(SETTLE_SUCCESS_SCRIPT).toContain("redis.call('ZADD'");
  });

  it('fails closed: an error, a timeout or an answer out of shape rejects the reservation', async () => {
    const stuck: LadderRedis = {
      evalsha: () => new Promise(() => undefined),
      eval: () => new Promise(() => undefined),
      hget: async () => null,
      del: async () => 0,
    };
    const input = {
      realmId: REALM,
      identifierHmac: IDENTIFIER_HMAC,
      factor: 'password',
    } as const;
    await expect(
      createRedisFailureLadder(stuck, { ipDigest, timeoutMs: 10 }).reserve(
        input
      )
    ).rejects.toThrow(/timed out/);
    const broken: LadderRedis = {
      ...stuck,
      evalsha: async () => {
        throw new Error('ECONNREFUSED');
      },
    };
    await expect(
      createRedisFailureLadder(broken, { ipDigest }).reserve(input)
    ).rejects.toThrow('ECONNREFUSED');
    const odd: LadderRedis = { ...stuck, evalsha: async () => 'OK' };
    await expect(
      createRedisFailureLadder(odd, { ipDigest }).reserve(input)
    ).rejects.toThrow(/no list/);
    const failingDigest = createRedisFailureLadder(new FakeRedis(() => 0), {
      ipDigest: async () => {
        throw new Error('signer down');
      },
    });
    await expect(
      failingDigest.reserve({ ...input, endUserIp: IP })
    ).rejects.toThrow('signer down');
  });

  it('refuses a factor without a ladder and key parts out of shape', async () => {
    const { ladder } = setup();
    await expect(
      ladder.reserve({
        realmId: REALM,
        identifierHmac: IDENTIFIER_HMAC,
        factor: 'passkey',
      })
    ).rejects.toThrow(/no ladder for passkey/);
    await expect(
      ladder.reserve({
        realmId: REALM,
        identifierHmac: 'a}:b',
        factor: 'password',
      })
    ).rejects.toThrow(/out of shape/);
    await expect(
      ladder.reserve({
        realmId: `${REALM}:x`,
        identifierHmac: IDENTIFIER_HMAC,
        factor: 'password',
      })
    ).rejects.toThrow(/out of shape/);
  });

  it('settles a reservation once', async () => {
    const { reserved } = setup();
    const reservation = await reserved();
    await reservation.settle('failure');
    await expect(reservation.settle('success')).rejects.toThrow(
      /settled twice/
    );
  });

  it('keeps the wrong email codes on a counter of their own by default, never a hard stop (#638)', async () => {
    let clock = Date.UTC(2026, 10, 1);
    const redis = new FakeRedis(() => clock);
    const ladder = createRedisFailureLadder(redis, {
      ipDigest,
      now: () => clock,
    });
    const code = () =>
      ladder.reserve({
        realmId: REALM,
        identifierHmac: IDENTIFIER_HMAC,
        factor: 'email_code',
      });
    for (let i = 0; i < 5; i += 1) {
      const verdict = await code();
      if (verdict.kind !== 'reserved')
        throw new Error('expected a reservation');
      expect(await verdict.settle('failure')).toEqual({
        ceilingReached: false,
      });
    }
    expect(
      redis.hashes
        .get(ladderCounterKey(REALM, IDENTIFIER_HMAC, 'email_code'))
        ?.get('n')
    ).toBe('5');
    // The password's counter is untouched, and the 6th code waits a second.
    expect(redis.hashes.has(COUNTER)).toBe(false);
    expect(await code()).toEqual({ kind: 'wait', retryAfterSeconds: 1 });
    clock += 1_000;
    const right = await code();
    if (right.kind !== 'reserved') throw new Error('expected a reservation');
    await right.settle('success');
    expect(
      redis.hashes.has(ladderCounterKey(REALM, IDENTIFIER_HMAC, 'email_code'))
    ).toBe(false);
  });

  it('keeps the wrong recovery codes on a counter of the account by default: no known IP, a hard ceiling at 100 (#649)', async () => {
    let clock = Date.UTC(2026, 10, 1);
    const redis = new FakeRedis(() => clock);
    const digest = vi.fn(
      async ({ identifier }: { realmId: string; identifier: string }) =>
        hmacOf('ip', identifier)
    );
    const ladder = createRedisFailureLadder(redis, {
      ipDigest: digest,
      now: () => clock,
    });
    const USER = '0199fa20-0000-7000-8000-00000000bbbb';
    const ceiling = RECOVERY_CODE_LADDER_POLICY.hardCeiling ?? 0;
    expect(ceiling).toBe(100);
    const code = (endUserIp: string) =>
      ladder.reserve({
        realmId: REALM,
        userId: USER,
        factor: 'recovery_code',
        endUserIp,
      });
    const key = ladderAccountCounterKey(REALM, USER, 'recovery_code');
    expect(key).toBe(`sign-in-ladder:{${REALM}:user:${USER}}:recovery_code`);
    // A success from an address makes it known to no counter of the account.
    const first = await code(IP);
    if (first.kind !== 'reserved') throw new Error('expected a reservation');
    await first.settle('success');
    expect(redis.sets.size).toBe(0);
    const settled = [];
    for (let i = 0; i < ceiling; i += 1) {
      const verdict = await code(i % 2 === 0 ? IP : OTHER_IP);
      if (verdict.kind !== 'reserved')
        throw new Error(`expected a reservation at ${i}`);
      settled.push(await verdict.settle('failure'));
      clock += RECOVERY_CODE_LADDER_POLICY.maxWaitMs;
    }
    expect(redis.hashes.get(key)?.get('n')).toBe('100');
    expect(settled.slice(0, 99).every((due) => !due.ceilingReached)).toBe(true);
    expect(settled[99]).toEqual({ ceilingReached: true });
    // Every address waits, the one a success came from too.
    const past = await code(IP);
    if (past.kind !== 'reserved')
      throw new Error('expected a reservation past the ceiling');
    expect(await past.settle('failure')).toEqual({ ceilingReached: true });
    expect(await code(IP)).toMatchObject({ kind: 'wait' });
    expect(await code(OTHER_IP)).toMatchObject({ kind: 'wait' });
    // No identifier's counter was touched, and no address was digested.
    expect([...redis.hashes.keys()]).toEqual([key]);
    expect(digest).not.toHaveBeenCalled();
    expect(
      await ladder.softThreshold?.({
        realmId: REALM,
        userId: USER,
        counters: ['recovery_code'],
      })
    ).toBe(true);
  });

  it('keys each counter on its own subject only: the account’s on a user, the others on an identifier (#649)', async () => {
    const ladder = createRedisFailureLadder(new FakeRedis(() => 0), {
      ipDigest,
    });
    const USER = '0199fa20-0000-7000-8000-00000000bbbb';
    await expect(
      ladder.reserve({
        realmId: REALM,
        identifierHmac: IDENTIFIER_HMAC,
        factor: 'recovery_code',
      })
    ).rejects.toThrow(/the recovery_code counter is the account's/);
    await expect(
      ladder.reserve({ realmId: REALM, userId: USER, factor: 'password' })
    ).rejects.toThrow(/the password counter is an identifier's/);
    await expect(
      ladder.reserve({
        realmId: REALM,
        userId: 'a}:b',
        factor: 'recovery_code',
      })
    ).rejects.toThrow(/out of shape/);
    await expect(
      ladder.softThreshold?.({
        realmId: REALM,
        userId: USER,
        counters: ['password'],
      })
    ).rejects.toThrow(/an identifier's/);
    await expect(
      ladder.softThreshold?.({
        realmId: REALM,
        identifierHmac: IDENTIFIER_HMAC,
        counters: ['recovery_code'],
      })
    ).rejects.toThrow(/the account's/);
  });

  it('clears the counter and makes no IP known on a success settled without it (#638)', async () => {
    const { reserved, fail, redis } = setup();
    await fail(2);
    const reservation = await reserved();
    await reservation.settle('success', { rememberIp: false });
    expect(redis.hashes.has(COUNTER)).toBe(false);
    expect(redis.sets.get(KNOWN_IPS)?.size ?? 0).toBe(0);
    await (await reserved()).settle('success');
    expect(redis.sets.get(KNOWN_IPS)?.size).toBe(1);
  });

  it('keeps the wrong TOTP codes on a counter of the account by default, which a binding resets (#653)', async () => {
    const clock = Date.UTC(2026, 10, 1);
    const redis = new FakeRedis(() => clock);
    const digest = vi.fn(
      async ({ identifier }: { realmId: string; identifier: string }) =>
        hmacOf('ip', identifier)
    );
    const ladder = createRedisFailureLadder(redis, {
      ipDigest: digest,
      now: () => clock,
    });
    const USER = '0199fa20-0000-7000-8000-00000000bbbb';
    expect(TOTP_LADDER_POLICY).toMatchObject({
      freeFailures: 5,
      hardCeiling: 100,
      knownIpMs: 0,
      onSuccess: 'clear',
    });
    const code = (endUserIp?: string) =>
      ladder.reserve({
        realmId: REALM,
        userId: USER,
        factor: 'totp',
        ...(endUserIp === undefined ? {} : { endUserIp }),
      });
    const key = ladderAccountCounterKey(REALM, USER, 'totp');
    expect(key).toBe(`sign-in-ladder:{${REALM}:user:${USER}}:totp`);
    for (let i = 0; i < TOTP_LADDER_POLICY.freeFailures; i += 1) {
      const verdict = await code(i % 2 === 0 ? IP : OTHER_IP);
      if (verdict.kind !== 'reserved')
        throw new Error(`expected a reservation at ${i}`);
      expect(await verdict.settle('failure')).toEqual({
        ceilingReached: false,
      });
    }
    // Every address waits: the counter knows no IP.
    expect(await code(IP)).toEqual({ kind: 'wait', retryAfterSeconds: 1 });
    expect(await code()).toEqual({ kind: 'wait', retryAfterSeconds: 1 });
    expect(redis.hashes.get(key)?.get('n')).toBe(
      String(TOTP_LADDER_POLICY.freeFailures)
    );
    expect(digest).not.toHaveBeenCalled();
    // A binding ends the run; the identifier's counters are the identifier's.
    await expect(
      ladder.reserve({
        realmId: REALM,
        identifierHmac: IDENTIFIER_HMAC,
        factor: 'totp',
      })
    ).rejects.toThrow(/the totp counter is the account's/);
    await ladder.resetAccount({ realmId: REALM, userId: USER, factor: 'totp' });
    expect(redis.hashes.has(key)).toBe(false);
    expect(await code()).toMatchObject({ kind: 'reserved' });
    await expect(
      ladder.resetAccount({ realmId: REALM, userId: USER, factor: 'password' })
    ).rejects.toThrow(/an identifier's/);
    await expect(
      ladder.resetAccount({ realmId: REALM, userId: 'a}:b', factor: 'totp' })
    ).rejects.toThrow(/out of shape/);
  });

  it('resets a factor’s run for the owner’s reset', async () => {
    const { ladder, fail, attempt, counter } = setup();
    await fail(5);
    await ladder.reset({
      realmId: REALM,
      identifierHmac: IDENTIFIER_HMAC,
      factor: 'password',
    });
    expect(counter()).toBeUndefined();
    expect(await attempt()).toMatchObject({ kind: 'reserved' });
  });

  it('says a soft threshold holds once a counter reached its free failures (#643)', async () => {
    const { ladder, fail, advance, redis } = setup();
    const soft = (
      counters: readonly ('password' | 'email_code')[] = [
        'password',
        'email_code',
      ]
    ) =>
      ladder.softThreshold?.({
        realmId: REALM,
        identifierHmac: IDENTIFIER_HMAC,
        counters,
      });
    expect(await soft()).toBe(false);
    await fail(PASSWORD_LADDER_POLICY.freeFailures - 1);
    expect(await soft()).toBe(false);
    await fail(1);
    expect(await soft()).toBe(true);
    // Only the counters asked about; a counter without a ladder never crosses one.
    expect(await soft(['email_code'])).toBe(false);
    // It ends with the run.
    advance(PASSWORD_LADDER_POLICY.retentionMs);
    expect(await soft()).toBe(false);
    // A counter out of shape is a fault, and a key part out of shape is refused.
    redis.hashes.set(COUNTER, new Map([['n', 'many']]));
    await expect(soft()).rejects.toThrow(/out of shape/);
    await expect(
      ladder.softThreshold?.({
        realmId: 'a realm',
        identifierHmac: IDENTIFIER_HMAC,
        counters: ['password'],
      })
    ).rejects.toThrow(/out of shape/);
  });
});

describe('the password ladder of a realm (#1603, ADR-017 Decision 7)', () => {
  const STRICT_REALM = '0199fa20-0000-7000-8000-00000000bbbb';
  const MINUTE = 60_000;

  function setupRealms() {
    let clock = Date.UTC(2026, 11, 25);
    const redis = new FakeRedis(() => clock);
    const strict = realmPasswordLadder({
      freeFailures: 3,
      maxWaitMs: 60 * MINUTE,
    });
    const realmLadderPolicyOf = vi.fn(async (realmId: string) =>
      realmId === STRICT_REALM ? strict : PASSWORD_LADDER_POLICY
    );
    const ladder = createRedisFailureLadder(redis, {
      ipDigest,
      now: () => clock,
      realmLadderPolicyOf,
    });
    /** `times` wrong passwords, or email codes, with each wait let pass; how long the next attempt waits. */
    const waitsAfter = async (
      realmId: string,
      times: number,
      factor: 'password' | 'email_code' = 'password'
    ) => {
      const input = { realmId, identifierHmac: IDENTIFIER_HMAC, factor };
      for (let i = 0; i < times; i += 1) {
        const verdict = await ladder.reserve(input);
        if (verdict.kind === 'wait') {
          clock += verdict.retryAfterSeconds * 1_000;
          i -= 1;
          continue;
        }
        await verdict.settle('failure');
      }
      const next = await ladder.reserve(input);
      return next.kind === 'wait' ? next.retryAfterSeconds : 0;
    };
    return { redis, ladder, realmLadderPolicyOf, waitsAfter };
  }

  it('starts to wait at each realm’s own number, up to its own longest wait', async () => {
    const { waitsAfter } = setupRealms();
    expect(await waitsAfter(STRICT_REALM, 3)).toBe(1);
    expect(await waitsAfter(STRICT_REALM, 17)).toBe(60 * 60);
    expect(await waitsAfter(REALM, 4)).toBe(0);
    // The attempt that met no wait was the fifth: it counted, and set one.
    expect(await waitsAfter(REALM, 0)).toBe(1);
    expect(await waitsAfter(REALM, 15)).toBe(15 * 60);
  });

  it('asks for the bot challenge at the realm’s own number too', async () => {
    const { ladder, waitsAfter } = setupRealms();
    const soft = (realmId: string) =>
      ladder.softThreshold?.({
        realmId,
        identifierHmac: IDENTIFIER_HMAC,
        counters: ['password', 'email_code'],
      });
    for (const realmId of [REALM, STRICT_REALM]) {
      await waitsAfter(realmId, 2);
    }
    // Three counted failures each: two, and the attempt that met no wait.
    expect(await soft(STRICT_REALM)).toBe(true);
    expect(await soft(REALM)).toBe(false);
  });

  it('keeps a strict realm’s run short until its 5th failure, so a spray leaves no key for long (#969)', async () => {
    const { redis, waitsAfter } = setupRealms();
    const key = ladderCounterKey(STRICT_REALM, IDENTIFIER_HMAC, 'password');
    const keptFor = async (times: number) => {
      const before = redis.expiries.get(key);
      await waitsAfter(STRICT_REALM, times);
      const n = Number(redis.hashes.get(key)?.get('n'));
      expect(redis.expiries.get(key)).not.toBe(before);
      return {
        n,
        days: Math.round(
          ((redis.expiries.get(key) ?? 0) - redis.clock()) / DAY
        ),
      };
    };
    // Its first wait is set at 3 failures, and the run is still kept 2 days.
    expect(await keptFor(3)).toEqual({ n: 3, days: 2 });
    expect(await keptFor(1)).toEqual({ n: 4, days: 2 });
    expect(await keptFor(1)).toEqual({ n: 5, days: 30 });
  });

  it('leaves the email codes’ counter on its own ladder', async () => {
    const { realmLadderPolicyOf, waitsAfter } = setupRealms();
    expect(await waitsAfter(STRICT_REALM, 4, 'email_code')).toBe(0);
    expect(await waitsAfter(STRICT_REALM, 0, 'email_code')).toBe(1);
    expect(realmLadderPolicyOf).not.toHaveBeenCalled();
  });

  it('is asked about the realm alone, for every attempt, so a saved change reaches the next one', async () => {
    const { realmLadderPolicyOf, waitsAfter } = setupRealms();
    expect(await waitsAfter(REALM, 2)).toBe(0);
    realmLadderPolicyOf.mockResolvedValue(
      realmPasswordLadder({ freeFailures: 3, maxWaitMs: 15 * MINUTE })
    );
    // Three are counted already; the fourth is let through, and is past the new number.
    expect(await waitsAfter(REALM, 1)).toBe(2);
    expect(
      realmLadderPolicyOf.mock.calls.every((call) => call.length === 1)
    ).toBe(true);
    expect(new Set(realmLadderPolicyOf.mock.calls.flat())).toEqual(
      new Set([REALM])
    );
  });

  it('shortens a wait that runs when the realm shortens its longest one, and lengthens none', async () => {
    let clock = Date.UTC(2026, 11, 25);
    const redis = new FakeRedis(() => clock);
    let maxWaitMs = DAY;
    const ladder = createRedisFailureLadder(redis, {
      ipDigest,
      now: () => clock,
      realmLadderPolicyOf: async () =>
        realmPasswordLadder({ freeFailures: 5, maxWaitMs }),
    });
    const input = {
      realmId: REALM,
      identifierHmac: IDENTIFIER_HMAC,
      factor: 'password',
    } as const;
    const waitNow = async () => {
      const verdict = await ladder.reserve(input);
      if (verdict.kind === 'wait') return verdict.retryAfterSeconds;
      await verdict.settle('failure');
      return 0;
    };
    // Up to a wait of a day, one attempt at a time.
    for (let wait = 0; wait < DAY / 1_000; wait = await waitNow())
      clock += wait * 1_000;
    clock += 60_000;
    expect(await waitNow()).toBe(DAY / 1_000 - 60);

    // The admin goes back to 15 minutes: they count from the failure that set the wait.
    maxWaitMs = 15 * MINUTE;
    expect(await waitNow()).toBe(14 * 60);
    clock += 14 * MINUTE;
    expect(await waitNow()).toBe(0);
    expect(await waitNow()).toBe(15 * 60);

    // A longer one again leaves the wait that runs as it was set.
    maxWaitMs = DAY;
    expect(await waitNow()).toBe(15 * 60);

    // A run of the previous release stored no length: it runs as it was set.
    redis.hashes.get(COUNTER)?.delete('w');
    maxWaitMs = 15 * MINUTE;
    expect(await waitNow()).toBe(15 * 60);
  });

  it('refuses the attempt, counting nothing, when the realm’s ladder cannot be read or cannot hold', async () => {
    const redis = new FakeRedis(() => 0);
    const over = (
      realmLadderPolicyOf: (realmId: string) => Promise<LadderPolicy>
    ) => createRedisFailureLadder(redis, { ipDigest, realmLadderPolicyOf });
    const attempt = {
      realmId: REALM,
      identifierHmac: IDENTIFIER_HMAC,
      factor: 'password',
    } as const;
    const unread = over(async () => {
      throw new Error('database down');
    });
    await expect(unread.reserve(attempt)).rejects.toThrow('database down');
    await expect(
      unread.softThreshold?.({ ...attempt, counters: ['password'] })
    ).rejects.toThrow('database down');
    const broken = over(async () => ({
      ...PASSWORD_LADDER_POLICY,
      freeFailures: 0,
    }));
    await expect(broken.reserve(attempt)).rejects.toThrow(
      /freeFailures below 1/
    );
    expect(redis.hashes.size).toBe(0);
  });
});

describe('knownEndUserIp (#637)', () => {
  const REALM = '9a1f6a1e-5a5b-4c1a-9a7e-3d1c1c2b0a01';
  const NOW = Date.UTC(2026, 10, 4);
  const LATELY = String(NOW - PASSWORD_LADDER_POLICY.knownIpMs + 1);
  const LONG_AGO = String(NOW - PASSWORD_LADDER_POLICY.knownIpMs);
  /** Redis with the last sign-ins of `realm` and of the account, by IP HMAC. */
  const redisWith = (
    realm: Record<string, string>,
    account: Record<string, string>
  ) => ({
    hget: vi.fn(async (key: string, field: string) => {
      const ip = Object.keys(realm).find(
        (name) => key === ladderNetworkKey(REALM, name)
      );
      return ip === undefined || field !== 'seen' ? null : (realm[ip] ?? null);
    }),
    zscore: vi.fn(async (key: string, member: string) =>
      key === ladderKnownIpsKey(REALM, 'id-hmac')
        ? (account[member] ?? null)
        : null
    ),
  });
  const query = { realmId: REALM, identifierHmac: 'id-hmac', now: () => NOW };

  it('tells an IP the account signed in from in 30 days, one somebody of the realm did, and neither', async () => {
    const redis = redisWith(
      { 'own-ip': LATELY, 'shared-ip': LATELY, 'old-ip': LONG_AGO },
      { 'own-ip': LATELY, 'old-ip': LONG_AGO, 'unrecorded-ip': LATELY }
    );
    const ask = (endUserIpHmac: string) =>
      knownEndUserIp(redis, { ...query, endUserIpHmac });

    expect(await ask('own-ip')).toEqual({ inRealm: true, toAccount: true });
    expect(await ask('shared-ip')).toEqual({ inRealm: true, toAccount: false });
    expect(await ask('old-ip')).toEqual({ inRealm: false, toAccount: false });
    expect(await ask('other-ip')).toEqual({ inRealm: false, toAccount: false });
    // Recorded for the account alone, by a release before the realm's record.
    expect(await ask('unrecorded-ip')).toEqual({
      inRealm: false,
      toAccount: false,
    });
  });

  it('knows no IP when the exemption is off, and refuses a key part out of shape', async () => {
    const redis = redisWith({}, {});
    expect(
      await knownEndUserIp(redis, {
        ...query,
        endUserIpHmac: 'ip',
        knownIpMs: 0,
      })
    ).toEqual({
      inRealm: false,
      toAccount: false,
    });
    expect(redis.zscore).not.toHaveBeenCalled();
    expect(redis.hget).not.toHaveBeenCalled();
    await expect(
      knownEndUserIp(redis, {
        ...query,
        identifierHmac: 'a:b',
        endUserIpHmac: 'ip',
      })
    ).rejects.toThrow(/out of shape/);
  });

  it('rejects when Redis does not answer in time, so the caller fails closed', async () => {
    const redis = {
      zscore: vi.fn(() => new Promise<never>(() => undefined)),
      hget: vi.fn(async () => null),
    };
    await expect(
      knownEndUserIp(redis, { ...query, endUserIpHmac: 'ip', timeoutMs: 5 })
    ).rejects.toThrow(/timed out/);
  });
});
