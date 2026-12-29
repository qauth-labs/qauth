/**
 * The per-account failure ladder (#615, ADR-017 Decision 7) over real Redis
 * and the migrated schema in real Postgres: the Lua scripts themselves, the
 * account directory and the hard action over the real repositories, and the
 * engine's password step on top, as the auth server builds them.
 *
 * Each case signs in to an account of its own, so the cases share the
 * containers and no counter. The ladder runs on a clock the test moves; the
 * engine's response-time floor sleeps for nothing.
 *
 * Requires Docker; skips locally without it, fails on CI (requireDockerOrSkip).
 */
import {
  type CacheClient,
  createRedisConnection,
} from '@qauth-labs/infra-cache';
import {
  createAdminGrantsRepository,
  createDatabase,
  createRealmsRepository,
  createUserCredentialsRepository,
  createUserRequiredActionsRepository,
  createUsersRepository,
  type DatabaseInstance,
} from '@qauth-labs/infra-db';
import { buildPasswordCredentialData } from '@qauth-labs/server-federation';
import { createPasswordHasher } from '@qauth-labs/server-password';
import {
  createSignInEngine,
  DEFAULT_SIGN_IN_POLICY,
  PASSWORD_LADDER_POLICY,
  type PasswordVerifier,
  realmPasswordLadder,
  RECOVERY_CODE_LADDER_POLICY,
  type RoundContext,
  type RoundResult,
  type SignInEngine,
  SignInStoreUnavailableError,
} from '@qauth-labs/server-sign-in-engine';
import { STEP_NAMES, STEP_URNS } from '@qauth-labs/server-step-grammar';
import {
  applyQauthMigrations,
  requireDockerOrSkip,
  type StartedPostgres,
  type StartedRedis,
  startPostgresContainer,
  startRedisContainer,
} from '@qauth-labs/shared-testing';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { createRepositoryAccountDirectory } from './account-directory';
import {
  createRedisFailureLadder,
  ladderAccountCounterKey,
  ladderCounterKey,
  ladderKnownIpsKey,
  type LadderRedis,
} from './failure-ladder';
import {
  createCookieSecretIdentifierDigest,
  END_USER_IP_HMAC_LABEL,
} from './identifier-digest';
import { createPasswordAttempts } from './password-attempts';
import {
  createHardActionArming,
  createPasswordHardAction,
  type HardActionCredentials,
} from './password-hard-action';
import { createArgon2PasswordVerifier } from './password-verifier';

const PASSWORD = 'a long passphrase nobody guesses 2026';
const COOKIE_SECRET = 'the realm cookie secret, 32 byte';
const KNOWN_IP = '203.0.113.7';
const OTHER_IP = '198.51.100.9';
const QUARTER_HOUR = 15 * 60_000;

/** A signer that hands out the realm's cookie secret, a fresh copy each time (the digest zeroes it). */
const signer = {
  getCookieSecrets: async () => ({
    current: { kid: 'cookie-1', secret: Buffer.from(COOKIE_SECRET) },
    previous: null,
  }),
};
const identifierDigest = createCookieSecretIdentifierDigest(signer, 'local');
const ipDigest = createCookieSecretIdentifierDigest(
  signer,
  'local',
  END_USER_IP_HMAC_LABEL
);

const silent = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
};

describe('the failure ladder over real Redis and Postgres', () => {
  let dockerUp = false;
  let postgres: StartedPostgres | undefined;
  let redisContainer: StartedRedis | undefined;
  let database: DatabaseInstance | undefined;
  let redis: CacheClient | undefined;
  let engine: SignInEngine;
  let realmId: string;
  let seed: (identifier: string) => Promise<string>;
  let userCredentials: ReturnType<typeof createUserCredentialsRepository>;
  let buildEngine: (
    ladderRedis: LadderRedis,
    timeoutMs?: number
  ) => SignInEngine;
  let ladderRedis: LadderRedis;
  /** Every verification the engine ran, the dummy one included. */
  const verified = { count: 0 };
  /** The ladder's clock. */
  let now = Date.UTC(2026, 10, 1);
  /** Whether the hosted reset is on: with the notice below, it arms the hard action. */
  let hostedReset = false;
  /** The hard action's view of the repository, as the auth server builds it. */
  const hardActionCredentials = (): HardActionCredentials => ({
    findByRealmProviderSub: (...args) =>
      userCredentials.findByRealmProviderSub(...args),
    setDisabledAt: (
      realm,
      providerType,
      externalSub,
      disabledAt,
      expectedPasswordHash
    ) =>
      userCredentials.setDisabledAt(
        realm,
        providerType,
        externalSub,
        disabledAt,
        undefined,
        {
          expectedPasswordHash,
        }
      ),
    recordDisabledNotice: (...args) =>
      userCredentials.recordDisabledNotice(...args),
    clearDisabledAt: (...args) => userCredentials.clearDisabledAt(...args),
  });
  const notices = {
    canSend: async () => true,
    passwordDisabled: vi.fn(async () => true),
  };

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    [postgres, redisContainer] = await Promise.all([
      startPostgresContainer(),
      startRedisContainer(),
    ]);
    await applyQauthMigrations(postgres.connectionString);
    database = createDatabase({ connectionString: postgres.connectionString });
    redis = createRedisConnection({
      url: redisContainer.connectionUrl,
      logger: silent,
    });
    ladderRedis = redis;
    const { db } = database;
    // Cheap Argon2id: the cases run a few hundred verifications.
    const hasher = createPasswordHasher({
      memoryCost: 1024,
      timeCost: 1,
      parallelism: 1,
    });
    const users = createUsersRepository(db);
    userCredentials = createUserCredentialsRepository(db);
    realmId = (
      await createRealmsRepository(db).create({ name: 'failure-ladder' })
    ).id;
    const hash = await hasher.hashPassword(PASSWORD);
    seed = async (identifier) => {
      const user = await users.create(
        { realmId, enabled: true },
        {
          providerType: 'password',
          externalSub: identifier,
          credentialData: buildPasswordCredentialData(hash, true, null),
        }
      );
      return user.id;
    };

    const inner = createArgon2PasswordVerifier(hasher, silent);
    const passwords: PasswordVerifier = {
      verify: async (stored, presented) => {
        verified.count += 1;
        return inner.verify(stored, presented);
      },
      verifyDecoy: async (presented) => {
        verified.count += 1;
        return inner.verifyDecoy(presented);
      },
    };
    const arming = { hostedReset: () => hostedReset, notices };
    const armed = createHardActionArming(arming);
    buildEngine = (store, timeoutMs) =>
      createSignInEngine({
        accounts: createRepositoryAccountDirectory(
          {
            users,
            userCredentials,
            adminGrants: createAdminGrantsRepository(db),
            userRequiredActions: createUserRequiredActionsRepository(db),
          },
          silent,
          { hardActionArmed: armed }
        ),
        passwords,
        policy: { read: async () => DEFAULT_SIGN_IN_POLICY },
        identifierDigest,
        requireVerifiedAccount: true,
        hooks: {
          ladder: createRedisFailureLadder(store, {
            ipDigest,
            now: () => now,
            ...(timeoutMs === undefined ? {} : { timeoutMs }),
          }),
        },
        passwordHardAction: createPasswordHardAction({
          credentials: hardActionCredentials(),
          arming,
          log: silent,
        }),
        clock: { now: () => Date.now(), sleep: async () => undefined },
      });
    engine = buildEngine(redis);
  }, 180_000);

  afterAll(async () => {
    redis?.disconnect();
    await database?.close();
    await Promise.all([postgres?.stop(), redisContainer?.stop()]);
  });

  // A transport that does not serve the bot challenge (#643): past the free
  // failures it meets the wait and the 429 alone.
  const context = (endUserIp?: string): RoundContext => ({
    realm: { id: realmId },
    client: { id: 'native-app' },
    serves: STEP_NAMES.filter((name) => name !== 'captcha'),
    ...(endUserIp === undefined ? {} : { endUserIp }),
    audit: async () => undefined,
  });

  /** One round of its own transaction: the identifier and the password at once. */
  const attempt = (identifier: string, password: string, endUserIp?: string) =>
    engine.advance(
      null,
      {
        step: STEP_URNS.password,
        fields: { password, login_hint: identifier },
      },
      context(endUserIp)
    );

  const isThrottled = (result: RoundResult) =>
    result.kind === 'refused' && result.reason === 'throttled';
  const isRefusedCredential = (result: RoundResult) =>
    result.kind === 'step' &&
    result.offer.current.error === 'invalid_credentials';

  const disabledAt = async (identifier: string) =>
    (
      await userCredentials.findByRealmProviderSub(
        realmId,
        'password',
        identifier
      )
    )?.disabledAt ?? null;

  /** The ladder's counter of the identifier's password, as Redis holds it. */
  const counter = async (identifier: string) => {
    const hmac = await identifierDigest({ realmId, identifier });
    return redis?.hgetall(ladderCounterKey(realmId, hmac, 'password'));
  };

  /** `count` wrong passwords, a quarter of an hour apart, so no wait holds one back. */
  const failSpaced = async (
    identifier: string,
    count: number,
    endUserIp?: string
  ) => {
    for (let i = 0; i < count; i += 1) {
      expect(
        isRefusedCredential(await attempt(identifier, 'wrong', endUserIp))
      ).toBe(true);
      now += QUARTER_HOUR;
    }
  };

  it('lets 200 parallel wrong passwords, each in its own transaction, reach the verifier no more often than 200 sent one at a time', async (testCtx) => {
    if (!dockerUp) return testCtx.skip();
    await seed('parallel@example.com');
    await seed('sequential@example.com');

    const beforeParallel = verified.count;
    const parallel = await Promise.all(
      Array.from({ length: 200 }, () =>
        attempt('parallel@example.com', 'wrong')
      )
    );
    const parallelVerified = verified.count - beforeParallel;

    const beforeSequential = verified.count;
    for (let i = 0; i < 200; i += 1)
      await attempt('sequential@example.com', 'wrong');
    const sequentialVerified = verified.count - beforeSequential;

    expect(parallelVerified).toBeLessThanOrEqual(sequentialVerified);
    // On a clock that does not move, both stop at the free failures.
    expect(sequentialVerified).toBe(PASSWORD_LADDER_POLICY.freeFailures);
    expect(parallel.filter(isThrottled)).toHaveLength(200 - parallelVerified);
  });

  it('refuses an attempt inside the wait without verifying or counting it, the right password included', async (testCtx) => {
    if (!dockerUp) return testCtx.skip();
    await seed('wait@example.com');
    for (let i = 0; i < PASSWORD_LADDER_POLICY.freeFailures; i += 1) {
      expect(
        isRefusedCredential(await attempt('wait@example.com', 'wrong'))
      ).toBe(true);
    }
    const before = verified.count;
    const refused = await attempt('wait@example.com', PASSWORD);
    expect(refused).toMatchObject({
      kind: 'refused',
      reason: 'throttled',
      retryAfterSeconds: 1,
    });
    expect(verified.count).toBe(before);
    expect(await counter('wait@example.com')).toMatchObject({ n: '5' });

    // Once the wait is over the right password signs in, and clears the counter.
    now += 1_000;
    expect(await attempt('wait@example.com', PASSWORD)).toMatchObject({
      kind: 'complete',
    });
    expect(await counter('wait@example.com')).toEqual({});
  });

  it('disables the password at the 100th counted failure only while the hard action is armed', async (testCtx) => {
    if (!dockerUp) return testCtx.skip();
    await seed('armed@example.com');
    await seed('unarmed@example.com');
    notices.passwordDisabled.mockClear();

    hostedReset = true;
    try {
      await failSpaced('armed@example.com', 99);
      expect(await disabledAt('armed@example.com')).toBeNull();
      await failSpaced('armed@example.com', 1);
      expect(await disabledAt('armed@example.com')).toEqual(expect.any(Number));
      expect(notices.passwordDisabled).toHaveBeenCalledTimes(1);
      // Disabled: the right password is refused like a wrong one.
      expect(
        isRefusedCredential(await attempt('armed@example.com', PASSWORD))
      ).toBe(true);
    } finally {
      hostedReset = false;
    }

    await failSpaced('unarmed@example.com', 100);
    expect(await disabledAt('unarmed@example.com')).toBeNull();
    expect(notices.passwordDisabled).toHaveBeenCalledTimes(1);
    now += QUARTER_HOUR;
    expect(await attempt('unarmed@example.com', PASSWORD)).toMatchObject({
      kind: 'complete',
    });
  });

  it('ignores a disabled mark while the hard action is unarmed: the user signs in, and the mark is cleared', async (testCtx) => {
    if (!dockerUp) return testCtx.skip();
    await seed('marked@example.com');
    await userCredentials.setDisabledAt(
      realmId,
      'password',
      'marked@example.com',
      Date.now()
    );

    // Armed, the mark holds: the right password is refused.
    hostedReset = true;
    try {
      expect(
        isRefusedCredential(await attempt('marked@example.com', PASSWORD))
      ).toBe(true);
    } finally {
      hostedReset = false;
    }
    expect(await disabledAt('marked@example.com')).toEqual(expect.any(Number));

    // Unarmed, it is ignored, and the sign-in clears it.
    expect(await attempt('marked@example.com', PASSWORD)).toMatchObject({
      kind: 'complete',
    });
    expect(await disabledAt('marked@example.com')).toBeNull();
  });

  it('lets a known IP skip the wait below 20 counted failures and makes it wait from then on as any other address, to the 100th only through the waits (#968)', async (testCtx) => {
    if (!dockerUp) return testCtx.skip();
    const bound = PASSWORD_LADDER_POLICY.knownIpFreeFailures;
    expect(bound).toBe(20);
    now += 86_400_000;
    await seed('known@example.com');
    expect(
      await attempt('known@example.com', PASSWORD, KNOWN_IP)
    ).toMatchObject({
      kind: 'complete',
    });

    hostedReset = true;
    try {
      // The clock stands still: 200 parallel guesses from the known IP, each in
      // its own transaction, get the bound's 20 through and no more.
      const burst = await Promise.all(
        Array.from({ length: 200 }, () =>
          attempt('known@example.com', 'wrong', KNOWN_IP)
        )
      );
      expect(burst.filter(isRefusedCredential)).toHaveLength(bound);
      expect(burst.filter(isThrottled)).toHaveLength(200 - bound);
      expect(await counter('known@example.com')).toMatchObject({
        n: String(bound),
      });

      // From the bound on, the known IP gets the wait any other address gets,
      // the right password included, and nothing is counted.
      const wait = {
        kind: 'refused',
        reason: 'throttled',
        retryAfterSeconds: QUARTER_HOUR / 1000,
      };
      expect(
        await attempt('known@example.com', PASSWORD, KNOWN_IP)
      ).toMatchObject(wait);
      expect(
        await attempt('known@example.com', 'wrong', OTHER_IP)
      ).toMatchObject(wait);
      expect(await counter('known@example.com')).toMatchObject({
        n: String(bound),
      });

      // The only way on to the 100th is to let each wait pass.
      let waited = 0;
      let counted = bound;
      while (counted < 100) {
        expect(await disabledAt('known@example.com')).toBeNull();
        const result = await attempt('known@example.com', 'wrong', KNOWN_IP);
        if (result.kind === 'refused' && result.reason === 'throttled') {
          const ms = result.retryAfterSeconds * 1000;
          expect(ms).toBeGreaterThan(0);
          now += ms;
          waited += ms;
          continue;
        }
        expect(isRefusedCredential(result)).toBe(true);
        counted += 1;
      }
      expect(await counter('known@example.com')).toMatchObject({ n: '100' });
      expect(await disabledAt('known@example.com')).toEqual(expect.any(Number));
      // The waits the 20th to the 99th failures set, 15 minutes each: 20 hours.
      expect(waited).toBe((100 - bound) * QUARTER_HOUR);
    } finally {
      hostedReset = false;
    }
  });

  it('counts only known IPs’ failures toward the bound: a guesser elsewhere cannot keep the owner out (#968)', async (testCtx) => {
    if (!dockerUp || redis === undefined) return testCtx.skip();
    const bound = PASSWORD_LADDER_POLICY.knownIpFreeFailures;
    now += 86_400_000;
    await seed('known-owner@example.com');
    expect(
      await attempt('known-owner@example.com', PASSWORD, KNOWN_IP)
    ).toMatchObject({
      kind: 'complete',
    });
    // A guesser at another address climbs past the bound through the waits.
    let counted = 0;
    while (counted < bound + 5) {
      const result = await attempt(
        'known-owner@example.com',
        'wrong',
        OTHER_IP
      );
      if (result.kind === 'refused' && result.reason === 'throttled') {
        now += result.retryAfterSeconds * 1000;
        continue;
      }
      expect(isRefusedCredential(result)).toBe(true);
      counted += 1;
    }
    expect(
      isThrottled(await attempt('known-owner@example.com', 'wrong', OTHER_IP))
    ).toBe(true);
    const run = await counter('known-owner@example.com');
    expect(run).toMatchObject({ n: String(bound + 5) });
    expect(run).not.toHaveProperty('k');

    // Inside that wait the owner's known IP is still exempt: a typo, then the right password.
    expect(
      isRefusedCredential(
        await attempt('known-owner@example.com', 'wrong', KNOWN_IP)
      )
    ).toBe(true);
    expect(await counter('known-owner@example.com')).toMatchObject({
      n: String(bound + 6),
      k: '1',
    });
    expect(
      await attempt('known-owner@example.com', PASSWORD, KNOWN_IP)
    ).toMatchObject({
      kind: 'complete',
    });
    expect(await counter('known-owner@example.com')).toEqual({});
  });

  it('answers an account and an address without one alike over 10 wrong passwords, from an IP the account signed in from', async (testCtx) => {
    if (!dockerUp) return testCtx.skip();
    const network = '203.0.113.61';
    await seed('alike-held@example.com');
    expect(
      await attempt('alike-held@example.com', PASSWORD, network)
    ).toMatchObject({
      kind: 'complete',
    });

    const answers = async (identifier: string) => {
      const seen: unknown[] = [];
      for (let i = 0; i < 10; i += 1) {
        const result = await attempt(identifier, 'wrong', network);
        seen.push(
          result.kind === 'refused'
            ? {
                reason: result.reason,
                wait:
                  'retryAfterSeconds' in result
                    ? result.retryAfterSeconds
                    : undefined,
              }
            : { kind: result.kind }
        );
      }
      return seen;
    };
    const held = await answers('alike-held@example.com');
    expect(await answers('alike-unheld@example.com')).toEqual(held);
  });

  it('keeps a known IP’s skipped waits for a reset’s code, whatever other known IPs tried', async (testCtx) => {
    if (!dockerUp || redis === undefined) return testCtx.skip();
    now += 86_400_000;
    const ladder = createRedisFailureLadder(redis, {
      ipDigest,
      now: () => now,
    });
    const reserve = (identifierHmac: string, endUserIp: string) =>
      ladder.reserve({
        realmId,
        identifierHmac,
        factor: 'email_code',
        endUserIp,
      });
    const others = ['203.0.113.81', '203.0.113.82'];
    for (const [i, ip] of [KNOWN_IP, ...others].entries()) {
      const verdict = await reserve(`signed-in-${i}`, ip);
      if (verdict.kind !== 'reserved')
        throw new Error('expected a reservation');
      await verdict.settle('success');
    }
    // Two other known IPs use up every skip of theirs on the owner's counter.
    for (const ip of others) {
      while ((await reserve('owner-code', ip)).kind === 'reserved');
    }
    expect(await reserve('owner-code', OTHER_IP)).toMatchObject({
      kind: 'wait',
    });
    expect(await reserve('owner-code', KNOWN_IP)).toMatchObject({
      kind: 'reserved',
    });
  });

  it('still clears the run on a success from a known IP past its bound, which then skips the wait again (#968)', async (testCtx) => {
    if (!dockerUp) return testCtx.skip();
    const bound = PASSWORD_LADDER_POLICY.knownIpFreeFailures;
    now += 86_400_000;
    await seed('known-cleared@example.com');
    expect(
      await attempt('known-cleared@example.com', PASSWORD, KNOWN_IP)
    ).toMatchObject({
      kind: 'complete',
    });
    for (let i = 0; i < bound; i += 1) {
      expect(
        isRefusedCredential(
          await attempt('known-cleared@example.com', 'wrong', KNOWN_IP)
        )
      ).toBe(true);
    }
    expect(
      isThrottled(
        await attempt('known-cleared@example.com', PASSWORD, KNOWN_IP)
      )
    ).toBe(true);

    // Once the wait is over the owner signs in from the known IP: the run ends.
    now += QUARTER_HOUR;
    expect(
      await attempt('known-cleared@example.com', PASSWORD, KNOWN_IP)
    ).toMatchObject({
      kind: 'complete',
    });
    expect(await counter('known-cleared@example.com')).toEqual({});
    // Its skipped waits are counted over a day, whatever the run.
    now += 86_400_000;
    for (let i = 0; i < bound; i += 1) {
      expect(
        isRefusedCredential(
          await attempt('known-cleared@example.com', 'wrong', KNOWN_IP)
        )
      ).toBe(true);
    }
    expect(await counter('known-cleared@example.com')).toMatchObject({
      n: String(bound),
    });
  });

  it('counts an attempt made outside the engine on the same ladder as the engine’s', async (testCtx) => {
    if (!dockerUp || redis === undefined) return testCtx.skip();
    await seed('shared@example.com');
    const gate = createPasswordAttempts({
      identifierDigest,
      ladder: createRedisFailureLadder(redis, { ipDigest, now: () => now }),
      hardAction: createPasswordHardAction({
        credentials: hardActionCredentials(),
        arming: { hostedReset: () => false },
        log: silent,
      }),
      hardActionArmed: async () => false,
      log: silent,
    });
    for (let i = 0; i < 3; i += 1) await attempt('shared@example.com', 'wrong');
    for (let i = 0; i < 2; i += 1) {
      const reserved = await gate.reserve({
        realmId,
        identifier: 'shared@example.com',
      });
      if (reserved.kind !== 'reserved')
        throw new Error('expected a reservation');
      await reserved.failed(async () => null);
    }
    expect(isThrottled(await attempt('shared@example.com', PASSWORD))).toBe(
      true
    );
    expect(
      await gate.reserve({ realmId, identifier: 'shared@example.com' })
    ).toMatchObject({
      kind: 'wait',
    });
  });

  it('keeps a counter 2 days after its last failure below the free failures and 30 days once it has reached a wait, the same keys and times whether or not an account holds the identifier (#969)', async (testCtx) => {
    if (!dockerUp || redis === undefined) return testCtx.skip();
    const cache = redis;
    await seed('held@example.com');
    const identifiers = ['held@example.com', 'unheld@example.com'] as const;
    const hmacs = await Promise.all(
      identifiers.map((identifier) => identifierDigest({ realmId, identifier }))
    );
    /** The identifier's ladder keys, by what follows its hash tag, with each one's TTL in ms. */
    const keysOf = async (hmac: string) => {
      const prefix = `sign-in-ladder:{${realmId}:${hmac}}:`;
      const keys = (await cache.keys(`${prefix}*`)).sort();
      return Promise.all(
        keys.map(async (key) => ({
          key: key.slice(prefix.length),
          ttl: await cache.pttl(key),
        }))
      );
    };
    /** Each TTL is at most `ms`, and at most a minute short of it: the call took no longer. */
    const expectTtls = (kept: { key: string; ttl: number }[], ms: number) => {
      expect(kept.map(({ key }) => key)).toEqual(['password']);
      for (const { ttl } of kept) {
        expect(ttl).toBeLessThanOrEqual(ms);
        expect(ttl).toBeGreaterThan(ms - 60_000);
      }
    };

    /** One wrong password at each identifier. */
    const failEach = async () => {
      for (const identifier of identifiers) {
        expect(isRefusedCredential(await attempt(identifier, 'wrong'))).toBe(
          true
        );
      }
    };
    /** Cut every key of both identifiers to 10 s, so the next failure must set its TTL again. */
    const shorten = async () => {
      for (const hmac of hmacs) {
        for (const key of await cache.keys(
          `sign-in-ladder:{${realmId}:${hmac}}:*`
        )) {
          await cache.pexpire(key, 10_000);
        }
      }
    };

    // The clock stands still: no wait holds an attempt back below the free failures.
    for (let i = 0; i < PASSWORD_LADDER_POLICY.freeFailures - 2; i += 1)
      await failEach();
    await shorten();
    await failEach();
    const runs = await Promise.all(
      identifiers.map((identifier) => counter(identifier))
    );
    for (const run of runs) expect(run).toMatchObject({ n: '4' });
    for (const hmac of hmacs) {
      expectTtls(await keysOf(hmac), PASSWORD_LADDER_POLICY.freeRetentionMs);
    }

    // The failure that sets the first wait keeps the run, now 30 days after it.
    await shorten();
    await failEach();
    for (const [i, identifier] of identifiers.entries()) {
      expect(await counter(identifier)).toMatchObject({
        n: '5',
        run: runs[i]?.['run'],
      });
    }
    for (const hmac of hmacs)
      expectTtls(await keysOf(hmac), PASSWORD_LADDER_POLICY.retentionMs);

    // Once the wait is over, each further failure keeps the run 30 days after it.
    now += PASSWORD_LADDER_POLICY.firstWaitMs;
    await shorten();
    await failEach();
    for (const [i, identifier] of identifiers.entries()) {
      expect(await counter(identifier)).toMatchObject({
        n: '6',
        run: runs[i]?.['run'],
      });
    }
    for (const hmac of hmacs)
      expectTtls(await keysOf(hmac), PASSWORD_LADDER_POLICY.retentionMs);
  });

  it('runs a realm’s own ladder in the script: its first wait, its retention, and a longest wait shortened while one runs (#1603)', async (testCtx) => {
    if (!dockerUp || redis === undefined) return testCtx.skip();
    const cache = redis;
    const DAY_MS = 86_400_000;
    let maxWaitMs = DAY_MS;
    const ladder = createRedisFailureLadder(cache, {
      ipDigest,
      now: () => now,
      realmLadderPolicyOf: async () =>
        realmPasswordLadder({ freeFailures: 2, maxWaitMs }),
    });
    const identifierHmac = await identifierDigest({
      realmId,
      identifier: 'strict@example.com',
    });
    const attempt = async () => {
      const verdict = await ladder.reserve({
        realmId,
        identifierHmac,
        factor: 'password',
      });
      if (verdict.kind === 'wait') return verdict.retryAfterSeconds;
      await verdict.settle('failure');
      return 0;
    };
    const keptDays = async () =>
      (await cache.pttl(
        ladderCounterKey(realmId, identifierHmac, 'password')
      )) / DAY_MS;

    // The first wait comes after 2 failures; the long retention only at the 5th.
    expect(await attempt()).toBe(0);
    expect(await attempt()).toBe(0);
    expect(await attempt()).toBe(1);
    expect(await keptDays()).toBeCloseTo(4, 1);
    let wait = 1;
    for (; wait < DAY_MS / 1_000; wait = await attempt()) now += wait * 1_000;
    expect(await keptDays()).toBeCloseTo(30, 1);

    // An admin who goes back to 15 minutes ends the day-long wait.
    now += 60_000;
    expect(await attempt()).toBe(DAY_MS / 1_000 - 60);
    maxWaitMs = 15 * 60_000;
    expect(await attempt()).toBe(14 * 60);
    now += 14 * 60_000;
    expect(await attempt()).toBe(0);
  });

  it('lets Redis drop a counter that never reached a wait once its short retention passes, and keeps one that did (#969)', async (testCtx) => {
    if (!dockerUp || redis === undefined) return testCtx.skip();
    const cache = redis;
    // Times Redis can let pass in a test: 4 free failures, a 50 ms longest wait,
    // a 300 ms free retention and the 30-day retention. The known-IP time is a
    // value of its own (7 days), so the script cannot read it in a retention's
    // place unseen; no hard ceiling, whose rule a 300 ms free retention fails.
    const ladder = createRedisFailureLadder(cache, {
      ipDigest,
      now: () => now,
      policies: {
        password: {
          ...PASSWORD_LADDER_POLICY,
          firstWaitMs: 1,
          maxWaitMs: 50,
          freeRetentionMs: 300,
          knownIpMs: 7 * 86_400_000,
          hardCeiling: null,
        },
      },
    });
    const keyOf = async (identifier: string) =>
      ladderCounterKey(
        realmId,
        await identifierDigest({ realmId, identifier }),
        'password'
      );
    const fail = async (identifier: string, times: number) => {
      const identifierHmac = await identifierDigest({ realmId, identifier });
      for (let i = 0; i < times; i += 1) {
        const verdict = await ladder.reserve({
          realmId,
          identifierHmac,
          factor: 'password',
        });
        if (verdict.kind !== 'reserved')
          throw new Error('expected a reservation');
        await verdict.settle('failure');
        now += 50;
      }
    };
    const free = await keyOf('free-only@example.com');
    const waited = await keyOf('waited@example.com');
    await fail(
      'free-only@example.com',
      PASSWORD_LADDER_POLICY.freeFailures - 1
    );
    await fail('waited@example.com', PASSWORD_LADDER_POLICY.freeFailures);
    expect(await cache.pttl(free)).toBeLessThanOrEqual(300);
    const waitedTtl = await cache.pttl(waited);
    expect(waitedTtl).toBeLessThanOrEqual(PASSWORD_LADDER_POLICY.retentionMs);
    expect(waitedTtl).toBeGreaterThan(
      PASSWORD_LADDER_POLICY.retentionMs - 60_000
    );

    await vi.waitFor(async () => expect(await cache.exists(free)).toBe(0), {
      timeout: 5_000,
      interval: 50,
    });
    expect(await cache.hgetall(waited)).toMatchObject({ n: '5' });
  });

  it('keeps an account’s known IPs 30 days from its last successful sign-in, as before (#969)', async (testCtx) => {
    if (!dockerUp || redis === undefined) return testCtx.skip();
    await seed('known-retention@example.com');
    expect(
      isRefusedCredential(
        await attempt('known-retention@example.com', 'wrong', KNOWN_IP)
      )
    ).toBe(true);
    expect(
      await attempt('known-retention@example.com', PASSWORD, KNOWN_IP)
    ).toMatchObject({
      kind: 'complete',
    });
    const hmac = await identifierDigest({
      realmId,
      identifier: 'known-retention@example.com',
    });
    const ttl = await redis.pttl(ladderKnownIpsKey(realmId, hmac));
    expect(ttl).toBeLessThanOrEqual(PASSWORD_LADDER_POLICY.knownIpMs);
    expect(ttl).toBeGreaterThan(PASSWORD_LADDER_POLICY.knownIpMs - 60_000);
    // The success ended the run: no counter is kept.
    expect(await counter('known-retention@example.com')).toEqual({});
  });

  it('keeps the wrong recovery codes on one counter of the account, whatever the IP: no known IP skips it and a right password leaves it (#649)', async (testCtx) => {
    if (!dockerUp || redis === undefined) return testCtx.skip();
    const cache = redis;
    const userId = await seed('recovery-ladder@example.com');
    const ladder = createRedisFailureLadder(cache, {
      ipDigest,
      now: () => now,
    });
    const reserve = (endUserIp: string) =>
      ladder.reserve({ realmId, userId, factor: 'recovery_code', endUserIp });
    // The free failures, from two addresses: one counter.
    for (let i = 0; i < RECOVERY_CODE_LADDER_POLICY.freeFailures; i += 1) {
      const verdict = await reserve(i % 2 === 0 ? KNOWN_IP : OTHER_IP);
      if (verdict.kind !== 'reserved')
        throw new Error('expected a reservation');
      expect(await verdict.settle('failure')).toEqual({
        ceilingReached: false,
      });
    }
    const key = ladderAccountCounterKey(realmId, userId, 'recovery_code');
    expect(key).toBe(
      `sign-in-ladder:{${realmId}:user:${userId}}:recovery_code`
    );
    expect(await cache.hgetall(key)).toMatchObject({ n: '5' });
    // The right password, from the address it makes known, ends its own run
    // only: the next code from that address still waits.
    expect(
      await attempt('recovery-ladder@example.com', PASSWORD, KNOWN_IP)
    ).toMatchObject({
      kind: 'complete',
    });
    expect(await cache.hgetall(key)).toMatchObject({ n: '5' });
    expect(await reserve(KNOWN_IP)).toEqual({
      kind: 'wait',
      retryAfterSeconds: 1,
    });
    expect(await reserve(OTHER_IP)).toEqual({
      kind: 'wait',
      retryAfterSeconds: 1,
    });
    // The account's counter knows no IP: no known-IP key of it is written.
    expect(
      await cache.exists(ladderKnownIpsKey(realmId, `user:${userId}`))
    ).toBe(0);
    expect(
      await ladder.softThreshold?.({
        realmId,
        userId,
        counters: ['recovery_code'],
      })
    ).toBe(true);
  });

  it('keeps no address in any Redis key or value', async (testCtx) => {
    if (!dockerUp || redis === undefined) return testCtx.skip();
    const keys = await redis.keys('*');
    expect(keys.length).toBeGreaterThan(0);
    const stored: string[] = [...keys];
    for (const key of keys) {
      const type = await redis.type(key);
      if (type === 'hash')
        stored.push(...Object.values(await redis.hgetall(key)));
      if (type === 'zset') stored.push(...(await redis.zrange(key, 0, -1)));
    }
    const text = stored.join('\n');
    for (const forbidden of ['@example.com', KNOWN_IP, OTHER_IP]) {
      expect(text).not.toContain(forbidden);
    }
  });

  it('refuses the round before any credential is checked when Redis is stopped', async (testCtx) => {
    if (!dockerUp) return testCtx.skip();
    await seed('down@example.com');
    // A container of the case's own: on the run's shared server, `stop()`
    // only empties the suite's logical databases and the server keeps
    // answering, so the store would never go down.
    const stopped = await startRedisContainer({ privateContainer: true });
    const client = createRedisConnection({
      url: stopped.connectionUrl,
      logger: silent,
      maxRetriesPerRequest: 0,
    });
    try {
      // Reachable once, so the failure is the stop and not a bad address.
      expect(await client.ping()).toBe('PONG');
      await stopped.stop();
      engine = buildEngine(client, 1_000);
      const lookups = vi.spyOn(userCredentials, 'findByRealmProviderSub');
      const before = verified.count;
      const result = await attempt('down@example.com', PASSWORD);
      expect(result).toMatchObject({ kind: 'refused', reason: 'unavailable' });
      expect(verified.count).toBe(before);
      expect(lookups).not.toHaveBeenCalled();
      lookups.mockRestore();

      const gate = createPasswordAttempts({
        identifierDigest,
        ladder: createRedisFailureLadder(client, {
          ipDigest,
          timeoutMs: 1_000,
        }),
        hardAction: createPasswordHardAction({
          credentials: hardActionCredentials(),
          arming: { hostedReset: () => false },
          log: silent,
        }),
        hardActionArmed: async () => false,
        log: silent,
      });
      await expect(
        gate.reserve({
          realmId,
          identifier: 'down@example.com',
          endUserIp: KNOWN_IP,
        })
      ).rejects.toBeInstanceOf(SignInStoreUnavailableError);
    } finally {
      engine = buildEngine(ladderRedis);
      client.disconnect();
    }
  });
});
