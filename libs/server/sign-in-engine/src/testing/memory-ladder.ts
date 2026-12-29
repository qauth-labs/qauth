import type {
  LadderHook,
  LadderReservation,
  LadderSubject,
  LadderVerdict,
} from '../lib/hooks';
import {
  checkLadderPolicy,
  EMAIL_CODE_LADDER_POLICY,
  KNOWN_IP_SKIP_WINDOW_MS,
  type LadderPolicy,
  ladderWaitMs,
  PASSWORD_LADDER_POLICY,
  RECOVERY_CODE_LADDER_POLICY,
  TOTP_LADDER_POLICY,
} from '../lib/ladder';
import type { LadderCounter } from '../lib/ports';

/**
 * TEST SUPPORT — the failure ladder in memory, on a clock the test moves: the
 * rules of {@link LadderPolicy} as the auth server's Redis script applies them
 * (`@qauth-labs/fastify-plugin-sign-in-engine`'s `failure-ladder.ts`). One
 * counter per (realm, identifier HMAC, counter: a factor or the email codes)
 * and per (realm, user, recovery codes or TOTP), one known-IP list per (realm,
 * identifier HMAC). Not for production: nothing is shared between processes.
 */

/**
 * The key a ladder call names its subject by, in this ladder's maps and
 * accessors: the identifier HMAC, or `user:` and the user id. No HMAC holds a
 * colon, so the two never meet.
 */
export function memoryLadderSubject(subject: LadderSubject): string {
  if (subject.userId !== undefined) return `user:${subject.userId}`;
  if (subject.identifierHmac !== undefined) return subject.identifierHmac;
  throw new Error('memory ladder: a call names no subject');
}

/** One counter's state. */
export interface MemoryLadderRun {
  /** Consecutive counted failures of the run. */
  readonly failures: number;
  /** Until when an attempt waits, in epoch ms. */
  readonly waitUntil: number;
  /** The run's id: a success ends the run, and a later failure starts another. */
  readonly run: number;
  /**
   * When the run expires with no further counted failure, in epoch ms: its
   * last counted failure plus `freeRetentionMs` while it has fewer than
   * `longRetentionFrom`, plus `retentionMs` from then on, as the Redis script's
   * `PEXPIRE` sets it.
   */
  readonly expiresAt: number;
}

export interface MemoryLadder extends LadderHook {
  /**
   * The counter of `factor` for the identifier (or `user:` and a user id,
   * {@link memoryLadderSubject}), or `undefined` when no run is counted.
   */
  counter(
    realmId: string,
    identifierHmac: string,
    factor: LadderCounter
  ): MemoryLadderRun | undefined;
  /** The end-user IPs known to the identifier's account, with when each last signed in. */
  knownIps(
    realmId: string,
    identifierHmac: string
  ): ReadonlyMap<string, number>;
  /** Every reservation, in order: what a test counts instead of verifications. */
  readonly reservations: {
    readonly factor: LadderCounter;
    readonly outcome: 'reserved' | 'wait';
  }[];
}

/**
 * A ladder in memory over `now`, with `factorPolicy` for every factor (the
 * password's by default), `emailCodePolicy` for the email codes' counter,
 * `recoveryCodePolicy` for the recovery codes' and `totpPolicy` for the
 * TOTP's.
 */
export function createMemoryLadder(
  now: () => number,
  factorPolicy: LadderPolicy = PASSWORD_LADDER_POLICY,
  emailCodePolicy: LadderPolicy = EMAIL_CODE_LADDER_POLICY,
  recoveryCodePolicy: LadderPolicy = RECOVERY_CODE_LADDER_POLICY,
  totpPolicy: LadderPolicy = TOTP_LADDER_POLICY
): MemoryLadder {
  checkLadderPolicy(factorPolicy);
  checkLadderPolicy(emailCodePolicy);
  checkLadderPolicy(recoveryCodePolicy);
  checkLadderPolicy(totpPolicy);
  const policyOf = (counter: LadderCounter) =>
    counter === 'email_code'
      ? emailCodePolicy
      : counter === 'recovery_code'
        ? recoveryCodePolicy
        : counter === 'totp'
          ? totpPolicy
          : factorPolicy;
  /** A run, and how many of its counted failures came from known IPs (#968). */
  type Counter = MemoryLadderRun & { readonly knownIpFailures: number };
  const counters = new Map<string, Counter>();
  const known = new Map<string, Map<string, number>>();
  /** The last successful sign-in from an end-user IP in a realm, and its skipped waits per counter. */
  const networks = new Map<
    string,
    {
      seen: number;
      readonly skips: Map<LadderCounter, { since: number; count: number }>;
    }
  >();
  const reservations: MemoryLadder['reservations'] = [];
  let runs = 0;
  const counterKey = (realmId: string, hmac: string, factor: LadderCounter) =>
    `${realmId}\u0000${hmac}\u0000${factor}`;
  const knownKey = (realmId: string, hmac: string) => `${realmId}\u0000${hmac}`;
  const live = (key: string) => {
    const state = counters.get(key);
    if (state !== undefined && now() >= state.expiresAt) {
      counters.delete(key);
      return undefined;
    }
    return state;
  };

  return {
    reservations,
    counter: (realmId, hmac, factor) => {
      const state = live(counterKey(realmId, hmac, factor));
      return state === undefined
        ? undefined
        : {
            failures: state.failures,
            waitUntil: state.waitUntil,
            run: state.run,
            expiresAt: state.expiresAt,
          };
    },
    knownIps: (realmId, hmac) =>
      new Map(known.get(knownKey(realmId, hmac)) ?? []),
    async softThreshold({ realmId, counters: names, ...subject }) {
      const identifierHmac = memoryLadderSubject(subject as LadderSubject);
      return names.some((factor) => {
        const state = live(counterKey(realmId, identifierHmac, factor));
        return (
          state !== undefined && state.failures >= policyOf(factor).freeFailures
        );
      });
    },
    async reserve({
      realmId,
      factor,
      endUserIp,
      ...subject
    }): Promise<LadderVerdict> {
      const identifierHmac = memoryLadderSubject(subject as LadderSubject);
      const key = counterKey(realmId, identifierHmac, factor);
      const policy = policyOf(factor);
      const at = now();
      const network =
        endUserIp === undefined
          ? undefined
          : networks.get(knownKey(realmId, endUserIp));
      const knownIp =
        policy.knownIpMs > 0 &&
        network !== undefined &&
        at - network.seen < policy.knownIpMs;
      const state = live(key);
      // A known IP skips the wait only while fewer than the bound of the run's
      // counted failures came from known IPs (#968), as the Redis script.
      const knownIpFailures = state?.knownIpFailures ?? 0;
      const skip = () => {
        if (!knownIp || knownIpFailures >= policy.knownIpFreeFailures)
          return false;
        const used = network.skips.get(factor);
        const current =
          used === undefined || at - used.since >= KNOWN_IP_SKIP_WINDOW_MS
            ? { since: at, count: 0 }
            : used;
        if (current.count >= policy.knownIpDailySkips) return false;
        network.skips.set(factor, {
          since: current.since,
          count: current.count + 1,
        });
        return true;
      };
      if (state !== undefined && state.waitUntil > at && !skip()) {
        reservations.push({ factor, outcome: 'wait' });
        return {
          kind: 'wait',
          retryAfterSeconds: Math.ceil((state.waitUntil - at) / 1000),
        };
      }
      const failures = (state?.failures ?? 0) + 1;
      const run = state?.run ?? (runs += 1);
      // An exempt attempt never shortens a wait already set.
      const waitUntil = Math.max(
        at + ladderWaitMs(failures, policy),
        state?.waitUntil ?? 0
      );
      // The retention follows the count alone, as the Redis script's PEXPIRE.
      const retention =
        failures >= policy.longRetentionFrom
          ? policy.retentionMs
          : policy.freeRetentionMs;
      counters.set(key, {
        failures,
        waitUntil,
        run,
        expiresAt: at + retention,
        knownIpFailures: knownIpFailures + (knownIp ? 1 : 0),
      });
      reservations.push({ factor, outcome: 'reserved' });
      let settled = false;
      const reservation: LadderReservation = {
        kind: 'reserved',
        async settle(outcome, options) {
          if (settled) throw new Error('memory ladder: settled twice');
          settled = true;
          if (outcome === 'success') {
            const current = live(key);
            if (policy.onSuccess === 'clear') counters.delete(key);
            else if (current !== undefined && current.run === run) {
              if (current.failures <= 1) counters.delete(key);
              else
                counters.set(key, {
                  ...current,
                  failures: current.failures - 1,
                });
            }
            if (
              endUserIp !== undefined &&
              policy.knownIpMs > 0 &&
              options?.rememberIp !== false
            ) {
              const ips =
                known.get(knownKey(realmId, identifierHmac)) ??
                new Map<string, number>();
              ips.set(endUserIp, now());
              known.set(knownKey(realmId, identifierHmac), ips);
              const key = knownKey(realmId, endUserIp);
              const before = networks.get(key);
              if (before === undefined)
                networks.set(key, { seen: now(), skips: new Map() });
              else before.seen = now();
            }
            return { ceilingReached: false };
          }
          const current = live(key);
          if (outcome === 'withdrawn') {
            if (current !== undefined && current.run === run) {
              if (current.failures <= 1) counters.delete(key);
              else
                counters.set(key, {
                  ...current,
                  failures: current.failures - 1,
                });
            }
            return { ceilingReached: false };
          }
          return {
            ceilingReached:
              policy.hardCeiling !== null &&
              failures >= policy.hardCeiling &&
              current !== undefined &&
              current.run === run,
          };
        },
      };
      return reservation;
    },
  };
}
