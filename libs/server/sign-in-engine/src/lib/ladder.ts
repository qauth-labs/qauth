/**
 * THE FAILURE LADDER'S RULES (PRO-12, #615; ADR-017 Decision 7, NIST SP
 * 800-63B-4 §3.2.2): how many failures an authenticator gets before each
 * attempt must wait, how the wait grows, and when the hard action fires. The
 * store that counts (the auth server's is a Redis script in
 * `@qauth-labs/fastify-plugin-sign-in-engine`) applies them; this module only
 * says what they are, so every store and every test reads one source.
 *
 * A ladder counts the consecutive failures of one authenticator of one
 * account, keyed on the identifier's keyed HMAC whether or not an account
 * holds it. A success of that authenticator clears its counter and no other.
 */

/** The rules of one ladder. Times are in milliseconds. */
export interface LadderPolicy {
  /**
   * The consecutive counted failures with no wait: from this many on, the
   * next attempt waits. ADR-017 Decision 7: 5.
   */
  readonly freeFailures: number;
  /** The first wait, after the `freeFailures`-th failure; each further failure doubles it. */
  readonly firstWaitMs: number;
  /** The longest wait. ADR-017 Decision 7: 15 minutes. */
  readonly maxWaitMs: number;
  /**
   * The consecutive counted failures at which the hard action fires, or
   * `null` for a ladder with none (the email-code counter, ADR-017
   * Decision 5). NIST SP 800-63B-4 §3.2.2: at most 100.
   */
  readonly hardCeiling: number | null;
  /**
   * How long a successful sign-in from an end-user IP makes that IP known in
   * the realm: a known IP skips the wait of any identifier while fewer than
   * `knownIpFreeFailures` of the run's counted failures came from known IPs
   * and it has skips left (`knownIpDailySkips`), and every attempt of it still
   * counts toward the hard ceiling. The rule never asks which account the
   * sign-in was to, so an identifier with an account and one without get the
   * same answers from one IP. `0` for a
   * ladder with no exemption (a second factor: only a holder of the first
   * factor reaches it).
   */
  readonly knownIpMs: number;
  /**
   * The counted failures from known IPs that a run lets skip
   * the wait: once this many of its counted failures came from known IPs,
   * a known IP waits as any other address does (#968). Many clients can
   * share one address (a carrier or office NAT, a VPN exit, a reverse
   * proxy's own address while `TRUST_PROXY` is unset), so after one sign-in
   * of the owner an unbounded exemption let anyone behind it guess the
   * account's password with no wait, up to the hard ceiling within seconds.
   * Failures from addresses no one signed in from never use the bound up. `0` makes the
   * exemption skip nothing, as `knownIpMs` 0 does. With a hard ceiling and
   * an exemption, the waits a run's known-IP failures can skip are at most
   * the bound's longest ones before it, and their time must be no more than
   * the rest's, so a run reaches the ceiling in no less than half the time
   * it takes from addresses no one signed in from. ADR-017 Decision 7: 20.
   */
  readonly knownIpFreeFailures: number;
  /**
   * The waits one known IP may skip in {@link KNOWN_IP_SKIP_WINDOW_MS}, for
   * every identifier of the realm together: it is known for all of them, so
   * without this bound it could try many accounts with no wait. A success
   * gives none back. ADR-017 Decision 7: 20.
   */
  readonly knownIpDailySkips: number;
  /**
   * The consecutive counted failures from which a run is kept `retentionMs`
   * rather than `freeRetentionMs`: `freeFailures`, or more. A realm with fewer
   * free failures keeps the 5 of ADR-017 Decision 7 here (#1603): were its
   * runs kept long from their first wait, a spray that tries each made-up
   * identifier once would leave every key for `retentionMs` (#969).
   */
  readonly longRetentionFrom: number;
  /**
   * How long a run of `longRetentionFrom` counted failures or more is kept
   * after its last counted failure; each counted failure
   * starts it again. A run ends at a success, at the owner's reset, or after
   * its retention with no counted failure. ADR-017 Decision 7: 30 days.
   */
  readonly retentionMs: number;
  /**
   * How long a run of fewer than `longRetentionFrom` counted failures
   * is kept after its last counted failure: short, so a spray
   * of made-up identifiers, each tried a few times, leaves no key for long
   * (#969). Both retentions depend on the count alone, the same for
   * every identifier, held by an account or not, so the decay tells nothing
   * about who exists.
   *
   * A guesser who stays below that count gets `longRetentionFrom − 1` tries per
   * `freeRetentionMs`, and never meets the longest waits or the hard ceiling. So it is
   * at least `longRetentionFrom − 1` longest waits (no faster than the ladder's
   * steady pace) and, with a hard ceiling, long enough that those tries are
   * no more than the `hardCeiling − 1` a run can spend per `retentionMs`
   * without firing it; at most `retentionMs`. A counter only a holder of the
   * first factor reaches (a second factor) gains nothing from a short one and
   * sets it to `retentionMs`. ADR-017 Decision 7: 2 days.
   */
  readonly freeRetentionMs: number;
  /**
   * What a success does to the counter that reserved it: `clear` ends the
   * run (a correct answer of the authenticator the counter is for); `withdraw`
   * only takes the attempt back, for a counter of failures alone that a
   * success of something else must not reset (ADR-017 Decision 7: "counters of
   * failures alone take the attempt back"). A wait the attempt set stays.
   */
  readonly onSuccess: 'clear' | 'withdraw';
}

/** One day, in milliseconds. */
const DAY_MS = 86_400_000;

/** The time a known IP's skipped waits are counted over: one day from the first. */
export const KNOWN_IP_SKIP_WINDOW_MS = DAY_MS;

/**
 * The password ladder (ADR-017 Decision 7): from 5 consecutive failures the
 * next attempt waits 2^(n−5) seconds, capped at 15 minutes; 100 consecutive
 * counted failures fire the hard action; an IP with a successful sign-in in
 * the realm in the last 30 days skips the wait, 20 times a day over every
 * identifier, while fewer than 20 of
 * the run's counted failures came from such IPs, and from then on waits as
 * any other address does; a run is kept after its last counted failure 2 days while it has
 * fewer than 5, and 30 days once it has reached a wait. `development` may
 * relax these (ADR-008 §5); `staging` and `production` keep them.
 *
 * It is a realm's ladder until its admins make it stricter
 * ({@link realmPasswordLadder}), and the floor no realm goes below.
 */
export const PASSWORD_LADDER_POLICY: LadderPolicy = Object.freeze({
  freeFailures: 5,
  firstWaitMs: 1_000,
  maxWaitMs: 15 * 60_000,
  hardCeiling: 100,
  knownIpMs: 30 * DAY_MS,
  knownIpFreeFailures: 20,
  knownIpDailySkips: 20,
  longRetentionFrom: 5,
  retentionMs: 30 * DAY_MS,
  freeRetentionMs: 2 * DAY_MS,
  onSuccess: 'clear',
});

/**
 * The email-code ladder (ADR-017 Decisions 5 and 7, #638): the password's
 * ladder from 5 consecutive wrong codes, keyed on the same identifier HMAC
 * with a counter of its own, for addresses with and without an account. It
 * has no hard stop and never suppresses mail; a correct code outside a wait is
 * accepted and clears this counter alone. A wait delays the reset that the
 * password's disable relies on, by up to 15 minutes at a time, for an
 * end-user IP not known in the realm: a known one skips 20 waits a day.
 *
 * It has no bound on a run's failures from known IPs together. That bound
 * keeps the password's hard ceiling far off, and this ladder has none; here it
 * would only let anybody who can sign in to the realm use it up, from an IP of
 * their own, and hold the owner's reset behind the wait. Each IP's 20 a day
 * stay few beside the 10^6 or 10^8 values of a code. The engine hands this ladder the end-user
 * IP for a `recovery` code alone, and none while it verifies an address: an
 * account whose address is not proved has no owner whose IPs are known (the
 * send caps' exemption needs a verified account too).
 */
export const EMAIL_CODE_LADDER_POLICY: LadderPolicy = Object.freeze({
  freeFailures: 5,
  firstWaitMs: 1_000,
  maxWaitMs: 15 * 60_000,
  hardCeiling: null,
  knownIpMs: 30 * DAY_MS,
  knownIpFreeFailures: Number.MAX_SAFE_INTEGER,
  knownIpDailySkips: 20,
  longRetentionFrom: 5,
  retentionMs: 30 * DAY_MS,
  freeRetentionMs: 2 * DAY_MS,
  onSuccess: 'clear',
});

/**
 * The recovery-code ladder (#649; ADR-017 Decision 7, the second-factor row):
 * one counter of wrong recovery codes per account, keyed on the realm and the
 * user, shared by every transaction, client, transport and IP. The password's
 * ladder from 5 consecutive failures, with no known-IP exemption: only a
 * holder of the first factor reaches it, so the free failures are kept as
 * long as a run with a wait. The hard ceiling of 100 disables nothing (a code
 * carries 80 bits, and a stop would close the account's way back): it tells
 * the user and the operator, on every failure of the run from then on, which
 * the notice holds to once a day. A taken code clears the counter; a right
 * password never does.
 */
export const RECOVERY_CODE_LADDER_POLICY: LadderPolicy = Object.freeze({
  freeFailures: 5,
  firstWaitMs: 1_000,
  maxWaitMs: 15 * 60_000,
  hardCeiling: 100,
  knownIpMs: 0,
  knownIpFreeFailures: 0,
  knownIpDailySkips: 0,
  longRetentionFrom: 5,
  retentionMs: 30 * DAY_MS,
  freeRetentionMs: 30 * DAY_MS,
  onSuccess: 'clear',
});

/**
 * The TOTP ladder (#653; ADR-017 Decision 7, the second-factor row): one
 * counter of wrong TOTP codes per account, keyed on the realm and the user,
 * shared by every transaction, client, transport and IP. The password's
 * ladder from 5 consecutive failures, with no known-IP exemption, and its
 * free failures kept as long as a run with a wait, as the recovery codes'.
 * The hard ceiling of 100 fires the TOTP's hard action, which disables it
 * only while it is armed (the hosted pages are on, and the account keeps an
 * unused recovery code or another usable second factor). A right code clears
 * the counter; a right password never does.
 */
export const TOTP_LADDER_POLICY: LadderPolicy = Object.freeze({
  freeFailures: 5,
  firstWaitMs: 1_000,
  maxWaitMs: 15 * 60_000,
  hardCeiling: 100,
  knownIpMs: 0,
  knownIpFreeFailures: 0,
  knownIpDailySkips: 0,
  longRetentionFrom: 5,
  retentionMs: 30 * DAY_MS,
  freeRetentionMs: 30 * DAY_MS,
  onSuccess: 'clear',
});

/** What a realm sets of its password ladder (#1603): the numbers its admins may make stricter. */
export interface PasswordLadderThresholds {
  /** {@link LadderPolicy.freeFailures}: at most the {@link PASSWORD_LADDER_POLICY}'s. */
  readonly freeFailures: number;
  /** {@link LadderPolicy.maxWaitMs}: at least the {@link PASSWORD_LADDER_POLICY}'s. */
  readonly maxWaitMs: number;
}

/**
 * The password ladder of a realm (#1603, ADR-017 Decision 7): the
 * {@link PASSWORD_LADDER_POLICY} with the realm's free failures and longest
 * wait. With the ladder's own numbers it is that policy exactly.
 *
 * Every other number stays: the first wait and its doubling, the hard ceiling
 * (NIST SP 800-63B-4 §3.2.2), the known-IP exemption and the count from which
 * a run is kept long, so fewer free failures cost the store nothing. The short
 * retention alone follows the realm's longest wait, where it has to: a longer
 * wait would otherwise let a guesser who never gets a run kept long try faster
 * than one who climbs ({@link LadderPolicy.freeRetentionMs}).
 *
 * @throws Error for numbers looser than the {@link PASSWORD_LADDER_POLICY}'s,
 *   or a ladder that cannot hold: the caller refuses the round
 */
export function realmPasswordLadder(
  thresholds: PasswordLadderThresholds
): LadderPolicy {
  const { freeFailures, maxWaitMs } = thresholds;
  const floor = PASSWORD_LADDER_POLICY;
  if (
    !(freeFailures <= floor.freeFailures) ||
    !(maxWaitMs >= floor.maxWaitMs)
  ) {
    throw new Error(
      'ladder policy: a realm’s password ladder is looser than the floor'
    );
  }
  return Object.freeze(
    checkLadderPolicy({
      ...floor,
      freeFailures,
      maxWaitMs,
      freeRetentionMs: Math.max(
        floor.freeRetentionMs,
        (floor.longRetentionFrom - 1) * maxWaitMs
      ),
    })
  );
}

/** The largest doubling the wait is computed through: past it every wait is `maxWaitMs`. */
const MAX_DOUBLINGS = 40;

/**
 * The wait the `failures`-th consecutive counted failure sets for the next
 * attempt, in milliseconds: none below `freeFailures`, then `firstWaitMs`
 * doubled for each failure past it, capped at `maxWaitMs`. With the password
 * policy: the 5th failure sets 1 s, the 6th 2 s, the 15th and every later one
 * 15 minutes.
 */
export function ladderWaitMs(failures: number, policy: LadderPolicy): number {
  if (!Number.isFinite(failures) || failures < policy.freeFailures) return 0;
  const doublings = failures - policy.freeFailures;
  if (doublings >= MAX_DOUBLINGS) return policy.maxWaitMs;
  return Math.min(policy.firstWaitMs * 2 ** doublings, policy.maxWaitMs);
}

/**
 * The waits a run meets on its way from `from` consecutive counted failures to
 * `to`: the sum of the waits its failures `from` … `to − 1` set, in ms.
 */
function waitsBetween(from: number, to: number, policy: LadderPolicy): number {
  // Past MAX_DOUBLINGS every wait is the longest: those are counted at once.
  const capped = policy.freeFailures + MAX_DOUBLINGS;
  let total = 0;
  let n = Math.max(from, policy.freeFailures);
  for (; n < to && n < capped; n += 1) total += ladderWaitMs(n, policy);
  if (to > n) total += (to - n) * policy.maxWaitMs;
  return total;
}

/** Check a policy's numbers, so a store never runs a ladder that cannot hold. */
export function checkLadderPolicy(policy: LadderPolicy): LadderPolicy {
  const whole = (value: number, min: number) =>
    Number.isSafeInteger(value) && value >= min;
  if (!whole(policy.freeFailures, 1))
    throw new Error('ladder policy: freeFailures below 1');
  if (!whole(policy.firstWaitMs, 1))
    throw new Error('ladder policy: firstWaitMs below 1 ms');
  if (!whole(policy.maxWaitMs, policy.firstWaitMs)) {
    throw new Error('ladder policy: maxWaitMs below firstWaitMs');
  }
  if (
    policy.hardCeiling !== null &&
    !whole(policy.hardCeiling, policy.freeFailures)
  ) {
    throw new Error('ladder policy: hardCeiling below freeFailures');
  }
  if (!whole(policy.knownIpMs, 0))
    throw new Error('ladder policy: knownIpMs is not a time');
  if (!whole(policy.knownIpFreeFailures, 0)) {
    throw new Error('ladder policy: knownIpFreeFailures is not a count');
  }
  if (!whole(policy.knownIpDailySkips, 0)) {
    throw new Error('ladder policy: knownIpDailySkips is not a count');
  }
  // A known IP may be shared by many clients: it must not run free to the
  // hard ceiling (#968). Waits never shrink as a run climbs, so its
  // known-IP failures skip at most the `knownIpFreeFailures` waits just
  // below the ceiling; the run still meets every wait before those, and
  // they must be at least as long, so the ceiling takes at least half the
  // time it takes with no known IP.
  // A ladder with no exemption (`knownIpMs` 0) skips none.
  const skippable =
    policy.knownIpMs > 0
      ? Math.min(policy.knownIpFreeFailures, policy.hardCeiling ?? 0)
      : 0;
  if (
    policy.hardCeiling !== null &&
    waitsBetween(0, policy.hardCeiling - skippable, policy) <
      waitsBetween(policy.hardCeiling - skippable, policy.hardCeiling, policy)
  ) {
    throw new Error(
      'ladder policy: knownIpFreeFailures skips more than half the waits before the hard ceiling'
    );
  }
  if (!whole(policy.retentionMs, policy.maxWaitMs)) {
    throw new Error('ladder policy: retentionMs shorter than the longest wait');
  }
  if (!whole(policy.longRetentionFrom, policy.freeFailures)) {
    throw new Error('ladder policy: longRetentionFrom below freeFailures');
  }
  // Staying below the count a run is kept long from must not pay: its
  // `longRetentionFrom − 1` tries per `freeRetentionMs` are no faster than one
  // try per longest wait on the ladder...
  const freeFloor = Math.max(
    policy.maxWaitMs,
    (policy.longRetentionFrom - 1) * policy.maxWaitMs
  );
  if (!whole(policy.freeRetentionMs, freeFloor)) {
    throw new Error(
      'ladder policy: freeRetentionMs shorter than the free failures’ longest waits'
    );
  }
  // ...and, with a hard ceiling, no more than the `hardCeiling − 1` tries a
  // run may spend per `retentionMs` without firing it.
  if (
    policy.hardCeiling !== null &&
    (policy.longRetentionFrom - 1) * policy.retentionMs >
      (policy.hardCeiling - 1) * policy.freeRetentionMs
  ) {
    throw new Error(
      'ladder policy: freeRetentionMs gives more tries below the hard ceiling'
    );
  }
  if (policy.freeRetentionMs > policy.retentionMs) {
    throw new Error('ladder policy: freeRetentionMs longer than retentionMs');
  }
  if (policy.onSuccess !== 'clear' && policy.onSuccess !== 'withdraw') {
    throw new Error('ladder policy: onSuccess is neither clear nor withdraw');
  }
  return policy;
}
