/**
 * The fixed sign-in values the admin console shows read-only (#696, ADR-020
 * §2 B and §3): the authenticator app codes, the failure ladder that slows
 * every account, and the brute-force floor no realm goes below. They are set
 * in the auth server's code, never by a realm. Generated from it
 * (`apps/auth-server/src/app/helpers/sign-in-facts-metadata.ts`), never edited
 * by hand.
 */

/** The authenticator app (TOTP, RFC 6238) codes every realm takes. */
export interface TotpFacts {
  /** The HMAC: `SHA1`, the one every authenticator app reads. */
  readonly algorithm: string;
  readonly digits: number;
  readonly periodSeconds: number;
  /** The steps before and after now a code is still taken in. */
  readonly toleranceSteps: number;
}

/** The failure ladder of a password: the wait that grows with each wrong one; the account is never locked. */
export interface LadderFacts {
  /** The wrong passwords in a row an account has before the first wait. */
  readonly freeFailures: number;
  readonly firstWaitSeconds: number;
  /** The longest wait: the ladder doubles up to it. */
  readonly maxWaitSeconds: number;
  /**
   * The wrong passwords in a row at which the password is disabled until its owner resets it,
   * while the hard action is armed (the hosted reset is on and the deployment can send the
   * notices). Past the free failures the bot challenge already comes before each attempt.
   */
  readonly hardCeiling: number;
}

/** The bounds of the realm's brute-force thresholds. */
export interface BruteForceFloor {
  /** The most attempts a realm may allow in its window. */
  readonly maxAttempts: number;
  readonly minWindowSeconds: number;
  readonly minLockoutSeconds: number;
}

/** The generated file. */
export interface SignInFactsFile {
  readonly description: string;
  readonly totp: TotpFacts;
  readonly ladder: LadderFacts;
  readonly bruteForceFloor: BruteForceFloor;
}
