/**
 * The fixed sign-in values the admin console shows read-only (#696, ADR-020
 * §2 B and §3): the authenticator app codes, what no realm sets of the
 * password failure ladder, and the bounds of what a realm does. They are set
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

/**
 * What no realm sets of the failure ladder of a password, whose wait grows with each wrong one; the
 * account is never locked. The realm sets when it starts and its longest wait.
 */
export interface LadderFacts {
  /** The first wait: each further wrong password doubles it, up to the realm's longest. */
  readonly firstWaitSeconds: number;
  /**
   * The wrong passwords in a row at which the password is disabled until its owner resets it,
   * while the hard action is armed (the hosted reset is on and the deployment can send the
   * notices). Past the free failures the bot challenge already comes before each attempt.
   */
  readonly hardCeiling: number;
}

/** The bounds of the realm's brute-force thresholds. */
export interface BruteForceFloor {
  /** The most wrong passwords in a row a realm may allow before the first wait. */
  readonly maxAttempts: number;
  /** The shortest a realm may make the longest wait. */
  readonly minLockoutSeconds: number;
  /** The longest a realm may make it. */
  readonly maxLockoutSeconds: number;
}

/** The generated file. */
export interface SignInFactsFile {
  readonly description: string;
  readonly totp: TotpFacts;
  readonly ladder: LadderFacts;
  readonly bruteForceFloor: BruteForceFloor;
}
