import {
  PASSWORD_LADDER_POLICY,
  TOTP_ALGORITHM,
  TOTP_DIGITS,
  TOTP_PERIOD_SECONDS,
  TOTP_TOLERANCE_STEPS,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  MAX_FAILED_LOGIN_ATTEMPTS,
  MIN_FAILED_LOGIN_LOCKOUT_SECONDS,
  MIN_FAILED_LOGIN_WINDOW_SECONDS,
} from '@qauth-labs/server-config';

/**
 * THE FIXED SIGN-IN VALUES THE ADMIN CONSOLE SHOWS (#696, ADR-020 §2 B and
 * §3): the authenticator app codes (SHA-1, six digits, 30 seconds), the
 * failure ladder that slows a password after its free failures, asks for the
 * bot challenge, and disables the password at its hard ceiling until a reset
 * (the account itself is never locked), and the brute-force floor a realm's thresholds stay
 * within. The server's code sets them, never a realm, so the console shows
 * them read-only, from a file this module writes
 * (`sign-in-facts-metadata.test.ts`, `pnpm nx test auth-server -- -u`).
 */

/** The generated file, from the repository root. */
export const SIGN_IN_FACTS_METADATA_PATH = 'libs/shared/admin-settings/src/lib/sign-in-facts.json';

/** The file's content: the shape `SignInFactsFile` of `@qauth-labs/shared-admin-settings` declares. */
export function signInFactsMetadata() {
  return {
    description:
      'The fixed sign-in values the admin console shows read-only (ADR-020 §2 B and §3): the authenticator app codes, the password failure ladder and the brute-force floor. Generated from the auth server; never edited by hand.',
    totp: {
      algorithm: TOTP_ALGORITHM,
      digits: TOTP_DIGITS,
      periodSeconds: TOTP_PERIOD_SECONDS,
      toleranceSteps: TOTP_TOLERANCE_STEPS,
    },
    ladder: {
      freeFailures: PASSWORD_LADDER_POLICY.freeFailures,
      firstWaitSeconds: PASSWORD_LADDER_POLICY.firstWaitMs / 1000,
      maxWaitSeconds: PASSWORD_LADDER_POLICY.maxWaitMs / 1000,
      hardCeiling: PASSWORD_LADDER_POLICY.hardCeiling,
    },
    bruteForceFloor: {
      maxAttempts: MAX_FAILED_LOGIN_ATTEMPTS,
      minWindowSeconds: MIN_FAILED_LOGIN_WINDOW_SECONDS,
      minLockoutSeconds: MIN_FAILED_LOGIN_LOCKOUT_SECONDS,
    },
  };
}

/** The file's text: `JSON.stringify` output with a final newline, as the other generated metadata. */
export function signInFactsMetadataText(): string {
  return `${JSON.stringify(signInFactsMetadata(), null, 2)}\n`;
}
