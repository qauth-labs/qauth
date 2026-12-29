import {
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH_FLOOR,
  PASSWORD_NORMALIZATION_NFC,
  PASSWORD_REJECTION_REASONS,
  type PasswordNormalization,
  type PasswordRejectionReason,
} from '@qauth-labs/shared-validation';

import type {
  BreachCheckFailure,
  BreachedPasswordCheck,
  NewPasswordCheck,
  PasswordUpdates,
} from './ports';
import { checkBreachList } from './steps/password';

/**
 * THE ONE CHECK OF A NEW PASSWORD (ADR-017 Decision 8, ADR-020 §3): the
 * realm's password policy, then its breach list. The engine's `new_password`
 * step (a registration, a reset, a forced update) and the set-up of an
 * account an admin created (#1388) both call it, so every new password meets
 * the same rules.
 */

/** What {@link checkNewPassword} decided. */
export type NewPasswordVerdict =
  /**
   * Refused: `reasons` are the policy's, or `blocklisted` for a password on
   * the realm's breach list, which `cause` tells apart for the audit.
   */
  | {
      readonly kind: 'rejected';
      readonly reasons: readonly PasswordRejectionReason[];
      readonly cause: 'password_rejected' | 'password_breached';
    }
  /**
   * Accepted: `password` is the NFC form to hash and `normalization` the
   * marker to store. `breachCheckFailed` names why the breach list could not
   * be read: a failed check accepts the password (no breach-list check ever
   * blocks, #635), and the caller records it.
   */
  | {
      readonly kind: 'accepted';
      readonly password: string;
      readonly normalization: PasswordNormalization;
      readonly breachCheckFailed?: BreachCheckFailure;
    };

/** What {@link checkNewPassword} reads. */
export interface NewPasswordPorts {
  readonly updates: Pick<PasswordUpdates, 'check'>;
  /** The realm's breach list; absent when the server checks none. */
  readonly breachCheck: BreachedPasswordCheck | undefined;
}

/**
 * The realm's minimum password length, as `updates` reads it, checked to be
 * an integer within the policy's bounds.
 *
 * @throws Error when the port answers anything else
 */
export async function readPasswordMinLength(
  updates: Pick<PasswordUpdates, 'minLength'>,
  realmId: string
): Promise<number> {
  const value = await updates.minLength(realmId);
  if (
    !Number.isInteger(value) ||
    value < PASSWORD_MIN_LENGTH_FLOOR ||
    value > PASSWORD_MAX_LENGTH
  ) {
    throw new Error('not a minimum password length');
  }
  return value;
}

/**
 * The policy's verdict on `password`, as `updates` answers it, checked to be
 * one: a refusal with known, distinct reasons, or an acceptance of an NFC
 * password.
 *
 * @throws Error when the port answers anything else
 */
export async function checkPasswordPolicy(
  updates: Pick<PasswordUpdates, 'check'>,
  input: {
    readonly realmId: string;
    readonly identifier: string;
    readonly password: string;
  }
): Promise<NewPasswordCheck> {
  const result = await updates.check(input);
  if (result?.kind === 'rejected') {
    const known = PASSWORD_REJECTION_REASONS as readonly unknown[];
    if (
      !Array.isArray(result.reasons) ||
      result.reasons.length === 0 ||
      !result.reasons.every((reason) => known.includes(reason)) ||
      new Set(result.reasons).size !== result.reasons.length
    ) {
      throw new Error('not a password policy refusal');
    }
    return result;
  }
  if (
    result?.kind !== 'accepted' ||
    typeof result.password !== 'string' ||
    result.normalization !== PASSWORD_NORMALIZATION_NFC
  ) {
    throw new Error('not a password policy check');
  }
  return result;
}

/**
 * Check a new password: the realm's password policy, with `identifier` as a
 * context word, then its breach list. A listed password is the blocklist's
 * refusal (NIST SP 800-63B-4 §3.1.1.2 counts breach corpora among the values
 * a verifier blocks); a breach check that fails accepts it.
 *
 * `policy` runs the policy check: the engine passes its store guard, which
 * turns a failing port into its own error. The breach list never throws.
 *
 * @throws whatever `policy` throws
 */
export async function checkNewPassword(
  ports: NewPasswordPorts,
  input: {
    readonly realmId: string;
    readonly identifier: string;
    readonly password: string;
  },
  policy: (
    check: () => Promise<NewPasswordCheck>
  ) => Promise<NewPasswordCheck> = (check) => check()
): Promise<NewPasswordVerdict> {
  const checked = await policy(() => checkPasswordPolicy(ports.updates, input));
  if (checked.kind === 'rejected') {
    return Object.freeze({
      kind: 'rejected',
      reasons: checked.reasons,
      cause: 'password_rejected',
    });
  }
  const breach = await checkBreachList(
    ports.breachCheck,
    input.realmId,
    checked.password
  );
  if (breach.kind === 'listed') {
    return Object.freeze({
      kind: 'rejected',
      reasons: Object.freeze(['blocklisted'] as const),
      cause: 'password_breached',
    });
  }
  return Object.freeze({
    kind: 'accepted',
    password: checked.password,
    normalization: checked.normalization,
    ...(breach.kind === 'failed' ? { breachCheckFailed: breach.failure } : {}),
  });
}
