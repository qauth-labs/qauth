import {
  EMAIL_CODE_PURPOSES,
  grammarStep,
  isStepName,
  type OfferedStep,
  type StepParams,
} from '@qauth-labs/server-step-grammar';
import { z } from 'zod';

import {
  EMAIL_CODE_HMAC_PATTERN,
  EMAIL_CODE_MAX_WRONG_ANSWERS,
  EMAIL_CODE_SALT_PATTERN,
  emailCodeLength,
  type HeldEmailCode,
} from './email-code';
import {
  PASSKEY_REGISTRATION_MAX_LENGTH,
  TOTP_SEALED_MAX_LENGTH,
} from './ports';
import type { SignInFlow } from './round';

/**
 * THE SIGN-IN TRANSACTION: what the engine keeps between the rounds of one
 * sign-in. The transport stores it (the interaction record of the
 * Interaction API, the `auth_session` state of the FiPA endpoint) and hands
 * it back on the next round; the engine never stores anything itself.
 *
 * It holds no policy (the MFA policy is read on every round, ADR-017
 * Decision 4), no answer, no password, no code and no account state: only the
 * realm and the client it is for, when it began, who it is for, what it
 * proved, the HMAC of an email code it mailed (#638), whether the password
 * it proved was on the realm's breach list (#635), whether it is a
 * registration (#640) or a password reset (#642), and the bot challenge it
 * offered or passed (#643).
 *
 * It is not sealed: whoever can write it can claim any subject and any
 * verified step. The transport must keep it server-side, under an
 * unguessable handle bound to the realm and the client, and never hand it to
 * the client to bring back. The engine checks only that it is well formed,
 * of the round's realm and client, and no older than
 * {@link SIGN_IN_TRANSACTION_MAX_AGE_MS}.
 */

/** The transaction format. A transaction of another version is refused, which ends it. */
export const SIGN_IN_TRANSACTION_VERSION = 1;

/**
 * The longest a transaction lives, from round 0, in milliseconds: two hours,
 * the longest `INTERACTION_TTL` allows. An older one ends. A transport ends
 * its transactions sooner by its own rules (the FiPA `auth_session` lives ten
 * minutes); this bound is the engine's backstop.
 */
export const SIGN_IN_TRANSACTION_MAX_AGE_MS = 2 * 60 * 60 * 1000;

/**
 * How far in the future a transaction's start may lie, in milliseconds: the
 * clocks of two nodes of one deployment differ by a little. One further ahead
 * is no transaction the engine wrote.
 */
export const SIGN_IN_TRANSACTION_CLOCK_SKEW_MS = 60 * 1000;

/** The most verified steps one transaction holds; a sign-in proves a handful. */
const MAX_VERIFIED_STEPS = 16;

export interface SignInTransaction {
  readonly v: typeof SIGN_IN_TRANSACTION_VERSION;
  /** The realm the transaction is for: a round of another realm ends it. */
  readonly realmId: string;
  /** The client the transaction is for: a round of another client ends it. */
  readonly clientId: string;
  /** When round 0 began, in epoch milliseconds: the transaction's age counts from it. */
  readonly createdAt: number;
  /**
   * The identifier, checked and normalised: the first one the transaction
   * was given. It never changes; a different one ends the transaction, and so
   * does any one brought after a discoverable factor fixed the subject
   * without one.
   */
  readonly identifier?: string;
  /** The user the first factor proved. It never changes; another user's proof ends the transaction. */
  readonly subject?: string;
  /**
   * Every step whose answer the engine accepted, in order, with the params
   * it was offered with: the input of the step grammar's `transactionAmr`.
   */
  readonly verified: readonly OfferedStep[];
  /** When the last authenticator succeeded, in epoch milliseconds: the `auth_time` of a completed sign-in. */
  readonly authTime?: number;
  /**
   * The email code this transaction mailed and still waits for (#638): its
   * salt and keyed HMAC, never the code, when it was issued, and the wrong
   * answers the transaction counted, which a new code keeps. Gone once the
   * code is answered right; a code answered right is no factor, so it moves
   * no `authTime`.
   */
  readonly emailCode?: HeldEmailCode;
  /**
   * The password this transaction proved is on the realm's breach list
   * (#635): the sign-in completes only once a new password is set (the
   * `new_password` step with `update_required` among the verified steps). Set
   * by the password step, since QAuth keeps only the hash and can check a
   * password only when the person types it.
   */
  readonly breachedPassword?: true;
  /**
   * The account held an `update_password` required action when this
   * transaction read it (#635): the sign-in completes only once this
   * transaction set a new password, even if another sign-in updates the
   * password, and so removes the action, meanwhile. Set at rule 8.
   */
  readonly updatePasswordRequired?: true;
  /**
   * The time the forced update of this transaction left the account's other
   * sign-ins ended at (`PasswordReplacement.endedBefore`), in epoch
   * milliseconds: that cutoff is not for this transaction.
   */
  readonly ownPasswordChange?: number;
  /**
   * The upstream identity provider this transaction last sent the person to
   * (#639): only its callback may complete the transaction. Once that
   * callback proved the account, `address` is the address the provider gave,
   * which rule 8 verifies with an emailed code when the account is not
   * verified (a provider whose verified switch is off).
   */
  readonly upstream?: {
    readonly provider: string;
    readonly address?: string;
    /** The proof showed a sign-in that happened just then, not a session at the provider. */
    readonly fresh?: true;
  };
  /**
   * What a wallet's credential proved, when one signed the person in (#620):
   * no step of the grammar proves it, so `verified` names none, and it adds no
   * `amr` value. The completed sign-in carries it.
   */
  readonly wallet?: WalletSignIn;
  /**
   * The flow, when it is not a sign-in: `register` for a registration
   * (#640), set at round 0 from the request's `prompt=create`; `reset` for
   * the owner's password reset (#642), set at round 0 by a transport that
   * starts one, or by the answer to the `password_reset` step a sign-in's
   * password step offered. Once set it never changes; a round of another
   * flow ends the transaction. A switch between a sign-in and a registration
   * (#1079) starts a new transaction of the other flow instead.
   *
   * A reset's subject is fixed by its mailbox, an emailed code that is no
   * factor: it holds a subject with no `authTime` until another
   * authenticator the account holds is proved.
   */
  readonly flow?: SignInFlow;
  /**
   * The bot challenge this transaction offered and waits for (#643): the
   * `captcha` step's params as they were offered (a proof of work's puzzle,
   * or a hosted provider's name and site key). An answer is read against
   * them, never against params computed anew, and they are dropped at the
   * answer, right or wrong: a puzzle is solved once.
   */
  readonly captcha?: StepParams<'captcha'>;
  /**
   * A bot challenge was passed and no credential has been checked since
   * (#643): the next credential round may go on while a soft threshold asks
   * for a challenge. Checking a credential (a password, a code) spends it,
   * right or wrong, so each attempt under a soft threshold costs a
   * challenge; a round a limiter or the ladder refuses before the credential
   * is checked leaves it.
   */
  readonly captchaPassed?: true;
  /**
   * The id of the recovery-code set this transaction issued and showed,
   * waiting for the person to confirm they saved it (#649): rule 8 offers
   * `recovery_codes` until they do, and the confirmation names this set, so
   * a set another sign-in put in its place is never confirmed instead. The
   * codes themselves are kept nowhere, so a round that brings no
   * confirmation issues a new set, which replaces the one shown.
   */
  readonly recoveryCodesShown?: string;
  /**
   * The WebAuthn ceremony this transaction holds (#651): the step it was
   * offered for, the key the port keeps it under, the params (and, for
   * `webauthn_create`, the personal data) it was offered with, and when it
   * began. A round that offers the step again sends the same params while
   * the ceremony is young; an answer is read against them and verified under
   * the key, and the ceremony is dropped once verified, right or wrong: a
   * challenge is answered once.
   */
  readonly ceremony?: HeldCeremony;
  /**
   * The passkey enrolment of this sign-in (#651): `declined` once the person
   * went on without one, or the binding could not go ahead (the offer is not
   * made again); `bound` once a passkey was bound to the account, which owes
   * a first set of recovery codes; or the registration the port verified,
   * held while the account's mailbox is proved before it is bound.
   */
  readonly passkeyEnrolment?: PasskeyEnrolment;
  /**
   * The TOTP set-up of this sign-in (#653): the new secret as the port sealed
   * it (a `data_at_rest` ciphertext, never the secret in clear), shown again
   * by every round that offers `totp_setup`; and, once a first code was valid
   * for it, the time step that code matched, held while the account's
   * mailbox is proved before the secret is bound. Dropped at the binding.
   */
  readonly totpEnrolment?: TotpEnrolment;
  /**
   * The account credential the `webauthn_get` step proved (#1064), when the
   * port named it: whether that passkey is new decides whether a factor this
   * transaction binds is new too.
   */
  readonly passkeyCredential?: string;
  /**
   * The new credentials this transaction bound (#1064): a passkey or an
   * authenticator app bound after a sign-in that proved only the password.
   * The completed sign-in names them, with the new ones it proved, for the
   * browser session.
   */
  readonly newCredentials?: readonly string[];
  /**
   * The unclaimed account this transaction's mailbox proof ends (#641;
   * ADR-017 Decision 8, amended 2026-12-15). Set only once the mailbox code
   * is taken, in a registration or a reset of an address; the transaction
   * then goes on as the registration of a new address, `new_password` next,
   * and names no subject until that account is created. The account is
   * ended once the new password passes, just before the address's new
   * account is written, so a person who leaves before it loses nothing.
   */
  readonly unclaimedProved?: UnclaimedProof;
  /**
   * This transaction created its subject (#1506): a registration once its
   * account is written, or a sign-in whose upstream provider's proof created
   * one. The person is then asked for their profile details before it
   * completes, whether or not one is required. A registration of an address
   * holds a subject with no `authTime` from then on.
   */
  readonly newAccount?: true;
}

/** The assurance levels a wallet's credential can establish above `low`. */
export const WALLET_ASSURANCE_LEVELS = Object.freeze([
  'substantial',
  'high',
] as const);

/** What a wallet's credential proved beside the account: see {@link SignInTransaction.wallet}. */
export interface WalletSignIn {
  /** The verifier profile the credential was checked under. */
  readonly verifierProfile: string;
  /** The assurance the credential and its issuer established; absent when none above `low`. */
  readonly assuranceLevel?: (typeof WALLET_ASSURANCE_LEVELS)[number];
}

/** What a transaction holds of the unclaimed account its proof ends: see {@link SignInTransaction.unclaimedProved}. */
export interface UnclaimedProof {
  readonly userId: string;
}

/** The most new credentials one transaction binds: a passkey and an authenticator app, at most. */
export const MAX_NEW_CREDENTIALS = 4;

/** What a transaction holds of its TOTP set-up: see {@link SignInTransaction.totpEnrolment}. */
export interface TotpEnrolment {
  readonly sealed: string;
  readonly step?: number;
}

/** The steps whose params carry a WebAuthn ceremony (#651). */
export const CEREMONY_STEPS = Object.freeze([
  'webauthn_get',
  'webauthn_create',
] as const);
export type CeremonyStep = (typeof CEREMONY_STEPS)[number];

/** A WebAuthn ceremony a transaction holds: see {@link SignInTransaction.ceremony}. */
export interface HeldCeremony {
  readonly step: CeremonyStep;
  /** The port's key for it: 32 random bytes, base64url. */
  readonly key: string;
  readonly params: StepParams<CeremonyStep>;
  /** For `webauthn_create`: the step's personal data, as it was offered. */
  readonly personal?: Readonly<Record<string, unknown>>;
  /** When it began, in epoch milliseconds. */
  readonly startedAt: number;
}

/** What a transaction holds of its passkey enrolment: see {@link SignInTransaction.passkeyEnrolment}. */
export type PasskeyEnrolment =
  | 'declined'
  | 'bound'
  | { readonly registration: string };

/** The key of a held ceremony: 32 bytes, base64url without padding. */
export const CEREMONY_KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** What binds a transaction to its sign-in: its realm, its client, when it began, and its flow. */
export interface SignInTransactionBinding {
  readonly realmId: string;
  readonly clientId: string;
  readonly createdAt: number;
  readonly flow?: SignInFlow;
}

/** A transaction that holds nothing yet: the state before round 0. */
export function newSignInTransaction(
  binding: SignInTransactionBinding
): SignInTransaction {
  return Object.freeze({
    v: SIGN_IN_TRANSACTION_VERSION,
    realmId: binding.realmId,
    clientId: binding.clientId,
    createdAt: binding.createdAt,
    verified: Object.freeze([]),
    ...(binding.flow === undefined ? {} : { flow: binding.flow }),
  });
}

const verifiedStepSchema = z
  .strictObject({ step: z.string().max(64), params: z.unknown() })
  .superRefine((value, context) => {
    if (!isStepName(value.step)) {
      context.addIssue({
        code: 'custom',
        message: 'not a step of the grammar',
      });
      return;
    }
    if (!grammarStep(value.step).params.safeParse(value.params).success) {
      context.addIssue({
        code: 'custom',
        message: 'params outside the step’s schema',
      });
    }
  })
  .transform((value) => value as OfferedStep);

/**
 * The longest `client_id` a transaction holds: the authorization request's
 * bound, which leaves room for a Client ID Metadata Document URL. A shorter
 * bound would end every sign-in of a client whose URL id is longer, at its
 * second round.
 */
const SIGN_IN_CLIENT_ID_MAX_LENGTH = 2048;

/** A held email code as the transaction stores it: a length its purpose takes, a count below the burn. */
const heldEmailCodeSchema = z
  .strictObject({
    purpose: z.enum(EMAIL_CODE_PURPOSES),
    length: z.union([z.literal(6), z.literal(8)]),
    salt: z.string().regex(EMAIL_CODE_SALT_PATTERN),
    hmac: z.string().regex(EMAIL_CODE_HMAC_PATTERN),
    issuedAt: z.int().nonnegative(),
    wrongAnswers: z
      .int()
      .min(0)
      .max(EMAIL_CODE_MAX_WRONG_ANSWERS - 1),
  })
  .refine(
    (held) =>
      held.length === emailCodeLength(held.purpose, { afterPassword: true }) ||
      held.length === emailCodeLength(held.purpose, { afterPassword: false }),
    { message: 'a length its purpose does not take' }
  );

/**
 * The stored form of a transaction, for the transport to check what it
 * reads back. The engine parses every transaction it is given with it, and a
 * transaction it refuses ends.
 */
export const signInTransactionSchema = z.strictObject({
  v: z.literal(SIGN_IN_TRANSACTION_VERSION),
  realmId: z.string().min(1).max(255),
  clientId: z.string().min(1).max(SIGN_IN_CLIENT_ID_MAX_LENGTH),
  createdAt: z.int().nonnegative(),
  identifier: z.string().min(3).max(254).optional(),
  subject: z.string().min(1).max(64).optional(),
  verified: z.array(verifiedStepSchema).max(MAX_VERIFIED_STEPS),
  authTime: z.int().positive().optional(),
  emailCode: heldEmailCodeSchema.optional(),
  breachedPassword: z.literal(true).optional(),
  updatePasswordRequired: z.literal(true).optional(),
  ownPasswordChange: z.int().positive().optional(),
  upstream: z
    .strictObject({
      provider: z.string().regex(/^[a-z][a-z0-9_]{0,62}$/),
      address: z.string().min(3).max(254).optional(),
      fresh: z.literal(true).optional(),
    })
    .optional(),
  wallet: z
    .strictObject({
      verifierProfile: z.string().min(1).max(128),
      assuranceLevel: z.enum(WALLET_ASSURANCE_LEVELS).optional(),
    })
    .optional(),
  flow: z.enum(['register', 'reset']).optional(),
  captcha: z
    .unknown()
    .refine((value) => grammarStep('captcha').params.safeParse(value).success, {
      message: 'params outside the captcha step’s schema',
    })
    .transform((value) => value as StepParams<'captcha'>)
    .optional(),
  captchaPassed: z.literal(true).optional(),
  recoveryCodesShown: z.string().min(1).max(128).optional(),
  ceremony: z
    .strictObject({
      step: z.enum(CEREMONY_STEPS),
      key: z.string().regex(CEREMONY_KEY_PATTERN),
      params: z.unknown(),
      personal: z.record(z.string(), z.unknown()).optional(),
      startedAt: z.int().nonnegative(),
    })
    .superRefine((held, context) => {
      const step = grammarStep(held.step);
      if (!step.params.safeParse(held.params).success) {
        context.addIssue({
          code: 'custom',
          message: 'params outside the step’s schema',
        });
      }
      // The personal data of a registration is what it was offered with; an
      // assertion's comes from the round.
      if (
        held.step === 'webauthn_create'
          ? !step.personal.safeParse(held.personal).success
          : held.personal !== undefined
      ) {
        context.addIssue({
          code: 'custom',
          message: 'personal data outside the step’s schema',
        });
      }
    })
    .transform((held) => held as HeldCeremony)
    .optional(),
  passkeyEnrolment: z
    .union([
      z.literal('declined'),
      z.literal('bound'),
      z.strictObject({
        registration: z.string().min(1).max(PASSKEY_REGISTRATION_MAX_LENGTH),
      }),
    ])
    .optional(),
  totpEnrolment: z
    .strictObject({
      sealed: z.string().min(1).max(TOTP_SEALED_MAX_LENGTH),
      step: z.int().nonnegative().optional(),
    })
    .optional(),
  passkeyCredential: z.string().min(1).max(64).optional(),
  newCredentials: z
    .array(z.string().min(1).max(64))
    .min(1)
    .max(MAX_NEW_CREDENTIALS)
    .optional(),
  unclaimedProved: z
    .strictObject({ userId: z.string().min(1).max(64) })
    .optional(),
  newAccount: z.literal(true).optional(),
});

/**
 * Parse a stored transaction; `null` when it is not well formed. A well-formed
 * one is not thereby one the engine wrote: see the module doc.
 */
export function readSignInTransaction(
  value: unknown
): SignInTransaction | null {
  const parsed = signInTransactionSchema.safeParse(value);
  if (!parsed.success) return null;
  const {
    realmId,
    clientId,
    createdAt,
    identifier,
    subject,
    verified,
    authTime,
    emailCode,
    breachedPassword,
    updatePasswordRequired,
    ownPasswordChange,
    upstream,
    wallet,
    flow,
    captcha,
    captchaPassed,
    recoveryCodesShown,
    ceremony,
    passkeyEnrolment,
    totpEnrolment,
    passkeyCredential,
    newCredentials,
    unclaimedProved,
    newAccount,
  } = parsed.data;
  // An auth_time without a subject, or a subject without one, is no state the
  // engine writes. (A subject without an identifier is: a discoverable factor
  // names the account by itself.) A reset's mailbox fixes its subject with no
  // auth_time (#642): an emailed code is no factor.
  if (authTime !== undefined && subject === undefined) return null;
  // A registration by passkey (#655) creates its account at its ceremony,
  // which signs nobody in: a subject with no identifier and no auth_time.
  const registeredByPasskey =
    flow === 'register' &&
    identifier === undefined &&
    subject !== undefined &&
    authTime === undefined &&
    verified.some((step) => step.step === 'webauthn_create');
  // A registration of an address that created its account (#1506) goes on to
  // the person's profile details, and signs nobody in either.
  const registeredByAddress =
    flow === 'register' &&
    newAccount === true &&
    identifier !== undefined &&
    verified.some((step) => step.step === 'new_password');
  if (
    subject !== undefined &&
    authTime === undefined &&
    flow !== 'reset' &&
    !registeredByPasskey &&
    !registeredByAddress
  ) {
    return null;
  }
  // An account is this transaction's own only once it is written: by a
  // registration, a reset that ended an unclaimed account and registered its
  // address, or an upstream provider's proof (#1506).
  if (
    newAccount === true &&
    (subject === undefined ||
      !verified.some((step) =>
        flow === undefined
          ? step.step === 'upstream'
          : step.step === 'new_password' || step.step === 'webauthn_create'
      ))
  ) {
    return null;
  }
  // A reset names its account by the address it proves, and never goes out
  // to an upstream provider (#642).
  if (flow === 'reset' && identifier === undefined && subject !== undefined)
    return null;
  if (flow === 'reset' && upstream !== undefined) return null;
  // Only a password that proved the subject is checked against a breach list.
  if (breachedPassword === true && subject === undefined) return null;
  // A required action is read only once a factor fixed the subject.
  if (updatePasswordRequired === true && subject === undefined) return null;
  if (ownPasswordChange !== undefined && subject === undefined) return null;
  // The provider's address is kept only once its callback fixed the subject.
  if (
    (upstream?.address !== undefined || upstream?.fresh === true) &&
    subject === undefined
  ) {
    return null;
  }
  // A wallet's credential signs in, and proves the account by itself: no
  // provider, no registration and no reset stands beside it.
  if (
    wallet !== undefined &&
    (subject === undefined ||
      authTime === undefined ||
      flow !== undefined ||
      upstream !== undefined)
  ) {
    return null;
  }
  // A registration never goes out to an upstream provider (#640).
  if (flow === 'register' && upstream !== undefined) return null;
  // A recovery-code set is issued only to the account a factor proved (#649),
  // or that a registration by passkey created (#655).
  if (
    recoveryCodesShown !== undefined &&
    (subject === undefined || (authTime === undefined && !registeredByPasskey))
  ) {
    return null;
  }
  // A passkey is offered for enrolment only to the account a factor proved
  // (#651), and so is its registration ceremony.
  if (
    passkeyEnrolment !== undefined &&
    (subject === undefined || authTime === undefined)
  ) {
    return null;
  }
  // A registration's own ceremony (#655) comes before its account: no
  // subject, no identifier.
  const registrationCeremony =
    flow === 'register' && subject === undefined && identifier === undefined;
  if (
    ceremony?.step === 'webauthn_create' &&
    (subject === undefined || authTime === undefined) &&
    !registrationCeremony
  ) {
    return null;
  }
  // A TOTP is set up only for the account a factor proved (#653).
  if (
    totpEnrolment !== undefined &&
    (subject === undefined || authTime === undefined)
  ) {
    return null;
  }
  // A passkey names its credential only once it proved the subject, and a
  // new credential is bound only to the account a factor proved (#1064).
  if (
    (passkeyCredential !== undefined || newCredentials !== undefined) &&
    (subject === undefined || authTime === undefined)
  ) {
    return null;
  }
  // An unclaimed account is ended only by the mailbox code of a registration
  // or a reset of its address (#641), before any factor and any subject: the
  // new account is its successor, never the account ended.
  if (
    unclaimedProved !== undefined &&
    (flow === undefined ||
      identifier === undefined ||
      subject !== undefined ||
      authTime !== undefined ||
      upstream !== undefined ||
      !verified.some((step) => step.step === 'email_code'))
  ) {
    return null;
  }
  return freezeTransaction({
    v: SIGN_IN_TRANSACTION_VERSION,
    realmId,
    clientId,
    createdAt,
    ...(identifier === undefined ? {} : { identifier }),
    ...(subject === undefined ? {} : { subject }),
    verified,
    ...(authTime === undefined ? {} : { authTime }),
    ...(emailCode === undefined ? {} : { emailCode }),
    ...(breachedPassword === undefined ? {} : { breachedPassword }),
    ...(updatePasswordRequired === undefined ? {} : { updatePasswordRequired }),
    ...(ownPasswordChange === undefined ? {} : { ownPasswordChange }),
    ...(upstream === undefined
      ? {}
      : {
          upstream: {
            provider: upstream.provider,
            ...(upstream.address === undefined
              ? {}
              : { address: upstream.address }),
            ...(upstream.fresh === true ? { fresh: true as const } : {}),
          },
        }),
    ...(wallet === undefined
      ? {}
      : {
          wallet: {
            verifierProfile: wallet.verifierProfile,
            ...(wallet.assuranceLevel === undefined
              ? {}
              : { assuranceLevel: wallet.assuranceLevel }),
          },
        }),
    ...(flow === undefined ? {} : { flow }),
    ...(captcha === undefined ? {} : { captcha }),
    ...(captchaPassed === undefined ? {} : { captchaPassed }),
    ...(recoveryCodesShown === undefined ? {} : { recoveryCodesShown }),
    ...(ceremony === undefined ? {} : { ceremony }),
    ...(passkeyEnrolment === undefined ? {} : { passkeyEnrolment }),
    ...(totpEnrolment === undefined
      ? {}
      : {
          totpEnrolment: {
            sealed: totpEnrolment.sealed,
            ...(totpEnrolment.step === undefined
              ? {}
              : { step: totpEnrolment.step }),
          },
        }),
    ...(passkeyCredential === undefined ? {} : { passkeyCredential }),
    ...(newCredentials === undefined ? {} : { newCredentials }),
    ...(unclaimedProved === undefined
      ? {}
      : { unclaimedProved: { userId: unclaimedProved.userId } }),
    ...(newAccount === undefined ? {} : { newAccount }),
  });
}

/**
 * A frozen copy, so no caller can change the state it was handed. A member set
 * to `undefined` (an email code consumed) is left out, so the stored form has
 * no key the schema refuses.
 */
export function freezeTransaction(
  transaction: SignInTransaction
): SignInTransaction {
  const {
    emailCode,
    upstream,
    wallet,
    captcha,
    captchaPassed,
    recoveryCodesShown,
    ceremony,
    passkeyEnrolment,
    totpEnrolment,
    passkeyCredential,
    newCredentials,
    unclaimedProved,
    ...rest
  } = transaction;
  return Object.freeze({
    ...rest,
    verified: Object.freeze(
      transaction.verified.map((step) => Object.freeze({ ...step }))
    ),
    ...(emailCode === undefined
      ? {}
      : { emailCode: Object.freeze({ ...emailCode }) }),
    ...(upstream === undefined
      ? {}
      : { upstream: Object.freeze({ ...upstream }) }),
    ...(wallet === undefined ? {} : { wallet: Object.freeze({ ...wallet }) }),
    ...(captcha === undefined
      ? {}
      : { captcha: Object.freeze({ ...captcha }) }),
    ...(captchaPassed === undefined ? {} : { captchaPassed }),
    ...(recoveryCodesShown === undefined ? {} : { recoveryCodesShown }),
    ...(ceremony === undefined
      ? {}
      : {
          ceremony: Object.freeze({
            ...ceremony,
            ...(ceremony.personal === undefined
              ? {}
              : { personal: Object.freeze({ ...ceremony.personal }) }),
          }),
        }),
    ...(passkeyEnrolment === undefined
      ? {}
      : {
          passkeyEnrolment:
            typeof passkeyEnrolment === 'string'
              ? passkeyEnrolment
              : Object.freeze({ ...passkeyEnrolment }),
        }),
    ...(totpEnrolment === undefined
      ? {}
      : { totpEnrolment: Object.freeze({ ...totpEnrolment }) }),
    ...(passkeyCredential === undefined ? {} : { passkeyCredential }),
    ...(newCredentials === undefined
      ? {}
      : { newCredentials: Object.freeze([...newCredentials]) }),
    ...(unclaimedProved === undefined
      ? {}
      : { unclaimedProved: Object.freeze({ ...unclaimedProved }) }),
  });
}
