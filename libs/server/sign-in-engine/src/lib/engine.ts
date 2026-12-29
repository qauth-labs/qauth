import { randomBytes } from 'node:crypto';

import {
  createInteractionMapper,
  grammarStep,
  isStepName,
  type NewPasswordUpdateCause,
  type OfferedStep,
  type ReadAnswer,
  STEP_NAMES,
  STEP_URNS,
  type StepAnswer,
  StepAnswerError,
  type StepErrorCode,
  type StepName,
  stepNameOfUrn,
  type StepOffer,
  type StepParams,
  transactionAmr,
} from '@qauth-labs/server-step-grammar';
import {
  PASSWORD_MAX_LENGTH,
  type PasswordNormalization,
  type PasswordRejectionReason,
} from '@qauth-labs/shared-validation';

import { checkedChallengeParams } from './bot-challenge';
import { effectiveSignInPolicy } from './effective-policy';
import {
  answerEmailCode,
  countWrongEmailCode,
  EMAIL_CODE_HMAC_PATTERN,
  EMAIL_CODE_TTL_MS,
  emailCodeExpired,
  type EmailCodeLength,
  emailCodeLength,
  emailCodeParams,
  type EmailCodePurpose,
  emailCodeResendDue,
  generateEmailCode,
  generateEmailCodeSalt,
  type HeldEmailCode,
  heldEmailCode,
} from './email-code';
import {
  factorStrength,
  FIRST_FACTOR_STRENGTH,
  holdsFactorBeyondPassword,
  isNewFactor,
  provenFactorStrength,
  provesMfa,
  resetOwesFactorBeyondPassword,
  secondFactorRequired,
  settledAccount,
  stepAllowed,
  strongestBoundFactor,
} from './factors';
import {
  type CredentialRoundReservation,
  type HookRound,
  type LadderReservation,
  type LadderSettlement,
  NO_LADDER,
  NOTHING_DUE,
  type SignInHooks,
} from './hooks';
import { readIdentifier } from './identifier';
import { checkNewPassword, readPasswordMinLength } from './new-password';
import {
  type AccountDirectory,
  type AccountProfileForm,
  type AccountProfiles,
  type AccountRegistrations,
  type AccountResets,
  type AddressVerifier,
  type BreachCheckFailure,
  type BreachCheckVerdict,
  type BreachedPasswordCheck,
  type Clock,
  type EmailCodeDigest,
  type FactorType,
  type IdentifierDigest,
  type LadderCounter,
  type MeetableRequiredAction,
  MFA_MODES,
  NO_HARD_ACTION,
  NO_PASSWORD_REHASH,
  PASSKEY_REGISTRATION_MAX_LENGTH,
  type PasskeyCeremonies,
  type PasskeyRegistrationStart,
  type PasswordHardAction,
  type PasswordRehash,
  type PasswordUpdates,
  type PasswordVerifier,
  type RecoveryCodes,
  type RecoveryCodeStatus,
  type RequiredActionStore,
  type SessionEpochReader,
  SIGN_IN_METHODS,
  type SignInAccount,
  type SignInAuditReason,
  type SignInAuditRecord,
  type SignInCandidate,
  type SignInPolicy,
  type SignInPolicyReader,
  SYSTEM_CLOCK,
  TOTP_SEALED_MAX_LENGTH,
  type TotpCredentials,
  type TotpDisplay,
  type TotpEnrolmentStart,
  type UnclaimedAccounts,
  type UpstreamProviderDirectory,
  type UpstreamProviderEntry,
} from './ports';
import { RECOVERY_CODE_COUNT, RECOVERY_CODE_PATTERN } from './recovery-codes';
import type {
  RegistrationMail,
  ResetMail,
  RoundAnswer,
  RoundContext,
  RoundResult,
  UpstreamProof,
  WalletProof,
} from './round';
import { SIGN_IN_NOT_FRESH } from './round';
import { isCredentialAnswer, roundEnvironmentOf } from './round-limits';
import type {
  AnyStepHandler,
  ProvedAccount,
  StepHandler,
  StepRound,
  StepVerdict,
} from './steps/handler';
import { createIdentifierStep } from './steps/identifier';
import {
  createPasskeyStep,
  holdsPasskey,
  holdsUsablePasskey,
} from './steps/passkey';
import { createPasswordStep } from './steps/password';
import { createTotpStep, holdsTotp, holdsUsableTotp } from './steps/totp';
import {
  fromStore,
  isPasswordCheckBusy,
  SignInStoreUnavailableError,
} from './store';
import {
  type CeremonyStep,
  freezeTransaction,
  MAX_NEW_CREDENTIALS,
  newSignInTransaction,
  readSignInTransaction,
  SIGN_IN_TRANSACTION_CLOCK_SKEW_MS,
  SIGN_IN_TRANSACTION_MAX_AGE_MS,
  type SignInTransaction,
} from './transaction';

/**
 * THE SIGN-IN ENGINE (PRO-09, #614; ADR-017 Decisions 4 and 7, ADR-019
 * Decision 6): one engine decides every step of a sign-in, whatever the
 * transport. The Interaction API (browser ceremonies) and the FiPA
 * authorization challenge endpoint (native apps) each call
 * {@link SignInEngine.advance} once per round, and map its answer onto their
 * wire with the step grammar's mappers. The flow is graphed in
 * `graphs/flows/core/sign-in/flow.yaml`.
 *
 * Each round runs the rules of ADR-017 Decision 4 in order; the first unmet
 * one produces the answer. The transport's own checks (rule 1) and client
 * authentication (rule 2) come before the call.
 *
 * 3. The sign-in policy is read (a policy that cannot be read refuses the
 *    round): the stricter of the realm's and the client's own (#1511). It
 *    holds for the whole round, whatever an earlier round offered or took
 *    (#1504): a method it does not allow
 *    (`signIn.methods`) is not offered below, an answer to its step is
 *    refused, and a transaction that verified one ends. Then the limiters' hook (#636): a round from an end-user IP inside its
 *    hard block, or above the client's rounds a minute, is refused. Every
 *    credential round (a password, an `otp`, a recovery code, a WebAuthn
 *    response) is reserved on the same hook before its credential is
 *    verified, and before the account's ladder: inside a delay or past a
 *    hard limit it is refused, neither verified nor counted.
 * 4. The transport's request checks' hook.
 * 5. The bot challenge (#643): due while a soft threshold of the limiters
 *    (rule 3) or of the ladder (the round's identifier past its free
 *    failures) holds, while a registration the realm or the client requires
 *    one for has not passed one, or when the `botChallenge` hook says so. A
 *    transport that serves the `captcha` step gets it before every other
 *    step, once per credential round; the pending step resumes after it. One
 *    that does not (a FiPA client that did not list it) meets the delay and
 *    the hard 429 of rules 3 and 7 alone, never a redirect. With no provider
 *    the round is refused, never passed.
 * 6. The identifier: the request's `login_hint`, else an answer's. The first
 *    one is fixed; a different one ends the transaction (`subject_mismatch`).
 *    With none, a discoverable passkey (#651), preferred, with the password
 *    and the identifier step beside it; the identifier step first when the
 *    realm turned passkey-first off (`signIn.passkeyFirst`, #1504), and
 *    alone without passkeys. The offer reads the policy and never an
 *    account, so it is the same for every one. And the realm's upstream identity
 *    providers beside them (#639), but for the one a round withholds
 *    (`RoundContext.withheldUpstream`, #1080): a pick sends the browser to the provider, whose callback
 *    proves the account it holds ({@link SignInEngine.completeUpstream}). An
 *    upstream sign-in ranks with the password in rule 8's downgrade rule.
 * 7. The first factor, offered alike to every account: the password, and a
 *    passkey beside it (#651). A password is reserved on the ladder's hook
 *    before it is verified; a passkey, which names no account until it is
 *    verified and cannot be guessed, on the limiters alone.
 * 8. After a first factor: the downgrade rule (the account's strongest bound
 *    factor, a disabled one included), then the MFA policy just read, then,
 *    with `emailCodes` and under the realm's gate (`REQUIRE_VERIFIED_ACCOUNT`),
 *    the inline verification of an unverified account's address (#638): an
 *    emailed code, never a factor, before the second factor the policy asks
 *    for, and only where a code can arrive (#1051); where none can, the
 *    first factor already refused the account, and with the gate off it
 *    signs in unverified. An account that lacks the second factor the policy requires
 *    gets the set-up step first, never a code: an authenticator app after a
 *    password, a passkey after an upstream sign-in, whose assertion then
 *    makes `mfa` (#1466). Then the forced password
 *    update (#635): a password on the realm's breach list, or an
 *    `update_password` required action, asks for a new password before the
 *    sign-in completes, after a factor beyond the password (the account's
 *    second factor or passkey) or, on an account whose only factor is its
 *    password, a code mailed to its address, where one can arrive. Then, with
 *    `passkeys`, an optional passkey (#651) for a verified account whose only
 *    factor is the password it just proved, on a transport that can also
 *    show the first set of recovery codes it owes; and that set (#649). A
 *    first passkey or TOTP binds to a verified account with no mailed code:
 *    the account decides, never a channel (ADR-017 Decision 8, amended
 *    2026-11-08); an unclaimed account binds none. Last, with `profiles`, the
 *    person's profile details (#1506): when a required one has no value, when
 *    an admin asked for them, or when this transaction created the account.
 * 9. Complete: the transport mints the session or the code.
 *
 * A registration (#640; `RoundContext.flow` `register`, from `prompt=create`)
 * runs the same rules with its own gate after rule 4: the realm and the
 * client must both allow it, on every round. Rule 6 asks for the address
 * alone; then its mailbox is proved with an 8-digit code, the same step for a
 * new address and an existing one, and a new address sets its password and
 * the account is created (ADR-017 Decision 8); then the person's profile
 * details are asked for, when the realm's schema has any (#1506). An account
 * that holds the address is helped to sign in to it: rule 7 on. The flow is
 * graphed in
 * `graphs/flows/core/sign-up/flow.yaml`. On a transport that lets the
 * person switch (`RoundContext.switchFlows`, #1079), a sign-in's first step
 * offers the `register` path marker under the same gate, and a
 * registration's address step `sign_in`, the way back: either starts a new
 * transaction of the other flow at its first round.
 *
 * A password reset (#642; ADR-017 Decision 8) starts from rule 7's password
 * step, which offers `password_reset` beside the password while the client
 * may reset and the request asks for no fresh sign-in, or at round 0 for a
 * transport that starts one (`RoundContext.flow` `reset`). Its own gate runs
 * after rule 4 on every round. The mailbox comes first, with an 8-digit
 * `recovery` code, the same step for every address, mailed only to an enabled
 * account with a password; then any other authenticator the account holds,
 * never an email code in its place; then the new password, and the write that
 * replaces it and ends what the old one opened. It completes with no `amr` and
 * no `auth_time`. A transaction that began before its account's last reset
 * ends at its next round (the session epoch). The flow is graphed in
 * `graphs/flows/core/password-reset/flow.yaml`.
 *
 * Until a factor succeeds, nothing the engine answers depends on the account:
 * an unknown identifier, a password-only, passkey-only, disabled or locked
 * account and an unverified one under `REQUIRE_VERIFIED_ACCOUNT` get the same
 * offer, in body and in timing. Every round answers no earlier than
 * {@link SIGN_IN_MIN_RESPONSE_TIME_MS} after it arrived.
 *
 * An answer is verified only when its step is the one the engine asks for
 * next (an eager answer); any other is ignored, with no verification and no
 * failure counted.
 */

/** Every round answers no earlier than this after it arrived: `MIN_RESPONSE_TIME_MS.LOGIN` (ADR-017 Decision 7). */
export const SIGN_IN_MIN_RESPONSE_TIME_MS = 500;

/**
 * What the inline verification of an account's address needs (#638, ADR-017
 * Decisions 5 and 8). The round's capped sender comes with each round
 * (`RoundContext.sendCode`), bound to its request; the email-code ladder is
 * the `ladder` hook's `email_code` counter.
 */
export interface EmailCodeDependencies {
  /** The code's keyed HMAC: what the transaction holds in the code's place. */
  readonly digest: EmailCodeDigest;
  /** Marks the address verified once its code is answered right: the engine's one write to an account. */
  readonly addresses: AddressVerifier;
  /**
   * Whether a code mailed in `realmId` now can reach anyone (#1051): the
   * realm has a mail transport that sends. Absent, every code can. A realm
   * that cannot send mail is never asked for a code: a code that cannot
   * arrive would only lock the account out. So under the realm's gate the
   * first factor refuses an unverified account instead of asking, and a
   * forced password update, which the code would allow, and a reset, which
   * needs the mail, are not offered. Binding a factor never asks for a code
   * at all: the account's verified state decides.
   */
  readonly deliverable?: (realmId: string) => Promise<boolean>;
}

/** What the engine is built from. */
export interface SignInEngineDependencies {
  readonly accounts: AccountDirectory;
  readonly passwords: PasswordVerifier;
  /** The realm's sign-in policy and the client's own, read on every round (#1504, #1511). */
  readonly policy: SignInPolicyReader;
  readonly identifierDigest: IdentifierDigest;
  /**
   * `REQUIRE_VERIFIED_ACCOUNT`, as the deployment set it. It decides only for
   * an engine built without `emailCodes`: with them, an unverified account is
   * verified inline after its correct password whatever it says (ADR-017
   * Decision 8).
   */
  readonly requireVerifiedAccount: boolean;
  /**
   * The email codes of the inline verification (#638). With them, while
   * `requireVerifiedAccount` is on, a correct password proves an account
   * whose address is not verified yet, and rule 8 mails it a code before the
   * sign-in completes, where a code can arrive (`deliverable`, #1051).
   * Without them, or where none can arrive, an unverified account is refused
   * like a wrong password while `requireVerifiedAccount` is on. With it off,
   * it signs in unverified either way.
   */
  readonly emailCodes?: EmailCodeDependencies;
  /**
   * The realm's breach list (#635, ADR-020 §3): a right password is checked
   * against it, and a listed one asks for a new password before the sign-in
   * completes; a new password is checked against it too. A check that fails
   * never blocks a sign-in: it is recorded as an `unchecked` audit record.
   * Without it nothing is checked.
   */
  readonly breachCheck?: BreachedPasswordCheck;
  /**
   * The forced password update (#635): the realm's policy for a new password
   * and the write that replaces it. Without it, a sign-in that owes a new
   * password (a listed one, or an `update_password` required action) is
   * answered with a redirect, never completed.
   */
  readonly passwordUpdates?: PasswordUpdates;
  /**
   * Where a required action the account has met is cleared (#700):
   * `setup_mfa` and `setup_passkey`, once the sign-in bound what they ask
   * for or found it bound, and `complete_profile`, once the person answered
   * the `profile` step (#1506). Without it, the sign-in still asks for what
   * is owed and still completes once it is met; the action stays listed until
   * a sign-in with the port clears it.
   */
  readonly requiredActions?: RequiredActionStore;
  /**
   * The accounts' profile details (#1506; ADR-020 fork E). With them the
   * engine serves `profile` as the last step of rule 8: once for an account
   * with a required field that has no value, for one that owes
   * `complete_profile`, and for one this transaction created, while the
   * realm's schema has a field the person edits. A sign-in that owes it on a
   * transport that cannot serve the step is answered with a redirect; so is a
   * registration there, before anything is mailed or written, while a field
   * is required. A reset of a password asks for none: the next sign-in does.
   * Without them nothing is asked.
   */
  readonly profiles?: AccountProfiles;
  /**
   * Registration (#640; ADR-017 Decision 8): its gate and the write that
   * creates an account. A registration also needs `emailCodes` and
   * `passwordUpdates`, whose policy sets the new password. Without all
   * three, a registration is answered with a redirect.
   */
  readonly registrations?: AccountRegistrations;
  /**
   * The owner's password reset (#642; ADR-017 Decision 8): its gate and the
   * write that replaces the password. A reset also needs `emailCodes` and
   * `passwordUpdates`, whose policy sets the new password. Without all three
   * the password step offers no reset, and a reset is answered with a
   * redirect.
   */
  readonly resets?: AccountResets;
  /**
   * The end of an unclaimed account at the first mailbox proof (#641;
   * ADR-017 Decision 8). With it and `registrations`, the code a
   * registration or a reset mails proves the address of an unclaimed
   * account, ends that account, and the transaction goes on as the
   * registration of a new address. Without it an unclaimed account is kept:
   * a registration helps whoever holds it sign in, and a reset of it is
   * withheld (`account_unclaimed`).
   */
  readonly unclaimedAccounts?: UnclaimedAccounts;
  /**
   * The accounts' session epochs (#642): a transaction that proved an account
   * and began before that account's last reset ends at its next round.
   * Without it no transaction is checked.
   */
  readonly sessionEpochs?: SessionEpochReader;
  /**
   * The accounts' recovery codes (#649; ADR-017 Decision 8). With them, on a
   * transport that serves the step (the Interaction API), `recovery_code` is
   * offered after the first factor beside the factor rule 8 asks for, while
   * the account holds an unused code; a taken code stands in for that factor
   * with no `amr` value. And a sign-in that proved a factor beyond the
   * password on an account that holds no set shows a new one once
   * (`recovery_codes`) before it completes. The wrong codes are counted on
   * the ladder's `recovery_code` counter, keyed on the account. Without them
   * neither step is offered.
   */
  readonly recoveryCodes?: RecoveryCodes;
  /**
   * The WebAuthn ceremonies of the passkey steps (#651; ADR-017 Decisions 4,
   * 8 and 10). With them the engine serves `webauthn_get`, a discoverable
   * first factor, the strongest one: preferred in the first response before
   * any identifier, offered beside the password once there is one, and asked
   * for after the password of a passkey-bound account (the downgrade rule).
   * And after a sign-in that proved the password of an account whose only
   * factor it is, `webauthn_create` offers a passkey, while the realm's
   * `passkeys.offerAfterSignIn` keeps the offer (#1083,
   * {@link PasskeyCeremonies.offerAfterSignIn}), on a transport that
   * serves it and can show the first set of recovery codes it owes: a
   * password-only account proves its mailbox with an emailed code first,
   * unless this transaction did, and the binding needs a factor at most
   * {@link PASSKEY_BINDING_MAX_AUTH_AGE_MS} old. Where the MFA policy needs a
   * second factor an account lacks after an upstream sign-in, the same step
   * asks for the passkey with no way past it, and `webauthn_get` then proves
   * it (#1466). Without them neither step is
   * offered, and a passkey-bound account's sign-in is answered with a
   * redirect.
   */
  readonly passkeys?: PasskeyCeremonies;
  /**
   * The accounts' TOTPs (#653; ADR-017 Decisions 4, 7 and 8, ADR-020 §3).
   * With them the engine serves `totp`, a second factor: after the first
   * factor, an account that holds a TOTP (a disabled one counting as bound)
   * owes a code, unless the transaction proved mfa another way or took a
   * recovery code in its place; the wrong codes are counted on the ladder's
   * `totp` counter, keyed on the account. And where the MFA policy needs a
   * second factor the account lacks, `totp_setup` binds a new secret, on a
   * transport that serves it and the recovery codes it owes: after a first
   * valid code, within {@link TOTP_BINDING_MAX_AUTH_AGE_MS} of the factor
   * the transaction proved, and, for the first second factor of a
   * password-only account, after a code mailed to its address. Without them
   * neither step is offered, and an account that holds a TOTP is answered
   * with a redirect after its first factor.
   */
  readonly totp?: TotpCredentials;
  readonly hooks?: SignInHooks;
  /**
   * The password ladder's hard action (#615): called when a failure counts at
   * the ladder's hard ceiling, and when a password proves an account whose
   * ignored disabled mark must be cleared. None by default; the plugin of
   * `@qauth-labs/fastify-plugin-sign-in-engine` refuses a production engine
   * without one.
   */
  readonly passwordHardAction?: PasswordHardAction;
  /**
   * The replacement of a stored password hash weaker than the server's own
   * (#1342): called once a password proved its account. None by default.
   */
  readonly passwordRehash?: PasswordRehash;
  /**
   * The steps later issues add (passkeys, TOTP, the bot challenge), in the
   * order they are preferred. The identifier and password steps are the
   * engine's own.
   */
  readonly steps?: readonly AnyStepHandler[];
  /**
   * The realm's upstream identity providers (#639): offered as the `upstream`
   * step beside the identifier step, while nobody is named, on a round whose
   * transport can start one (`RoundContext.startUpstream`). Without it the
   * step is never offered.
   */
  readonly upstream?: UpstreamProviderDirectory;
  readonly clock?: Clock;
  /**
   * Told when a store refused a round, or when settling a ladder reservation,
   * the hard action or a rehash failed (which changes no answer), for the
   * transport's log.
   */
  readonly onUnavailable?: (error: SignInStoreUnavailableError) => void;
}

/** The engine. */
export interface SignInEngine {
  /**
   * Run one round of a sign-in: `transaction` is what the last round
   * returned (`null` for round 0), `answer` the round's answer, if any.
   * The returned transaction is the one to keep. A completed sign-in, a
   * redirect and a refusal that ends the transaction return `null` in its
   * place. A failed audit write rejects.
   *
   * The transaction is not sealed, so the engine trusts what it says once it
   * is well formed, of `context`'s realm and client, and young enough: the
   * transport must keep it server-side under an unguessable handle bound to
   * the realm and the client, and never take one back from the client.
   */
  advance(
    transaction: SignInTransaction | null,
    answer: RoundAnswer | null,
    context: RoundContext
  ): Promise<RoundResult>;
  /**
   * Run the round of an upstream provider's callback (#639): `proof` names
   * the account that holds the provider's identity. It proves the `upstream`
   * step, which ranks with the password, and the rules go on from rule 8 as
   * after any first factor: the account's passkey when it holds one, the MFA
   * policy, the inline verification of an address the provider did not
   * vouch for. The transaction must be the one that sent the person to that
   * provider, with nobody named since; any other, and a disabled account,
   * is refused as `invalid_answer`, audited, with the transaction as it was.
   */
  completeUpstream(
    transaction: SignInTransaction | null,
    proof: UpstreamProof,
    context: RoundContext
  ): Promise<RoundResult>;
  /**
   * Run the first round of a sign-in a wallet's credential proved (#620):
   * `proof` names the account it is linked to. It starts a transaction of its
   * own, a plain sign-in's, and the rules go on from rule 8: the MFA policy,
   * what an admin required of the account, the inline verification of its
   * address. The rounds after it are `advance`'s.
   *
   * A wallet's credential is outside the factors' ranking (ADR-017 Decision
   * 4): it owes neither the account's stronger factor nor its authenticator
   * app, unless the MFA policy asks for a second factor. Where the realm
   * asks, an authenticator app's code or a passkey beside the wallet meets it;
   * where the client asks, the `amr` must carry `mfa`, as for any sign-in.
   */
  completeWallet(
    proof: WalletProof,
    context: RoundContext
  ): Promise<RoundResult>;
}

/**
 * The steps whose answer may carry the identifier: the identifier step, and
 * the password step for a page that asks for both at once. An answer to any
 * other step the engine did not ask for is ignored, its `login_hint` too.
 */
const STEPS_WITH_LOGIN_HINT: ReadonlySet<StepName> = new Set<StepName>([
  'identifier',
  'password',
]);

/**
 * The identifier's ladder counters whose soft threshold asks for a bot
 * challenge (#643; ADR-017 Decision 7, "bot challenge from F1b"): the
 * password's and the email codes'. A second factor's counter is the
 * account's ({@link accountLadderCounters}).
 */
const CHALLENGE_LADDER_COUNTERS = Object.freeze([
  'password',
  'email_code',
] as const);

/** An identifier HMAC: HMAC-SHA-256, base64url without padding. */
const IDENTIFIER_HMAC_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** The round's result for a transaction that ended, and why: the reason its end was audited under. */
function transactionEnded(cause: SignInAuditReason): RoundResult {
  return Object.freeze({
    kind: 'refused' as const,
    reason: 'transaction_ended' as const,
    transaction: null,
    cause,
  });
}

/**
 * `offer` with its current `upstream` step naming the provider its error is
 * about (#1081): the one the person picked, which could not be started.
 */
function withErrorProvider(
  offer: StepOffer,
  entry: UpstreamProviderEntry
): StepOffer {
  if (offer.current.step !== 'upstream') return offer;
  const params = offer.current.params as StepParams<'upstream'>;
  return Object.freeze({
    ...offer,
    current: Object.freeze({
      ...offer.current,
      params: Object.freeze({
        ...params,
        error_provider: Object.freeze({
          provider: entry.provider,
          name: entry.name,
        }),
      }),
    } as StepOffer['current']),
  });
}

/**
 * The steps no role may take: an email code is never an authenticator
 * (ADR-017 Decision 5), a new password proves nothing, and a recovery code
 * stands in for a factor without being one (ADR-017 Decision 8); all are the
 * engine's own, as are showing a new set of recovery codes, the enrolments
 * of a passkey (#651) and of a TOTP (#653) and the profile details (#1506).
 */
const NEVER_A_FACTOR: readonly StepName[] = Object.freeze([
  'email_code',
  'new_password',
  'recovery_code',
  'recovery_codes',
  'totp_setup',
  'webauthn_create',
  'profile',
]);

/**
 * How long a held WebAuthn ceremony is offered again (#651): 4 minutes of its
 * port's 5, so an answer to an offer always has a minute left. Past it, an
 * offer starts a new ceremony.
 */
const CEREMONY_REUSE_MS = 4 * 60 * 1000;

/**
 * Binding a passkey needs a factor proved at most this long ago, in
 * milliseconds (ADR-017 Decision 8: "a fresh authentication at most 5 minutes
 * old that includes the account's strongest bound factor").
 */
export const PASSKEY_BINDING_MAX_AUTH_AGE_MS = 5 * 60 * 1000;

/** Binding a TOTP needs a factor proved at most this long ago (#653; ADR-017 Decision 8): as a passkey's. */
export const TOTP_BINDING_MAX_AUTH_AGE_MS = PASSKEY_BINDING_MAX_AUTH_AGE_MS;

/** A new ceremony key: 32 bytes from a CSPRNG, base64url. */
function newCeremonyKey(): string {
  return randomBytes(32).toString('base64url');
}

/**
 * The ladder counters of an account rather than an identifier, of the ports
 * an engine was built with: the recovery codes' (#649) and the TOTP's (#653).
 * Past its free failures, either asks for a bot challenge (ADR-017
 * Decision 7, the second-factor row).
 */
function accountLadderCounters(
  deps: SignInEngineDependencies
): readonly LadderCounter[] {
  return Object.freeze([
    ...(deps.recoveryCodes === undefined ? [] : (['recovery_code'] as const)),
    ...(deps.totp === undefined ? [] : (['totp'] as const)),
  ]);
}

/** The `totp_setup` step's params: ADR-020 §3's fixed parameters. */
const TOTP_SETUP_PARAMS = Object.freeze({
  algorithm: 'SHA1',
  digits: 6,
  period: 30,
} as const);

/** The `recovery_code` step (#649): it has no params. */
const RECOVERY_CODE_STEP: Offerable = Object.freeze({
  step: 'recovery_code',
  params: () => Object.freeze({}),
});

/**
 * An email code that verifies an account after its password: 6 digits
 * (ADR-017 Decision 5). The Interaction API never offers `confirm_sign_in`,
 * the FiPA endpoint's per-client check (PRO-22), and this engine offers it to
 * no transport yet.
 */
const VERIFY_ACCOUNT = 'verify_account' as const;

/**
 * An email code that proves the mailbox of an account whose only factor is
 * its password, before a forced password update (#635): the purpose and the 8
 * digits of a reset's code, as ADR-017 Decision 4 rule 8 asks ("as a reset
 * does", decided 2026-10-23).
 */
const RECOVERY = 'recovery' as const;

/** The email-code purposes of a sign-in: verifying an address, and proving a mailbox before a forced update. */
type SignInCodePurpose = typeof VERIFY_ACCOUNT | typeof RECOVERY;

/** The steps a registration needs the transport to serve (#640). */
const REGISTRATION_STEPS: readonly StepName[] = Object.freeze([
  'identifier',
  'email_code',
  'new_password',
]);

/**
 * The code of the refusal of a registration the realm or the client does not
 * allow (#640): `RoundResult` `request_refused`.
 */
export const REGISTRATION_NOT_ALLOWED = 'registration_not_allowed';

/** The steps a reset needs the transport to serve (#642). */
const RESET_STEPS: readonly StepName[] = Object.freeze([
  'password_reset',
  'email_code',
  'new_password',
]);

/** The step whose answer may carry a reset's address (#642): its start. */
const RESET_STEPS_WITH_LOGIN_HINT: ReadonlySet<StepName> = new Set<StepName>([
  'password_reset',
]);

/**
 * The code of the refusal of a reset the client may not run (#642):
 * `RoundResult` `request_refused`.
 */
export const RESET_NOT_ALLOWED = 'reset_not_allowed';

/** Check the handlers a deployment adds, and order every handler by role. */
function buildHandlers(deps: SignInEngineDependencies) {
  const identifier = createIdentifierStep();
  const password = createPasswordStep({
    accounts: deps.accounts,
    passwords: deps.passwords,
    ladder: deps.hooks?.ladder ?? NO_LADDER,
    hardAction: deps.passwordHardAction ?? NO_HARD_ACTION,
    rehash: deps.passwordRehash ?? NO_PASSWORD_REHASH,
    // With email codes, an unverified account's right password proves it,
    // and rule 8 verifies its address (#638, ADR-017 Decision 8).
    requireVerifiedAccount:
      deps.requireVerifiedAccount && deps.emailCodes === undefined,
    ...(deps.onUnavailable === undefined
      ? {}
      : { onSettleFailure: deps.onUnavailable }),
    ...(deps.breachCheck === undefined
      ? {}
      : { breachCheck: deps.breachCheck }),
  });
  const extra = deps.steps ?? [];
  const byStep = new Map<StepName, AnyStepHandler>([
    ['identifier', identifier],
    ['password', password],
  ]);
  // The passkey step is the engine's own once it has the ceremonies (#651).
  const passkey =
    deps.passkeys === undefined
      ? undefined
      : createPasskeyStep({ passkeys: deps.passkeys, accounts: deps.accounts });
  if (passkey !== undefined) byStep.set('webauthn_get', passkey);
  // The TOTP step is the engine's own once it has the TOTPs (#653).
  const totp =
    deps.totp === undefined
      ? undefined
      : createTotpStep({
          totp: deps.totp,
          accounts: deps.accounts,
          ladder: deps.hooks?.ladder ?? NO_LADDER,
          ...(deps.onUnavailable === undefined
            ? {}
            : { onReportFailure: deps.onUnavailable }),
        });
  if (totp !== undefined) byStep.set('totp', totp);
  for (const handler of extra) {
    if (!isStepName(handler.step))
      throw new Error(`sign-in engine: unknown step ${String(handler.step)}`);
    if (byStep.has(handler.step)) {
      throw new Error(
        `sign-in engine: step ${handler.step} has a handler already`
      );
    }
    if (NEVER_A_FACTOR.includes(handler.step)) {
      throw new Error(
        `sign-in engine: ${handler.step} is never a sign-in step`
      );
    }
    if ((handler.role === 'challenge') !== (handler.step === 'captcha')) {
      throw new Error(
        'sign-in engine: the bot challenge is the captcha step, and only it'
      );
    }
    if (handler.role === 'identifier') {
      throw new Error(
        'sign-in engine: the identifier step is the engine’s own'
      );
    }
    if (
      (handler.role === 'first_factor' || handler.role === 'second_factor') &&
      handler.factor === undefined
    ) {
      throw new Error(
        `sign-in engine: factor step ${handler.step} names no factor`
      );
    }
    if (
      handler.role === 'first_factor' &&
      handler.factor !== undefined &&
      FIRST_FACTOR_STRENGTH[handler.factor] === undefined
    ) {
      throw new Error(
        `sign-in engine: ${handler.factor} is not a first factor`
      );
    }
    if (handler.discoverable === true && handler.role !== 'first_factor') {
      throw new Error(
        `sign-in engine: only a first factor is discoverable (${handler.step})`
      );
    }
    if (handler.ceremony === true && handler.step !== 'webauthn_get') {
      throw new Error(
        `sign-in engine: ${handler.step} holds no WebAuthn ceremony`
      );
    }
    // A one-time code proves possession of a device, never who the person is:
    // alone it would complete a sign-in wherever no MFA policy applies.
    if (handler.step === 'totp' && handler.role !== 'second_factor') {
      throw new Error('sign-in engine: totp is only a second factor');
    }
    byStep.set(handler.step, handler);
  }
  const ofRole = (role: AnyStepHandler['role']) =>
    extra.filter((handler) => handler.role === role);
  const firstFactors = [
    ...ofRole('first_factor'),
    password,
    ...(passkey === undefined ? [] : [passkey]),
  ];
  return Object.freeze({
    byStep,
    identifier,
    challenge: ofRole('challenge')[0],
    // The first factors that need an identifier (the password) come before
    // the discoverable ones once the transaction holds one (ADR-017
    // Decision 4: "the same password-required shape for every account, with
    // webauthn_get offered").
    firstFactors: Object.freeze([
      ...firstFactors.filter((handler) => handler.discoverable !== true),
      ...firstFactors.filter((handler) => handler.discoverable === true),
    ]),
    discoverable: Object.freeze(
      firstFactors.filter((handler) => handler.discoverable === true)
    ),
    secondFactors: Object.freeze([
      ...ofRole('second_factor'),
      ...(totp === undefined ? [] : [totp]),
    ]),
  });
}

/**
 * A policy the reader returned, checked: anything but a policy whose every
 * member is known is a store fault, so a round never runs on part of one
 * (#1504). A realm that allows no method at all is one too, and so is a
 * client that lists none (#1511): their own validation never stores it. A
 * member the client does not set is `null`, never absent.
 */
function checkedPolicy(policy: unknown): SignInPolicy {
  const fault = (what: string) =>
    new SignInStoreUnavailableError('policy', new Error(what));
  const modes = MFA_MODES as readonly unknown[];
  const known = SIGN_IN_METHODS as readonly unknown[];
  if (
    !isRecord(policy) ||
    !isRecord(policy['realm']) ||
    !isRecord(policy['client'])
  ) {
    throw fault('not a policy');
  }
  const check = (
    part: Record<string, unknown>,
    unset: (value: unknown) => boolean
  ) => {
    const { methods, mfa, passkeyFirst, stepUp } = part;
    if (!unset(mfa) && !modes.includes(mfa)) throw fault('unknown MFA mode');
    if (
      !unset(methods) &&
      (!Array.isArray(methods) ||
        methods.length === 0 ||
        !methods.every((method) => known.includes(method)))
    ) {
      throw fault('not a list of sign-in methods');
    }
    if (!unset(passkeyFirst) && typeof passkeyFirst !== 'boolean') {
      throw fault('not a passkey-first setting');
    }
    const window = isRecord(stepUp) ? stepUp['freshSignInSeconds'] : undefined;
    if (
      !unset(window) &&
      (typeof window !== 'number' ||
        !Number.isSafeInteger(window) ||
        window < 0)
    ) {
      throw fault('not a step-up window');
    }
  };
  check(policy['realm'], () => false);
  check(policy['client'], (value) => value === null);
  return policy as unknown as SignInPolicy;
}

/** The offer of a lone path marker (#1079), to read its answer against: the marker, with no params. */
function markerOffer(step: FlowSwitch): StepOffer {
  return Object.freeze({
    current: Object.freeze({ step, params: Object.freeze({}) }),
    alternatives: Object.freeze([]),
  }) as StepOffer;
}

/**
 * Whether `context`'s transport lets the person switch between a sign-in and
 * a registration (#1079): `switchFlows`, on a round that is not a reset's
 * start.
 */
function flowsSwitch(context: RoundContext): boolean {
  return context.switchFlows === true && context.flow !== 'reset';
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The transaction a round works on: what a refusal hands back is as far as the round took it. */
interface RoundState {
  transaction: SignInTransaction;
}

/** The most providers the `upstream` step lists (#639): its schema's bound. */
const MAX_UPSTREAM_PROVIDERS = 16;

/** Something the engine can offer: a step handler, or the `upstream` step (#639). */
interface Offerable {
  readonly step: StepName;
  params(round: StepRound): unknown;
  /** A WebAuthn ceremony's step (#651): its params are held in the transaction between rounds. */
  readonly ceremony?: boolean;
  /** For `webauthn_create`: the personal data its params were started with, held with them. */
  ceremonyPersonal?(): Readonly<Record<string, unknown>> | undefined;
}

/** A reset's start (#642): the `password_reset` step, a path marker with no params. */
const RESET_START: Offerable = Object.freeze({
  step: 'password_reset',
  params: () => Object.freeze({}),
});

/** The switch from a sign-in to a registration (#1079): the `register` path marker, with no params. */
const REGISTER_SWITCH: Offerable = Object.freeze({
  step: 'register',
  params: () => Object.freeze({}),
});

/** The way back from a registration to a sign-in (#1079): the `sign_in` path marker, with no params. */
const SIGN_IN_SWITCH: Offerable = Object.freeze({
  step: 'sign_in',
  params: () => Object.freeze({}),
});

/** The path markers that switch a transaction between a sign-in and a registration (#1079). */
type FlowSwitch = 'register' | 'sign_in';

/** Whether `step` is a switch between a sign-in and a registration (#1079). */
function isFlowSwitch(step: StepName | undefined): step is FlowSwitch {
  return step === 'register' || step === 'sign_in';
}

/**
 * Whether `transaction` is at its flow's first step (#1079): nobody is named,
 * by an identifier or by a factor, so nothing proved about an account would
 * be lost by starting over in another flow.
 */
function atFirstStep(transaction: SignInTransaction): boolean {
  return (
    transaction.identifier === undefined && transaction.subject === undefined
  );
}

/**
 * The type of the upstream provider whose proof `verified` holds (#1176): the
 * one provider of the proved `upstream` step's params, which the proof lists
 * alone. `undefined` when no provider's proof signed the person in, whatever
 * provider the transaction last sent them to: a person who comes back from a
 * provider without a proof and signs in another way went through none.
 */
function provedUpstream(verified: readonly OfferedStep[]): string | undefined {
  const step = verified.find((candidate) => candidate.step === 'upstream');
  if (step === undefined) return undefined;
  const { providers } = step.params as StepParams<'upstream'>;
  return providers.length === 1 ? providers[0]?.provider : undefined;
}

/** The params of an `upstream` step listing `providers`, or `null` outside the step's schema. */
function upstreamParams(
  providers: readonly UpstreamProviderEntry[]
): StepParams<'upstream'> | null {
  const parsed = grammarStep('upstream').params.safeParse({ providers });
  return parsed.success ? (parsed.data as StepParams<'upstream'>) : null;
}

/**
 * The creation options and personal data a port started a registration
 * with (#651), checked against the step grammar with `identifier` as the
 * personal data's, none for an account with no address (#655), and
 * `optional` as the step's: anything else is a store fault.
 */
function checkedRegistrationStart(
  started: unknown,
  identifier: string | undefined,
  optional: boolean
): {
  readonly params: StepParams<'webauthn_create'>;
  readonly personal: Readonly<Record<string, unknown>>;
} {
  const value = started as Partial<PasskeyRegistrationStart> | null;
  const step = grammarStep('webauthn_create');
  const params = step.params.safeParse({ optional, options: value?.options });
  let shown: Record<string, unknown> | undefined;
  if (isRecord(value?.personal)) {
    // The identifier is the transaction's, never the port's.
    const rest: Record<string, unknown> = { ...value.personal };
    delete rest['identifier'];
    shown = identifier === undefined ? rest : { ...rest, identifier };
  }
  const personal = step.personal.safeParse(shown);
  if (!params.success || !personal.success) {
    throw new SignInStoreUnavailableError(
      'passkeys',
      new Error('not creation options')
    );
  }
  return {
    params: params.data as StepParams<'webauthn_create'>,
    personal: Object.freeze(personal.data as Record<string, unknown>),
  };
}

/** Whether the `profile` step may show `value`: its personal data's display rule. */
const showsProfileValue = (value: string): boolean =>
  grammarStep('profile').personal.safeParse({ values: { value } }).success;

/**
 * What the `profile` step shows after a refused answer (#1506): what the
 * person typed for each of its fields, and the known value of a field they
 * did not name. A typed value the step's display rule refuses is left out,
 * and so is a field the form does not list.
 */
function typedProfile(
  form: AccountProfileForm,
  typed: Readonly<Record<string, string>>
): Readonly<Record<string, string>> {
  const shown: [string, string][] = [];
  for (const { name } of form.fields) {
    const known = Object.hasOwn(form.values, name)
      ? form.values[name]
      : undefined;
    const value = Object.hasOwn(typed, name) ? typed[name]?.trim() : known;
    if (value !== undefined && showsProfileValue(value))
      shown.push([name, value]);
  }
  return Object.freeze(Object.fromEntries(shown));
}

/** Build a sign-in engine. */
export function createSignInEngine(
  deps: SignInEngineDependencies
): SignInEngine {
  const handlers = buildHandlers(deps);
  const hooks = deps.hooks ?? {};
  const clock = deps.clock ?? SYSTEM_CLOCK;
  // The step grammar's one answer reader, shared with both transports.
  const grammar = createInteractionMapper();
  const factorOf = (step: StepName) => handlers.byStep.get(step)?.factor;
  const { emailCodes, recoveryCodes } = deps;
  const ladder = deps.hooks?.ladder ?? NO_LADDER;
  /**
   * Whether the engine answers `step` itself: a handler's, the email code of
   * the inline verification, the new password of the forced update, a set-up
   * the engine runs (a passkey's, a TOTP's), or the profile details.
   */
  const knows = (step: StepName) =>
    handlers.byStep.has(step) ||
    (step === 'email_code' && emailCodes !== undefined) ||
    (step === 'new_password' && deps.passwordUpdates !== undefined) ||
    (step === 'upstream' && deps.upstream !== undefined) ||
    (step === 'password_reset' && deps.resets !== undefined) ||
    (isFlowSwitch(step) && deps.registrations !== undefined) ||
    ((step === 'recovery_code' || step === 'recovery_codes') &&
      recoveryCodes !== undefined) ||
    (step === 'webauthn_create' && deps.passkeys !== undefined) ||
    (step === 'totp_setup' && deps.totp !== undefined) ||
    (step === 'profile' && deps.profiles !== undefined);
  /** Report a failure that changes no answer: a reporter that throws changes nothing either. */
  const report = (port: string, error: unknown) => {
    try {
      deps.onUnavailable?.(new SignInStoreUnavailableError(port, error));
    } catch {
      // Nothing to do: the answer stands.
    }
  };
  /**
   * Settle a credential round's reservation on the limiters (#636). A failure
   * stays counted when settling fails, so a settle error is reported and
   * changes no answer.
   */
  const settleRound = async (
    reservation: CredentialRoundReservation | null,
    outcome: 'success' | 'failure' | 'withdrawn',
    userId?: string
  ): Promise<void> => {
    if (reservation === null) return;
    try {
      await reservation.settle(
        outcome,
        userId === undefined ? undefined : { userId }
      );
    } catch (error) {
      report('limits', error);
    }
  };
  /**
   * Settle an email-code reservation. A failure stays counted when settling
   * fails, so a settle error is reported and changes no answer.
   */
  const settleCode = async (
    reservation: LadderReservation,
    outcome: 'success' | 'failure',
    options?: Parameters<LadderReservation['settle']>[1]
  ): Promise<LadderSettlement> => {
    try {
      return await reservation.settle(outcome, options);
    } catch (error) {
      report('ladder', error);
      return NOTHING_DUE;
    }
  };

  async function advance(
    stored: SignInTransaction | null,
    answer: RoundAnswer | null,
    context: RoundContext
  ): Promise<RoundResult> {
    const startedAt = context.receivedAt ?? clock.now();
    try {
      return await round(stored, answer, context);
    } finally {
      // The timing floor, success or failure: no round tells its outcome by
      // its time.
      const left = SIGN_IN_MIN_RESPONSE_TIME_MS - (clock.now() - startedAt);
      if (left > 0) await clock.sleep(left);
    }
  }

  async function completeUpstream(
    stored: SignInTransaction | null,
    proof: UpstreamProof,
    context: RoundContext
  ): Promise<RoundResult> {
    const startedAt = context.receivedAt ?? clock.now();
    try {
      return await round(stored, null, context, proof);
    } finally {
      // The same floor as every round: no callback tells its outcome by its time.
      const left = SIGN_IN_MIN_RESPONSE_TIME_MS - (clock.now() - startedAt);
      if (left > 0) await clock.sleep(left);
    }
  }

  async function completeWallet(
    proof: WalletProof,
    context: RoundContext
  ): Promise<RoundResult> {
    const startedAt = context.receivedAt ?? clock.now();
    // The credential signs in, whatever flow the request began with, and names
    // the account by itself: no hint is read against it. It binds no factor the
    // person asked for: no wallet is offered where they ask for one.
    const {
      flow: _flow,
      loginHint: _loginHint,
      enrol: _enrol,
      ...signIn
    } = context;
    try {
      return await round(null, null, signIn, undefined, proof);
    } finally {
      // The same floor as every round.
      const left = SIGN_IN_MIN_RESPONSE_TIME_MS - (clock.now() - startedAt);
      if (left > 0) await clock.sleep(left);
    }
  }

  /**
   * End a transaction the round may not use, before anything in it is read.
   * The record names nobody: nothing in such a transaction can be trusted to
   * name the person. It names the answered step when the engine has a
   * handler for it, else the identifier step, where every transaction starts.
   */
  async function endUnusable(
    answer: RoundAnswer | null,
    context: RoundContext,
    reason: 'transaction_invalid' | 'transaction_expired',
    proof?: UpstreamProof
  ): Promise<RoundResult> {
    const named =
      proof !== undefined
        ? 'upstream'
        : answer !== null && typeof answer.step === 'string'
          ? stepNameOfUrn(answer.step)
          : undefined;
    const step = named !== undefined && knows(named) ? named : 'identifier';
    await context.audit(Object.freeze({ outcome: 'ended', step, reason }));
    return transactionEnded(reason);
  }

  async function round(
    stored: SignInTransaction | null,
    answer: RoundAnswer | null,
    context: RoundContext,
    proof?: UpstreamProof,
    walletProof?: WalletProof
  ): Promise<RoundResult> {
    const now = clock.now();
    if (
      context.flow !== undefined &&
      context.flow !== 'register' &&
      context.flow !== 'reset'
    ) {
      throw new Error('sign-in engine: an unknown flow');
    }
    const found =
      stored === null
        ? newSignInTransaction({
            realmId: context.realm.id,
            clientId: context.client.id,
            createdAt: now,
            ...(context.flow === undefined ? {} : { flow: context.flow }),
          })
        : readSignInTransaction(stored);
    // A transaction that is not well formed ends: nothing in it can be trusted.
    if (found === null)
      return endUnusable(answer, context, 'transaction_invalid', proof);
    // Nor can one of another realm or client, or one that starts in the future.
    if (
      found.realmId !== context.realm.id ||
      found.clientId !== context.client.id ||
      found.createdAt > now + SIGN_IN_TRANSACTION_CLOCK_SKEW_MS
    ) {
      return endUnusable(answer, context, 'transaction_invalid', proof);
    }
    if (now - found.createdAt > SIGN_IN_TRANSACTION_MAX_AGE_MS) {
      return endUnusable(answer, context, 'transaction_expired', proof);
    }
    // A transaction runs the flow it began with (#640): a sign-in never
    // becomes a registration, nor a registration a sign-in. A sign-in may
    // become a reset at its password step (#642), and goes on as one on the
    // rounds of the sign-in it was. On a transport that lets the person switch
    // between a sign-in and a registration (#1079), a switch starts a new
    // transaction of the other flow, so the transaction's flow, not the
    // request's, is the round's.
    if (
      !flowsSwitch(context) &&
      found.flow !== context.flow &&
      !(found.flow === 'reset' && context.flow === undefined)
    ) {
      return endUnusable(answer, context, 'transaction_invalid', proof);
    }
    // A subject without an identifier comes only from a discoverable factor,
    // from an upstream provider's callback (#639) or from a wallet's
    // credential (#620); or, for an account
    // with no address (#655), from the registration by passkey that created
    // it, or from a recovery code that found it before any first factor.
    if (
      found.subject !== undefined &&
      found.identifier === undefined &&
      found.wallet === undefined &&
      !found.verified.some(
        (step) =>
          step.step === 'upstream' ||
          handlers.byStep.get(step.step)?.discoverable === true ||
          (found.flow === 'register' && step.step === 'webauthn_create') ||
          (found.flow === undefined && step.step === 'recovery_code')
      )
    ) {
      return endUnusable(answer, context, 'transaction_invalid', proof);
    }
    const state: RoundState = { transaction: found };
    try {
      return await rules(state, answer, context, {
        fresh: stored === null,
        proof,
        walletProof,
      });
    } catch (error) {
      if (!(error instanceof SignInStoreUnavailableError)) throw error;
      deps.onUnavailable?.(error);
      return Object.freeze({
        kind: 'refused',
        reason: 'unavailable',
        transaction: freezeTransaction(state.transaction),
      });
    }
  }

  async function rules(
    state: RoundState,
    answer: RoundAnswer | null,
    context: RoundContext,
    upstreamRound: {
      readonly fresh: boolean;
      readonly proof?: UpstreamProof;
      readonly walletProof?: WalletProof;
    }
  ): Promise<RoundResult> {
    const found = state.transaction;
    const realmId = context.realm.id;
    const clientId = context.client.id;
    /** Whether a code mailed now can arrive ({@link EmailCodeDependencies.deliverable}, #1051). */
    const mailReaches = async (): Promise<boolean> => {
      const deliverable = emailCodes?.deliverable;
      if (emailCodes === undefined) return false;
      if (deliverable === undefined) return true;
      return (await fromStore('mail', () => deliverable(realmId))) === true;
    };
    // ADR-008 §5: only `development` relaxes the limiters; anything else is production.
    const environment = roundEnvironmentOf(context.environment ?? 'production');
    const served = new Set<StepName>(context.serves ?? STEP_NAMES);
    const answeredName =
      answer !== null && typeof answer.step === 'string'
        ? stepNameOfUrn(answer.step)
        : undefined;
    /**
     * Whether the policy this round runs under allows `step`
     * ({@link stepAllowed}, #1504). Asked only once the round read it.
     */
    const allows = (step: StepName): boolean => stepAllowed(policy, step);
    /** Whether the transport serves `step` and the realm allows it. */
    const offerable = (step: StepName): boolean =>
      served.has(step) && allows(step);

    let signUpGate: Promise<boolean> | undefined;
    /**
     * The registration gate (#640; ADR-017 Decision 8): the realm and the
     * client both allow sign-up, read once a round. A verdict that is not a
     * boolean is a store fault. A registration creates an account with a
     * password or a passkey, so it is closed while the realm allows neither
     * of those this transport can register with (#1504).
     */
    const signUpAllowed = (): Promise<boolean> => {
      signUpGate ??= (async () => {
        const { registrations } = deps;
        if (registrations === undefined) return false;
        if (!allows('password') && passkeyRegistration() === null) return false;
        const allowed: unknown = await fromStore('registrations', () =>
          registrations.allowed({ realmId, clientId })
        );
        if (typeof allowed !== 'boolean') {
          throw new SignInStoreUnavailableError(
            'registrations',
            new Error('not a gate verdict')
          );
        }
        return allowed;
      })();
      return signUpGate;
    };
    /**
     * Whether `transaction`, a sign-in, may turn into a registration this
     * round (#1079; ADR-017 Decision 8): the transport lets the flows switch,
     * the sign-in is at its first step, the engine holds a registration's
     * ports and the transport serves its steps and the marker, the request
     * asks for no fresh sign-in (`max_age` and `prompt=login`, which a
     * registration never satisfies), and the realm and the client both allow
     * sign-up, read on this round. Nothing of any account decides it (ADR-017
     * Decision 4).
     */
    const registrationSwitchOpen = async (
      transaction: SignInTransaction
    ): Promise<boolean> => {
      if (
        !flowsSwitch(context) ||
        transaction.flow !== undefined ||
        !atFirstStep(transaction)
      ) {
        return false;
      }
      if (
        deps.registrations === undefined ||
        emailCodes === undefined ||
        deps.passwordUpdates === undefined ||
        context.freshSignIn === true ||
        !served.has('register') ||
        !REGISTRATION_STEPS.every((step) => served.has(step))
      ) {
        return false;
      }
      return signUpAllowed();
    };
    /**
     * Whether `transaction`, a registration, may turn back into a sign-in this
     * round (#1079): the transport lets the flows switch and serves the
     * marker, and the registration is at its address step, before any mailbox
     * is proved. A sign-in needs no gate of its own.
     */
    const signInSwitchOpen = (transaction: SignInTransaction): boolean =>
      flowsSwitch(context) &&
      transaction.flow === 'register' &&
      served.has('sign_in') &&
      atFirstStep(transaction);
    /** The round's answer while no step has taken it. */
    const turn: {
      pending: { readonly name: StepName; readonly answer: RoundAnswer } | null;
      /** Whether this round took a recovery code (#650): its step result says so. */
      recoveryCodeUsed: boolean;
    } = {
      pending:
        answer !== null && answeredName !== undefined
          ? { name: answeredName, answer }
          : null,
      recoveryCodeUsed: false,
    };

    /** The keyed HMAC of `identifier`, checked: a key that answers anything else is a store fault. */
    const digestOf = (identifier: string): Promise<string> =>
      fromStore('identifierDigest', async () => {
        const digest = await deps.identifierDigest({ realmId, identifier });
        if (
          typeof digest !== 'string' ||
          !IDENTIFIER_HMAC_PATTERN.test(digest)
        ) {
          throw new Error('not an identifier HMAC');
        }
        return digest;
      });
    let hmac: Promise<string> | undefined;
    /**
     * The HMAC of the transaction's identifier or, for an account an upstream
     * provider proved (#639), of the address that provider gave: the address
     * rule 8 verifies, whose email-code ladder it keys.
     */
    const identifierHmac = (): Promise<string> => {
      const identifier =
        state.transaction.identifier ?? state.transaction.upstream?.address;
      if (identifier === undefined)
        throw new Error('sign-in engine: no identifier to digest');
      hmac ??= digestOf(identifier);
      return hmac;
    };
    /**
     * Spend the bot challenge a transaction passed (#643): a credential was
     * checked, right or wrong, so the next one under a soft threshold needs a
     * new one.
     */
    const spendChallenge = (): void => {
      if (state.transaction.captchaPassed === true) {
        state.transaction = { ...state.transaction, captchaPassed: undefined };
      }
    };
    const stepRound = (): StepRound =>
      Object.freeze({
        realmId,
        clientId,
        transaction: state.transaction,
        ...(state.transaction.identifier === undefined
          ? {}
          : { identifier: state.transaction.identifier }),
        ...(context.endUserIp === undefined
          ? {}
          : { endUserIp: context.endUserIp }),
        identifierHmac,
      });
    /** The round a ceremony step's params or verification see: the ceremony's key with it (#651). */
    const keyedRound = (ceremonyKey: string): StepRound =>
      Object.freeze({ ...stepRound(), ceremonyKey });

    /**
     * Write one audit record. The person is named by the transaction's
     * subject once a factor fixed one, by the identifier's HMAC before; with
     * neither (a bot challenge or a discoverable factor refused before any
     * identifier), the record names nobody, and is still written.
     */
    const audit = async (
      outcome: SignInAuditRecord['outcome'],
      step: StepName,
      reason?: SignInAuditReason
    ): Promise<void> => {
      const base = {
        outcome,
        step,
        ...(reason === undefined ? {} : { reason }),
      };
      let record: SignInAuditRecord;
      const { subject, identifier } = state.transaction;
      if (subject !== undefined) record = { ...base, userId: subject };
      else if (identifier !== undefined)
        record = { ...base, identifierHmac: await identifierHmac() };
      else record = base;
      await context.audit(Object.freeze(record));
    };

    /**
     * Record that `step`'s answer was accepted without its breach-list check,
     * which could not be made (#635): never a refusal.
     */
    const unchecked = async (
      step: StepName,
      failure: BreachCheckFailure
    ): Promise<void> => {
      const { subject } = state.transaction;
      if (subject === undefined)
        throw new Error('sign-in engine: an unchecked step without a subject');
      await context.audit(
        Object.freeze({
          outcome: 'unchecked',
          step,
          reason: 'breach_check_failed',
          failure,
          userId: subject,
        })
      );
    };

    const ended = async (
      step: StepName,
      reason: SignInAuditReason
    ): Promise<RoundResult> => {
      await audit('ended', step, reason);
      return transactionEnded(reason);
    };
    const throttled = (retryAfterSeconds: number): RoundResult =>
      Object.freeze({
        kind: 'refused',
        reason: 'throttled',
        retryAfterSeconds,
        transaction: freezeTransaction(state.transaction),
      });
    /** Refuse a malformed answer to `step`, audited: nothing was verified or counted. */
    const invalidAnswer = async (step: StepName): Promise<RoundResult> => {
      await audit('refused', step, 'invalid_answer');
      return Object.freeze({
        kind: 'refused',
        reason: 'invalid_answer',
        transaction: freezeTransaction(state.transaction),
      });
    };
    /**
     * Reserve a credential round of `step` on the limiters (#636; ADR-017
     * Decision 7), before its credential is verified and before the
     * account's ladder: an answer that carries a password, an `otp`, a
     * recovery code or a WebAuthn response. Returns the round's refusal
     * when a delay or a hard limit holds (audited as `rate_limited`, nothing
     * verified or counted), else the reservation to settle once the
     * credential is checked, or `null` without a limiter. A reservation left
     * unsettled, because the verification failed, stays a failed round.
     */
    const reserveCredentialRound = async (
      step: StepName
    ): Promise<
      | { readonly refused: RoundResult }
      | { readonly reservation: CredentialRoundReservation | null }
    > => {
      const { limits } = hooks;
      if (limits === undefined) return { reservation: null };
      const named =
        state.transaction.identifier ?? state.transaction.upstream?.address;
      const identifierDigest =
        named === undefined ? undefined : await identifierHmac();
      const verdict = await fromStore('limits', () =>
        limits.reserve({
          realmId,
          clientId,
          environment,
          ...(context.endUserIp === undefined
            ? {}
            : { endUserIp: context.endUserIp }),
          ...(identifierDigest === undefined
            ? {}
            : { identifierHmac: identifierDigest }),
        })
      );
      if (verdict?.kind === 'throttled') {
        await audit('refused', step, 'rate_limited');
        return {
          refused: throttled(Math.max(1, Math.ceil(verdict.retryAfterSeconds))),
        };
      }
      if (
        verdict?.kind !== 'reserved' ||
        typeof verdict.settle !== 'function'
      ) {
        throw new SignInStoreUnavailableError(
          'limits',
          new Error('not a reservation')
        );
      }
      return { reservation: verdict };
    };
    /**
     * The step a refusal of the whole round names: the answered one when the
     * engine has a handler for it, else the identifier step, where every
     * transaction starts. Never a step only the client named.
     */
    const roundStep = (): StepName =>
      answeredName !== undefined && knows(answeredName)
        ? answeredName
        : 'identifier';
    const redirect = (reason: 'step_not_available' | 'request'): RoundResult =>
      Object.freeze({ kind: 'redirect', reason, transaction: null });

    /**
     * The params of a WebAuthn ceremony's step (#651): the ones the
     * transaction holds for it while the ceremony is young, or while this
     * round answers it (the port's own expiry then decides); otherwise a new
     * ceremony under a new key, held in their place. One transaction holds
     * one ceremony, so starting one drops any other.
     */
    const ceremonyParams = async (handler: Offerable): Promise<unknown> => {
      const step = handler.step as CeremonyStep;
      const held = state.transaction.ceremony;
      if (
        held !== undefined &&
        held.step === step &&
        (turn.pending?.name === step ||
          clock.now() - held.startedAt < CEREMONY_REUSE_MS)
      ) {
        return held.params;
      }
      const key = newCeremonyKey();
      const params = await handler.params(keyedRound(key));
      const personal = handler.ceremonyPersonal?.();
      state.transaction = {
        ...state.transaction,
        ceremony: {
          step,
          key,
          params: params as StepParams<CeremonyStep>,
          ...(personal === undefined ? {} : { personal }),
          startedAt: clock.now(),
        },
      };
      return params;
    };
    /**
     * The `webauthn_create` step of a registration ceremony the port starts
     * (#651, #655): for the passkey enrolment and the rebind of `userId`, or,
     * with no `userId`, for the account a registration creates; named by
     * `identifier`, or by a name the port makes for an account with no
     * address. Its personal data is the ceremony's, held with it.
     */
    const creationStep = (
      passkeys: PasskeyCeremonies,
      input: {
        readonly userId?: string;
        readonly identifier?: string;
        readonly optional: boolean;
      }
    ): Offerable => {
      let personal: Readonly<Record<string, unknown>> | undefined;
      return {
        step: 'webauthn_create',
        ceremony: true,
        params: async ({ ceremonyKey }: StepRound) => {
          if (ceremonyKey === undefined) {
            throw new Error(
              'sign-in engine: a passkey registration without its ceremony'
            );
          }
          const started = await fromStore('passkeys', () =>
            passkeys.startRegistration({
              realmId,
              clientId,
              key: ceremonyKey,
              ...(input.userId === undefined ? {} : { userId: input.userId }),
              ...(input.identifier === undefined
                ? {}
                : { identifier: input.identifier }),
            })
          );
          const checked = checkedRegistrationStart(
            started,
            input.identifier,
            input.optional
          );
          personal = checked.personal;
          return checked.params;
        },
        ceremonyPersonal: () => personal,
      };
    };
    /**
     * Take the held `webauthn_create` ceremony and verify the pending
     * registration `response` under it (#651, #655): the port takes the
     * ceremony first, whatever it finds, and an answer whose ceremony the
     * transaction no longer holds is refused. `nickname` is the name the
     * answer gave the passkey (#652), which the port keeps with it. The
     * checked registration, or `null` when the port refused it.
     */
    const verifyCreation = async (
      passkeys: PasskeyCeremonies,
      response: string,
      userId: string | undefined,
      nickname: string | undefined
    ): Promise<string | null> => {
      const held = state.transaction.ceremony;
      state.transaction = { ...state.transaction, ceremony: undefined };
      spendChallenge();
      const key = held?.step === 'webauthn_create' ? held.key : undefined;
      const verified: unknown =
        key === undefined
          ? { kind: 'refused' }
          : await fromStore('passkeys', () =>
              passkeys.verifyRegistration({
                realmId,
                clientId,
                key,
                ...(userId === undefined ? {} : { userId }),
                response,
                ...(nickname === undefined ? {} : { nickname }),
              })
            );
      const outcome = verified as Partial<{
        kind: string;
        registration: unknown;
      }> | null;
      if (outcome?.kind === 'refused') return null;
      if (
        outcome?.kind !== 'verified' ||
        typeof outcome.registration !== 'string' ||
        outcome.registration.length === 0 ||
        outcome.registration.length > PASSKEY_REGISTRATION_MAX_LENGTH
      ) {
        throw new SignInStoreUnavailableError(
          'passkeys',
          new Error('not a registration')
        );
      }
      return outcome.registration;
    };
    /** The offer of `steps`, the first one current, with their params for this round. */
    const offerOf = async (
      steps: readonly Offerable[],
      options: { readonly preferred?: boolean } = {}
    ): Promise<StepOffer> => {
      const current = stepRound();
      // One after the other: a ceremony's step writes the transaction.
      const offered: { step: StepName; params: unknown }[] = [];
      for (const handler of steps) {
        offered.push({
          step: handler.step,
          params:
            handler.ceremony === true
              ? await ceremonyParams(handler)
              : await handler.params(current),
        });
      }
      const [first, ...alternatives] = offered;
      if (first === undefined)
        throw new Error('sign-in engine: an empty offer');
      return Object.freeze({
        current: Object.freeze(first),
        alternatives: Object.freeze(
          alternatives.map((step) => Object.freeze(step))
        ),
        // A step that one of its alternatives may replace (a discoverable
        // passkey before any identifier) is preferred, not required.
        ...(options.preferred === true && alternatives.length > 0
          ? { required: false }
          : {}),
      } as StepOffer);
    };
    const offerStep = (
      offer: StepOffer,
      error?: StepErrorCode,
      shown?: Readonly<Record<string, unknown>>
    ): RoundResult => {
      const current =
        error === undefined
          ? offer.current
          : Object.freeze({ ...offer.current, error } as StepOffer['current']);
      const handler = handlers.byStep.get(current.step) as
        | StepHandler
        | undefined;
      // The email code's screen names the address the code went to (for an
      // account an upstream provider proved, the address it gave, #639), and
      // the new password's and the recovery code's the account it is for. A
      // new set of recovery codes is shown as this round's alone (#649).
      const identifier =
        current.step === 'email_code'
          ? (state.transaction.identifier ??
            state.transaction.upstream?.address)
          : state.transaction.identifier;
      const held = state.transaction.ceremony;
      const personal =
        shown !== undefined
          ? shown
          : current.step === 'webauthn_create'
            ? held?.step === 'webauthn_create'
              ? (held.personal ?? {})
              : {}
            : current.step === 'email_code' ||
                current.step === 'new_password' ||
                current.step === 'recovery_code'
              ? identifier === undefined
                ? {}
                : { identifier }
              : (handler?.personal?.(stepRound()) ?? {});
      return Object.freeze({
        kind: 'step',
        transaction: freezeTransaction(state.transaction),
        offer: Object.freeze({ ...offer, current }),
        personal: Object.freeze({ ...personal }),
        ...(turn.recoveryCodeUsed ? { recoveryCodeUsed: true as const } : {}),
      });
    };
    /** Whether the round's answer is to one of `offer`'s steps. */
    const answers = (offer: StepOffer): boolean => {
      const { pending } = turn;
      return (
        pending !== null &&
        [
          offer.current.step,
          ...offer.alternatives.map((step) => step.step),
        ].includes(pending.name)
      );
    };
    /** Read the pending answer against `offer` with the step grammar; `null` when it is malformed. */
    const readPending = (offer: StepOffer): ReadAnswer | null => {
      const { pending } = turn;
      if (pending === null)
        throw new Error('sign-in engine: no answer to read');
      try {
        return grammar.readAnswer(
          offer,
          STEP_URNS[pending.name],
          pending.answer.fields,
          pending.answer.encoding ?? 'form'
        );
      } catch (error) {
        if (error instanceof StepAnswerError) return null;
        throw error;
      }
    };
    /** Offer `offer` again with the refused step current and its error; the others stay alternatives. */
    const refusedOffer = (offer: StepOffer, step: StepName): StepOffer => {
      const all = [offer.current, ...offer.alternatives];
      const refused = all.find((offered) => offered.step === step);
      if (refused === undefined)
        throw new Error(`sign-in engine: ${step} was not offered`);
      const others = all.filter((offered) => offered.step !== step);
      // A preferred step refused stays preferred: its alternatives may still replace it.
      const preferred = offer.required === false && offer.current.step === step;
      return Object.freeze({
        current: Object.freeze({
          step: refused.step,
          params: refused.params,
        } as StepOffer['current']),
        alternatives: Object.freeze(
          others.map((offered) =>
            Object.freeze({ step: offered.step, params: offered.params })
          )
        ) as StepOffer['alternatives'],
        ...(preferred && others.length > 0 ? { required: false } : {}),
      });
    };
    /**
     * `offer` with new params for each WebAuthn ceremony's step whose
     * ceremony the transaction no longer holds (#651): a verified answer took
     * it, right or wrong, so its challenge is spent.
     */
    const renewCeremonies = async (offer: StepOffer): Promise<StepOffer> => {
      const renew = async <T extends { readonly step: StepName }>(
        offered: T
      ): Promise<T> => {
        const handler = handlers.byStep.get(offered.step);
        if (
          handler?.ceremony !== true ||
          state.transaction.ceremony?.step === offered.step
        ) {
          return offered;
        }
        return Object.freeze({
          ...offered,
          params: await ceremonyParams(handler),
        });
      };
      const current = await renew(offer.current);
      const alternatives: StepOffer['alternatives'][number][] = [];
      for (const offered of offer.alternatives)
        alternatives.push(await renew(offered));
      return Object.freeze({
        ...offer,
        current,
        alternatives: Object.freeze(alternatives),
      });
    };
    const refuseAnswer = async (
      offer: StepOffer,
      step: StepName,
      error: StepErrorCode,
      reason: SignInAuditReason
    ): Promise<RoundResult> => {
      await audit('refused', step, reason);
      return offerStep(await renewCeremonies(refusedOffer(offer, step)), error);
    };

    /**
     * A factor proved an account. The engine checks what every handler must
     * have checked (an enabled account, verified under the gate) and refuses
     * it like a wrong answer if not, so no step it adds later can fix a
     * disabled user as the subject. Then one subject per transaction, and the
     * step and the time are recorded.
     */
    const prove = async (
      offer: StepOffer,
      account: ProvedAccount,
      read: ReadAnswer,
      breachCheck?: BreachCheckVerdict
    ): Promise<RoundResult | null> => {
      // Another user's proof ends the transaction, whatever that user's state.
      const { subject, identifier } = state.transaction;
      if (subject !== undefined && subject !== account.userId) {
        return ended(read.step, 'subject_mismatch');
      }
      // The first proof of a transaction that holds an identifier must prove
      // the account the identifier names: a discoverable factor names its
      // account by itself, and may name another. The password step proved
      // that account by reading it, so it needs no second read.
      if (
        subject === undefined &&
        identifier !== undefined &&
        read.step !== 'password'
      ) {
        const named = await fromStore('accounts', () =>
          deps.accounts.findByIdentifier(realmId, identifier)
        );
        if (named === null || named.userId !== account.userId) {
          return ended(read.step, 'subject_mismatch');
        }
      }
      if (!account.enabled) {
        return refuseAnswer(
          offer,
          read.step,
          'invalid_credentials',
          'account_disabled'
        );
      }
      // Under the realm's gate, an unverified account is verified inline by a
      // mailed code (#638); where no code can arrive, it is refused as an
      // engine without codes refuses it (#1051).
      if (
        !account.verified &&
        deps.requireVerifiedAccount &&
        (emailCodes === undefined || !(await mailReaches()))
      ) {
        return refuseAnswer(
          offer,
          read.step,
          'invalid_credentials',
          'account_not_verified'
        );
      }
      state.transaction = {
        ...state.transaction,
        subject: account.userId,
        // A discoverable factor (a passkey) named the account by itself: the
        // transaction goes on with the account's identifier, which the steps
        // after it may name (an address check, a forced update, #651).
        ...(identifier === undefined && account.identifier !== undefined
          ? { identifier: account.identifier }
          : {}),
        verified: [
          // A passkey asked for again (a new one where a settled one is owed)
          // stands in the place of the one before it.
          ...state.transaction.verified.filter(
            (step) =>
              step.step !== 'webauthn_get' || read.step !== 'webauthn_get'
          ),
          { step: read.step, params: read.params } as OfferedStep,
        ],
        authTime: clock.now(),
        // A password on the realm's breach list must be replaced before the
        // sign-in completes (#635): rule 8 asks for a new one.
        ...(breachCheck?.kind === 'listed'
          ? { breachedPassword: true as const }
          : {}),
      };
      await audit('passed', read.step);
      if (breachCheck?.kind === 'failed')
        await unchecked(read.step, breachCheck.failure);
      return null;
    };

    /**
     * Verify the pending answer against `offer`, after the step grammar read
     * it. Returns the round's result when the answer ends the round, or
     * `null` when it proved a factor or passed a challenge and the rules go on.
     */
    const verifyPending = async (
      offer: StepOffer
    ): Promise<RoundResult | null> => {
      const { pending } = turn;
      if (pending === null)
        throw new Error('sign-in engine: no answer to verify');
      const read = readPending(offer);
      if (read === null) return invalidAnswer(pending.name);
      turn.pending = null;
      const handler = handlers.byStep.get(read.step) as StepHandler;
      // A credential round meets the limiters first (#636); a bot challenge's
      // answer carries no credential.
      let reservation: CredentialRoundReservation | null = null;
      const credential = isCredentialAnswer(read.answer);
      if (credential) {
        const limited = await reserveCredentialRound(read.step);
        if ('refused' in limited) return limited.refused;
        reservation = limited.reservation;
      }
      // A WebAuthn ceremony's step is verified under the ceremony the
      // transaction holds for it (#651), which the port takes first: the
      // transaction drops it now, so a refused answer is offered a new one.
      let round = stepRound();
      if (handler.ceremony === true) {
        const held = state.transaction.ceremony;
        if (held?.step === read.step) {
          round = keyedRound(held.key);
          state.transaction = { ...state.transaction, ceremony: undefined };
        }
      }
      let verdict: StepVerdict;
      try {
        verdict = await handler.verify(round, {
          params: read.params,
          answer: read.answer,
        });
      } catch (error) {
        if (isPasswordCheckBusy(error))
          await settleRound(reservation, 'withdrawn');
        throw error;
      }
      // A credential that was checked spends the bot challenge passed for it.
      if (credential && verdict.kind !== 'throttled') spendChallenge();
      switch (verdict.kind) {
        case 'refused':
          await settleRound(reservation, 'failure');
          return refuseAnswer(
            offer,
            read.step,
            verdict.error,
            verdict.audit.reason
          );
        case 'throttled':
          // The account's ladder refused it inside a wait: never verified.
          await settleRound(reservation, 'withdrawn');
          await audit('refused', read.step, verdict.audit.reason);
          return throttled(verdict.retryAfterSeconds);
        case 'proved': {
          if (
            handler.role !== 'first_factor' &&
            handler.role !== 'second_factor'
          ) {
            throw new Error(`sign-in engine: ${read.step} proved an account`);
          }
          const result = await prove(
            offer,
            verdict.account,
            read,
            verdict.breachCheck
          );
          // The passkey that proved it (#1064): whether it is new decides
          // whether a factor this transaction binds is new too.
          if (
            result === null &&
            handler.factor === 'passkey' &&
            verdict.credentialId !== undefined
          ) {
            state.transaction = {
              ...state.transaction,
              passkeyCredential: verdict.credentialId,
            };
          }
          // The engine's own checks may still refuse the proof: a failed round.
          await settleRound(
            reservation,
            result === null ? 'success' : 'failure',
            verdict.account.userId
          );
          return result;
        }
        default:
          throw new Error(
            `sign-in engine: ${read.step} answered ${verdict.kind}`
          );
      }
    };

    /**
     * The `upstream` step's params for this round (#639): the realm's
     * providers, `null` when it offers none, when the engine has no provider
     * directory, when the transport can serve or start none, or while the
     * realm does not allow upstream sign-in (#1504). An entry
     * outside the step's schema (a name the screen cannot show) is left out
     * and reported, so one provider's bad row never stops the sign-in; a
     * directory that answers no list is a store fault. The provider the
     * round withholds (`RoundContext.withheldUpstream`, #1080) is left out
     * without a report.
     */
    const upstreamProviders =
      async (): Promise<StepParams<'upstream'> | null> => {
        const directory = deps.upstream;
        if (
          directory === undefined ||
          context.startUpstream === undefined ||
          !offerable('upstream')
        ) {
          return null;
        }
        const providers: unknown = await fromStore('upstream', () =>
          directory.offered({ realmId, clientId })
        );
        if (!Array.isArray(providers)) {
          throw new SignInStoreUnavailableError(
            'upstream',
            new Error('not a provider list')
          );
        }
        const listed = (providers as readonly UpstreamProviderEntry[]).filter(
          (entry) =>
            context.withheldUpstream === undefined ||
            entry?.provider !== context.withheldUpstream
        );
        const shown = listed.filter(
          (entry) => upstreamParams([entry]) !== null
        );
        if (shown.length < listed.length) {
          report(
            'upstream',
            new Error(
              'a provider outside the upstream step’s schema was left out'
            )
          );
        }
        if (shown.length === 0) return null;
        const params = upstreamParams(shown.slice(0, MAX_UPSTREAM_PROVIDERS));
        if (params === null) {
          throw new SignInStoreUnavailableError(
            'upstream',
            new Error('not a provider list')
          );
        }
        return params;
      };

    /**
     * Start an upstream provider (#639): the one the pending answer picked
     * from `offer`, or the one the authorization request routes to. The
     * transport keeps the provider's transaction; the engine's records which
     * provider may complete it. A provider that cannot start is refused with
     * `provider_unavailable`, the step offered again.
     */
    const pickUpstream = async (
      offer: StepOffer,
      routed?: UpstreamProviderEntry
    ): Promise<RoundResult> => {
      let entry: UpstreamProviderEntry;
      if (routed === undefined) {
        const read = readPending(offer);
        if (read === null) return invalidAnswer('upstream');
        turn.pending = null;
        const { provider } = read.answer as StepAnswer<'upstream'>;
        const listed = (read.params as StepParams<'upstream'>).providers.find(
          (item) => item.provider === provider
        );
        // A provider the step did not list: the answer is malformed.
        if (listed === undefined) return invalidAnswer('upstream');
        entry = listed;
      } else {
        if (upstreamParams([routed]) === null) {
          throw new Error(
            'sign-in engine: a routed provider outside the upstream step’s schema'
          );
        }
        entry = routed;
      }
      const start = context.startUpstream;
      if (start === undefined)
        throw new Error('sign-in engine: no upstream starter for this round');
      const started = await fromStore('startUpstream', () => start(entry));
      if (started?.kind === 'unavailable') {
        await audit('refused', 'upstream', 'provider_unavailable');
        const listed = [offer.current, ...offer.alternatives].some(
          (offered) => offered.step === 'upstream'
        );
        // The step names the provider its error is about (#1081).
        return listed
          ? offerStep(
              withErrorProvider(refusedOffer(offer, 'upstream'), entry),
              'provider_unavailable'
            )
          : offerStep(offer);
      }
      if (
        started?.kind !== 'started' ||
        typeof started.redirectTo !== 'string'
      ) {
        throw new SignInStoreUnavailableError(
          'startUpstream',
          new Error('not a start outcome')
        );
      }
      state.transaction = {
        ...state.transaction,
        upstream: { provider: entry.provider },
      };
      const shown = offerStep(offer);
      if (shown.kind !== 'step')
        throw new Error('sign-in engine: an offer that is not a step');
      return Object.freeze({
        kind: 'upstream',
        transaction: shown.transaction,
        offer: shown.offer,
        personal: shown.personal,
        provider: entry.provider,
        redirectTo: started.redirectTo,
      });
    };

    /**
     * Take an upstream provider's proof (#639). Returns the round's refusal,
     * or `null` once the step is proved and the rules go on. A proof is taken
     * only by the transaction that sent the person to that provider, while
     * nobody is named; any other is refused as `invalid_answer`, with the
     * transaction as it was. The checks of every factor follow: an enabled
     * account, verified under the gate.
     */
    const proveUpstream = async (
      proof: UpstreamProof
    ): Promise<RoundResult | null> => {
      const refuse = async (
        reason: SignInAuditReason
      ): Promise<RoundResult> => {
        await audit('refused', 'upstream', reason);
        return Object.freeze({
          kind: 'refused',
          reason: 'invalid_answer',
          transaction: freezeTransaction(state.transaction),
        });
      };
      // The realm turned upstream sign-in off while the person was at the
      // provider (#1504): its proof signs nobody in.
      if (!allows('upstream')) return refuse('method_not_allowed');
      const { subject, identifier, upstream } = state.transaction;
      if (
        subject !== undefined ||
        identifier !== undefined ||
        upstream === undefined ||
        upstream.address !== undefined ||
        upstream.provider !== proof.provider.provider
      ) {
        return refuse('invalid_answer');
      }
      const params = upstreamParams([proof.provider]);
      if (params === null)
        throw new Error(
          'sign-in engine: a proof outside the upstream step’s schema'
        );
      if (!proof.account.enabled) return refuse('account_disabled');
      if (
        !proof.account.verified &&
        deps.requireVerifiedAccount &&
        (emailCodes === undefined || !(await mailReaches()))
      ) {
        return refuse('account_not_verified');
      }
      const address =
        proof.address === undefined ? undefined : readIdentifier(proof.address);
      state.transaction = {
        ...state.transaction,
        subject: proof.account.userId,
        verified: [
          ...state.transaction.verified,
          { step: 'upstream', params } as OfferedStep,
        ],
        authTime: clock.now(),
        upstream: {
          provider: proof.provider.provider,
          ...(address === null || address === undefined ? {} : { address }),
          ...(proof.fresh === true ? { fresh: true as const } : {}),
        },
        ...(proof.created === true ? { newAccount: true as const } : {}),
      };
      await audit('passed', 'upstream');
      return null;
    };

    /**
     * Take a wallet's proof (#620). Returns the round's refusal, or `null`
     * once the account is named and the rules go on. The account is read here,
     * for the address its password credential holds, which names it to every
     * step that needs one.
     */
    const proveWallet = async (
      proof: WalletProof
    ): Promise<RoundResult | null> => {
      if (!walletAllowed()) return ended('identifier', 'method_not_allowed');
      const { userId, verifierProfile, assuranceLevel } = proof;
      // Before the account is read: a sign-out that comes after the read ends
      // the session this makes (#748).
      const authTime = clock.now();
      const held = await fromStore('accounts', () =>
        deps.accounts.findByUserId(realmId, userId)
      );
      if (held === null || held.userId !== userId)
        return ended('identifier', 'subject_mismatch');
      if (!held.enabled) return ended('identifier', 'account_disabled');
      if (
        !held.verified &&
        deps.requireVerifiedAccount &&
        (emailCodes === undefined || !(await mailReaches()))
      ) {
        return ended('identifier', 'account_not_verified');
      }
      state.transaction = {
        ...state.transaction,
        ...(held.identifier === undefined
          ? {}
          : { identifier: held.identifier }),
        subject: userId,
        authTime,
        wallet: {
          verifierProfile,
          ...(assuranceLevel === undefined ? {} : { assuranceLevel }),
        },
      };
      return null;
    };

    /** The `email_code` step for `held` at `at`: the step alone, required. */
    const codeOffer = (held: HeldEmailCode, at: number): StepOffer =>
      Object.freeze({
        current: Object.freeze({
          step: 'email_code',
          params: Object.freeze(emailCodeParams(held, at)),
        }),
        alternatives: Object.freeze([]),
      }) as StepOffer;

    /** Whether this transaction proved the mailbox: an email code answered right, for any purpose. */
    const provedMailbox = (): boolean =>
      state.transaction.verified.some((step) => step.step === 'email_code');
    /**
     * The account's new credentials this sign-in bound or proved (#1064): the
     * ones it bound, and the passkey or the TOTP it proved while new.
     */
    const newCredentialsOf = (current: SignInAccount): string[] => {
      const now = clock.now();
      const ids = new Set(state.transaction.newCredentials ?? []);
      const proved = new Set(
        state.transaction.verified.map((step) => factorOf(step.step))
      );
      for (const factor of current.factors) {
        if (factor.credentialId === undefined || !isNewFactor(factor, now))
          continue;
        if (
          (factor.type === 'passkey' &&
            proved.has('passkey') &&
            factor.credentialId === state.transaction.passkeyCredential) ||
          (factor.type === 'totp' && proved.has('totp'))
        ) {
          ids.add(factor.credentialId);
        }
      }
      return [...ids];
    };
    /** Whether the account has a factor beyond its password: a second factor or a passkey, disabled or not. */
    const boundBeyondPassword = (current: SignInAccount): boolean =>
      holdsFactorBeyondPassword(current);
    /**
     * The account as the rules that guard it against its password read it
     * (#1064; ADR-017 Decision 8, amended 2026-11-12): its factors that are
     * not new. A new factor signs in as usual; it is not the account's
     * strongest factor for the downgrade rule, the TOTP owed after a first
     * factor, a reset or a forced password update.
     */
    const settled = (current: SignInAccount): SignInAccount =>
      settledAccount(current, clock.now());
    /** Whether the account holds a factor that is still new (#1064). */
    const holdsNewFactor = (current: SignInAccount): boolean => {
      const now = clock.now();
      return current.factors.some((held) => isNewFactor(held, now));
    };
    /**
     * Whether this transaction proved a factor beyond the password that is
     * not new (#1064): the passkey that answered (named by the port), the
     * account's TOTP, or a recovery code of an account that holds no new
     * factor. It is what a reset or a forced password update asks of an
     * account with such a factor, and what keeps a factor bound from new.
     *
     * A passkey the port did not name counts as not new, as every passkey did
     * before #1064; one it named that the account no longer holds (removed
     * meanwhile) proves nothing settled. A code may have been shown with a
     * factor that is still new (the first binding issues the set), so it
     * stands in for a settled factor only once no factor is new: removing a
     * new factor deletes the set (ADR-017 Decision 8, amended 2026-11-12).
     */
    const provedSettledBeyondPassword = (current: SignInAccount): boolean => {
      const now = clock.now();
      return state.transaction.verified.some((step) => {
        if (step.step === 'recovery_code') return !holdsNewFactor(current);
        const factor = factorOf(step.step);
        if (factor === 'passkey') {
          const id = state.transaction.passkeyCredential;
          if (id === undefined) return true;
          const bound = current.factors.find(
            (held) => held.type === 'passkey' && held.credentialId === id
          );
          return bound !== undefined && !isNewFactor(bound, now);
        }
        if (factor === 'totp') {
          return current.factors.some(
            (held) => held.type === 'totp' && !isNewFactor(held, now)
          );
        }
        return false;
      });
    };
    /**
     * Whether a factor this transaction binds is new (#1064; ADR-017
     * Decision 8, amended 2026-11-12): the account has a password, and the
     * sign-in proved no factor beyond it that is not new itself (a password,
     * an upstream provider, a new factor, or a recovery code while a factor
     * is new). Such a factor is removable with the password for the realm's
     * window. One bound after a factor that is not new is never new.
     */
    const bindsNew = (current: SignInAccount): boolean =>
      current.factors.some((factor) => factor.type === 'password') &&
      !provedSettledBeyondPassword(current);
    /** The transaction's new credentials with `credentialId` added (#1064). */
    const withNewCredential = (
      credentialId: unknown
    ): readonly string[] | undefined => {
      const held = state.transaction.newCredentials ?? [];
      if (
        typeof credentialId !== 'string' ||
        credentialId.length === 0 ||
        credentialId.length > 64
      ) {
        return state.transaction.newCredentials;
      }
      if (held.includes(credentialId) || held.length >= MAX_NEW_CREDENTIALS)
        return held;
      return [...held, credentialId];
    };
    /** Whether this transaction proved a factor beyond the password. */
    const provedBeyondPassword = (): boolean =>
      state.transaction.verified.some((step) => {
        const factor = factorOf(step.step);
        return factor !== undefined && factor !== 'password';
      });
    /**
     * Whether this transaction took a recovery code (#649): it stands in for
     * the factor rule 8 asked for, once, and adds no `amr` value.
     */
    const tookRecoveryCode = (): boolean =>
      state.transaction.verified.some((step) => step.step === 'recovery_code');
    /**
     * Whether a recovery code found the account before any first factor
     * (#655): the code stood in for the lost passkey of an account with no
     * address, and nothing else of this transaction named the account: no
     * factor, no upstream provider (which has no factor of its own) and no
     * wallet (#620).
     */
    const codeAlone = (): boolean =>
      tookRecoveryCode() &&
      state.transaction.wallet === undefined &&
      !state.transaction.verified.some(
        (step) => step.step === 'upstream' || factorOf(step.step) !== undefined
      );
    /**
     * Whether this transaction proved a password: the one first factor that
     * makes `mfa` with a TOTP (an upstream sign-in adds no `amr` value).
     */
    const provedPassword = (): boolean =>
      state.transaction.verified.some(
        (step) => factorOf(step.step) === 'password'
      );
    /**
     * Whether the sign-in rests on an upstream provider's proof alone, which
     * did not show that the person signed in there just now: no factor of the
     * account, nor a recovery code in place of one, was proved beside it.
     */
    const silentUpstream = (): boolean =>
      provedUpstream(state.transaction.verified) !== undefined &&
      state.transaction.upstream?.fresh !== true &&
      !tookRecoveryCode() &&
      transactionAmr(state.transaction.verified) === undefined;
    /**
     * The refusal of a sign-in that must be a new one and was not shown to be
     * ({@link RoundContext.newSignIn}), or `null`: asked once no factor of the
     * account is left to prove, and before anything is bound.
     */
    const refuseSilent = async (): Promise<RoundResult | null> => {
      if (context.newSignIn !== true && context.enrol === undefined)
        return null;
      if (!silentUpstream()) return null;
      await audit('refused', 'upstream', SIGN_IN_NOT_FRESH);
      return Object.freeze({
        kind: 'refused',
        reason: 'request_refused',
        code: SIGN_IN_NOT_FRESH,
        transaction: freezeTransaction(state.transaction),
      });
    };
    /**
     * Whether this transaction bound a passkey (#651): after the factors the
     * downgrade rule asked for, so that rule asks no more of it, and its first
     * set of recovery codes is owed. One the MFA policy's set-up bound after
     * an upstream sign-in (#1466) still owes its assertion to that policy.
     */
    const enrolledPasskey = (): boolean =>
      state.transaction.passkeyEnrolment === 'bound';
    /** What the account holds of recovery codes, checked: anything else is a store fault. */
    const recoveryStatus = (
      codes: RecoveryCodes,
      subject: string
    ): Promise<RecoveryCodeStatus> =>
      fromStore('recoveryCodes', async () => {
        const status: unknown = await codes.status({
          realmId,
          userId: subject,
        });
        const value = status as Partial<RecoveryCodeStatus> | null;
        if (
          value === null ||
          typeof value !== 'object' ||
          typeof value.issued !== 'boolean' ||
          typeof value.confirmed !== 'boolean' ||
          !Number.isSafeInteger(value.unused) ||
          (value.unused as number) < 0 ||
          (value.unused as number) > RECOVERY_CODE_COUNT ||
          (!value.issued && (value.unused !== 0 || value.confirmed))
        ) {
          throw new Error('not a recovery-code status');
        }
        return {
          issued: value.issued,
          unused: value.unused as number,
          confirmed: value.confirmed,
        };
      });
    /**
     * The recovery code an offer of rule 8 adds after the factor's own steps
     * (#649; ADR-017 Decisions 4 and 8): on a transport that serves it (the
     * hosted pages), for an account that holds an unused code, once per
     * transaction. None otherwise: a FiPA client is sent to the hosted pages
     * only when no step of the factor is left to it.
     */
    const recoveryAlternative = async (
      subject: string
    ): Promise<Offerable[]> => {
      if (
        recoveryCodes === undefined ||
        !served.has('recovery_code') ||
        tookRecoveryCode()
      ) {
        return [];
      }
      const status = await recoveryStatus(recoveryCodes, subject);
      return status.unused > 0 ? [RECOVERY_CODE_STEP] : [];
    };
    /**
     * Verify the pending `recovery_code` answer of `offer` (#649; ADR-017
     * Decisions 7 and 8). Returns the round's result when the answer ends the
     * round, or `null` once the code is taken and the rules go on.
     *
     * A code is a credential round: the limiters first (#636), then the
     * account's `recovery_code` counter of the ladder, with no end-user IP,
     * so no known IP skips its wait; inside a delay or a wait nothing is
     * checked or counted. A taken code clears that counter and no other; it
     * joins the verified steps with no `amr` value and leaves `auth_time`
     * as it was. A wrong one is counted, and at or past the ladder's hard
     * ceiling the user and the operator are told.
     */
    const redeemPending = async (
      offer: StepOffer,
      subject: string
    ): Promise<RoundResult | null> => {
      const codes = recoveryCodes;
      if (codes === undefined)
        throw new Error('sign-in engine: a recovery code without its port');
      const read = readPending(offer);
      if (read === null) return invalidAnswer('recovery_code');
      turn.pending = null;
      const { recovery_code: typed } =
        read.answer as StepAnswer<'recovery_code'>;
      const limited = await reserveCredentialRound('recovery_code');
      if ('refused' in limited) return limited.refused;
      const roundReservation = limited.reservation;
      const reservation = await fromStore('ladder', () =>
        ladder.reserve({ realmId, userId: subject, factor: 'recovery_code' })
      );
      if (reservation.kind === 'wait') {
        await settleRound(roundReservation, 'withdrawn');
        await audit('refused', 'recovery_code', 'locked_out');
        return throttled(reservation.retryAfterSeconds);
      }
      // A store error from here leaves the attempt counted. The code is
      // checked now: it spends the bot challenge passed for it (#643).
      spendChallenge();
      const redeemed: unknown = await fromStore('recoveryCodes', () =>
        codes.redeem({ realmId, userId: subject, clientId, code: typed })
      );
      const kind = (redeemed as { kind?: unknown } | null)?.kind;
      if (kind === 'redeemed') {
        await settleCode(reservation, 'success');
        await settleRound(roundReservation, 'success', subject);
        state.transaction = {
          ...state.transaction,
          verified: [
            ...state.transaction.verified,
            { step: 'recovery_code', params: read.params } as OfferedStep,
          ],
        };
        turn.recoveryCodeUsed = true;
        await audit('passed', 'recovery_code');
        return null;
      }
      if (kind !== 'refused') {
        throw new SignInStoreUnavailableError(
          'recoveryCodes',
          new Error('not a redemption')
        );
      }
      const settled = await settleCode(reservation, 'failure');
      await settleRound(roundReservation, 'failure');
      if (settled.ceilingReached) {
        // A notice that fails changes no answer: the code is refused anyway.
        try {
          await codes.ceilingReached({ realmId, userId: subject });
        } catch (error) {
          report('recoveryCodes', error);
        }
      }
      return refuseAnswer(
        offer,
        'recovery_code',
        'invalid_credentials',
        'invalid_credentials'
      );
    };
    /**
     * Verify the pending answer of an offer that rule 8 or a reset made after
     * the first factor: a recovery code, or a factor's own step.
     */
    const verifyAfterFirstFactor = (
      offer: StepOffer,
      subject: string
    ): Promise<RoundResult | null> =>
      turn.pending?.name === 'recovery_code'
        ? redeemPending(offer, subject)
        : verifyPending(offer);
    /** The `recovery_codes` step: the set's size alone. */
    const recoveryCodesOffer = (): StepOffer =>
      Object.freeze({
        current: Object.freeze({
          step: 'recovery_codes',
          params: Object.freeze({ count: RECOVERY_CODE_COUNT }),
        }),
        alternatives: Object.freeze([]),
      }) as StepOffer;
    /**
     * A new set of recovery codes, shown once before the sign-in completes
     * (#649; ADR-017 Decision 8, `graphs/flows/core/recovery-code`). Owed
     * when the account holds a factor beyond the password, this transaction
     * proved one, and the account holds no set the person confirmed: the
     * first enrolment of a second factor binds it within a transaction that
     * proves it (#651, #653), and a set nobody confirmed (a closed tab, a
     * lost answer) was never seen for sure. A transaction that took a code
     * holds a set already.
     *
     * The codes go to this round's answer alone, as the step's personal
     * data; the transaction keeps only the id of the set that waits to be
     * confirmed. The confirmation marks that set confirmed in the store and
     * records `recovery_codes` among the verified steps, with no `amr` value;
     * when another sign-in or a regeneration replaced it meanwhile, a new set
     * is shown instead. A round that brings none issues a new set, which
     * replaces the one shown. Each set after the first counts on the limiters.
     * No issuance replaces a set the person confirmed
     * meanwhile: nothing is owed then. A transport that cannot show a set (a
     * FiPA client) gets a redirect. Returns the round's result, or `null`
     * once nothing is owed.
     */
    const showRecoveryCodes = async (
      codes: RecoveryCodes,
      current: SignInAccount,
      subject: string,
      options: { readonly owed?: boolean } = {}
    ): Promise<RoundResult | null> => {
      const shown = state.transaction.recoveryCodesShown;
      const waiting = shown !== undefined;
      if (!waiting) {
        // The first enrolment of a passkey issues a set (#651), as a factor
        // beyond the password this transaction proved does; a registration
        // by passkey owes one whatever else holds (#655).
        if (
          options.owed !== true &&
          (tookRecoveryCode() ||
            (!enrolledPasskey() &&
              (!boundBeyondPassword(current) || !provedBeyondPassword())))
        ) {
          return null;
        }
        const status = await recoveryStatus(codes, subject);
        if (status.issued && status.confirmed) return null;
      }
      if (!served.has('recovery_codes')) return redirect('step_not_available');
      const offer = recoveryCodesOffer();
      if (waiting && turn.pending?.name === 'recovery_codes') {
        const read = readPending(offer);
        if (read === null) return invalidAnswer('recovery_codes');
        turn.pending = null;
        const confirmed: unknown = await fromStore('recoveryCodes', () =>
          codes.confirm({ realmId, userId: subject, setId: shown })
        );
        if (typeof confirmed !== 'boolean') {
          throw new SignInStoreUnavailableError(
            'recoveryCodes',
            new Error('not a confirmation')
          );
        }
        if (confirmed) {
          state.transaction = {
            ...state.transaction,
            recoveryCodesShown: undefined,
            verified: [
              ...state.transaction.verified,
              { step: 'recovery_codes', params: read.params } as OfferedStep,
            ],
          };
          await audit('passed', 'recovery_codes');
          return null;
        }
        // Another sign-in or a regeneration replaced the set shown: the codes
        // the person saved no longer work. A new set is shown in its place,
        // unless the account holds a confirmed one by now.
      }
      // A set shown again costs what the first did, and no credential was
      // checked for it: it is a round the limiters count, as a failed one.
      if (waiting) {
        const limited = await reserveCredentialRound('recovery_codes');
        if ('refused' in limited) return limited.refused;
      }
      const issued = await fromStore('recoveryCodes', async () => {
        const result: unknown = await codes.issue({ realmId, userId: subject });
        if (result === null || result === 'reset_since') return result;
        const { codes: set, setId } = (result ?? {}) as {
          codes?: unknown;
          setId?: unknown;
        };
        if (
          typeof setId !== 'string' ||
          setId.length === 0 ||
          setId.length > 128 ||
          !Array.isArray(set) ||
          set.length !== RECOVERY_CODE_COUNT ||
          new Set(set).size !== set.length ||
          !set.every(
            (code) =>
              typeof code === 'string' && RECOVERY_CODE_PATTERN.test(code)
          )
        ) {
          throw new Error('not a recovery-code set');
        }
        return { codes: set as string[], setId };
      });
      if (issued === 'reset_since') {
        state.transaction = {
          ...state.transaction,
          recoveryCodesShown: undefined,
        };
        return ended('recovery_codes', 'reset_since');
      }
      if (issued === null) {
        // Another sign-in showed a set and the person confirmed it meanwhile:
        // that set stays, and nothing is owed.
        state.transaction = {
          ...state.transaction,
          recoveryCodesShown: undefined,
        };
        return null;
      }
      state.transaction = {
        ...state.transaction,
        recoveryCodesShown: issued.setId,
      };
      return offerStep(
        offer,
        undefined,
        Object.freeze({ codes: Object.freeze([...issued.codes]) })
      );
    };

    /**
     * The rounds of one emailed code (#638), whatever it is for: the inline
     * verification of an account's address, the mailbox proof before a forced
     * update, and a registration's first answer (#640). Returns the round's
     * result while the code is pending, or the params it was answered with
     * once it is answered right; the code is still held then, so a write
     * that fails refuses the round and the same code may be answered again.
     *
     * - The first round mails a code through the capped sender and offers
     *   `email_code`; a cap that answers 429 refuses the round, and nothing
     *   is held. `beforeFirst` may refuse that round first: a registration's
     *   start cap.
     * - An answer with no otp asks for a new code: one is mailed a minute
     *   after the last, and the transaction's count of wrong answers stays.
     * - An expired code is refused with `code_expired`, nothing compared or
     *   counted.
     * - Otherwise the answer is reserved on the limiters, then on the
     *   email-code ladder (the identifier HMAC's `email_code` counter, across
     *   transactions). A `recovery` code hands it the end-user IP, so an IP
     *   known in the realm skips the wait within the ladder's bounds; any
     *   other purpose hands it none, as an address not proved has no owner
     *   whose IPs are known. Inside a delay or a wait it is refused, not
     *   compared.
     * - The code is compared HMAC to HMAC, in constant time. A wrong one is
     *   counted, and the 5th of the transaction burns the code and ends it.
     *   A right one that `refuses` refuses is answered exactly as a wrong one.
     *   A right one taken clears the ladder's counter.
     */
    const codeRound = async (
      codes: EmailCodeDependencies,
      spec: {
        readonly purpose: EmailCodePurpose;
        readonly length: EmailCodeLength;
        /** Where the code goes: the normalised address. */
        readonly address: string;
        /** The code follows a correct first factor of this transaction. */
        readonly afterFirstFactor: boolean;
        /** The account a right code settles the limiters' round for, when one is proved. */
        readonly userId?: string;
        /** Before the first code: the round's refusal, or `null` to mail it. */
        readonly beforeFirst?: () => Promise<RoundResult | null>;
        /** What each code's mail says about the address: a registration's (#640). */
        readonly registration?: () => Promise<RegistrationMail>;
        /** Whether each code may be mailed: a reset's (#642). */
        readonly reset?: () => Promise<ResetMail>;
        /**
         * Why a right code may not be taken, read once it compared right: it
         * is then answered exactly as a wrong one, and audited with that
         * reason. `null` takes it.
         */
        readonly refuses?: () => Promise<SignInAuditReason | null>;
      }
    ): Promise<
      { readonly result: RoundResult } | { readonly params: unknown }
    > => {
      const { sendCode } = context;
      if (sendCode === undefined) {
        throw new Error('sign-in engine: no email-code sender for this round');
      }
      const { purpose, length, address } = spec;
      const digestCode = (salt: string, code: string): Promise<string> =>
        fromStore('emailCodeDigest', async () => {
          const digest = await codes.digest({ realmId, salt, code });
          if (
            typeof digest !== 'string' ||
            !EMAIL_CODE_HMAC_PATTERN.test(digest)
          ) {
            throw new Error('not an email-code HMAC');
          }
          return digest;
        });
      /**
       * Mail a new code, `previous`'s count of wrong answers kept. Returns
       * the round's refusal when a cap answers 429, else `null` with the
       * code held.
       */
      const issue = async (
        previous?: HeldEmailCode
      ): Promise<RoundResult | null> => {
        // A registration re-reads the address before every code it mints
        // (ADR-017 Decision 8): a disabled user's gets no mail.
        const registration =
          spec.registration === undefined
            ? undefined
            : await spec.registration();
        // So does a reset (#642): only an enabled account with a password is
        // mailed.
        const reset = spec.reset === undefined ? undefined : await spec.reset();
        const issuedAt = clock.now();
        const code = generateEmailCode(length);
        const salt = generateEmailCodeSalt();
        const hmac = await digestCode(salt, code);
        const sent = await fromStore('sendCode', () =>
          sendCode({
            realmId,
            address,
            purpose,
            code,
            expiresInSeconds: EMAIL_CODE_TTL_MS / 1000,
            afterFirstFactor: spec.afterFirstFactor,
            ...(registration === undefined ? {} : { registration }),
            ...(reset === undefined ? {} : { reset }),
          })
        );
        if (sent?.kind === 'capped') {
          await audit('refused', 'email_code', 'send_capped');
          return throttled(Math.max(1, Math.ceil(sent.retryAfterSeconds)));
        }
        if (sent?.kind !== 'accepted') {
          throw new SignInStoreUnavailableError(
            'sendCode',
            new Error('not a send outcome')
          );
        }
        state.transaction = {
          ...state.transaction,
          emailCode: heldEmailCode({
            purpose,
            length,
            salt,
            hmac,
            issuedAt,
            ...(previous === undefined ? {} : { previous }),
          }),
        };
        return null;
      };
      /** Mail a code and offer the step for it. */
      const issueAndOffer = async (
        previous?: HeldEmailCode
      ): Promise<RoundResult> => {
        const refused = await issue(previous);
        if (refused !== null) return refused;
        const issued = state.transaction.emailCode;
        if (issued === undefined)
          throw new Error('sign-in engine: no code was held');
        return offerStep(codeOffer(issued, clock.now()));
      };

      const held = state.transaction.emailCode;
      // The first round: the first code.
      if (held === undefined) {
        const refused = await spec.beforeFirst?.();
        if (refused !== undefined && refused !== null)
          return { result: refused };
        return { result: await issueAndOffer() };
      }
      const at = clock.now();
      const offer = codeOffer(held, at);
      // An answer to another step is ignored, as every eager answer is; a
      // round with none asks for the code again.
      if (turn.pending?.name !== 'email_code') {
        return {
          result: offerStep(
            offer,
            emailCodeExpired(held, at) ? 'code_expired' : undefined
          ),
        };
      }
      const read = readPending(offer);
      if (read === null) return { result: await invalidAnswer('email_code') };
      turn.pending = null;
      const { otp } = read.answer as StepAnswer<'email_code'>;
      if (otp === undefined) {
        // A new code once one is due; before, the same step, nothing mailed.
        return {
          result: emailCodeResendDue(held, at)
            ? await issueAndOffer(held)
            : offerStep(offer),
        };
      }
      if (emailCodeExpired(held, at)) {
        await audit('refused', 'email_code', 'code_expired');
        return { result: offerStep(offer, 'code_expired') };
      }
      // A code is a credential round (#636): the limiters first, then the
      // ladder; inside a delay or a wait nothing is compared or counted.
      const limited = await reserveCredentialRound('email_code');
      if ('refused' in limited) return { result: limited.refused };
      const codeRoundReservation = limited.reservation;
      const identifierDigest = await identifierHmac();
      const reservation = await fromStore('ladder', () =>
        ladder.reserve({
          realmId,
          identifierHmac: identifierDigest,
          factor: 'email_code',
          ...(purpose !== RECOVERY || context.endUserIp === undefined
            ? {}
            : { endUserIp: context.endUserIp }),
        })
      );
      if (reservation.kind === 'wait') {
        await settleRound(codeRoundReservation, 'withdrawn');
        await audit('refused', 'email_code', 'locked_out');
        return { result: throttled(reservation.retryAfterSeconds) };
      }
      // A digest that fails leaves the attempt counted, as a store fault
      // after the password's reservation does. The code is checked now: it
      // spends the bot challenge passed for it (#643).
      spendChallenge();
      const presented = await digestCode(held.salt, otp);
      let answered = answerEmailCode(held, presented, at);
      let refusedAs: SignInAuditReason = 'invalid_code';
      // A right code that may not be taken gets the answer of a wrong one.
      if (answered.kind === 'accepted' && spec.refuses !== undefined) {
        const refused = await spec.refuses();
        if (refused !== null) {
          answered = countWrongEmailCode(held);
          refusedAs = refused;
        }
      }
      switch (answered.kind) {
        case 'wrong':
          await settleCode(reservation, 'failure');
          await settleRound(codeRoundReservation, 'failure');
          state.transaction = {
            ...state.transaction,
            emailCode: answered.held,
          };
          await audit('refused', 'email_code', refusedAs);
          return {
            result: offerStep(
              codeOffer(answered.held, at),
              'invalid_credentials'
            ),
          };
        case 'burned':
          await settleCode(reservation, 'failure');
          await settleRound(codeRoundReservation, 'failure');
          state.transaction = { ...state.transaction, emailCode: undefined };
          return { result: await ended('email_code', 'code_burned') };
        case 'accepted':
          break;
        default:
          // `at` is the one clock reading of both checks: an expired code
          // was refused above.
          throw new Error(
            `sign-in engine: an email code answered ${answered.kind}`
          );
      }
      // The right code clears the ladder's counter, whatever comes next. It
      // is no sign-in, so it makes no end-user IP known.
      await settleCode(reservation, 'success', { rememberIp: false });
      await settleRound(codeRoundReservation, 'success', spec.userId);
      return { params: read.params };
    };

    /** Record the code `codeRound` accepted among the verified steps, the code consumed. */
    const codeTaken = async (params: unknown): Promise<void> => {
      state.transaction = {
        ...state.transaction,
        emailCode: undefined,
        verified: [
          ...state.transaction.verified,
          { step: 'email_code', params } as OfferedStep,
        ],
      };
      await audit('passed', 'email_code');
    };

    /**
     * The inline verification of the address the transaction's identifier
     * names, after a factor proved its account (#638; ADR-017 Decisions 5
     * and 8; `graphs/flows/core/account-verification/flow.yaml`). Returns the
     * round's result while the code is pending, or `null` once the address
     * is verified and the rules go on. With the purpose `recovery` it proves
     * the mailbox of a password-only account before a forced password update
     * (#635), with the same rounds and an 8-digit code; the address is
     * marked verified all the same, which it already is.
     *
     * The code's rounds are {@link codeRound}'s, with a 6-digit code for
     * `verify_account`. A right one marks the address verified and is
     * recorded among the verified steps: no `amr` value, no `auth_time`.
     */
    const verifyAddress = async (
      codes: EmailCodeDependencies,
      subject: string,
      purpose: SignInCodePurpose
    ): Promise<RoundResult | null> => {
      // The inline verification runs only under the realm's gate (ADR-017
      // Decision 8, amended 2026-11-08): with the gate off, an unverified
      // account signs in unverified. Under it, the first factor already
      // refused an account no code can reach (#1051).
      if (
        purpose === VERIFY_ACCOUNT &&
        (!deps.requireVerifiedAccount || !(await mailReaches()))
      ) {
        return null;
      }
      const length = emailCodeLength(purpose, { afterPassword: true });
      // The address is the identifier; for an account an upstream provider
      // proved (#639), the address that provider gave.
      const upstreamAddress =
        state.transaction.identifier === undefined
          ? state.transaction.upstream
          : undefined;
      const identifier =
        state.transaction.identifier ?? upstreamAddress?.address;
      // A subject a discoverable factor named holds no address to mail, nor
      // does one a provider proved without an address, and a transport that
      // cannot serve the step cannot take the code.
      if (identifier === undefined || !served.has('email_code')) {
        return redirect('step_not_available');
      }
      const answered = await codeRound(codes, {
        purpose,
        length,
        address: identifier,
        afterFirstFactor: true,
        userId: subject,
      });
      if ('result' in answered) return answered.result;
      // The code is held until the address is written: a write that fails
      // refuses the round, and the same code may be answered again.
      const marked = await fromStore('addresses', () =>
        codes.addresses.markVerified({
          realmId,
          userId: subject,
          identifier,
          ...(upstreamAddress === undefined
            ? {}
            : { upstream: upstreamAddress.provider }),
        })
      );
      if (marked?.kind !== 'verified') {
        const reason = marked?.kind === 'refused' ? marked.reason : undefined;
        if (reason !== 'account_disabled' && reason !== 'subject_mismatch') {
          throw new SignInStoreUnavailableError(
            'addresses',
            new Error('not a verification')
          );
        }
        state.transaction = { ...state.transaction, emailCode: undefined };
        return ended('email_code', reason);
      }
      await codeTaken(answered.params);
      return null;
    };

    /**
     * The `new_password` step (#635; ADR-017 Decision 8): offered with
     * `purpose` and the realm's minimum length. An answer is checked against
     * the realm's password policy, then against its breach list (a listed
     * one is refused as `blocklisted`, a check that fails accepts it and is
     * recorded), and is then handed to `write`: the forced update's
     * replacement, a registration's creation (#640) or a reset's replacement
     * (#642), which answers the round's result when it refused, else `null`. Returns the round's result
     * while the step is pending, or `null` once the password is set. A forced
     * update names its `cause` (#645), which the step offers beside the
     * purpose so its screen can say why, and refuses the password the account
     * has now (`isCurrent`) as `blocklisted`: it would change nothing.
     */
    const askNewPassword = async (
      updates: PasswordUpdates,
      identifier: string,
      purpose: 'update_required' | 'register' | 'reset',
      write: (
        password: string,
        normalization: PasswordNormalization
      ) => Promise<RoundResult | null>,
      cause?: NewPasswordUpdateCause,
      isCurrent?: (password: string) => Promise<boolean>
    ): Promise<RoundResult | null> => {
      const minLength = await fromStore('passwordUpdates', () =>
        readPasswordMinLength(updates, realmId)
      );
      const params: StepParams<'new_password'> = Object.freeze({
        purpose,
        min_length: minLength,
        max_length: PASSWORD_MAX_LENGTH,
        ...(cause === undefined ? {} : { cause }),
      });
      const offerWith = (
        reasons?: readonly PasswordRejectionReason[]
      ): StepOffer =>
        Object.freeze({
          current: Object.freeze({
            step: 'new_password',
            params: Object.freeze(
              reasons === undefined
                ? params
                : { ...params, reasons: [...reasons] }
            ),
          }),
          alternatives: Object.freeze([]),
        }) as StepOffer;
      const offer = offerWith();
      const refuse = async (
        reasons: readonly PasswordRejectionReason[],
        reason: SignInAuditReason
      ): Promise<RoundResult> => {
        await audit('refused', 'new_password', reason);
        return offerStep(offerWith(reasons), 'password_rejected');
      };
      // An answer to another step is ignored, as every eager answer is.
      if (turn.pending?.name !== 'new_password') return offerStep(offer);
      const read = readPending(offer);
      if (read === null) return invalidAnswer('new_password');
      turn.pending = null;
      const chosen = (read.answer as StepAnswer<'new_password'>).new_password;
      // The one check of a new password (`new-password.ts`): the policy,
      // then the breach list.
      const checked = await checkNewPassword(
        { updates, breachCheck: deps.breachCheck },
        { realmId, identifier, password: chosen },
        (check) => fromStore('passwordUpdates', check)
      );
      if (checked.kind === 'rejected')
        return refuse(checked.reasons, checked.cause);
      if (
        isCurrent !== undefined &&
        (await isCurrent(checked.password)) !== false
      ) {
        return refuse(['blocklisted'], 'password_rejected');
      }
      const written = await write(checked.password, checked.normalization);
      if (written !== null) return written;
      state.transaction = {
        ...state.transaction,
        verified: [
          ...state.transaction.verified,
          { step: 'new_password', params: read.params } as OfferedStep,
        ],
      };
      await audit('passed', 'new_password');
      if (checked.breachCheckFailed !== undefined) {
        await unchecked('new_password', checked.breachCheckFailed);
      }
      return null;
    };

    /**
     * A registration's rounds once the transaction holds the address (#640;
     * ADR-017 Decision 8; `graphs/flows/core/sign-up/flow.yaml`). Returns the
     * round's result, or `null` when an account holds the address and the
     * person is helped to sign in to it: rule 7's first factor.
     *
     * 1. The mailbox first: an 8-digit `verify_account` code, the same step
     *    for a new address and an existing one. The first code is a
     *    registration start, which the limiters cap. The mail says whether an
     *    account holds the address; a disabled user's gets none, and every
     *    code answered for it is answered as a wrong one, so nothing of that
     *    user changes.
     * 2. An unclaimed account that holds the address is ended by that proof
     *    (#641; ADR-017 Decision 8, PRO-17), and the address is registered
     *    as a new one. Any other account that holds it is kept, and the
     *    person is helped to sign in.
     * 3. Then `new_password` with the purpose `register`
     *    ({@link registerAddress}): once it passes, the unclaimed account is
     *    ended ({@link UnclaimedAccounts.end}) and the address's account
     *    created.
     *
     * No account exists before both pass. The registration completes with no
     * `amr` and no `auth_time` (ADR-017 Decision 10).
     */
    const register = async (
      identifier: string
    ): Promise<RoundResult | null> => {
      const { registrations, passwordUpdates: updates } = deps;
      if (
        registrations === undefined ||
        emailCodes === undefined ||
        updates === undefined
      ) {
        throw new Error(
          'sign-in engine: a registration without its dependencies'
        );
      }
      const readCandidate = () =>
        fromStore('accounts', () =>
          deps.accounts.findByIdentifier(realmId, identifier)
        );
      if (!provedMailbox()) {
        const answered = await codeRound(emailCodes, {
          purpose: VERIFY_ACCOUNT,
          length: emailCodeLength(VERIFY_ACCOUNT, { afterPassword: false }),
          address: identifier,
          afterFirstFactor: false,
          beforeFirst: reserveRegistrationStart,
          // An unclaimed account's address is mailed as a new one: its
          // proof ends that account and creates the owner's (#641).
          registration: async () => {
            const candidate = await readCandidate();
            if (candidate === null || endable(candidate)) return 'new_address';
            return candidate.enabled ? 'account_exists' : 'withheld';
          },
          refuses: async () => {
            const candidate = await readCandidate();
            return candidate === null || candidate.enabled
              ? null
              : 'account_disabled';
          },
        });
        if ('result' in answered) return answered.result;
        await codeTaken(answered.params);
      }
      if (state.transaction.unclaimedProved === undefined) {
        // An account holds the address: the person is helped to sign in to
        // it (ADR-017 Decision 8), its address verified once its password is
        // proved. An unclaimed one is ended instead (PRO-17, #641), once the
        // new password passes, and the registration goes on.
        const candidate = await readCandidate();
        if (candidate !== null) {
          if (!endable(candidate)) return null;
          state.transaction = {
            ...state.transaction,
            unclaimedProved: { userId: candidate.userId },
          };
        }
      }
      return registerAddress(registrations, updates, identifier);
    };

    /**
     * Whether `candidate` is an unclaimed account a mailbox proof ends here
     * (#641; ADR-017 Decision 8): an enabled one, while this engine can both
     * end it and register the address's new account.
     */
    const endable = (candidate: SignInCandidate | null): boolean =>
      candidate !== null &&
      candidate.enabled &&
      candidate.unclaimed === true &&
      !candidate.addressProved &&
      deps.unclaimedAccounts !== undefined &&
      deps.registrations !== undefined;

    /**
     * End the unclaimed account `userId`, whose address the transaction
     * proved (#641; ADR-017 Decision 8): the id of the address's new account
     * once it is gone, or `null` when the port kept it (no longer unclaimed,
     * not one a mailbox ends, or already gone), with nothing written.
     */
    const endUnclaimed = async (
      userId: string,
      identifier: string
    ): Promise<string | null> => {
      const port = deps.unclaimedAccounts;
      const flow = state.transaction.flow;
      if (port === undefined || (flow !== 'register' && flow !== 'reset')) {
        throw new Error(
          'sign-in engine: an unclaimed account ended outside a registration or a reset'
        );
      }
      const outcome = await fromStore('unclaimedAccounts', () =>
        port.end({ realmId, clientId, userId, identifier, flow })
      );
      if (outcome?.kind === 'kept') return null;
      if (
        outcome?.kind !== 'ended' ||
        typeof outcome.successor !== 'string' ||
        outcome.successor.length === 0 ||
        outcome.successor.length > 64 ||
        outcome.successor === userId
      ) {
        throw new SignInStoreUnavailableError(
          'unclaimedAccounts',
          new Error('not an end')
        );
      }
      return outcome.successor;
    };

    /**
     * The registration of an address whose mailbox the transaction proved
     * and no account holds (#640), or whose unclaimed account its proof ends
     * (#641): `new_password` with the purpose `register`, the realm's
     * password policy and its breach list, as for every new password. Once
     * it passes, the unclaimed account is ended, and the account is created
     * in one write, with the id the end named for it. Only then: a person
     * who leaves before the password loses nothing, and the address is never
     * free for long. An account the end kept, or one that took the address
     * between the last read and the write, ends the transaction
     * (`registration_conflict`). A registration reads the address's holder
     * again on every round: an unclaimed account that took the address after
     * the proof is named and ended like any other, since this transaction
     * proved the mailbox (ADR-017 Decision 8), and a claimed one sends the
     * person to sign in. An unclaimed account already gone (an earlier round of this transaction
     * ended it, and the write after it failed) leaves the address free to
     * register. Once the account is created, the person's profile details
     * are asked for ({@link finishRegistration}, #1506). It completes with no
     * `amr` and no `auth_time` (ADR-017 Decision 10).
     */
    const registerAddress = async (
      registrations: AccountRegistrations,
      updates: PasswordUpdates,
      identifier: string
    ): Promise<RoundResult> => {
      const asked = await askNewPassword(
        updates,
        identifier,
        'register',
        async (password, normalization) => {
          const proved = state.transaction.unclaimedProved;
          const successor =
            proved === undefined
              ? undefined
              : ((await endUnclaimed(proved.userId, identifier)) ?? undefined);
          const created = await fromStore('registrations', () =>
            registrations.create({
              realmId,
              clientId,
              identifier,
              password,
              normalization,
              ...(successor === undefined ? {} : { userId: successor }),
            })
          );
          if (created?.kind === 'conflict')
            return ended('new_password', 'registration_conflict');
          if (
            created?.kind !== 'created' ||
            typeof created.userId !== 'string' ||
            created.userId.length === 0 ||
            (successor !== undefined && created.userId !== successor)
          ) {
            throw new SignInStoreUnavailableError(
              'registrations',
              new Error('not a registration')
            );
          }
          state.transaction = {
            ...state.transaction,
            subject: created.userId,
            unclaimedProved: undefined,
            newAccount: true,
          };
          return null;
        }
      );
      if (asked !== null) return asked;
      const { subject } = state.transaction;
      if (subject === undefined)
        throw new Error('sign-in engine: a registration without its account');
      return finishRegistration({
        userId: subject,
        identifier,
        requiredActions: [],
      });
    };

    /** Clear a required action the account has met (#700), where the port is. */
    const clearRequiredAction = async (
      userId: string,
      action: MeetableRequiredAction
    ): Promise<void> => {
      const store = deps.requiredActions;
      if (store === undefined) return;
      await fromStore('requiredActions', () =>
        store.clear({ realmId, userId, action })
      );
    };

    /**
     * The person's profile details (#1506; ADR-020 fork E,
     * `graphs/flows/core/profile-completion/flow.yaml`): the last thing asked
     * before a sign-in or a registration completes, after every factor and
     * every other step, so nothing about the account's profile shows before
     * them. Asked when this transaction created the account, when it owes
     * `complete_profile`, or when a required field has no value; never while
     * the realm's schema has no field the person edits, which leaves an owed
     * action on the account.
     *
     * The port checks an answer with the realm's validators and stores it
     * whole or not at all. A refused one names each refused field, and the
     * step comes back with what the person typed. It proves nothing and
     * matches nothing: the values are the subject's own, whatever they say.
     *
     * A transport that cannot serve the step gets a redirect, but for an
     * account this transaction created: that registration completes, and the
     * next sign-in asks. Returns the round's result, or `null` once nothing is
     * asked.
     */
    const askProfile = async (
      current: Pick<SignInAccount, 'userId' | 'identifier' | 'requiredActions'>
    ): Promise<RoundResult | null> => {
      const { profiles } = deps;
      if (profiles === undefined) return null;
      const { userId } = current;
      const created = state.transaction.newAccount === true;
      const requested = current.requiredActions.includes('complete_profile');
      const form: AccountProfileForm = await fromStore('profiles', async () => {
        const read = await profiles.read({ realmId, userId });
        if (
          !Array.isArray(read?.fields) ||
          typeof read.incomplete !== 'boolean'
        ) {
          throw new Error('not profile details');
        }
        return read;
      });
      if (
        form.fields.length === 0 ||
        !(created || requested || form.incomplete)
      )
        return null;
      if (!served.has('profile'))
        return created ? null : redirect('step_not_available');
      const params: StepParams<'profile'> = Object.freeze({
        purpose: !created
          ? requested
            ? 'requested'
            : 'missing'
          : state.transaction.flow === undefined
            ? 'first_upstream'
            : 'sign_up',
        fields: form.fields,
      });
      const offerWith = (
        rejected?: StepParams<'profile'>['rejected']
      ): StepOffer =>
        Object.freeze({
          current: Object.freeze({
            step: 'profile',
            params: Object.freeze(
              rejected === undefined ? params : { ...params, rejected }
            ),
          }),
          alternatives: Object.freeze([]),
        }) as StepOffer;
      const identifier = state.transaction.identifier ?? current.identifier;
      const show = (values: Readonly<Record<string, string>>) => ({
        ...(identifier === undefined ? {} : { identifier }),
        values,
      });
      // An answer to another step is ignored, as every eager answer is.
      if (turn.pending?.name !== 'profile') {
        return offerStep(offerWith(), undefined, show(form.values));
      }
      const read = readPending(offerWith());
      if (read === null) return invalidAnswer('profile');
      turn.pending = null;
      const values = (read.answer as StepAnswer<'profile'>).values ?? {};
      const outcome = await fromStore('profiles', () =>
        profiles.save({ realmId, userId, values })
      );
      if (outcome?.kind === 'gone') return ended('profile', 'subject_mismatch');
      if (outcome?.kind === 'rejected' && outcome.rejected.length > 0) {
        await audit('refused', 'profile', 'profile_rejected');
        return offerStep(
          offerWith(outcome.rejected),
          'profile_rejected',
          show(typedProfile(form, values))
        );
      }
      if (outcome?.kind !== 'saved') {
        throw new SignInStoreUnavailableError(
          'profiles',
          new Error('not a saved profile')
        );
      }
      await audit('passed', 'profile');
      if (requested) await clearRequiredAction(userId, 'complete_profile');
      return null;
    };

    /**
     * Complete a registration whose account this transaction created, once
     * the person answered their profile details, where the realm asks for any
     * (#1506). The account exists either way: a person who leaves here signs
     * in to it, and is asked again while a required field has no value.
     */
    const finishRegistration = async (
      current: Pick<SignInAccount, 'userId' | 'identifier' | 'requiredActions'>
    ): Promise<RoundResult> => {
      const asked = await askProfile(current);
      if (asked !== null) return asked;
      const { identifier } = state.transaction;
      return Object.freeze({
        kind: 'complete',
        transaction: null,
        signIn: Object.freeze({
          subject: current.userId,
          ...(identifier === undefined ? {} : { identifier }),
          registered: true as const,
        }),
      });
    };

    /**
     * Count a registration start on the limiters (#640; ADR-017 Decision 7):
     * the round's refusal, audited as `rate_limited` under `step`, or `null`
     * to go on.
     */
    const reserveRegistrationStart = async (
      step: StepName = 'email_code'
    ): Promise<RoundResult | null> => {
      const { limits } = hooks;
      if (limits?.reserveRegistrationStart === undefined) return null;
      const reserve = limits.reserveRegistrationStart.bind(limits);
      const verdict = await fromStore('limits', () =>
        reserve({
          realmId,
          clientId,
          environment,
          ...(context.endUserIp === undefined
            ? {}
            : { endUserIp: context.endUserIp }),
        })
      );
      if (verdict?.kind === 'throttled') {
        await audit('refused', step, 'rate_limited');
        return throttled(Math.max(1, Math.ceil(verdict.retryAfterSeconds)));
      }
      if (verdict?.kind !== 'continue') {
        throw new SignInStoreUnavailableError(
          'limits',
          new Error('not a limit verdict')
        );
      }
      return null;
    };

    /**
     * The registration ceremony of an account whose primary identity is a
     * passkey, with no address (#655; ADR-017 Decision 8, question 30;
     * `graphs/flows/core/passkey-sign-up`): `webauthn_create` with `optional`
     * false, for a new user handle with nothing excluded. Offered first,
     * preferred, beside the address step, when the engine holds the passkeys,
     * the recovery codes and the registration's passkey write, and the
     * transport serves the step and `recovery_codes` (the set is owed before
     * the registration completes): the hosted pages. `null` otherwise, and
     * while the realm does not allow passkeys (#1504).
     */
    const passkeyRegistration = (): Offerable | null => {
      const { passkeys, registrations } = deps;
      if (
        passkeys === undefined ||
        registrations?.createWithPasskey === undefined ||
        recoveryCodes === undefined ||
        !offerable('webauthn_create') ||
        !served.has('recovery_codes')
      ) {
        return null;
      }
      return creationStep(passkeys, { optional: false });
    };

    /**
     * Register by the passkey the pending `webauthn_create` answer of
     * `offer` created (#655): a credential round on the limiters and a
     * registration start, then the port verifies the response with user
     * verification and no account named, and the account is created with
     * that passkey and no address in one write. The ceremony proved it: the
     * transaction's subject is the new account, `webauthn_create` joins its
     * verified steps with no `amr`, and no `auth_time` is set (a registration
     * signs nobody in). Returns the round's result, or `null` once the
     * account exists and the rules go on to its recovery codes. A credential
     * id the realm holds by then ends the transaction
     * (`registration_conflict`).
     */
    const registerByPasskey = async (
      offer: StepOffer,
      steps: readonly Offerable[]
    ): Promise<RoundResult | null> => {
      const { passkeys, registrations } = deps;
      const createWithPasskey = registrations?.createWithPasskey;
      if (
        passkeys === undefined ||
        registrations === undefined ||
        createWithPasskey === undefined
      ) {
        throw new Error(
          'sign-in engine: a registration by passkey without its ports'
        );
      }
      const read = readPending(offer);
      if (read === null) return invalidAnswer('webauthn_create');
      turn.pending = null;
      const { webauthn_response: response, nickname } =
        read.answer as StepAnswer<'webauthn_create'>;
      if (response === undefined) return invalidAnswer('webauthn_create');
      const limited = await reserveCredentialRound('webauthn_create');
      if ('refused' in limited) return limited.refused;
      const capped = await reserveRegistrationStart('webauthn_create');
      if (capped !== null) {
        await settleRound(limited.reservation, 'withdrawn');
        return capped;
      }
      const registration = await verifyCreation(
        passkeys,
        response,
        undefined,
        nickname
      );
      if (registration === null) {
        await settleRound(limited.reservation, 'failure');
        // The same offer under a new ceremony: the refused one was taken.
        await audit('refused', 'webauthn_create', 'invalid_credentials');
        const renewed = await offerOf(steps, { preferred: true });
        return offerStep(
          refusedOffer(renewed, 'webauthn_create'),
          'invalid_credentials'
        );
      }
      const created = await fromStore('registrations', () =>
        createWithPasskey.call(registrations, {
          realmId,
          clientId,
          registration,
        })
      );
      if (created?.kind === 'conflict') {
        await settleRound(limited.reservation, 'failure');
        return ended('webauthn_create', 'registration_conflict');
      }
      if (
        created?.kind !== 'created' ||
        typeof created.userId !== 'string' ||
        created.userId.length === 0
      ) {
        throw new SignInStoreUnavailableError(
          'registrations',
          new Error('not a registration')
        );
      }
      await settleRound(limited.reservation, 'success', created.userId);
      state.transaction = {
        ...state.transaction,
        subject: created.userId,
        newAccount: true,
        verified: [
          ...state.transaction.verified,
          { step: 'webauthn_create', params: read.params } as OfferedStep,
        ],
      };
      await audit('passed', 'webauthn_create');
      return null;
    };

    /**
     * Whether the sign-in's first offer carries a recovery code (#655;
     * ADR-017 Decision 4, "Try another way"): on a transport that serves it
     * (the hosted pages), for every account alike, when the engine can find
     * an account by its code alone and holds the passkeys the code's account
     * binds a new one with, which the realm must allow (#1504).
     */
    const codeBeforeFirstFactor = (): boolean =>
      recoveryCodes?.findAccount !== undefined &&
      deps.passkeys !== undefined &&
      allows('webauthn_create') &&
      served.has('recovery_code');

    /**
     * Redeem the pending `recovery_code` answer of the sign-in's first offer
     * (#655; ADR-017 Decision 8): the code stands in for the lost passkey of
     * an account with no address. A credential round on the limiters first,
     * keyed on the IP alone, since nobody is named; then the port finds the
     * account whose set holds the code, by the code alone. Only an enabled
     * account with no address whose every factor is a passkey may be found;
     * anything else is refused as a wrong code, the same answer whatever was
     * typed. Then the account's recovery-code ladder and the take, as after a
     * first factor ({@link redeemPending}). A taken code makes the account
     * the subject, joins the verified steps with no `amr`, and sets
     * `auth_time` to the redemption: what bounds the new passkey's binding,
     * which rule 8 asks for before anything else, and which the sign-in's
     * own passkey assertion replaces.
     */
    const redeemBeforeFirstFactor = async (
      offer: StepOffer
    ): Promise<RoundResult | null> => {
      const codes = recoveryCodes;
      const findAccount = codes?.findAccount;
      if (codes === undefined || findAccount === undefined) {
        throw new Error(
          'sign-in engine: a recovery code before a first factor without its port'
        );
      }
      const read = readPending(offer);
      if (read === null) return invalidAnswer('recovery_code');
      turn.pending = null;
      const { recovery_code: typed } =
        read.answer as StepAnswer<'recovery_code'>;
      const limited = await reserveCredentialRound('recovery_code');
      if ('refused' in limited) return limited.refused;
      const refuse = async (
        reason: SignInAuditReason
      ): Promise<RoundResult> => {
        await settleRound(limited.reservation, 'failure');
        return refuseAnswer(
          offer,
          'recovery_code',
          'invalid_credentials',
          reason
        );
      };
      // The code is checked now: it spends the bot challenge passed for it (#643).
      spendChallenge();
      const found: unknown = await fromStore('recoveryCodes', () =>
        findAccount.call(codes, { realmId, code: typed })
      );
      if (found === null) return refuse('invalid_credentials');
      const userId = (found as { userId?: unknown } | undefined)?.userId;
      if (typeof userId !== 'string' || userId.length === 0) {
        throw new SignInStoreUnavailableError(
          'recoveryCodes',
          new Error('not an account')
        );
      }
      const account = await fromStore('accounts', () =>
        deps.accounts.findByUserId(realmId, userId)
      );
      if (
        account === null ||
        account.userId !== userId ||
        account.identifier !== undefined ||
        account.factors.length === 0 ||
        !account.factors.every((factor) => factor.type === 'passkey')
      ) {
        return refuse('invalid_credentials');
      }
      if (!account.enabled) return refuse('account_disabled');
      const reservation = await fromStore('ladder', () =>
        ladder.reserve({ realmId, userId, factor: 'recovery_code' })
      );
      if (reservation.kind === 'wait') {
        await settleRound(limited.reservation, 'withdrawn');
        await audit('refused', 'recovery_code', 'locked_out');
        return throttled(reservation.retryAfterSeconds);
      }
      const redeemed: unknown = await fromStore('recoveryCodes', () =>
        codes.redeem({ realmId, userId, clientId, code: typed })
      );
      const kind = (redeemed as { kind?: unknown } | null)?.kind;
      if (kind === 'redeemed') {
        await settleCode(reservation, 'success');
        await settleRound(limited.reservation, 'success', userId);
        state.transaction = {
          ...state.transaction,
          subject: userId,
          verified: [
            ...state.transaction.verified,
            { step: 'recovery_code', params: read.params } as OfferedStep,
          ],
          authTime: clock.now(),
        };
        turn.recoveryCodeUsed = true;
        await audit('passed', 'recovery_code');
        return null;
      }
      if (kind !== 'refused') {
        throw new SignInStoreUnavailableError(
          'recoveryCodes',
          new Error('not a redemption')
        );
      }
      // Another round took the code first: counted as a wrong one.
      const settled = await settleCode(reservation, 'failure');
      if (settled.ceilingReached) {
        try {
          await codes.ceilingReached({ realmId, userId });
        } catch (error) {
          report('recoveryCodes', error);
        }
      }
      return refuse('invalid_credentials');
    };

    /** The reset gate's verdict (#642): a value that is not a boolean is a store fault. */
    const resetAllowed = async (resets: AccountResets): Promise<boolean> => {
      const allowed: unknown = await fromStore('resets', () =>
        resets.allowed({ realmId, clientId })
      );
      if (typeof allowed !== 'boolean') {
        throw new SignInStoreUnavailableError(
          'resets',
          new Error('not a gate verdict')
        );
      }
      return allowed;
    };

    /**
     * Whether this round's password step offers a reset beside the password
     * (#642; ADR-017 Decision 8): the realm allows passwords (#1504), the
     * engine holds the reset's ports, the transport serves its steps, the
     * request asks for no fresh sign-in, and the client may reset. Nothing of
     * the account decides it.
     */
    const resetOffered = async (): Promise<boolean> => {
      if (!allows('password_reset')) return false;
      const { resets } = deps;
      if (
        resets === undefined ||
        emailCodes === undefined ||
        deps.passwordUpdates === undefined
      ) {
        return false;
      }
      if (
        !RESET_STEPS.every((step) => served.has(step)) ||
        context.freshSignIn === true
      ) {
        return false;
      }
      // A reset starts with a mailed code: none is offered where none can arrive (#1051).
      if (!(await mailReaches())) return false;
      return resetAllowed(resets);
    };

    /**
     * Turn the sign-in into a reset (#642): the answer to the
     * `password_reset` step its password step offered. The address it brings,
     * if any, must be the one the transaction holds; a provider this sign-in
     * went out to may no longer complete it. The reset's rounds go on at once.
     */
    const startReset = async (offer: StepOffer): Promise<RoundResult> => {
      const before = state.transaction;
      const read = readPending(offer);
      if (read === null) return invalidAnswer('password_reset');
      turn.pending = null;
      const hint = (read.answer as StepAnswer<'password_reset'>).login_hint;
      if (hint !== undefined) {
        const brought = readIdentifier(hint);
        if (brought === null) return invalidAnswer('password_reset');
        if (brought !== state.transaction.identifier)
          return ended('password_reset', 'subject_mismatch');
      }
      state.transaction = {
        ...state.transaction,
        upstream: undefined,
        flow: 'reset',
      };
      return recover(before);
    };

    /**
     * A reset's rounds (#642; ADR-017 Decision 8;
     * `graphs/flows/core/password-reset/flow.yaml`), once its gate let the
     * round through. `before` is the transaction as the round found it, which
     * a round that fails before its start is recorded keeps.
     *
     * 1. The address: the `password_reset` step alone while the transaction
     *    holds none, its answer's `login_hint` the address. The start is
     *    recorded among the verified steps, so the transaction's `amr` is
     *    none.
     * 2. The mailbox: an 8-digit `recovery` code, the same step for every
     *    address. Only an enabled account with a password is mailed; for any
     *    other address a right code is answered exactly as a wrong one, so
     *    nothing of a disabled user changes. A right code fixes the account,
     *    or, when it is unclaimed (#641; ADR-017 Decision 8), the account its
     *    proof ends: the reset then goes on as the registration of a new
     *    address, its `new_password` next ({@link registerAddress}), which
     *    ends it once the password passes.
     * 3. Any other authenticator the account holds, a disabled one included:
     *    proved before a new password, never an email code in its place. With
     *    none the transport can serve, the person goes on elsewhere (on the
     *    hosted pages, a recovery code once F2c adds them).
     * 4. `new_password` with the purpose `reset`: the realm's password policy
     *    and its breach list. Once it passes, {@link AccountResets.reset}
     *    replaces the password and ends what the old one opened.
     *
     * It completes with no `amr` and no `auth_time` (ADR-017 Decision 10).
     */
    const recover = async (before: SignInTransaction): Promise<RoundResult> => {
      const { resets, passwordUpdates: updates } = deps;
      if (
        resets === undefined ||
        emailCodes === undefined ||
        updates === undefined
      ) {
        throw new Error('sign-in engine: a reset without its dependencies');
      }
      const { identifier } = state.transaction;
      if (identifier === undefined) {
        // The start was answered with no address: malformed.
        if (turn.pending?.name === 'password_reset')
          return invalidAnswer('password_reset');
        return offerStep(await offerOf([RESET_START]));
      }
      if (
        !state.transaction.verified.some(
          (step) => step.step === 'password_reset'
        )
      ) {
        // The start is recorded together with its audit record: a round that
        // fails before the record is written keeps the transaction it found.
        try {
          if (turn.pending?.name === 'password_reset') {
            // The start was the step asked for: its answer is read by the
            // grammar like any other.
            const read = readPending(await offerOf([RESET_START]));
            if (read === null) {
              state.transaction = before;
              return await invalidAnswer('password_reset');
            }
            turn.pending = null;
          }
          state.transaction = {
            ...state.transaction,
            verified: [
              ...state.transaction.verified,
              { step: 'password_reset', params: {} } as OfferedStep,
            ],
          };
          await audit('passed', 'password_reset');
        } catch (error) {
          state.transaction = before;
          throw error;
        }
      }
      // The same address again: nothing more to do with that answer.
      if (turn.pending?.name === 'password_reset') turn.pending = null;

      const readCandidate = () =>
        fromStore('accounts', () =>
          deps.accounts.findByIdentifier(realmId, identifier)
        );
      /**
       * Whether `candidate` is mailed and reset: an enabled account with a
       * password whose address was proved. An unclaimed account (an address
       * never proved, ADR-017 Decision 8) is not: a reset would hand the
       * mailbox owner a `sub` someone else may have created. Its proof ends
       * it instead ({@link endable}, #641). Nor is an account an operator
       * verified whose address was never proved (#1052): the operator
       * attested the account, not the address.
       */
      const resettable = (
        candidate: SignInCandidate | null
      ): candidate is SignInCandidate =>
        candidate !== null &&
        candidate.enabled &&
        candidate.addressProved &&
        candidate.password !== null;
      if (!provedMailbox()) {
        const taken: { candidate: SignInCandidate | null } = {
          candidate: null,
        };
        const answered = await codeRound(emailCodes, {
          purpose: RECOVERY,
          length: emailCodeLength(RECOVERY, { afterPassword: false }),
          address: identifier,
          afterFirstFactor: false,
          reset: async () => {
            const candidate = await readCandidate();
            return resettable(candidate) || endable(candidate)
              ? 'account'
              : 'withheld';
          },
          refuses: async () => {
            taken.candidate = await readCandidate();
            const { candidate } = taken;
            if (candidate === null || candidate.password === null)
              return 'invalid_credentials';
            if (!candidate.enabled) return 'account_disabled';
            if (candidate.addressProved || endable(candidate)) return null;
            return candidate.verified
              ? 'address_unproved'
              : 'account_unclaimed';
          },
        });
        if ('result' in answered) return answered.result;
        const { candidate } = taken;
        if (resettable(candidate)) {
          state.transaction = {
            ...state.transaction,
            subject: candidate.userId,
          };
          await codeTaken(answered.params);
        } else if (taken.candidate !== null && endable(taken.candidate)) {
          // `taken.candidate`: `resettable` is a guard, and its `false` narrows
          // `candidate` to `null`, though an unclaimed account is one too.
          // The first mailbox proof of an unclaimed account ends it (#641;
          // ADR-017 Decision 8): the reset goes on as the registration of a
          // new address, which no registration gate stops, and no other
          // authenticator is asked for, since the account that holds one
          // ends with the new password. One the end keeps is reset no more
          // than before: its registration conflicts.
          await codeTaken(answered.params);
          state.transaction = {
            ...state.transaction,
            unclaimedProved: { userId: taken.candidate.userId },
          };
        } else {
          throw new Error('sign-in engine: a reset code taken for nobody');
        }
      }
      if (state.transaction.unclaimedProved !== undefined) {
        const { registrations } = deps;
        if (registrations === undefined) {
          throw new Error(
            'sign-in engine: an unclaimed account ended without its registration'
          );
        }
        return registerAddress(registrations, updates, identifier);
      }

      const subject = state.transaction.subject;
      if (subject === undefined)
        throw new Error('sign-in engine: a reset without its account');
      /** The account again, every factor included; the round's end when it is gone or disabled. */
      const readResetAccount = async (): Promise<
        SignInAccount | RoundResult
      > => {
        const read = await fromStore('accounts', () =>
          deps.accounts.findByUserId(realmId, subject)
        );
        if (read === null || read.userId !== subject) {
          return ended('password_reset', 'subject_mismatch');
        }
        if (!read.enabled) return ended('password_reset', 'account_disabled');
        return read;
      };
      const isAccount = (
        value: SignInAccount | RoundResult
      ): value is SignInAccount => 'factors' in value;
      const account = await readResetAccount();
      if (!isAccount(account)) return account;
      // Any other authenticator the account holds is proved first: an email
      // code never stands in for one (ADR-017 Decision 8); on the hosted
      // pages a recovery code may (#649). A disabled one still counts as
      // bound, and with no usable one and no code the reset cannot go on
      // here.
      // A new factor (#1064) is not one of them: it stands for no more than
      // the password that bound it, so the reset neither asks for it nor
      // takes it in place of one that is not new. While one is new, no
      // recovery code stands in either: its binding may have shown the set
      // to whoever bound it.
      const guarded = settled(account);
      if (
        resetOwesFactorBeyondPassword(account, clock.now()) &&
        !provedSettledBeyondPassword(account)
      ) {
        const verifiedSteps = new Set(
          state.transaction.verified.map((step) => step.step)
        );
        const needed: Offerable[] = [
          ...handlers.secondFactors,
          ...handlers.firstFactors,
        ].filter(
          (handler) =>
            offerable(handler.step) &&
            !verifiedSteps.has(handler.step) &&
            handler.factor !== undefined &&
            handler.factor !== 'password' &&
            (handler.usableBy?.(guarded) ?? false)
        );
        if (!holdsNewFactor(account))
          needed.push(...(await recoveryAlternative(subject)));
        if (needed.length === 0) return redirect('step_not_available');
        const offer = await offerOf(needed);
        if (!answers(offer)) return offerStep(offer);
        const result = await verifyAfterFirstFactor(offer, subject);
        if (result !== null) return result;
        const reread = await readResetAccount();
        if (!isAccount(reread)) return reread;
        // A passkey names no account before it answers, so a new one of the
        // same account may have answered: it stands in for none.
        if (!provedSettledBeyondPassword(reread)) {
          return ended('password_reset', 'invalid_credentials');
        }
      }

      const written: { epoch?: number } = {};
      const asked = await askNewPassword(
        updates,
        identifier,
        'reset',
        async (password, normalization) => {
          const outcome = await fromStore('resets', () =>
            resets.reset({
              realmId,
              clientId,
              userId: subject,
              identifier,
              password,
              normalization,
            })
          );
          if (outcome?.kind === 'reset') {
            written.epoch = outcome.epoch;
            return null;
          }
          const reason =
            outcome?.kind === 'refused' ? outcome.reason : undefined;
          if (reason !== 'account_disabled' && reason !== 'subject_mismatch') {
            throw new SignInStoreUnavailableError(
              'resets',
              new Error('not a reset')
            );
          }
          return ended('new_password', reason);
        }
      );
      if (asked !== null) return asked;
      const { epoch } = written;
      if (epoch === undefined)
        throw new Error('sign-in engine: a reset completed unwritten');
      return Object.freeze({
        kind: 'complete',
        transaction: null,
        signIn: Object.freeze({
          subject,
          identifier,
          recovered: true as const,
          epoch,
        }),
      });
    };

    // A transaction that proved an account before that account's last reset
    // ends (#642; ADR-017 Decision 8): the reset ended whatever the old
    // password opened, a browser session and a transaction alike.
    const { sessionEpochs } = deps;
    if (
      sessionEpochs !== undefined &&
      state.transaction.subject !== undefined
    ) {
      const { subject: userId, ownPasswordChange: ownChange } =
        state.transaction;
      const notBefore = await fromStore('sessionEpochs', async () => {
        const value: unknown = await sessionEpochs.notBefore({
          realmId,
          userId,
          ...(ownChange === undefined ? {} : { ownChange }),
        });
        if (
          value !== null &&
          (typeof value !== 'number' || !Number.isFinite(value) || value < 0)
        ) {
          throw new Error('not a session epoch');
        }
        return value;
      });
      if (notBefore !== null && state.transaction.createdAt <= notBefore) {
        return ended(roundStep(), 'reset_since');
      }
    }

    // The realm's and the client's sign-in policy, read on every round and
    // never kept: a policy that cannot be read refuses the round (ADR-017
    // Decision 4). The stricter of the two holds for the whole round (#1511).
    const policies = checkedPolicy(
      await fromStore('policy', () => deps.policy.read({ realmId, clientId }))
    );
    const policy = effectiveSignInPolicy(policies);
    // A transaction that proved a method the realm or the client has turned
    // off since ends (#1504), whatever it still owes: nothing it proved with
    // that method signs anyone in. The person starts again with a method both
    // allow.
    const turnedOff = state.transaction.verified.find(
      (step) => !stepAllowed(policy, step.step)
    );
    if (turnedOff !== undefined)
      return ended(turnedOff.step, 'method_not_allowed');
    /** Whether the realm and the client both take a wallet's sign-in, which no step names. */
    const walletAllowed = (): boolean => policy.methods.includes('wallet');
    if (state.transaction.wallet !== undefined && !walletAllowed()) {
      return ended('identifier', 'method_not_allowed');
    }

    const hookRound: HookRound = Object.freeze({
      realmId,
      clientId,
      transaction: found,
      ...(turn.pending === null ? {} : { answered: turn.pending.name }),
      ...(context.endUserIp === undefined
        ? {}
        : { endUserIp: context.endUserIp }),
      environment,
    });

    // Rule 3: the limiters, on every round (#636). A soft threshold that
    // holds asks for a bot challenge at rule 5 (#643).
    const { limits, request, botChallenge } = hooks;
    let limitsSoft = false;
    if (limits !== undefined) {
      const verdict = await fromStore('limits', () => limits.round(hookRound));
      if (verdict?.kind === 'throttled') {
        await audit('refused', roundStep(), 'rate_limited');
        return throttled(Math.max(1, Math.ceil(verdict.retryAfterSeconds)));
      }
      if (verdict?.kind !== 'continue') {
        throw new SignInStoreUnavailableError(
          'limits',
          new Error('not a limit verdict')
        );
      }
      limitsSoft = verdict.softThreshold === true;
    }

    // Rule 4: the transport's request checks.
    if (request !== undefined) {
      const verdict = await fromStore('request', () => request(hookRound));
      if (verdict.kind === 'refuse') {
        await audit('refused', roundStep(), 'request_refused');
        return Object.freeze({
          kind: 'refused',
          reason: 'request_refused',
          code: verdict.code,
          transaction: found,
        });
      }
      if (verdict.kind === 'redirect') return redirect('request');
    }

    /**
     * The switch this round's answer asks for (#1079): the marker, when the
     * transaction it found may take it; `refused` for a marker it may not
     * take (offered on an earlier round, before the gate closed); `null` for
     * any other answer. The round runs the rules of the flow it switches to.
     * Read only once the limiters and the request checks let the round
     * through, so a throttled round reads no gate.
     */
    const switchTo: FlowSwitch | 'refused' | null = !isFlowSwitch(answeredName)
      ? null
      : (
            answeredName === 'register'
              ? await registrationSwitchOpen(found)
              : signInSwitchOpen(found)
          )
        ? answeredName
        : 'refused';
    /** The flow of the round: the transaction's, or the one this round switches to (#1079). */
    const roundFlow =
      switchTo === 'register'
        ? 'register'
        : switchTo === 'sign_in'
          ? undefined
          : found.flow;
    /** A registration (#640), not a sign-in. */
    const registering = roundFlow === 'register';
    /** A password reset (#642), not a sign-in: one this round turns into a reset is not, yet. */
    const resetting = roundFlow === 'reset';

    // The switch between a sign-in and a registration (#1079), once the
    // limiters and the transport's checks let the round through: a marker
    // the transaction may not take is refused like a malformed answer, and
    // nothing changes. One it may take starts a new transaction of the other
    // flow, as old as the one it replaces, which keeps nothing of it: nobody
    // was named, and a bot challenge passed for one flow is not carried into
    // the other. The rules below are that flow's first round.
    if (switchTo === 'refused')
      return invalidAnswer(answeredName as FlowSwitch);
    if (switchTo !== null) {
      const read = readPending(markerOffer(switchTo));
      if (read === null) return invalidAnswer(switchTo);
      turn.pending = null;
      await audit('passed', switchTo);
      state.transaction = newSignInTransaction({
        realmId,
        clientId,
        createdAt: found.createdAt,
        ...(switchTo === 'register' ? { flow: 'register' as const } : {}),
      });
    }

    // Rule 4, for a registration (#640; ADR-017 Decision 8): the realm and
    // the client must both allow it, on every round, before anything is
    // mailed or written. A transport or an engine that cannot serve its steps
    // sends the person elsewhere.
    if (registering) {
      const { registrations } = deps;
      if (
        registrations === undefined ||
        emailCodes === undefined ||
        deps.passwordUpdates === undefined ||
        !REGISTRATION_STEPS.every((step) => served.has(step))
      ) {
        return redirect('step_not_available');
      }
    }
    // An account this transaction created (#1506) is past the gate: it exists,
    // and only its profile details are left to ask for.
    if (registering && state.transaction.newAccount !== true) {
      if (!(await signUpAllowed())) {
        await audit('refused', roundStep(), 'registration_closed');
        return Object.freeze({
          kind: 'refused',
          reason: 'request_refused',
          code: REGISTRATION_NOT_ALLOWED,
          transaction: freezeTransaction(state.transaction),
        });
      }
      // An account of this realm needs a detail only the person can give
      // (#1506), and this transport cannot ask for it: the registration goes
      // on where it can, the same for every address.
      const { profiles } = deps;
      if (profiles !== undefined && !served.has('profile')) {
        const required: unknown = await fromStore('profiles', () =>
          profiles.required({ realmId })
        );
        if (typeof required !== 'boolean') {
          throw new SignInStoreUnavailableError(
            'profiles',
            new Error('not a requirement')
          );
        }
        if (required) return redirect('step_not_available');
      }
      // A registration that holds an address sets a password, which the realm
      // turned off since it began (#1504): it ends, and one that starts again
      // is offered what the realm allows.
      if (!allows('password') && state.transaction.identifier !== undefined) {
        return ended('identifier', 'method_not_allowed');
      }
    }

    // Rule 4, for a reset (#642; ADR-017 Decision 8): the client must allow
    // it, on every round, before anything is mailed or written, and the realm
    // must allow the password it sets (#1504). A request that asks for a fresh
    // sign-in is never reset: a reset proves no authenticator. A transport or
    // an engine that cannot serve its steps sends the person elsewhere.
    if (resetting && state.transaction.newAccount !== true) {
      const { resets } = deps;
      if (
        resets === undefined ||
        emailCodes === undefined ||
        deps.passwordUpdates === undefined ||
        !RESET_STEPS.every((step) => served.has(step))
      ) {
        return redirect('step_not_available');
      }
      if (context.freshSignIn === true) return redirect('request');
      const methodAllowed = allows('password_reset');
      if (!methodAllowed || !(await resetAllowed(resets))) {
        await audit(
          'refused',
          roundStep(),
          methodAllowed ? 'reset_closed' : 'method_not_allowed'
        );
        return Object.freeze({
          kind: 'refused',
          reason: 'request_refused',
          code: RESET_NOT_ALLOWED,
          transaction: freezeTransaction(state.transaction),
        });
      }
    }

    // An answer to a step of a method the realm does not allow (#1504): one a
    // transport sent unasked, or one this transaction was offered before the
    // realm turned the method off. It is refused before anything about it is
    // read, so it is neither verified nor counted, and it names nobody; the
    // round goes on without it and answers with a step the realm allows, the
    // same for every account.
    if (turn.pending !== null && !allows(turn.pending.name)) {
      const refused = turn.pending.name;
      turn.pending = null;
      await audit('refused', refused, 'method_not_allowed');
    }

    // Rule 5: the bot challenge (PRO-19, #643; ADR-017 Decisions 4 and 7).
    // A due challenge comes before every other step; any other answer is
    // ignored, so no password is checked and no code mailed while one is due.

    /**
     * The identifier this round is for, before rule 6 fixes it: the
     * transaction's (or the address an upstream provider proved, #639), else
     * the request's `login_hint`, else the one the
     * pending answer brings (a password answer that names its account). Only
     * the ladder's soft threshold reads it; rule 6 still decides which one the
     * transaction holds, and ends one that brings another.
     */
    const roundIdentifier = (): string | undefined => {
      const held =
        state.transaction.identifier ?? state.transaction.upstream?.address;
      if (held !== undefined) return held;
      if (context.loginHint !== undefined) {
        const identifier = readIdentifier(context.loginHint);
        if (identifier !== null) return identifier;
      }
      const { pending } = turn;
      const steps = resetting
        ? RESET_STEPS_WITH_LOGIN_HINT
        : STEPS_WITH_LOGIN_HINT;
      if (pending === null || !steps.has(pending.name)) return undefined;
      const fields = pending.answer.fields;
      if (!isRecord(fields) || !Object.hasOwn(fields, 'login_hint'))
        return undefined;
      return readIdentifier(fields['login_hint']) ?? undefined;
    };
    /** Whether the round's identifier is past its ladder's free failures (PRO-12). */
    const ladderSoft = async (): Promise<boolean> => {
      const peek = hooks.ladder;
      if (peek?.softThreshold === undefined) return false;
      const identifier = roundIdentifier();
      if (identifier === undefined) return false;
      const digest =
        identifier === state.transaction.identifier
          ? await identifierHmac()
          : await digestOf(identifier);
      const soft: unknown = await fromStore('ladder', () =>
        peek.softThreshold?.({
          realmId,
          identifierHmac: digest,
          counters: CHALLENGE_LADDER_COUNTERS,
        })
      );
      if (typeof soft !== 'boolean') {
        throw new SignInStoreUnavailableError(
          'ladder',
          new Error('not a soft threshold')
        );
      }
      return soft;
    };
    /**
     * Whether the account the transaction proved is past its recovery codes'
     * (#649) or its TOTP's (#653) free failures (ADR-017 Decision 7: the
     * second-factor row's "bot challenge from F1b"). Read only once a factor
     * fixed the subject, and only by an engine that offers either.
     */
    const accountLadderSoft = async (): Promise<boolean> => {
      const peek = hooks.ladder;
      const userId = state.transaction.subject;
      const counters = accountLadderCounters(deps);
      if (
        peek?.softThreshold === undefined ||
        userId === undefined ||
        counters.length === 0
      ) {
        return false;
      }
      const soft: unknown = await fromStore('ladder', () =>
        peek.softThreshold?.({ realmId, userId, counters })
      );
      if (typeof soft !== 'boolean') {
        throw new SignInStoreUnavailableError(
          'ladder',
          new Error('not a soft threshold')
        );
      }
      return soft;
    };
    /**
     * Whether a registration still owes its challenge (#643): the realm or
     * the client requires one, and this transaction has passed none.
     */
    const registrationOwesChallenge = async (): Promise<boolean> => {
      const { registrations } = deps;
      if (!registering || registrations?.challengeRequired === undefined)
        return false;
      if (state.transaction.verified.some((step) => step.step === 'captcha'))
        return false;
      const required: unknown = await fromStore('registrations', () =>
        registrations.challengeRequired?.({ realmId, clientId })
      );
      if (typeof required !== 'boolean') {
        throw new SignInStoreUnavailableError(
          'registrations',
          new Error('not a requirement')
        );
      }
      return required;
    };
    /**
     * Why a challenge is due this round, if one is: a registration that owes
     * one, or, while the transaction holds no unspent pass, a soft threshold
     * of the limiters or of the ladder, or the deployment's own hook.
     */
    const challengeDue = async (): Promise<
      'registration' | 'threshold' | null
    > => {
      if (await registrationOwesChallenge()) return 'registration';
      if (state.transaction.captchaPassed === true) return null;
      // An upstream provider's callback (#639) carries the provider's proof,
      // no credential anyone could guess here: holding it for a challenge
      // would throw the proof away and send the person back to the provider.
      // The rounds after it meet this rule as any other.
      // So does a wallet's credential (#620), whose presentation is spent.
      if (
        upstreamRound.proof !== undefined ||
        upstreamRound.walletProof !== undefined
      )
        return null;
      // A challenge offered and not yet answered stays due (#1147). Its
      // answer names no address: the identifier answer that made it due was
      // dropped, so without this the threshold below reads nothing, the
      // answer is never checked, and the identifier step makes it due again.
      if (state.transaction.captcha !== undefined) return 'threshold';
      if (limitsSoft || (await ladderSoft()) || (await accountLadderSoft()))
        return 'threshold';
      if (botChallenge === undefined) return null;
      const verdict = await fromStore('botChallenge', () =>
        botChallenge(hookRound)
      );
      if (verdict?.kind === 'due') return 'threshold';
      if (verdict?.kind !== 'not_due') {
        throw new SignInStoreUnavailableError(
          'botChallenge',
          new Error('not a verdict')
        );
      }
      return null;
    };
    /**
     * The challenge's offer: the one the transaction holds, or a new one from
     * `handler`, kept in the transaction so its answer is read against what
     * was offered. Offered alone: the pending step resumes after it.
     */
    const challengeOffer = async (
      handler: AnyStepHandler
    ): Promise<StepOffer> => {
      let params = state.transaction.captcha;
      if (params === undefined) {
        params = await fromStore('botChallenge', async () =>
          checkedChallengeParams(await handler.params(stepRound()))
        );
        state.transaction = { ...state.transaction, captcha: params };
      }
      return Object.freeze({
        current: Object.freeze({ step: 'captcha', params }),
        alternatives: Object.freeze([]),
      }) as StepOffer;
    };
    /**
     * A wrong answer to the challenge is a failed round of the limiters
     * (ADR-017 Decision 7): counted on the end-user IP, its bucket and the
     * client as a wrong credential is, so a stream of wrong answers meets the
     * hard 429. Inside a delay or past a hard limit the row holds the source
     * back already, and nothing more is counted.
     */
    const countFailedChallenge = async (): Promise<void> => {
      if (limits === undefined) return;
      const verdict = await fromStore('limits', () =>
        limits.reserve({
          realmId,
          clientId,
          environment,
          ...(context.endUserIp === undefined
            ? {}
            : { endUserIp: context.endUserIp }),
        })
      );
      if (verdict?.kind === 'throttled') return;
      if (
        verdict?.kind !== 'reserved' ||
        typeof verdict.settle !== 'function'
      ) {
        throw new SignInStoreUnavailableError(
          'limits',
          new Error('not a reservation')
        );
      }
      await settleRound(verdict, 'failure');
    };
    /**
     * The challenge's round: its offer, or the answer to it. A right answer
     * leaves a pass the next credential round spends, and the rules go on
     * (`null`); a wrong one is refused with `captcha_failed` and a new
     * challenge. Either way the challenge it answered is gone.
     */
    const challengeRound = async (
      handler: AnyStepHandler
    ): Promise<RoundResult | null> => {
      const offer = await challengeOffer(handler);
      if (turn.pending?.name !== 'captcha') return offerStep(offer);
      const read = readPending(offer);
      if (read === null) return invalidAnswer('captcha');
      turn.pending = null;
      state.transaction = { ...state.transaction, captcha: undefined };
      const verdict: StepVerdict = await (handler as StepHandler).verify(
        stepRound(),
        {
          params: read.params,
          answer: read.answer,
        }
      );
      if (verdict.kind === 'passed') {
        const { verified } = state.transaction;
        state.transaction = {
          ...state.transaction,
          captchaPassed: true,
          // One record of a passed challenge is enough: the list stays short.
          verified: verified.some((step) => step.step === 'captcha')
            ? verified
            : [
                ...verified,
                { step: 'captcha', params: read.params } as OfferedStep,
              ],
        };
        await audit('passed', 'captcha');
        return null;
      }
      if (verdict.kind !== 'refused') {
        throw new Error(
          `sign-in engine: the captcha step answered ${verdict.kind}`
        );
      }
      await countFailedChallenge();
      await audit('refused', 'captcha', verdict.audit.reason);
      return offerStep(await challengeOffer(handler), verdict.error);
    };

    const due = await challengeDue();
    if (due !== null) {
      if (served.has('captcha')) {
        // No provider: a due challenge refuses the round, never passes it.
        const handler = handlers.challenge;
        if (handler === undefined) {
          throw new SignInStoreUnavailableError(
            'botChallenge',
            new Error('no provider')
          );
        }
        const result = await challengeRound(handler);
        if (result !== null) return result;
      } else if (due === 'registration') {
        // A client that cannot answer the challenge its registration
        // requires: never sent to a browser in its place (ADR-017 Decision 7).
        await audit('refused', roundStep(), 'registration_closed');
        return Object.freeze({
          kind: 'refused',
          reason: 'request_refused',
          code: REGISTRATION_NOT_ALLOWED,
          transaction: freezeTransaction(state.transaction),
        });
      }
      // A client that did not list `captcha`, under a soft threshold: the
      // delay and the hard 429 of rules 3 and 7 alone (ADR-017 Decision 7).
    }

    // An upstream provider's callback (#639): it completes the step this
    // transaction sent the person to, while nobody is named, and the rules
    // go on from rule 8, as after any first factor.
    const { proof, walletProof } = upstreamRound;
    if (proof !== undefined) {
      const refused = await proveUpstream(proof);
      if (refused !== null) return refused;
    }
    if (walletProof !== undefined) {
      const refused = await proveWallet(walletProof);
      if (refused !== null) return refused;
    }

    // Rule 6: the identifier. The request's login_hint first, then an
    // answer's; the first is fixed, and a different one ends the transaction.
    const brought: { readonly identifier: string; readonly step: StepName }[] =
      [];
    // A registration takes an address for the password it sets: while the
    // realm allows no password it takes none, the request's or an answer's
    // (#1504), and a passkey alone creates the account.
    const takesAddress = !registering || allows('password');
    if (!takesAddress && turn.pending?.name === 'identifier')
      turn.pending = null;
    if (takesAddress && context.loginHint !== undefined) {
      const identifier = readIdentifier(context.loginHint);
      if (identifier !== null) brought.push({ identifier, step: 'identifier' });
    }
    // A reset's address comes with its start alone (#642).
    const loginHintSteps = resetting
      ? RESET_STEPS_WITH_LOGIN_HINT
      : STEPS_WITH_LOGIN_HINT;
    if (turn.pending !== null && loginHintSteps.has(turn.pending.name)) {
      const fields = turn.pending.answer.fields;
      if (isRecord(fields) && Object.hasOwn(fields, 'login_hint')) {
        const identifier = readIdentifier(fields['login_hint']);
        if (identifier === null) return invalidAnswer(turn.pending.name);
        brought.push({ identifier, step: turn.pending.name });
      } else if (turn.pending.name === 'identifier') {
        return invalidAnswer('identifier');
      }
    }
    const beforeIdentifier = state.transaction;
    const heldBefore = beforeIdentifier.identifier;
    /**
     * End on a mismatch. The record names the identifier this round brought
     * first; if writing it fails, the round keeps no identifier, as below.
     */
    const mismatch = async (step: StepName): Promise<RoundResult> => {
      try {
        return await ended(step, 'subject_mismatch');
      } catch (error) {
        state.transaction = beforeIdentifier;
        throw error;
      }
    };
    for (const { identifier, step } of brought) {
      if (state.transaction.identifier === undefined) {
        // A discoverable factor fixed the subject without an identifier: one
        // brought now cannot be checked against it, so it ends the
        // transaction.
        if (state.transaction.subject !== undefined) return mismatch(step);
        // A registration's passkey ceremony (#655) was offered beside the
        // address: the address taken, the ceremony goes, as a registration
        // with an address holds none.
        const { ceremony } = state.transaction;
        state.transaction =
          state.transaction.flow === 'register' &&
          ceremony?.step === 'webauthn_create'
            ? { ...state.transaction, identifier, ceremony: undefined }
            : { ...state.transaction, identifier };
      } else if (state.transaction.identifier !== identifier) {
        return mismatch(step);
      }
    }

    // An address this transaction registered (#1506), as a registration or as
    // a reset that ended an unclaimed account: only its profile details are
    // left. A passkey's registration shows its recovery codes first, below.
    if (
      state.transaction.newAccount === true &&
      (registering || resetting) &&
      state.transaction.identifier !== undefined
    ) {
      const userId = state.transaction.subject;
      if (userId === undefined)
        throw new Error('sign-in engine: a new account without its id');
      const created = await fromStore('accounts', () =>
        deps.accounts.findByUserId(realmId, userId)
      );
      if (created === null || created.userId !== userId) {
        return ended('profile', 'subject_mismatch');
      }
      if (!created.enabled) return ended('profile', 'account_disabled');
      return finishRegistration(created);
    }

    // A reset (#642): its own rounds, from its address to the new password.
    if (resetting) return recover(beforeIdentifier);

    if (state.transaction.subject === undefined) {
      if (state.transaction.identifier === undefined && registering) {
        // A registration asks for the address (#640): no factor, no upstream
        // provider. On the hosted pages a passkey comes first, preferred,
        // with the address beside it (#655), and the way back to the
        // sign-in after them (#1079).
        const byPasskey = passkeyRegistration();
        const wayBack: Offerable[] = signInSwitchOpen(state.transaction)
          ? [SIGN_IN_SWITCH]
          : [];
        let offer: StepOffer | null = null;
        const address: Offerable[] = takesAddress ? [handlers.identifier] : [];
        const steps: Offerable[] =
          byPasskey === null ? [] : [byPasskey, ...address, ...wayBack];
        if (byPasskey !== null) {
          try {
            offer = await offerOf(steps, { preferred: true });
          } catch (error) {
            // A ceremony that cannot start (a store that failed, options the
            // grammar refuses) leaves the address: reported, and the address
            // step alone. An answer to the held ceremony starts nothing, and a
            // realm that allows no password (#1504) leaves no address.
            if (turn.pending?.name === 'webauthn_create' || !takesAddress)
              throw error;
            report('passkeys', error);
            state.transaction = { ...state.transaction, ceremony: undefined };
          }
        }
        if (offer === null)
          return offerStep(await offerOf([handlers.identifier, ...wayBack]));
        if (turn.pending?.name !== 'webauthn_create') return offerStep(offer);
        const result = await registerByPasskey(offer, steps);
        if (result !== null) return result;
      } else if (state.transaction.identifier === undefined) {
        // Nobody is named yet: the identifier step, the same for everyone, or
        // a discoverable first factor before it, with the identifier step and
        // the other first factors beside it (ADR-017 Decision 4); and the
        // realm's upstream providers after them (#639). Only what the realm
        // allows is offered (#1504), and no account is read for it.
        const allowedFactors = handlers.firstFactors.filter((handler) =>
          allows(handler.step)
        );
        const discoverable = allowedFactors.filter(
          (handler) => handler.discoverable === true && served.has(handler.step)
        );
        const others = allowedFactors.filter(
          (handler) => handler.discoverable !== true && served.has(handler.step)
        );
        const upstreamOffered = await upstreamProviders();
        const upstreamStep: Offerable[] =
          upstreamOffered === null
            ? []
            : [{ step: 'upstream', params: () => upstreamOffered }];
        // The identifier is asked for while the realm allows a first factor
        // that needs it: beside a discoverable factor alone it would lead to
        // that factor again.
        const needsIdentifier = allowedFactors.some(
          (handler) => handler.discoverable !== true
        );
        const identifierStep: Offerable[] = needsIdentifier
          ? [handlers.identifier]
          : [];
        // A discoverable factor answers: the person picked it, whichever step
        // the realm starts at, so a refused one comes back on the offer that
        // leads with it, which keeps the address and the password beside it.
        const picked = discoverable.some(
          (handler) => handler.step === turn.pending?.name
        );
        let firstSteps: Offerable[];
        if (!policy.passkeyFirst && !picked) {
          // The realm starts at the identifier (`signIn.passkeyFirst` off,
          // #1504). A discoverable factor stays beside it: an account with no
          // address has no other way in.
          firstSteps =
            needsIdentifier || discoverable.length > 0
              ? [handlers.identifier, ...discoverable]
              : [];
        } else if (discoverable.length > 0) {
          // A password offered beside a discoverable factor is answered with
          // its login_hint, which the identifier rule above has already taken.
          firstSteps = [...discoverable, ...others, ...identifierStep];
        } else if (
          allowedFactors.some((handler) => handler.discoverable === true)
        ) {
          // A discoverable factor is registered, but this transport cannot
          // serve it: the password it can serve, with the identifier step
          // beside it (ADR-017 Decision 4, amended 2026-10-31).
          firstSteps = [...others, ...identifierStep];
        } else {
          // None is registered, or the realm allows none: the identifier step
          // alone.
          firstSteps = identifierStep;
        }
        if (firstSteps.length === 0 && upstreamStep.length === 0) {
          // The engine has nothing to offer here (#1504): the realm allows
          // none of its steps, or the client none its realm still allows
          // (#1511). The hosted pages,
          // which serve every step, get the identifier step, where the
          // transport offers its own wallet sign-in in its place; any other
          // transport is sent to them.
          if (context.serves !== undefined)
            return redirect('step_not_available');
          firstSteps = [handlers.identifier];
        }
        // On the hosted pages a recovery code comes last, for every account
        // alike (#655; ADR-017 Decision 4): it finds an account with no
        // address whose passkey was lost. The switch to a registration comes
        // after it, under the registration's own gate (#1079).
        const codeOffered = codeBeforeFirstFactor();
        const registerOffered = await registrationSwitchOpen(state.transaction);
        const offer = await offerOf(
          [
            ...firstSteps,
            ...upstreamStep,
            ...(codeOffered ? [RECOVERY_CODE_STEP] : []),
            ...(registerOffered ? [REGISTER_SWITCH] : []),
          ],
          { preferred: true }
        );
        const pendingName = turn.pending?.name;
        // The authorization request routes to a provider (#639): at round 0,
        // with no answer, it starts at once, while the realm allows it
        // (#1504). The way back is this offer.
        const { upstreamRoute } = context;
        if (
          upstreamRound.fresh &&
          turn.pending === null &&
          upstreamRoute !== undefined &&
          allows('upstream')
        ) {
          return pickUpstream(offer, upstreamRoute);
        }
        if (upstreamOffered !== null && pendingName === 'upstream')
          return pickUpstream(offer);
        if (codeOffered && pendingName === 'recovery_code') {
          const result = await redeemBeforeFirstFactor(offer);
          if (result !== null) return result;
        } else {
          if (!discoverable.some((handler) => handler.step === pendingName))
            return offerStep(offer);
          const result = await verifyPending(offer);
          if (result !== null) return result;
        }
      } else {
        if (heldBefore === undefined) {
          // The identifier is fixed together with its audit record: a round
          // that fails before the record is written keeps no identifier, so
          // the next round records it.
          try {
            if (turn.pending?.name === 'identifier') {
              // The identifier step was the one asked for: its answer is read
              // by the grammar like any other, and its handler confirms it.
              const offer = await offerOf([handlers.identifier]);
              const read = readPending(offer);
              if (read === null) {
                state.transaction = beforeIdentifier;
                return await invalidAnswer('identifier');
              }
              turn.pending = null;
              const verdict = await handlers.identifier.verify(stepRound(), {
                params: {},
                answer: read.answer as { login_hint: string },
              });
              if (
                verdict.kind !== 'identified' ||
                verdict.identifier !== state.transaction.identifier
              ) {
                throw new Error(
                  'sign-in engine: the identifier step disagrees with the identifier'
                );
              }
            }
            await audit('passed', 'identifier');
          } catch (error) {
            state.transaction = beforeIdentifier;
            throw error;
          }
        }
        // The same identifier again: nothing more to do with that answer.
        if (turn.pending?.name === 'identifier') turn.pending = null;

        // A registration (#640): the mailbox, then the password, then the
        // account; or, for an address an account holds, rule 7.
        if (registering) {
          const identifier = state.transaction.identifier;
          if (identifier === undefined)
            throw new Error('sign-in engine: no address to register');
          const result = await register(identifier);
          if (result !== null) return result;
        }

        // Rule 7: the first factor, offered alike to every account until one
        // succeeds: those the realm allows (#1504). Only an answer to it is
        // verified; any other is ignored.
        const firstFactors = handlers.firstFactors.filter((handler) =>
          offerable(handler.step)
        );
        if (firstFactors.length === 0) return redirect('step_not_available');
        // The owner's reset beside it (#642), the same for every account: a
        // registration helped to sign in is offered none.
        const withReset = !registering && (await resetOffered());
        const offer = await offerOf(
          withReset ? [...firstFactors, RESET_START] : firstFactors
        );
        if (withReset && turn.pending?.name === 'password_reset')
          return startReset(offer);
        if (!answers(offer)) return offerStep(offer);
        const result = await verifyPending(offer);
        if (result !== null) return result;
      }
    }

    // Rule 8: after a first factor. The account is read again, every factor
    // included, now that a factor proved it.
    const subject = state.transaction.subject;
    if (subject === undefined)
      throw new Error('sign-in engine: rule 8 without a subject');
    const readAccount = (): Promise<SignInAccount | null> =>
      fromStore('accounts', async () => {
        const read = await deps.accounts.findByUserId(realmId, subject);
        // A directory that reads no required actions could let an owed
        // update pass: a store fault, never an empty list.
        if (read !== null && !Array.isArray(read.requiredActions)) {
          throw new Error('an account without its required actions');
        }
        return read;
      });
    const provenAccount = await readAccount();
    if (provenAccount === null || provenAccount.userId !== subject)
      return ended('identifier', 'subject_mismatch');
    if (!provenAccount.enabled) return ended('identifier', 'account_disabled');
    // A registration by passkey (#655; ADR-017 Decision 8, question 30): the
    // account exists, and its recovery codes are mandatory. The set is shown
    // once, and the registration completes only once the person confirmed
    // they saved it, with no amr and no auth_time (ADR-017 Decision 10).
    if (registering && state.transaction.identifier === undefined) {
      if (
        recoveryCodes === undefined ||
        !state.transaction.verified.some(
          (step) => step.step === 'webauthn_create'
        )
      ) {
        throw new Error(
          'sign-in engine: a registration with no address and no passkey'
        );
      }
      const shown = await showRecoveryCodes(
        recoveryCodes,
        provenAccount,
        subject,
        { owed: true }
      );
      if (shown !== null) return shown;
      return finishRegistration(provenAccount);
    }
    let account: SignInAccount = provenAccount;
    // An `update_password` this transaction saw stays owed to it (#635):
    // another sign-in that sets a new password, and so removes the action,
    // never releases this one, which proved only the old password.
    if (
      provenAccount.requiredActions.includes('update_password') &&
      state.transaction.updatePasswordRequired !== true &&
      !state.transaction.verified.some((step) => step.step === 'new_password')
    ) {
      state.transaction = {
        ...state.transaction,
        updatePasswordRequired: true,
      };
    }
    // A registration for an address an account holds (#640): its mailbox was
    // proved before its password, so the same person proved both, and an
    // address not verified yet is verified now, as the inline verification
    // would after the password (ADR-017 Decision 8). An account an operator
    // verified (#1052) has its address recorded too: the operator's
    // verification is not the address's proof.
    if (
      registering &&
      !(account.addressProved ?? account.verified) &&
      provedMailbox() &&
      emailCodes !== undefined
    ) {
      const { identifier } = state.transaction;
      if (identifier === undefined)
        throw new Error('sign-in engine: a registration without its address');
      const marked = await fromStore('addresses', () =>
        emailCodes.addresses.markVerified({
          realmId,
          userId: subject,
          identifier,
        })
      );
      if (marked?.kind !== 'verified') {
        const reason = marked?.kind === 'refused' ? marked.reason : undefined;
        if (reason !== 'account_disabled' && reason !== 'subject_mismatch') {
          throw new SignInStoreUnavailableError(
            'addresses',
            new Error('not a verification')
          );
        }
        return ended('email_code', reason);
      }
      account = { ...account, verified: true, addressProved: true };
    }
    // An address this transaction has still to verify: the account's is not
    // proved, and no code of this transaction proved it.
    const addressPending = (current: SignInAccount): boolean =>
      !current.verified &&
      !state.transaction.verified.some((step) => step.step === 'email_code');
    /** Whether this transaction set a new password: the forced update is done. */
    const passwordUpdated = (): boolean =>
      state.transaction.verified.some((step) => step.step === 'new_password');
    /**
     * Whether the sign-in must set a new password before it completes
     * (#635): the password it proved is on the realm's breach list, or the
     * account holds an `update_password` required action; and the account
     * has a password to replace. Not while the realm allows no password
     * (#1504): none signs in then, and none is set. The action stays on the
     * account until the realm allows passwords again.
     */
    const updateDue = (current: SignInAccount): boolean =>
      allows('password') &&
      !passwordUpdated() &&
      (state.transaction.breachedPassword === true ||
        state.transaction.updatePasswordRequired === true ||
        current.requiredActions.includes('update_password')) &&
      current.factors.some((factor) => factor.type === 'password');
    /**
     * Why the update is due, as its step says it (#645): a listed password
     * first, then who asked for the account's required action. None when the
     * account no longer holds the action (another sign-in replaced the
     * password meanwhile) or its store names no known source.
     */
    const updateCause = (
      current: SignInAccount
    ): NewPasswordUpdateCause | undefined => {
      if (state.transaction.breachedPassword === true) return 'breached';
      if (!current.requiredActions.includes('update_password'))
        return undefined;
      return current.updatePasswordSource;
    };
    /**
     * The forced password update (#635; ADR-017 Decision 4, rule 8, decided
     * 2026-10-23), once every factor the sign-in needs is proved. The
     * password alone never sets a new one: an account with a factor beyond
     * it proved that factor in the loop above; an account whose only factor
     * is its password proves its mailbox first, with an 8-digit code as a
     * reset asks, unless a code this transaction took for that mailbox (its
     * inline verification) already did. A transport that cannot serve the
     * steps, an engine built without them, and a transaction with no
     * identifier to name the password are answered with a redirect: the
     * sign-in never completes while an update is due.
     */
    const forcedUpdate = async (
      current: SignInAccount,
      subject: string
    ): Promise<RoundResult | null> => {
      const updates = deps.passwordUpdates;
      const { identifier } = state.transaction;
      if (
        updates === undefined ||
        identifier === undefined ||
        !served.has('new_password')
      ) {
        return redirect('step_not_available');
      }
      // A new factor (#1064) stands for no more than the password that bound
      // it: an account whose only factors beyond the password are new proves
      // its mailbox, as a password-only account does.
      if (boundBeyondPassword(settled(current))) {
        if (!provedSettledBeyondPassword(current)) {
          throw new Error(
            'sign-in engine: a forced update before the factor beyond the password'
          );
        }
      } else if (!provedMailbox()) {
        // The mailbox proves the owner of a password-only account before its
        // password is replaced: where no code can arrive, nothing proves it,
        // so the update is not offered (#1051).
        if (emailCodes === undefined || !(await mailReaches())) {
          return redirect('step_not_available');
        }
        const result = await verifyAddress(emailCodes, subject, RECOVERY);
        if (result !== null) return result;
      }
      return askNewPassword(
        updates,
        identifier,
        'update_required',
        async (password, normalization) => {
          const replaced = await fromStore('passwordUpdates', () =>
            updates.replace({
              realmId,
              clientId,
              userId: subject,
              startedAt: state.transaction.createdAt,
              identifier,
              password,
              normalization,
            })
          );
          if (replaced?.kind === 'replaced') {
            if (replaced.endedBefore !== undefined) {
              state.transaction = {
                ...state.transaction,
                ownPasswordChange: replaced.endedBefore,
              };
            }
            return null;
          }
          const reason =
            replaced?.kind === 'refused' ? replaced.reason : undefined;
          if (
            reason !== 'account_disabled' &&
            reason !== 'subject_mismatch' &&
            reason !== 'reset_since'
          ) {
            throw new SignInStoreUnavailableError(
              'passwordUpdates',
              new Error('not a replacement')
            );
          }
          return ended('new_password', reason);
        },
        updateCause(current),
        (password) =>
          fromStore('passwordUpdates', () =>
            updates.isCurrent({
              realmId,
              userId: subject,
              identifier,
              password,
            })
          )
      );
    };

    /**
     * The optional passkey enrolment after a sign-in (#651; ADR-017
     * Decisions 4 and 8, `graphs/flows/core/passkey/flow.yaml`). Offered once
     * per transaction, as `webauthn_create` with `optional: true`, to an
     * account whose only factor is the password this transaction proved, on
     * a transport that serves the step and `recovery_codes` (the first set is
     * owed at once), while that password is at most
     * {@link PASSKEY_BINDING_MAX_AUTH_AGE_MS} old and the realm keeps the
     * offer (`passkeys.offerAfterSignIn`, #1083), read on the round that
     * would offer it or take its answer: off, nothing is offered and an
     * answer to an earlier offer binds nothing. An answer with no response
     * declines it. A response is a credential round on the limiters; the port
     * takes the ceremony and verifies it with user verification, and the
     * transaction holds what it verified. The binding then needs the
     * account's mailbox, proved in this transaction (by an emailed code with
     * the purpose `recovery`, as a reset asks, unless one was taken), and the
     * password still at most that old; a binding past it is dropped, and the
     * sign-in goes on. The port binds it and queues the binding notice; the
     * engine audits the step as passed, and the transaction holds the binding
     * as `passkeyEnrolment: 'bound'`, not among its verified steps (it adds no
     * amr value). Returns the round's result, or `null` once nothing is owed.
     */
    /**
     * Whether the realm keeps the optional passkey offer (#1083):
     * {@link PasskeyCeremonies.offerAfterSignIn}, on this round. A port
     * without it keeps the offer. The offer is optional, so a read that
     * fails, or a verdict that is not a boolean, is reported and makes no
     * offer: the sign-in goes on without it.
     */
    const realmOffersPasskey = async (
      passkeys: PasskeyCeremonies
    ): Promise<boolean> => {
      if (passkeys.offerAfterSignIn === undefined) return true;
      try {
        const verdict: unknown = await passkeys.offerAfterSignIn({
          realmId,
          clientId,
        });
        if (typeof verdict === 'boolean') return verdict;
        report('passkeys', new Error('not an offer verdict'));
      } catch (error) {
        report('passkeys', error);
      }
      return false;
    };

    const enrolPasskey = async (
      passkeys: PasskeyCeremonies,
      current: SignInAccount,
      subject: string,
      requested: boolean,
      required = false,
      replacing = false
    ): Promise<RoundResult | null> => {
      const enrolment = state.transaction.passkeyEnrolment;
      // A passkey the person or an admin asked for (#844, #700) is no offer.
      const asked = requested || required;
      // A passkey the person asked for (#844) names the account by the
      // address its password credential holds, or by none (a passkey-only
      // account): the port makes a name for it, as at a rebind.
      const identifier =
        state.transaction.identifier ??
        (asked ? current.identifier : undefined);
      if (enrolment === 'bound') return null;
      // A required passkey (#700, or the MFA policy's set-up after an upstream
      // sign-in, #1466) has no skip: an earlier decline releases nothing, and a step that cannot be met here is a redirect.
      if (
        !required &&
        (enrolment === 'declined' || (identifier === undefined && !requested))
      ) {
        return null;
      }
      // An unclaimed account binds no passkey, so none is offered to it.
      if (!current.verified && !provedMailbox()) {
        return required ? redirect('step_not_available') : null;
      }
      /**
       * The account's first factor beyond its password: its mailbox is proved
       * before the binding (ADR-017 Decision 8). The optional offer is only
       * ever made to such an account. An account with no factor of its own
       * (one an upstream provider signs in, #844) has no password either.
       */
      const passwordOnly =
        current.factors.length > 0 &&
        current.factors.every((factor) => factor.type === 'password');
      const fresh = (): boolean => {
        const { authTime } = state.transaction;
        return (
          authTime !== undefined &&
          clock.now() - authTime <= PASSKEY_BINDING_MAX_AUTH_AGE_MS
        );
      };
      const create = creationStep(passkeys, {
        userId: subject,
        ...(identifier === undefined ? {} : { identifier }),
        optional: !required,
      });
      /** Offer the step again with a new ceremony, the refused answer audited. */
      const refuseEnrolment = async (): Promise<RoundResult> => {
        await audit('refused', 'webauthn_create', 'invalid_credentials');
        return offerStep(await offerOf([create]), 'invalid_credentials');
      };
      let registration =
        typeof enrolment === 'object' ? enrolment.registration : undefined;
      if (registration === undefined) {
        // The optional offer follows a password a password-only account
        // proved; a passkey the person asked for (#844) follows whatever the
        // sign-in needed, rule 8's downgrade rule included.
        const servable =
          served.has('webauthn_create') &&
          served.has('recovery_codes') &&
          recoveryCodes !== undefined &&
          (!passwordOnly ||
            provedMailbox() ||
            (emailCodes !== undefined && served.has('email_code')));
        if (required) {
          // What an admin required (#700): the sign-in never completes
          // without it. A factor too old to bind one ends the transaction, as
          // the TOTP set-up's does; a step this transport cannot serve is a
          // redirect.
          if (!servable) return redirect('step_not_available');
          if (!fresh()) return ended('webauthn_create', 'authentication_stale');
        }
        const offered =
          servable &&
          fresh() &&
          (asked ||
            (passwordOnly &&
              state.transaction.verified.some(
                (step) => step.step === 'password'
              )));
        if (!offered) return null;
        // The realm's word on the optional offer (#1083), last, so a sign-in
        // that would not be offered one reads nothing more. A passkey the
        // person or an admin asked for (#844, #700) is no offer, and does not
        // read it.
        if (!asked && !(await realmOffersPasskey(passkeys))) return null;
        let offer: StepOffer;
        try {
          offer = await offerOf([create]);
        } catch (error) {
          // The offer is optional: a registration that cannot start (a store
          // that failed, options the grammar refuses) is reported and not
          // offered in this transaction, and the sign-in goes on. An answer
          // to the held ceremony reuses it and starts nothing.
          if (turn.pending?.name === 'webauthn_create' || required) throw error;
          report('passkeys', error);
          state.transaction = {
            ...state.transaction,
            ceremony: undefined,
            passkeyEnrolment: 'declined',
          };
          return null;
        }
        if (turn.pending?.name !== 'webauthn_create') return offerStep(offer);
        const read = readPending(offer);
        if (read === null) return invalidAnswer('webauthn_create');
        turn.pending = null;
        const { webauthn_response: response, nickname } =
          read.answer as StepAnswer<'webauthn_create'>;
        if (response === undefined) {
          // A required passkey has no skip: no response answers nothing.
          if (required) return invalidAnswer('webauthn_create');
          // Declined: the offer is not made again in this transaction.
          state.transaction = {
            ...state.transaction,
            ceremony: undefined,
            passkeyEnrolment: 'declined',
          };
          return null;
        }
        const limited = await reserveCredentialRound('webauthn_create');
        if ('refused' in limited) return limited.refused;
        const verified = await verifyCreation(
          passkeys,
          response,
          subject,
          nickname
        );
        if (verified === null) {
          await settleRound(limited.reservation, 'failure');
          return refuseEnrolment();
        }
        await settleRound(limited.reservation, 'success', subject);
        registration = verified;
        state.transaction = {
          ...state.transaction,
          passkeyEnrolment: { registration },
        };
      }
      // The first passkey of a password-only account: its mailbox, proved in
      // this transaction (ADR-017 Decision 8). The code adds no amr value.
      // The account decides, never a channel (ADR-017 Decision 8, amended
      // 2026-11-08): a verified account binds its first passkey after the
      // fresh factor below; an unclaimed one (never verified) binds none, or
      // someone who registered another person's identifier could keep the
      // account from them.
      if (passwordOnly && !current.verified && !provedMailbox()) {
        return redirect('step_not_available');
      }
      // A binding needs a fresh factor: past it, nothing is bound, and the
      // account page binds one after a fresh sign-in.
      if (!fresh()) {
        if (required) {
          state.transaction = {
            ...state.transaction,
            passkeyEnrolment: undefined,
          };
          return ended('webauthn_create', 'authentication_stale');
        }
        state.transaction = {
          ...state.transaction,
          passkeyEnrolment: 'declined',
        };
        return null;
      }
      const held = registration;
      // New (#1064) when the sign-in proved nothing beyond the password that
      // is not new itself: the password may remove it for the realm's window.
      const isNew = bindsNew(current);
      const bound: unknown = await fromStore('passkeys', () =>
        passkeys.bind({
          realmId,
          clientId,
          userId: subject,
          registration: held,
          ...(replacing ? { replacing: true } : {}),
          ...(isNew ? { isNew: true } : {}),
        })
      );
      const binding = bound as Partial<{
        kind: string;
        reason: unknown;
        credentialId: unknown;
      }> | null;
      if (binding?.kind === 'bound') {
        const newCredentials = isNew
          ? withNewCredential(binding.credentialId)
          : undefined;
        state.transaction = {
          ...state.transaction,
          passkeyEnrolment: 'bound',
          ...(newCredentials === undefined ? {} : { newCredentials }),
        };
        await audit('passed', 'webauthn_create');
        return null;
      }
      const reason = binding?.kind === 'refused' ? binding.reason : undefined;
      if (reason === 'credential_exists') {
        state.transaction = {
          ...state.transaction,
          passkeyEnrolment: undefined,
        };
        return refuseEnrolment();
      }
      if (
        reason === 'account_disabled' ||
        reason === 'subject_mismatch' ||
        reason === 'account_unclaimed' ||
        reason === 'reset_since'
      ) {
        state.transaction = {
          ...state.transaction,
          passkeyEnrolment: undefined,
        };
        return ended('webauthn_create', reason);
      }
      throw new SignInStoreUnavailableError(
        'passkeys',
        new Error('not a binding')
      );
    };

    /**
     * The new passkey a recovery code binds before any first factor (#655;
     * ADR-017 Decision 8, `graphs/flows/core/passkey-sign-up`): the code
     * stood in for the lost passkey of an account with no address, and the
     * only rebind it lets through is one passkey in its place. `webauthn_create`
     * with `optional` false, for the account's user handle, on a transport
     * that serves it; the binding needs the code taken at most
     * {@link PASSKEY_BINDING_MAX_AUTH_AGE_MS} ago, so past it the transaction
     * ends (`authentication_stale`). A response is a credential round on the
     * limiters; the port verifies it for the account and binds it in place
     * of the account's other passkeys, which it disables in the same write,
     * with no mailbox to prove and no mail to send. `webauthn_create` then joins the
     * verified steps with no `amr`: a registration response proves no
     * possession, so the sign-in completes only once the downgrade rule's
     * passkey assertion proves the account. Returns the round's result, or
     * `null` once the passkey is bound.
     */
    const rebindPasskey = async (
      subject: string
    ): Promise<RoundResult | null> => {
      // The realm turned passkeys off since the code was taken (#1504): it
      // binds none, and the code alone signs nobody in.
      if (!allows('webauthn_create'))
        return ended('webauthn_create', 'method_not_allowed');
      const { passkeys } = deps;
      if (passkeys === undefined || !served.has('webauthn_create')) {
        return redirect('step_not_available');
      }
      const fresh = (): boolean => {
        const { authTime } = state.transaction;
        return (
          authTime !== undefined &&
          clock.now() - authTime <= PASSKEY_BINDING_MAX_AUTH_AGE_MS
        );
      };
      if (!fresh()) return ended('webauthn_create', 'authentication_stale');
      const create = creationStep(passkeys, {
        userId: subject,
        optional: false,
      });
      const offer = await offerOf([create]);
      if (turn.pending?.name !== 'webauthn_create') return offerStep(offer);
      const read = readPending(offer);
      if (read === null) return invalidAnswer('webauthn_create');
      turn.pending = null;
      const { webauthn_response: response, nickname } =
        read.answer as StepAnswer<'webauthn_create'>;
      if (response === undefined) return invalidAnswer('webauthn_create');
      const limited = await reserveCredentialRound('webauthn_create');
      if ('refused' in limited) return limited.refused;
      const registration = await verifyCreation(
        passkeys,
        response,
        subject,
        nickname
      );
      const refuseRebind = async (): Promise<RoundResult> => {
        await audit('refused', 'webauthn_create', 'invalid_credentials');
        return offerStep(await offerOf([create]), 'invalid_credentials');
      };
      if (registration === null) {
        await settleRound(limited.reservation, 'failure');
        return refuseRebind();
      }
      await settleRound(limited.reservation, 'success', subject);
      if (!fresh()) return ended('webauthn_create', 'authentication_stale');
      // In place of the lost one: the account's other passkeys are disabled
      // in the same write, so the lost one signs in no more.
      const bound: unknown = await fromStore('passkeys', () =>
        passkeys.bind({
          realmId,
          clientId,
          userId: subject,
          registration,
          replacing: true,
        })
      );
      const binding = bound as Partial<{
        kind: string;
        reason: unknown;
      }> | null;
      if (binding?.kind === 'bound') {
        state.transaction = {
          ...state.transaction,
          verified: [
            ...state.transaction.verified,
            { step: 'webauthn_create', params: read.params } as OfferedStep,
          ],
        };
        await audit('passed', 'webauthn_create');
        return null;
      }
      const reason = binding?.kind === 'refused' ? binding.reason : undefined;
      if (reason === 'credential_exists') return refuseRebind();
      if (
        reason === 'account_disabled' ||
        reason === 'subject_mismatch' ||
        reason === 'account_unclaimed' ||
        reason === 'reset_since'
      ) {
        return ended('webauthn_create', reason);
      }
      throw new SignInStoreUnavailableError(
        'passkeys',
        new Error('not a binding')
      );
    };

    /** Whether this transaction bound a TOTP (#653): its set-up is never offered again. */
    const enrolledTotp = (): boolean =>
      state.transaction.verified.some((step) => step.step === 'totp_setup');
    /**
     * The TOTP set-up (#653; ADR-017 Decisions 4 and 8,
     * `graphs/flows/core/totp/flow.yaml`): where the MFA policy needs a
     * second factor the account lacks after a password (or the lost one a
     * recovery code stood in for), and, whatever the policy, after a
     * recovery code stood in for a TOTP the hard action disabled,
     * `totp_setup` binds a new secret before the sign-in completes, never an
     * emailed code in the factor's place. Only on a transport that serves the
     * step and the recovery codes it owes (the hosted pages); any other gets
     * a redirect.
     *
     * An unclaimed account never reaches the step: its address is verified
     * inline first, which claims it, as the same person then proved the
     * password and the mailbox (ADR-017 Decision 8). A binding needs a factor
     * proved at most {@link TOTP_BINDING_MAX_AUTH_AGE_MS} ago, so the step is
     * not shown past it, and a binding that finds the factor older ends the
     * transaction (`authentication_stale`): a fresh sign-in starts again.
     *
     * The port draws the secret and seals it at once; the transaction keeps
     * only the ciphertext, and every round that offers the step shows the
     * same secret again. An answer to an offer this round did not make is
     * ignored. A code is a credential round on the limiters, with no ladder
     * counter: it guesses nothing of the account. A valid one holds the time
     * step it matched; the first second factor of a password-only account
     * then needs its mailbox, proved in this transaction (an emailed code
     * with the purpose `recovery`, unless one was taken). The port binds the
     * secret with that step as its last accepted one, replacing the TOTP the
     * account holds, and queues the notice. The binding's first code counts
     * as the bound TOTP's proof: `totp_setup` and `totp` join the verified
     * steps, and `auth_time` moves (decided on #653, 2026-11-07). Returns the round's
     * result, or `null` once the secret is bound.
     */
    const enrolTotp = async (
      totp: TotpCredentials,
      current: SignInAccount,
      subject: string
    ): Promise<RoundResult | null> => {
      const label =
        state.transaction.identifier ??
        current.identifier ??
        state.transaction.upstream?.address;
      if (
        enrolledTotp() ||
        label === undefined ||
        recoveryCodes === undefined ||
        !served.has('totp_setup') ||
        !served.has('recovery_codes')
      ) {
        return redirect('step_not_available');
      }
      const fresh = (): boolean => {
        const { authTime } = state.transaction;
        return (
          authTime !== undefined &&
          clock.now() - authTime <= TOTP_BINDING_MAX_AUTH_AGE_MS
        );
      };
      const stale = async (): Promise<RoundResult> => {
        state.transaction = { ...state.transaction, totpEnrolment: undefined };
        return ended('totp_setup', 'authentication_stale');
      };
      if (!fresh()) return stale();
      // An unclaimed account is claimed first: never a code in the factor's place.
      if (addressPending(current)) {
        if (emailCodes === undefined) return redirect('step_not_available');
        const result = await verifyAddress(emailCodes, subject, VERIFY_ACCOUNT);
        if (result !== null) return result;
        if (!fresh()) return stale();
      }
      const account = { realmId, userId: subject };
      const offer: StepOffer = Object.freeze({
        current: Object.freeze({
          step: 'totp_setup',
          params: TOTP_SETUP_PARAMS,
        }),
        alternatives: Object.freeze([]),
      }) as StepOffer;
      const shown = (display: unknown): Readonly<Record<string, unknown>> => {
        const { secret, otpauthUri } = (display ?? {}) as Partial<TotpDisplay>;
        const personal = { identifier: label, secret, otpauth_uri: otpauthUri };
        if (!grammarStep('totp_setup').personal.safeParse(personal).success) {
          throw new SignInStoreUnavailableError(
            'totp',
            new Error('not a TOTP display')
          );
        }
        return Object.freeze(personal);
      };
      const held = state.transaction.totpEnrolment;
      let step = held?.step;
      if (held === undefined) {
        const started = await fromStore('totp', () =>
          totp.start({ ...account, identifier: label })
        );
        const sealed = (started as Partial<TotpEnrolmentStart> | null)?.sealed;
        if (
          typeof sealed !== 'string' ||
          sealed.length === 0 ||
          sealed.length > TOTP_SEALED_MAX_LENGTH
        ) {
          throw new SignInStoreUnavailableError(
            'totp',
            new Error('not a sealed secret')
          );
        }
        const personal = shown(started?.display);
        state.transaction = { ...state.transaction, totpEnrolment: { sealed } };
        // An answer to an offer this round makes is ignored: nobody saw it.
        if (turn.pending?.name === 'totp_setup') turn.pending = null;
        return offerStep(offer, undefined, personal);
      }
      const showAgain = async (error?: StepErrorCode): Promise<RoundResult> =>
        offerStep(
          offer,
          error,
          shown(
            await fromStore('totp', () =>
              totp.display({
                ...account,
                identifier: label,
                sealed: held.sealed,
              })
            )
          )
        );
      if (step === undefined) {
        if (turn.pending?.name !== 'totp_setup') return showAgain();
        const read = readPending(offer);
        if (read === null) return invalidAnswer('totp_setup');
        turn.pending = null;
        const { otp } = read.answer as StepAnswer<'totp_setup'>;
        const limited = await reserveCredentialRound('totp_setup');
        if ('refused' in limited) return limited.refused;
        spendChallenge();
        const checked: unknown = await fromStore('totp', () =>
          totp.check({ ...account, sealed: held.sealed, code: otp })
        );
        const verdict = checked as Partial<{
          kind: string;
          step: unknown;
        }> | null;
        if (verdict?.kind === 'refused') {
          await settleRound(limited.reservation, 'failure');
          await audit('refused', 'totp_setup', 'invalid_credentials');
          return showAgain('invalid_credentials');
        }
        if (
          verdict?.kind !== 'valid' ||
          typeof verdict.step !== 'number' ||
          !Number.isSafeInteger(verdict.step) ||
          verdict.step < 0
        ) {
          throw new SignInStoreUnavailableError(
            'totp',
            new Error('not a set-up check')
          );
        }
        await settleRound(limited.reservation, 'success', subject);
        step = verdict.step;
        state.transaction = {
          ...state.transaction,
          totpEnrolment: { sealed: held.sealed, step },
        };
      }
      // The first second factor of a password-only account: its mailbox,
      // proved in this transaction (ADR-017 Decision 8). The code adds no amr.
      // As for a first passkey: the account decides, never a channel.
      if (
        !boundBeyondPassword(current) &&
        !current.verified &&
        !provedMailbox()
      ) {
        return redirect('step_not_available');
      }
      if (!fresh()) return stale();
      const at = step;
      // New (#1064) as a passkey is: after a sign-in that proved nothing
      // beyond the password that is not new itself.
      const isNew = bindsNew(current);
      const bound: unknown = await fromStore('totp', () =>
        totp.bind({
          ...account,
          clientId,
          sealed: held.sealed,
          step: at,
          ...(isNew ? { isNew: true } : {}),
        })
      );
      const binding = bound as Partial<{
        kind: string;
        reason: unknown;
        credentialId: unknown;
      }> | null;
      if (binding?.kind === 'bound') {
        const newCredentials = isNew
          ? withNewCredential(binding.credentialId)
          : undefined;
        state.transaction = {
          ...state.transaction,
          ...(newCredentials === undefined ? {} : { newCredentials }),
          totpEnrolment: undefined,
          verified: [
            ...state.transaction.verified,
            { step: 'totp_setup', params: TOTP_SETUP_PARAMS } as OfferedStep,
            { step: 'totp', params: { digits: 6 } } as OfferedStep,
          ],
          authTime: clock.now(),
        };
        await audit('passed', 'totp_setup');
        return null;
      }
      const reason = binding?.kind === 'refused' ? binding.reason : undefined;
      if (
        reason === 'account_disabled' ||
        reason === 'subject_mismatch' ||
        reason === 'account_unclaimed' ||
        reason === 'reset_since'
      ) {
        state.transaction = { ...state.transaction, totpEnrolment: undefined };
        return ended('totp_setup', reason);
      }
      throw new SignInStoreUnavailableError('totp', new Error('not a binding'));
    };

    // A recovery code that found the account before any first factor (#655):
    // a new passkey in place of the lost one, before anything else rule 8
    // asks for.
    if (
      !registering &&
      codeAlone() &&
      !state.transaction.verified.some(
        (step) => step.step === 'webauthn_create'
      )
    ) {
      const result = await rebindPasskey(subject);
      if (result !== null) return result;
      const reread = await readAccount();
      if (reread === null || reread.userId !== subject)
        return ended('identifier', 'subject_mismatch');
      if (!reread.enabled) return ended('identifier', 'account_disabled');
      account = reread;
    }

    /**
     * Whether a sign-in a wallet's credential proved (#620) still owes the
     * MFA policy a second factor. The realm's policy is met by the wallet and
     * an authenticator app's code, or by a passkey. A client's own policy is
     * read from the session's `amr`, which names no wallet, so where the client
     * asks, the `amr` must carry `mfa`.
     */
    const walletOwesSecondFactor = (current: SignInAccount): boolean => {
      const { verified } = state.transaction;
      if (!secondFactorRequired(policy, current) || provesMfa(verified))
        return false;
      return (
        secondFactorRequired({ mfa: policies.client.mfa ?? 'off' }, current) ||
        !verified.some((step) => step.step === 'totp')
      );
    };

    /**
     * Whether a sign-in a wallet's credential proved still owes a factor the
     * account holds, before a set-up an admin required of it (#700) binds
     * another: the wallet alone never does. An account with no factor of its
     * own has none to prove.
     */
    const walletOwesOwnFactor = (current: SignInAccount): boolean =>
      current.factors.length > 0 &&
      !tookRecoveryCode() &&
      transactionAmr(state.transaction.verified) === undefined &&
      (current.requiredActions.includes('setup_mfa') ||
        current.requiredActions.includes('setup_passkey'));

    /** The factor {@link RoundContext.strongestFactor} asks for that this sign-in has not proved. */
    const owedStrongestFactor = (
      guarded: SignInAccount
    ): FactorType | undefined => {
      if (context.strongestFactor !== true || tookRecoveryCode())
        return undefined;
      const strongest = (['passkey', 'totp', 'password'] as const).find(
        (type) => guarded.factors.some((factor) => factor.type === type)
      );
      const named = state.transaction.passkeyCredential;
      const proved =
        state.transaction.verified.some(
          (step) => factorOf(step.step) === strongest
        ) &&
        // A new passkey is not the one owed (#1064).
        (strongest !== 'passkey' ||
          named === undefined ||
          guarded.factors.some(
            (factor) =>
              factor.type === 'passkey' && factor.credentialId === named
          ));
      return proved ? undefined : strongest;
    };

    for (;;) {
      const current: SignInAccount = account;
      const verifiedSteps = new Set(
        state.transaction.verified.map((step) => step.step)
      );
      const candidate = (handler: AnyStepHandler) =>
        offerable(handler.step) &&
        !verifiedSteps.has(handler.step) &&
        (handler.usableBy?.(current) ?? false);
      let needed: Offerable[] | null = null;
      // The MFA policy's set-up step (#653, #1466), in place of an offer.
      let setUp: 'totp' | 'passkey' | null = null;
      // A new factor (#1064) is not the account's strongest: a password
      // sign-in of an account whose passkey is new completes without it.
      const guarded = settled(current);
      const strongest = strongestBoundFactor(guarded);
      // A wallet's credential is outside the factors' ranking (ADR-017
      // Decision 4): only the MFA policy asks its sign-in for another factor.
      const byWallet = state.transaction.wallet !== undefined;
      const owesSecond = byWallet && walletOwesSecondFactor(current);
      const owedStrongest = owedStrongestFactor(guarded);
      if (owedStrongest !== undefined) {
        // Not offered when the realm no longer allows it: only a recovery code
        // is then left, as for the downgrade rule. A passkey is offered again
        // after a new one, which does not meet it.
        needed = [
          ...[...handlers.firstFactors, ...handlers.secondFactors].filter(
            (handler) =>
              handler.factor === owedStrongest &&
              (candidate(handler) ||
                (owedStrongest === 'passkey' &&
                  offerable(handler.step) &&
                  (handler.usableBy?.(current) ?? false)))
          ),
          ...(await recoveryAlternative(subject)),
        ];
        if (
          needed.length > 0 &&
          emailCodes !== undefined &&
          addressPending(current)
        ) {
          const result = await verifyAddress(
            emailCodes,
            subject,
            VERIFY_ACCOUNT
          );
          if (result !== null) return result;
        }
      } else if (owesSecond || (byWallet && walletOwesOwnFactor(current))) {
        const factors = [
          ...handlers.secondFactors,
          ...handlers.firstFactors,
        ].filter(candidate);
        const provedTotp = verifiedSteps.has('totp');
        // A password beside the wallet is no second factor. Beside a proved
        // authenticator app it makes the `mfa` a client asks for.
        const beyond = factors.filter(
          (handler) => handler.factor !== 'password' || provedTotp
        );
        const unproved =
          holdsPasskey(current) || (holdsTotp(current) && !provedTotp);
        if (enrolledPasskey()) {
          // The passkey the set-up below bound: its assertion makes the mfa.
          needed = handlers.firstFactors.filter(
            (handler) => handler.factor === 'passkey' && candidate(handler)
          );
        } else if (!tookRecoveryCode() && (beyond.length > 0 || unproved)) {
          // Disabled factors count as bound: only a recovery code stands in.
          needed = [...beyond, ...(await recoveryAlternative(subject))];
          if (
            needed.length > 0 &&
            emailCodes !== undefined &&
            addressPending(current)
          ) {
            const result = await verifyAddress(
              emailCodes,
              subject,
              VERIFY_ACCOUNT
            );
            if (result !== null) return result;
          }
        } else {
          // An account with no second factor, or one whose lost factor a
          // recovery code stood in for, sets one up. One with a password
          // proves it first, so that a wallet alone never binds a factor to
          // it, and sets up an authenticator app; any other sets up a passkey.
          needed = factors.filter((handler) => handler.factor === 'password');
          if (needed.length === 0 && owesSecond)
            setUp = provedPassword() ? 'totp' : 'passkey';
        }
      } else if (
        !byWallet &&
        provenFactorStrength(state.transaction.verified, factorOf) <
          strongest &&
        (!tookRecoveryCode() || codeAlone()) &&
        !enrolledPasskey()
      ) {
        // The downgrade rule: only a factor as strong as the strongest bound
        // one, a disabled one included, completes the sign-in; on the hosted
        // pages a recovery code may stand in for it (ADR-017 Decision 4). A
        // code that found the account before any first factor stood in for
        // its lost passkey only to bind a new one (#655): the new one proves
        // the account here. A factor the realm no longer allows still counts
        // as bound, as a disabled one does (#1504): it is not offered, so
        // only the recovery code can stand in for it, and turning a method
        // off never lowers what a sign-in must prove.
        needed = [
          ...handlers.firstFactors.filter(
            (handler) =>
              candidate(handler) && factorStrength(handler.factor) >= strongest
          ),
          ...(await recoveryAlternative(subject)),
        ];
      } else if (
        !byWallet &&
        holdsTotp(guarded) &&
        !verifiedSteps.has('totp') &&
        !provesMfa(state.transaction.verified) &&
        !tookRecoveryCode()
      ) {
        // The account's TOTP (#653; ADR-017 Decision 4, rule 8): a bound one
        // is owed after the first factor, whatever the MFA policy says, a
        // disabled one counting as bound, so disabling it never lowers what a
        // sign-in must prove. A factor that made mfa already (a passkey) meets
        // it; on the hosted pages a recovery code may stand in for it. An
        // engine without TOTPs, or a transport that cannot serve the step,
        // has nothing but the recovery code to offer, and with none the round
        // is a redirect.
        needed = [
          ...handlers.secondFactors.filter(
            (handler) => handler.factor === 'totp' && candidate(handler)
          ),
          ...(await recoveryAlternative(subject)),
        ];
        // Rule 8 asks for the verification of an address before the second
        // factor (ADR-017 Decision 4).
        if (
          needed.length > 0 &&
          emailCodes !== undefined &&
          addressPending(current)
        ) {
          const result = await verifyAddress(
            emailCodes,
            subject,
            VERIFY_ACCOUNT
          );
          if (result !== null) return result;
        }
      } else if (
        !byWallet &&
        secondFactorRequired(policy, current) &&
        !provesMfa(state.transaction.verified)
      ) {
        // The MFA policy: the transaction's amr must carry mfa. A recovery
        // code never makes it: it stands in for a lost second factor, and a
        // new one is bound before the sign-in completes (ADR-017 Decision 8).
        const factors = [
          ...handlers.secondFactors,
          ...handlers.firstFactors,
        ].filter(candidate);
        if (enrolledPasskey() && !provedPassword()) {
          // The passkey the set-up below bound after an upstream sign-in
          // (#1466): a registration proves no possession, so its assertion
          // makes the mfa, and nothing stands in for it, a recovery code this
          // transaction took included.
          needed = handlers.firstFactors.filter(
            (handler) => handler.factor === 'passkey' && candidate(handler)
          );
        } else if (!tookRecoveryCode() && factors.length > 0) {
          needed = [...factors, ...(await recoveryAlternative(subject))];
          // One that has a factor verifies its address first: rule 8 asks for
          // the verification before the second factor (ADR-017 Decision 4).
          if (emailCodes !== undefined && addressPending(current)) {
            const result = await verifyAddress(
              emailCodes,
              subject,
              VERIFY_ACCOUNT
            );
            if (result !== null) return result;
          }
        } else {
          // An account that lacks a second factor, or one whose lost factor a
          // recovery code stood in for, gets the set-up step, never a code
          // (#653). After a first factor that adds no amr (an upstream
          // sign-in) a TOTP cannot make mfa, so the set-up there is a passkey
          // (#1466), whose own assertion makes it. A disabled factor counts as
          // bound: only a recovery code stands in for one.
          needed = [];
          if (provedPassword()) {
            if (tookRecoveryCode() || !holdsTotp(current)) setUp = 'totp';
          } else if (provedUpstream(state.transaction.verified) !== undefined) {
            const unproved =
              holdsPasskey(current) ||
              (holdsTotp(current) && !verifiedSteps.has('totp'));
            if (tookRecoveryCode() || !unproved) setUp = 'passkey';
          }
        }
      } else if (
        tookRecoveryCode() &&
        holdsTotp(current) &&
        !holdsUsableTotp(current) &&
        !enrolledTotp() &&
        !provesMfa(state.transaction.verified)
      ) {
        // A recovery code stood in for a TOTP the hard action disabled (#653;
        // ADR-017 Decisions 7 and 8): a new one is bound before the sign-in
        // completes, whatever the MFA policy says. A disabled TOTP still
        // counts as bound, so without the rebind every later sign-in would
        // spend another code until none is left.
        needed = [];
        setUp = 'totp';
      } else if (
        updateDue(current) &&
        boundBeyondPassword(guarded) &&
        !provedSettledBeyondPassword(current)
      ) {
        // The forced update (#635): an account with a factor beyond its
        // password proves it first, so a person who knows only the password,
        // a listed one above all, sets no new one (ADR-017 Decision 4, rule
        // 8). An email code never stands in for that factor, and a recovery
        // code may, on the hosted pages; a disabled one still counts as
        // bound, and with no usable one and no code the sign-in cannot go on
        // here.
        // A new factor (#1064) stands in for none of them, and while one is
        // new no recovery code does: its binding may have shown the set.
        needed = [
          ...[...handlers.secondFactors, ...handlers.firstFactors].filter(
            (handler) =>
              candidate(handler) &&
              (handler.usableBy?.(guarded) ?? false) &&
              handler.factor !== undefined &&
              handler.factor !== 'password'
          ),
          ...(holdsNewFactor(current)
            ? []
            : await recoveryAlternative(subject)),
        ];
        if (
          needed.length > 0 &&
          emailCodes !== undefined &&
          addressPending(current)
        ) {
          const result = await verifyAddress(
            emailCodes,
            subject,
            VERIFY_ACCOUNT
          );
          if (result !== null) return result;
        }
      }
      if (needed === null) break;
      if (setUp !== null) {
        const refusal = await refuseSilent();
        if (refusal !== null) return refusal;
      }
      if (setUp === 'totp') {
        if (deps.totp === undefined) return redirect('step_not_available');
        const result = await enrolTotp(deps.totp, current, subject);
        if (result !== null) return result;
      } else if (setUp === 'passkey') {
        // Where the realm allows no passkey, or the transport cannot ask for
        // the new one's assertion, nothing is bound.
        if (
          deps.passkeys === undefined ||
          !offerable('webauthn_create') ||
          !offerable('webauthn_get')
        ) {
          return redirect('step_not_available');
        }
        // An unclaimed account is claimed first, as at the TOTP set-up: never
        // a code in the factor's place.
        if (emailCodes !== undefined && addressPending(current)) {
          const result = await verifyAddress(
            emailCodes,
            subject,
            VERIFY_ACCOUNT
          );
          if (result !== null) return result;
        }
        // A passkey the account holds is one a recovery code stood in for: the
        // new one takes its place, as at the rebind of a code alone (#655), so
        // the lost one signs in no more.
        const result = await enrolPasskey(
          deps.passkeys,
          current,
          subject,
          false,
          true,
          holdsPasskey(current)
        );
        if (result !== null) return result;
      } else {
        // No step can meet the rule yet, or the transport cannot serve one.
        if (needed.length === 0) return redirect('step_not_available');
        const offer = await offerOf(needed);
        if (!answers(offer)) return offerStep(offer);
        const result = await verifyAfterFirstFactor(offer, subject);
        if (result !== null) return result;
      }
      const reread = await readAccount();
      if (reread === null || reread.userId !== subject)
        return ended('identifier', 'subject_mismatch');
      if (!reread.enabled) return ended('identifier', 'account_disabled');
      account = reread;
    }

    // A sign-in that must be a new one: what the account holds was asked for
    // above, so an upstream proof that shows no new sign-in stands alone here.
    const notFresh = await refuseSilent();
    if (notFresh !== null) return notFresh;

    // Rule 8: under the realm's gate, an address not proved yet is verified
    // inline with an emailed code (ADR-017 Decision 8, amended 2026-11-08). Here
    // when no second factor is asked for; an account the MFA policy needs one
    // of verified it before that factor, above, or was redirected to the
    // set-up step: never a code in its place.
    if (emailCodes !== undefined && addressPending(account)) {
      const result = await verifyAddress(emailCodes, subject, VERIFY_ACCOUNT);
      if (result !== null) return result;
    }

    // Rule 8: the forced password update (#635), after every factor the
    // sign-in needs and the address verified, before any session or code.
    if (updateDue(account)) {
      const result = await forcedUpdate(account, subject);
      if (result !== null) return result;
    }

    // Rule 8: what an admin required of the account (#700; ADR-020 §3), after
    // every factor the sign-in needs, the address verified and the forced
    // update, and before the person's own enrolment and the optional passkey
    // offer (ADR-017 step 8). `setup_mfa` is met by a usable authenticator
    // app or a passkey, `setup_passkey` by a passkey; one met already is
    // cleared and asks nothing. Otherwise the set-up binds it first, on a
    // transport that serves the step, or the sign-in is redirected: it never
    // completes while one is owed. Each runs after every factor, so it asks
    // for no factor in another's place, and an account without a usable
    // second factor gets the set-up, never a code (ADR-017 Decision 4). A
    // registration that signs in to the account holding its address meets
    // them too: an account it creates owes none.
    if (account.requiredActions.includes('setup_mfa')) {
      // A passkey is a second factor only where this engine signs in with one,
      // and the realm allows it (#1504).
      const passkeyCounts =
        deps.passkeys !== undefined &&
        allows('webauthn_get') &&
        holdsUsablePasskey(account);
      if (!holdsUsableTotp(account) && !passkeyCounts) {
        if (deps.totp === undefined) return redirect('step_not_available');
        const result = await enrolTotp(deps.totp, account, subject);
        if (result !== null) return result;
        const reread = await readAccount();
        if (reread === null || reread.userId !== subject)
          return ended('identifier', 'subject_mismatch');
        if (!reread.enabled) return ended('identifier', 'account_disabled');
        account = reread;
      }
      await clearRequiredAction(subject, 'setup_mfa');
    }
    // No passkey is bound while the realm does not allow one (#1504): the
    // action stays on the account, asked for once the realm allows passkeys
    // again, and the sign-in goes on with what the account has.
    if (
      account.requiredActions.includes('setup_passkey') &&
      allows('webauthn_create')
    ) {
      if (!holdsUsablePasskey(account)) {
        if (deps.passkeys === undefined) return redirect('step_not_available');
        const result = await enrolPasskey(
          deps.passkeys,
          account,
          subject,
          false,
          true
        );
        if (result !== null) return result;
        const reread = await readAccount();
        if (reread === null || reread.userId !== subject)
          return ended('identifier', 'subject_mismatch');
        if (!reread.enabled) return ended('identifier', 'account_disabled');
        account = reread;
      }
      await clearRequiredAction(subject, 'setup_passkey');
    }

    // Rule 8: the authenticator app the person asked to set up (#844), on
    // an account that holds none, after every factor the sign-in needs and
    // the forced update. One the transport cannot serve, or with no label to
    // show the app (an account with no address), is skipped.
    if (
      context.enrol === 'totp' &&
      !registering &&
      deps.totp !== undefined &&
      recoveryCodes !== undefined &&
      served.has('totp_setup') &&
      served.has('recovery_codes') &&
      !holdsTotp(account) &&
      !enrolledTotp() &&
      (state.transaction.identifier ??
        account.identifier ??
        state.transaction.upstream?.address) !== undefined
    ) {
      const result = await enrolTotp(deps.totp, account, subject);
      if (result !== null) return result;
      const reread = await readAccount();
      if (reread === null || reread.userId !== subject)
        return ended('identifier', 'subject_mismatch');
      if (!reread.enabled) return ended('identifier', 'account_disabled');
      account = reread;
    }

    // Rule 8: the passkey enrolment (#651; ADR-017 Decision 4), after every
    // factor the sign-in needs and the forced update: the optional offer to a
    // password-only account, or the passkey the person asked for (#844).
    // Neither while the realm does not allow passkeys (#1504).
    if (
      deps.passkeys !== undefined &&
      allows('webauthn_create') &&
      !registering
    ) {
      const result = await enrolPasskey(
        deps.passkeys,
        account,
        subject,
        context.enrol === 'passkey'
      );
      if (result !== null) return result;
    }

    // Rule 8: a new set of recovery codes, shown once (#649; ADR-017
    // Decision 8), after everything else the sign-in owes.
    if (recoveryCodes !== undefined) {
      const result = await showRecoveryCodes(recoveryCodes, account, subject);
      if (result !== null) return result;
    }

    // Rule 8: the person's profile details (#1506; ADR-020 fork E), last, so
    // the time they take ages no factor a binding above needs fresh.
    const details = await askProfile(account);
    if (details !== null) return details;

    // Rule 9: complete. The transport mints the session or the code, and the
    // transaction ends with it. An upstream sign-in adds no `amr` value
    // (ADR-017 Decision 10), nor does a wallet's: alone, it completes with
    // none.
    const amr =
      transactionAmr(state.transaction.verified) ??
      (state.transaction.wallet !== undefined ||
      state.transaction.verified.some((step) => step.step === 'upstream')
        ? []
        : undefined);
    const { authTime, identifier, wallet, ownPasswordChange } =
      state.transaction;
    if (amr === undefined || authTime === undefined) {
      throw new Error('sign-in engine: complete without a factor');
    }
    // A recovery code adds no `amr` value (ADR-017 Decision 8), so the sign-in
    // says it took one: the transport records it on the session, where the
    // account API's fresh-authentication guard finds it through the token's
    // `sid` (#663).
    const tookCode = state.transaction.verified.some(
      (step) => step.step === 'recovery_code'
    );
    // The account's new credentials the sign-in bound or proved (#1064): the
    // transport records them on the session, which a removal while they are
    // new ends.
    const newCredentials = newCredentialsOf(account);
    // The upstream provider whose proof signed the person in (#1176), which
    // no `amr` value names: the transport records it on the session, and its
    // tokens name it in `qauth_upstream`.
    const upstream = provedUpstream(state.transaction.verified);
    const silent = silentUpstream();
    return Object.freeze({
      kind: 'complete',
      transaction: null,
      signIn: Object.freeze({
        subject,
        ...(identifier === undefined ? {} : { identifier }),
        amr,
        authTime,
        ...(tookCode ? { recoveryCode: true as const } : {}),
        ...(newCredentials.length === 0
          ? {}
          : { newCredentials: Object.freeze(newCredentials) }),
        ...(upstream === undefined ? {} : { upstream }),
        ...(wallet === undefined
          ? {}
          : { wallet: Object.freeze({ ...wallet }) }),
        ...(silent ? { silent: true as const } : {}),
        ...(ownPasswordChange === undefined ? {} : { ownPasswordChange }),
      }),
    });
  }

  return Object.freeze({ advance, completeUpstream, completeWallet });
}
