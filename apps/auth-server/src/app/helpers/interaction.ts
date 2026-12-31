import { randomUUID } from 'node:crypto';

import { PASSWORD_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-federation';
import type {
  BrowserSession,
  SessionAssuranceLevel,
} from '@qauth-labs/fastify-plugin-sessions';
import type { SignInTransaction } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { ForbiddenError, InvalidRequestError } from '@qauth-labs/shared-errors';
import type {
  EventDataOf,
  RegisteredEventType,
} from '@qauth-labs/shared-events';
import type { ClientDisplay } from '@qauth-labs/shared-interaction-client';
import {
  ceremonyPagePath,
  isTraceId,
  type RefusalNotice,
  type StepNotice,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyReply, FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import {
  ACCOUNT_UNAVAILABLE,
  type AccountChoice,
  accountChoicesOf,
  accountChooserPersonal,
  accountChooserStep,
  namesSession,
} from './account-chooser';
import {
  addBrowserAccount,
  type BrowserAccounts,
  createBrowserSession,
  endBrowserSession,
  endDisplacedSessions,
  forgetBrowserSessions,
  listBrowserAccounts,
  readBrowserAccounts,
  selectBrowserAccount,
  signOutBrowserAccount,
} from './browser-session';
import { withoutIdentifierStep } from './first-step';
import {
  flowBindingOf,
  matchFlowSecret,
  mintFlowSecret,
  nextFlowSecrets,
  readFlowSecrets,
  setFlowCookie,
} from './flow-cookie';
import { formActionSourceOf } from './form-action';
import {
  interactionCsrf,
  matchesInteractionCsrf,
  mintCsrfKey,
} from './interaction-csrf';
import { AlreadyShownError, InvalidAnswerError } from './interaction-errors';
import { InteractionExpiredError } from './interaction-expired';
import {
  type AccountRequest,
  type AccountSetupRequest,
  type AdminEnrolmentRequest,
  type ApprovalRequest,
  type CarriedSession,
  deleteInteraction,
  type DeviceRequest,
  eventClientIdOf,
  eventUserIdOf,
  heldRecoveryCodes,
  IDENTIFIER_STEP,
  insertInteraction,
  INTERACTION_RECORD_VERSION,
  interactionDeadline,
  interactionIdHash,
  type InteractionPersonalData,
  type InteractionRecord,
  InteractionRecordTooLargeError,
  type InteractionRequest,
  InteractionRequestTooLargeError,
  type InteractionStep,
  interactionStepSchema,
  type InteractionTransaction,
  isInteractionId,
  type LogoutRequest,
  type MailedPassRequest,
  mintInteractionId,
  PROFILE_STEP,
  readInteractionRecord,
  RECOVERY_CODES_STEP,
  requestClientIdOf,
  returnInteractionTurn,
  SELECT_ACCOUNT_STEP,
  takeInteractionTurn,
  takeRestartNotice,
  TOTP_SETUP_STEP,
  type UpstreamLink,
  type WalletFlowReference,
  writeInteractionState,
} from './interaction-record';
import {
  checkSwitchAnswer,
  type InteractionSwitchSignal,
  offeredSwitchSignals,
  withSwitchAlternatives,
} from './interaction-switch';
import { signInOvertaken } from './password-reset';
import { profileStepPersonal, signInStands } from './profile-step';
import { buildRealmUrl } from './realm-url';
import { requestRealm } from './request-realm';
import {
  readCookie,
  readSessionCookie,
  SESSION_COOKIE_NAME,
} from './session-cookie';
import { firstFactorAllowed, signInClientOf } from './sign-in-policy';
import { noteRoundStart, roundStartOf } from './sign-in-round-start';
import { totpSetupDisplay } from './totp-sign-in';
import { emitUserEvent } from './user-events';
import { walletLoginOfferedIn } from './wallet-login-request';
import {
  mayOfferWallet,
  WALLET_PRESENTATION_STEP,
  walletPresentationPersonal,
  withWallet,
} from './wallet-steps';

/**
 * THE INTERACTION API'S STATE AND ITS RULES (#592, ADR-019 Decision 6).
 *
 * An interaction is one browser ceremony: the authorization endpoint starts
 * one (#628), the ceremony app reads and answers its steps (#616), and it
 * ends in a redirect. The record (`interaction-record.ts`) lives in Redis; the
 * flow cookie (`flow-cookie.ts`) binds it to the browser that started it.
 *
 * What a request may do with an interaction:
 *
 * | Operation                          | Needs                                  |
 * | ---------------------------------- | -------------------------------------- |
 * | {@link readInteractionStep}        | the id: display data, no personal data |
 * | {@link readInteractionPersonalData}| the id and the flow cookie             |
 * | {@link answerInteraction}          | the id, the flow cookie, the CSRF value|
 * | {@link cancelInteraction}          | the id, the flow cookie, the CSRF value|
 * | {@link switchInteractionUser}      | the id, the flow cookie, the CSRF value|
 * | {@link setInteractionLocale}       | the id, the flow cookie, the CSRF value|
 * | {@link noteAnswerRefusal}          | the id, the flow cookie, the CSRF value|
 *
 * (The answer route checks the realm origin before it calls
 * {@link noteAnswerRefusal} too.)
 *
 * (The answer and cancel routes check the same origin first, #616; the answer
 * route makes the switch, #619, with the same checks in the same order, #964.
 * A form post the answer route refused with `429` or `503` leaves its refusal
 * for the next step read only when the flow cookie and the CSRF value pass,
 * and is refused as it was otherwise, #1369.)
 * The CSRF
 * value (`interaction-csrf.ts`) is checked after the flow cookie: a value
 * that is not the current step view's is refused with a generic `403`
 * (`ForbiddenError`) and audited (`request.csrf_rejected`), and nothing else
 * happens. A malformed id, an unknown one, an expired interaction, a
 * finished one and a cookie that does not bind it are one case: each throws
 * {@link InteractionExpiredError}, whose answer is the same bytes whatever the
 * cause. The cause is logged, never the id or the cookie; events name the
 * interaction by its audit reference only.
 *
 * Every operation reads the realm with `requestRealm`, and the record is keyed
 * by it, so an id never reaches an interaction of another realm and
 * host-based realm resolution needs nothing more here.
 *
 * ## Answers: burn first, then bind
 *
 * An answer first checks the binding on a plain read, so a request that holds
 * only the id cannot take the turn of the browser that owns the interaction.
 * It then takes the interaction's turn with `GETDEL` and reads the record
 * again, checking that it is still the state and the binding it was given
 * for (ADR-013 §5, ADR-017 Decision 6). Of two concurrent answers to one
 * step, only the one that took the turn is processed; the other gets `stale`.
 * The record stays readable while the engine works. If anything fails
 * before the next state is written, the turn is given back and the
 * interaction stays at its step, unchanged: a retry answers it again, as after
 * a refused answer, so a store that is briefly down does not end the
 * ceremony. A browser session the failed answer created is ended. An answer
 * that outlasts the interaction's expiry is refused, and so is a finish or a
 * cancel that the expiry sweep beat to the interaction: what the sweep reports
 * expired never also finishes. A finish is refused the same way when the
 * browser session its sign-in started has ended since (#963): a sign-out in
 * another tab, a revoke, the session's own end, or a user switch that ended it
 * and then failed. No request completes under a session that was signed out.
 * Nothing was written, so the turn is given back, as after a refused answer:
 * the interaction can still be cancelled or switched until it expires.
 *
 * ## Expiry
 *
 * An interaction expires at its absolute expiry, `INTERACTION_TTL` after the
 * request that started it, or sooner while nobody has answered it: an
 * unanswered interaction expires `INTERACTION_UNANSWERED_TTL_MS` after it was
 * created, and the first answer the server processes lifts that deadline to
 * the absolute expiry, which never moves (`interactionDeadline`). Every
 * operation refuses an expired interaction, whichever deadline it reached.
 */

/** The step view a reader of the interaction id may see: no personal data. */
export interface InteractionView {
  readonly step: InteractionStep;
  /**
   * The `client_id` of the request the interaction is for. Absent for a
   * logout request that named no client (#675).
   */
  readonly clientId?: string;
  /**
   * Who the client is, for a step that names it (the consent step, #629): the
   * display data the interaction started with. Absent for any other step.
   */
  readonly client?: ClientDisplay;
  /**
   * The CSP source a page that answers this interaction with a form must
   * allow in `form-action`: an authorization's answer that finishes sends the
   * browser `303` to the client's `redirect_uri`, and Chromium and WebKit
   * check `form-action` on that redirect too (helpers/form-action.ts). The
   * URI's origin, or a native app's scheme. Absent when every answer stays on
   * the realm origin (an account interaction, a logout).
   */
  readonly formAction?: string;
  /**
   * The absolute expiry, in epoch milliseconds. An interaction nobody has
   * answered yet ends sooner (`INTERACTION_UNANSWERED_TTL_MS` after it was
   * created); the first processed answer lifts that deadline, never this one.
   */
  readonly expiresAt: number;
  /**
   * When the server refuses the interaction: the absolute expiry, or sooner
   * while nobody has answered it (`interactionDeadline`).
   */
  readonly deadline: number;
  /**
   * Which state of the interaction this is. An answer names it, so it applies
   * to the step view it was given for and to no later one.
   */
  readonly revision: number;
  /**
   * The CSRF value of this step view (#616): what an answer or a cancel of
   * the browser holding the flow cookie must carry. It names the revision.
   */
  readonly csrf: string;
  /**
   * The upstream provider whose identity this sign-in links (#670), while
   * the person signs in to their existing account to link it: the screens
   * say so. Its name only, never the identity.
   */
  readonly upstreamLink?: { readonly provider: string; readonly name: string };
  /**
   * The step's notice, for the one read that shows it: why the sign-in went
   * back to its first step (#1081), that the answer took a recovery code
   * (#650), or why the server refused a form post to the step (#1369). The
   * step read that took it ({@link readInteractionStep} with `takeNotice`),
   * or the result of the JSON answer it is about. Absent from every other
   * view.
   */
  readonly notice?: StepNotice;
  /**
   * With the notice `throttled` (#1369): the wait, in seconds, that the
   * refused form post's `Retry-After` named. The step read shows it as
   * `retryAfter`.
   */
  readonly retryAfter?: number;
  /**
   * The id the server logged the request under that refused the current
   * step (#1106), while the step holds an `error`: the step read shows it
   * as `trace_id`. Absent without an `error`, and when that request's id is
   * not one a `trace_id` can carry.
   */
  readonly traceId?: string;
  /**
   * The language the person chose for the interaction's pages (#1365,
   * {@link setInteractionLocale}): the step read shows it as `chosenLocale`.
   * Absent until the person chooses.
   */
  readonly chosenLocale?: string;
}

/** The current step's personal data, for the browser holding the flow cookie. */
export interface InteractionPersonalView {
  readonly step: string;
  readonly data: InteractionPersonalData;
  /** The current step whose personal data this is, as the record keeps it. */
  readonly current: InteractionStep;
  /**
   * For an approval's interaction (#617), the approval it is for: its
   * personal data is the stored approval's, which the caller reads.
   */
  readonly approval?: ApprovalRequest;
}

/** What every {@link InteractionState} holds, whatever the interaction is for. */
interface InteractionStateFields {
  readonly step: InteractionStep;
  readonly personal: InteractionPersonalData;
  readonly transaction: InteractionTransaction;
  /** The sign-in engine's transaction, `null` before its first round (#616). */
  readonly signInTransaction: SignInTransaction | null;
  readonly revision: number;
  /** Who the client is, as the step read showed it (#629): the consent step's. */
  readonly client?: ClientDisplay;
  /** The wallet presentation a `wallet_presentation` step shows (#620). */
  readonly walletFlow?: WalletFlowReference;
}

/**
 * What the engine sees when it decides an answer: the interaction's purpose
 * and its request, with the state every interaction holds.
 */
export type InteractionState =
  | (InteractionStateFields & {
      readonly purpose: 'authorization';
      readonly request: InteractionRequest;
      /** An upstream identity on its way to an existing account (#670), while there is one. */
      readonly upstreamLink?: UpstreamLink;
    })
  | (InteractionStateFields & {
      readonly purpose: 'logout';
      readonly request: LogoutRequest;
      /** The browser session the logout is for (#675). */
      readonly carriedSession?: CarriedSession;
    })
  | (InteractionStateFields & {
      readonly purpose: 'account';
      readonly request: AccountRequest;
      /** The upstream identity a `link` interaction attaches (#670, #844), while there is one. */
      readonly upstreamLink?: UpstreamLink;
      /** The browser session the account interaction started for (#844). */
      readonly carriedSession?: CarriedSession;
    })
  | (InteractionStateFields & {
      readonly purpose: 'admin_enrolment';
      readonly request: AdminEnrolmentRequest;
    })
  | (InteractionStateFields & {
      readonly purpose: 'account_setup';
      readonly request: AccountSetupRequest;
    })
  | (InteractionStateFields & {
      readonly purpose: 'approval';
      readonly request: ApprovalRequest;
    })
  | (InteractionStateFields & {
      readonly purpose: 'device';
      readonly request: DeviceRequest;
    })
  | (InteractionStateFields & {
      readonly purpose: 'mailed_pass';
      /** The start the pass carries, and the pass's hash (#637). */
      readonly request: MailedPassRequest;
    });

/** Who an answer proved, for {@link InteractionDecision} `authenticated`. */
export interface InteractionSignIn {
  readonly userId: string;
  /** The identifier the user signed in with, shown on the consent screen. */
  readonly identifier?: string;
  readonly assuranceLevel?: SessionAssuranceLevel | null;
  /** When the caller read the account; see `createBrowserSession`. */
  readonly issuedAt?: number;
  /**
   * When the last authenticator succeeded, in epoch milliseconds: the
   * session's `auth_time` (#662). Absent, the session is created with now.
   */
  readonly authTime?: number;
  /** The RFC 8176 `amr` values the answer proved. */
  readonly amr: readonly string[];
  /**
   * The sign-in took a recovery code in place of a lost factor (#663), which
   * no `amr` value says: the session records it for the account API's
   * fresh-authentication guard.
   */
  readonly recoveryCodeUsed?: boolean;
  /** The cutoff of the password change the sign-in made itself (`signInOvertaken`). */
  readonly ownPasswordChange?: number;
  /**
   * The account's new credentials the sign-in bound or proved (#1064): the
   * session records them.
   */
  readonly newCredentialIds?: readonly string[];
  /**
   * The type of the upstream provider whose proof signed the person in
   * (#1176), which no `amr` value names: the session records it, and the
   * tokens of every code minted under it name it in `qauth_upstream`.
   */
  readonly upstream?: string;
  /**
   * That provider's answer alone signed the person in, and showed no sign-in
   * of that moment: the session records it and never counts as a recent one.
   */
  readonly silentSignIn?: true;
}

/** What the engine made of an answer. */
export type InteractionDecision =
  /** Another step, or the same one again with its `error` set. */
  | {
      readonly kind: 'step';
      readonly step: InteractionStep;
      readonly personal?: InteractionPersonalData;
      /** The `amr` values the answer proved, when it proved a factor. */
      readonly amr?: readonly string[];
      /** The sign-in engine's transaction to keep; absent keeps the stored one. */
      readonly signInTransaction?: SignInTransaction | null;
      /**
       * The upstream link to keep (#670): absent keeps the stored one, `null`
       * ends it. Only an authorization or an account interaction holds one.
       */
      readonly upstreamLink?: UpstreamLink | null;
      /**
       * The next step's notice (#1081, #650), for the next step read to show
       * once: the answer was a form post, whose `303` carries nothing. Any
       * other next state keeps no notice.
       */
      readonly restartNotice?: StepNotice;
      /** The wallet presentation the step shows (#620). Absent, the state holds none. */
      readonly walletFlow?: WalletFlowReference;
    }
  /**
   * The answer proved who the user is: a new browser session (a new `sid`)
   * and a new flow binding, then the next step. With no next step, the
   * interaction finishes with it, as `finished` does: the session is created,
   * the interaction ends and the caller completes the request (#616). The
   * engine's transaction ends either way: the sign-in is complete.
   */
  | {
      readonly kind: 'authenticated';
      readonly signIn: InteractionSignIn;
      readonly step?: InteractionStep;
      readonly personal?: InteractionPersonalData;
      /** The upstream link to keep (#670), as at `step`. */
      readonly upstreamLink?: UpstreamLink | null;
    }
  /** The interaction is done: the caller completes or denies the request. */
  | { readonly kind: 'finished' }
  /**
   * The answer registered a new account (#640; ADR-017 Decisions 8 and 10),
   * or reset an account's password (#642): the interaction finishes for it,
   * as `finished` does, with no browser session, no `amr` and no
   * `auth_time`. Only an authorization interaction in which nobody has
   * signed in, and an interaction a mailed pass opened (#637), registers or
   * resets. `sessionEpoch` is the account's session
   * epoch it finished at: 0 for a new account, the one the reset advanced
   * to for a reset.
   */
  | {
      readonly kind: 'registered';
      readonly userId: string;
      readonly sessionEpoch: number;
    }
  /**
   * The person answered the account chooser (#657): `account` is the
   * reference the answer named. The interaction resolves it against the
   * sessions the browser's session cookie lists now, and finishes for the
   * one it names, as `finished` does, its transaction that session's. With
   * `signOut` (#658), that session ends instead, and the chooser is shown
   * again with the accounts left. A reference that names no live session of
   * the browser shows the chooser again with `account_unavailable`; and when
   * the browser holds no account any more, either way, `signInStep` is next:
   * the request's sign-in, in this interaction.
   */
  | {
      readonly kind: 'choose_account';
      readonly account: string;
      readonly signOut: boolean;
      readonly signInStep: () => Promise<SwitchedSignInStart>;
    };

/** What {@link answerInteraction} did. */
export type InteractionAnswerResult =
  /**
   * The browser holds the interaction, but the answer was not processed: it
   * named a step view that is no longer current, or another answer is being
   * processed. Nothing changed.
   */
  | { readonly kind: 'stale' }
  /**
   * The answer was processed; the interaction waits at this step. `signedIn`:
   * the answer proved who the user is on the way to it, under this
   * transaction's new browser session. The caller records the sign-in.
   */
  | {
      readonly kind: 'step';
      readonly view: InteractionView;
      readonly signedIn?: InteractionTransaction;
    }
  /** The answer finished the interaction. */
  | InteractionFinished;

/**
 * An interaction an answer finished: its request, by its purpose, and what
 * it proved. The caller completes the request: the authorization request
 * (#628), or the logout the person confirmed or declined (#675).
 */
export type InteractionFinished =
  | {
      readonly kind: 'finished';
      readonly purpose: 'authorization';
      readonly request: InteractionRequest;
      readonly transaction: InteractionTransaction;
      /** What the next interaction of the same request starts from (#628). */
      readonly continuation: InteractionContinuation;
      /**
       * The upstream link the interaction held when it finished (#670): the
       * caller attaches a `signing_in` one to the account this interaction's
       * sign-in proved.
       */
      readonly upstreamLink?: UpstreamLink;
    }
  | {
      readonly kind: 'finished';
      readonly purpose: 'logout';
      readonly request: LogoutRequest;
      /** The browser session the logout is for. */
      readonly carriedSession?: CarriedSession;
      readonly transaction: InteractionTransaction;
      readonly continuation: InteractionContinuation;
    }
  | {
      readonly kind: 'finished';
      readonly purpose: 'account';
      readonly request: AccountRequest;
      readonly transaction: InteractionTransaction;
      readonly continuation: InteractionContinuation;
      /** The upstream link a `link` interaction held when it finished (#670, #844). */
      readonly upstreamLink?: UpstreamLink;
    }
  | {
      readonly kind: 'finished';
      readonly purpose: 'admin_enrolment';
      readonly request: AdminEnrolmentRequest;
      readonly transaction: InteractionTransaction;
      readonly continuation: InteractionContinuation;
    }
  | {
      readonly kind: 'finished';
      readonly purpose: 'account_setup';
      readonly request: AccountSetupRequest;
      readonly transaction: InteractionTransaction;
      readonly continuation: InteractionContinuation;
    }
  | {
      readonly kind: 'finished';
      readonly purpose: 'approval';
      readonly request: ApprovalRequest;
      readonly transaction: InteractionTransaction;
      readonly continuation: InteractionContinuation;
    }
  | {
      readonly kind: 'finished';
      readonly purpose: 'device';
      readonly request: DeviceRequest;
      /** The browser session the code entry is for (#660). */
      readonly transaction: InteractionTransaction;
      readonly continuation: InteractionContinuation;
    }
  | {
      readonly kind: 'finished';
      readonly purpose: 'mailed_pass';
      /** The start the pass carried (#637). */
      readonly request: MailedPassRequest;
      /**
       * The account the start registered or reset, or none when a
       * registration found an account at its address: nobody signed in.
       */
      readonly transaction: InteractionTransaction;
      readonly continuation: InteractionContinuation;
    };

/**
 * What a finished interaction leaves for the next one of the same
 * authorization request (#628): when finishing the request needs the person
 * again (a consent after a sign-in), {@link continueInteraction} starts it
 * from here.
 */
export interface InteractionContinuation {
  /** The flow secrets the browser keeps once the finished interaction's left its cookie. */
  readonly secrets: readonly string[];
  /** The finished interaction's absolute expiry: one authorization request, one lifetime. */
  readonly expiresAt: number;
  /**
   * The language the person chose in the finished interaction (#1365): the
   * next interaction of the same request starts with it.
   */
  readonly locale?: string;
  /**
   * The notice the answer that finished the interaction leaves for the next
   * one, whose first step read shows it once: `recovery_code_used` when a
   * recovery code completed the sign-in (#650), so the consent after it says
   * the code is used up, as the step after a code does. Absent otherwise.
   */
  readonly notice?: StepNotice;
}

/**
 * What a finished interaction leaves for the next one of the same request:
 * the flow secrets the browser keeps, its absolute expiry, the language the
 * person chose in it, when they chose one (#1365), and the notice the
 * finishing answer leaves, when it leaves one (#650).
 */
function continuationOf(
  taken: Pick<InteractionRecord, 'expiresAt' | 'locale'>,
  secrets: readonly string[],
  notice?: StepNotice
): InteractionContinuation {
  return {
    secrets,
    expiresAt: taken.expiresAt,
    ...(taken.locale === undefined ? {} : { locale: taken.locale }),
    ...(notice === undefined ? {} : { notice }),
  };
}

/** What {@link cancelInteraction} did. */
export type InteractionCancelResult =
  | { readonly kind: 'stale' }
  | {
      readonly kind: 'cancelled';
      readonly purpose: 'authorization';
      readonly request: InteractionRequest;
    }
  | {
      readonly kind: 'cancelled';
      readonly purpose: 'logout';
      readonly request: LogoutRequest;
      /** The browser session the logout was for: it stays. */
      readonly carriedSession?: CarriedSession;
    }
  | {
      readonly kind: 'cancelled';
      readonly purpose: 'account';
      readonly request: AccountRequest;
    }
  | {
      readonly kind: 'cancelled';
      readonly purpose: 'admin_enrolment';
      readonly request: AdminEnrolmentRequest;
    }
  | {
      readonly kind: 'cancelled';
      readonly purpose: 'account_setup';
      readonly request: AccountSetupRequest;
    }
  | {
      readonly kind: 'cancelled';
      readonly purpose: 'approval';
      readonly request: ApprovalRequest;
    }
  | {
      readonly kind: 'cancelled';
      readonly purpose: 'device';
      readonly request: DeviceRequest;
    }
  | {
      readonly kind: 'cancelled';
      readonly purpose: 'mailed_pass';
      readonly request: MailedPassRequest;
    };

/**
 * The alternative a user switch was asked for with (#548): `identifier` is
 * "Not you?" (beside the account chooser, "Use another account"), and
 * `add_account` is "Use another account" beside a consent or a sign-in asked for
 * again, which ends no session (`interaction-switch.ts`).
 */
export type { InteractionSwitchSignal } from './interaction-switch';

/** What {@link switchInteractionUser} did. */
export type InteractionSwitchResult =
  /** The browser holds the interaction, but another answer holds its turn: nothing changed. */
  | { readonly kind: 'stale' }
  /**
   * The answer named `identifier` where the current step does not offer it
   * as the switch (the identifier step, or the one a passkey-first round
   * offers beside the passkey): it is an ordinary answer, to the step view
   * at `revision`, whose CSRF value it carried. Nothing changed.
   */
  | { readonly kind: 'answer'; readonly revision: number }
  /** The new interaction: its id, for the redirect to its ceremony page. */
  | {
      readonly kind: 'switched';
      readonly id: string;
      readonly expiresAt: number;
    };

/**
 * How a request's sign-in starts again, for another account: its first step,
 * and, for the engine's first round (#651), the personal data and the
 * transaction that come with it.
 */
export type SwitchedSignInStart = Pick<
  StartInteractionInput,
  'step' | 'personal' | 'signInTransaction'
>;

/** What {@link switchInteractionUser} is asked. */
export interface InteractionSwitchInput {
  /**
   * The alternative the person chose (#548): `identifier`, the default, or
   * `add_account`, "Use another account", which ends no session.
   */
  readonly via?: InteractionSwitchSignal;
  /**
   * The answer that asks for the switch, as the Interaction API's answer
   * route received it (#619): its CSRF value, which must be the current step
   * view's, and its members. With it, the switch is made only when the
   * current step offers `via` as the switch (`offeredSwitchSignals`) and the
   * answer holds nothing else (`checkSwitchAnswer`). Absent for a caller that
   * checked the request itself, such as this module's tests.
   */
  readonly answer?: { readonly csrf: unknown; readonly fields: unknown };
  /**
   * The new interaction's first step for the authorization request the
   * interaction holds, as `/oauth/authorize` starts the request's sign-in
   * (`switchedSignInStep`): the engine's first round while passkey sign-in is
   * on, else the identifier step, with the realm's upstream providers and the
   * switch to a registration under its gate. Read before the turn is taken,
   * so a failure changes nothing. The plain identifier step when absent.
   */
  readonly firstStep?: (
    request: InteractionRequest
  ) => Promise<SwitchedSignInStart>;
}

/** Why a request was refused: logged, never answered. */
type RefusalReason =
  | 'malformed'
  | 'unknown'
  | 'expired'
  | 'binding'
  | 'session_ended'
  | 'account_changed';

/** Why a request at an interaction was forbidden (#616): logged, never answered. */
export type ForbiddenReason = 'origin' | 'csrf';

/**
 * Refuse an answer or a cancel that does not come from the realm origin, or
 * whose CSRF value is not the current step view's (#616, ADR-019 Decision 6):
 * a generic `403` that names neither, audited as `request.csrf_rejected`.
 * Nothing else happens: the interaction is not read further, and the engine is
 * not called. `record` is the interaction when the flow cookie already bound
 * it, so the event names its client and user.
 */
export async function refuseForbidden(
  request: FastifyRequest,
  reason: ForbiddenReason,
  record?: InteractionRecord
): Promise<never> {
  request.log.info(
    { interactionRefused: reason },
    'interaction request forbidden'
  );
  await emitUserEvent(
    request,
    'urn:qauth:event:request.csrf_rejected:v1-rc.0',
    { form: 'interaction' },
    record === undefined
      ? { actor: 'user' }
      : {
          realmId: record.realmId,
          clientId: eventClientIdOf(record),
          userId: eventUserIdOf(record),
          actor: 'user',
        }
  );
  throw new ForbiddenError('The request is not allowed.');
}

function refuse(request: FastifyRequest, reason: RefusalReason): never {
  request.log.info(
    { interactionRefused: reason },
    'interaction request refused'
  );
  throw new InteractionExpiredError();
}

/** The interaction's lifetime, in milliseconds. */
function lifetimeMs(): number {
  return env.INTERACTION_TTL * 1000;
}

/** The step view of a record. */
/**
 * Where a form answer of `record` may send the browser off the realm origin,
 * as a CSP source ({@link InteractionView.formAction}): an authorization's
 * `redirect_uri`, which the authorization endpoint checked against the
 * client's registration before the interaction began.
 */
function formActionOf(record: InteractionRecord): {
  readonly formAction?: string;
} {
  if (record.purpose !== 'authorization') return {};
  const source = formActionSourceOf(record.request.redirect_uri);
  return source === undefined ? {} : { formAction: source };
}

function viewOf(record: InteractionRecord): InteractionView {
  const clientId = requestClientIdOf(record);
  return {
    step: record.step,
    ...(clientId === undefined ? {} : { clientId }),
    // Written only by `createInteraction`, from `clientDisplay`'s output.
    ...(record.client === undefined
      ? {}
      : { client: record.client as unknown as ClientDisplay }),
    ...formActionOf(record),
    expiresAt: record.expiresAt,
    deadline: interactionDeadline(record),
    revision: record.revision,
    csrf: interactionCsrf(record),
    ...(record.step.error === undefined || record.traceId === undefined
      ? {}
      : { traceId: record.traceId }),
    ...((record.purpose === 'authorization' || record.purpose === 'account') &&
    record.upstreamLink?.state === 'signing_in'
      ? {
          upstreamLink: {
            provider: record.upstreamLink.provider,
            name: record.upstreamLink.name,
          },
        }
      : {}),
    ...(record.locale === undefined ? {} : { chosenLocale: record.locale }),
  };
}

/**
 * Emit one of the interaction events, about the record's client and user:
 * the transaction's, or `userId` when the caller names another, such as the
 * user whose session a user switch ended.
 */
async function emitInteractionEvent<Type extends RegisteredEventType>(
  request: FastifyRequest,
  record: InteractionRecord,
  type: Type,
  data: EventDataOf<Type>,
  userId: string | null = eventUserIdOf(record)
): Promise<void> {
  await emitUserEvent(request, type, data, {
    realmId: record.realmId,
    clientId: eventClientIdOf(record),
    userId,
    actor: 'user',
  });
}

/** A record found by id, not yet checked against the flow cookie. */
interface Located<Record extends InteractionRecord = InteractionRecord> {
  readonly record: Record;
  readonly idHash: string;
}

/** The live record `id` names in the request's realm, or a refusal. */
async function locate(request: FastifyRequest, id: unknown): Promise<Located> {
  if (!isInteractionId(id)) refuse(request, 'malformed');
  const realmId = requestRealm(request).id;
  const idHash = interactionIdHash(id);
  const record = await readInteractionRecord(
    request.server.redis,
    request.log,
    realmId,
    idHash
  );
  if (record === null) refuse(request, 'unknown');
  if (interactionDeadline(record) <= Date.now()) refuse(request, 'expired');
  return { record, idHash };
}

/** A located record and the flow secret of this browser that binds it. */
interface Bound<
  Record extends InteractionRecord = InteractionRecord,
> extends Located<Record> {
  readonly secret: string;
  readonly secrets: readonly string[];
}

/** {@link locate}, then the binding: the request's flow cookie must hold the secret. */
async function locateBound(
  request: FastifyRequest,
  id: unknown
): Promise<Bound> {
  const located = await locate(request, id);
  const secrets = readFlowSecrets(request);
  const secret = matchFlowSecret(located.record.flowBinding, secrets);
  if (secret === undefined) refuse(request, 'binding');
  return { ...located, secret, secrets };
}

/**
 * The flow binding of the live interaction `id` names, once the request's
 * flow cookie is checked to bind it (#639): what an upstream provider's
 * pending sign-in keeps, so that only this browser's callback takes it.
 *
 * @throws {InteractionExpiredError} when the id names no live interaction or
 *   the flow cookie does not bind it
 */
export async function interactionFlowBinding(
  request: FastifyRequest,
  id: unknown
): Promise<string> {
  const bound = await locateBound(request, id);
  return bound.record.flowBinding;
}

/**
 * Take the turn of the interaction a bound request located, then read the
 * record again and check that it is still the state at `revision` and the
 * binding the request was checked against: burn first, then bind. `null` when
 * the request lost a race: another request holds the turn, or the
 * interaction moved on or ended (a turn taken for a later state is given
 * back). A store that fails after the turn was taken gets the turn back
 * before the error goes on (#1369): otherwise the interaction would hold no
 * turn once the store answers again, and every later answer would be stale.
 */
async function takeBound<Record extends InteractionRecord>(
  request: FastifyRequest,
  bound: Bound<Record>,
  revision: number = bound.record.revision
): Promise<Record | null> {
  const { redis } = request.server;
  const { realmId, ref, flowBinding } = bound.record;
  const turn = await takeInteractionTurn(
    redis,
    request.log,
    realmId,
    bound.idHash
  );
  if (turn === null) return null;
  let current: InteractionRecord | null;
  try {
    current = await readInteractionRecord(
      redis,
      request.log,
      realmId,
      bound.idHash
    );
  } catch (error) {
    // The turn taken goes back as it was, unless another is there already;
    // the located record's deadline bounds it.
    await bestEffort(request, 'give the turn back', () =>
      returnInteractionTurn(redis, bound.record, bound.idHash, turn)
    );
    throw error;
  }
  // The same reference is the same interaction, whose purpose never changes.
  if (
    current === null ||
    current.ref !== ref ||
    current.purpose !== bound.record.purpose
  ) {
    return null;
  }
  if (interactionDeadline(current) <= Date.now()) {
    // The turn stays taken; the sweep audits the expiry.
    refuse(request, 'expired');
  }
  if (
    turn !== revision ||
    current.revision !== revision ||
    current.flowBinding !== flowBinding
  ) {
    if (turn === current.revision) {
      await returnInteractionTurn(redis, current, bound.idHash, turn);
    }
    return null;
  }
  return current as Record;
}

/** The input of {@link startInteraction}. */
export interface StartInteractionInput {
  /** The authorization request, as `/oauth/authorize` validated it. */
  readonly request: InteractionRequest;
  /** The first step the engine asks for. */
  readonly step: InteractionStep;
  readonly personal?: InteractionPersonalData;
  /**
   * Who the interaction is for when the browser is already signed in (#628):
   * the browser session's user, `sid` and authentication time, for a step that
   * needs no sign-in, such as consent. Absent, the transaction starts empty
   * and the person signs in. A finish needs this session to be live, as it
   * needs the one a sign-in in the interaction started (#963).
   */
  readonly transaction?: InteractionTransaction;
  /**
   * The browser session the authorization request came with, when the
   * browser was already signed in (#964): for a consent, the session the
   * transaction is for; for a sign-in the request asks for again (`max_age`,
   * `prompt=login`, a dangerous scope), the session the person signs in
   * over. A user switch ("Not you?") ends it while nobody else has signed in
   * during the interaction ({@link switchInteractionUser}). Absent for a
   * browser that was not signed in.
   */
  readonly carriedSession?: CarriedSession;
  /**
   * Who the client is, for a step that names it (the consent step, #629):
   * `clientDisplay`'s output, which the step read returns as `client`.
   */
  readonly client?: ClientDisplay;
  /**
   * The sign-in engine's transaction the first step comes with, when the
   * step is the engine's first round (passkey-first, #651): it holds the
   * passkey ceremony the step offers. Absent, none: the engine starts one
   * with the first answer.
   */
  readonly signInTransaction?: SignInTransaction;
  /**
   * The upstream link the request asks for (#670): `requested`, for an
   * authorization request with `qauth_link`. Absent for any other.
   */
  readonly upstreamLink?: UpstreamLink;
  /**
   * The accounts the account chooser lists (#657), for its `select_account`
   * step: the step's personal data is built from them once the interaction's
   * key is made, each session id replaced by its reference
   * (`accountChooserPersonal`), and `personal` is not read. Absent for every
   * other step.
   */
  readonly accountChoices?: readonly AccountChoice[];
}

/**
 * `draft` with what stands beside its step for the realm and the request,
 * beyond what the engine offers: a sign-in with a wallet, while the realm can
 * take a wallet's credential (#620), and the user switch's signals (#619);
 * and without the identifier step where the realm, or the client the sign-in
 * is to (#1511), allows no factor an address leads to (#1504). Applied wherever an interaction's step is written, so
 * every way a sign-in's first step reaches the record offers the same.
 */
async function withOfferedAlternatives(
  request: FastifyRequest,
  draft: InteractionRecord
): Promise<InteractionRecord> {
  const offered =
    env.WALLET_FEDERATION_ENABLED === true &&
    mayOfferWallet(draft) &&
    (await walletLoginOfferedIn(
      request.server,
      requestRealm(request),
      signInClientOf(draft)
    ))
      ? { ...draft, step: withWallet(draft.step) }
      : draft;
  const other = withoutIdentifierStep(offered.step);
  const first =
    other !== null &&
    !(await firstFactorAllowed(request.server, {
      realmId: draft.realmId,
      clientId: signInClientOf(draft),
    }))
      ? // The address the identifier step would fill in is no other step's.
        { ...offered, step: other, personal: {} }
      : offered;
  return { ...first, step: withSwitchAlternatives(first) };
}

/** What {@link startInteraction} returns. */
export interface StartedInteraction {
  /** The interaction id: for the redirect to the ceremony path, and nothing else. */
  readonly id: string;
  readonly expiresAt: number;
}

/** What an interaction is for, and the request it holds. */
type InteractionTarget =
  | { readonly purpose: 'authorization'; readonly request: InteractionRequest }
  | { readonly purpose: 'logout'; readonly request: LogoutRequest }
  | { readonly purpose: 'mailed_pass'; readonly request: MailedPassRequest }
  | { readonly purpose: 'account'; readonly request: AccountRequest }
  | {
      readonly purpose: 'admin_enrolment';
      readonly request: AdminEnrolmentRequest;
    }
  | { readonly purpose: 'account_setup'; readonly request: AccountSetupRequest }
  | { readonly purpose: 'approval'; readonly request: ApprovalRequest }
  | { readonly purpose: 'device'; readonly request: DeviceRequest };

/** The input of {@link createInteraction}. */
interface CreateInteractionInput extends Omit<
  StartInteractionInput,
  'request'
> {
  readonly target: InteractionTarget;
  readonly secrets: readonly string[];
  readonly replace?: { readonly secret: string; readonly ref: string };
  /** The absolute expiry, when it is not `INTERACTION_TTL` from now. */
  readonly expiresAt?: number;
  /**
   * The language the person chose in the interaction this one continues
   * (#1365): the same authorization request keeps it. Absent for a new one.
   */
  readonly locale?: string;
  /**
   * The notice the interaction this one continues left for its first step
   * read to show once (#650). Absent for a new one.
   */
  readonly notice?: StepNotice;
}

/**
 * Create an interaction, bound to this browser by a new flow secret, and
 * audit it. The new secret joins the others the browser's flow cookie holds.
 */
async function createInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  input: CreateInteractionInput
): Promise<StartedInteraction> {
  const step = interactionStepSchema.parse(input.step);
  if (
    input.upstreamLink !== undefined &&
    input.target.purpose !== 'authorization' &&
    input.target.purpose !== 'account'
  ) {
    throw new Error(
      'only an authorization or an account interaction holds an upstream link'
    );
  }
  if (input.accountChoices !== undefined && step.name !== SELECT_ACCOUNT_STEP) {
    throw new Error('only the account chooser lists the browser’s accounts');
  }
  const id = mintInteractionId();
  const secret = mintFlowSecret();
  const csrfKey = mintCsrfKey();
  const now = Date.now();
  const draft: InteractionRecord = {
    v: INTERACTION_RECORD_VERSION,
    ref: randomUUID(),
    realmId: requestRealm(request).id,
    ...input.target,
    ...(input.upstreamLink === undefined
      ? {}
      : { upstreamLink: input.upstreamLink }),
    step,
    ...refusalTraceOf(request, step),
    // The chooser's list (#657): references under this interaction's key.
    personal:
      input.accountChoices === undefined
        ? (input.personal ?? {})
        : accountChooserPersonal(csrfKey, input.accountChoices),
    transaction: input.transaction ?? { amr: [] },
    ...(input.carriedSession === undefined
      ? {}
      : { carriedSession: input.carriedSession }),
    ...(input.client === undefined ? {} : { client: { ...input.client } }),
    ...(input.locale === undefined ? {} : { locale: input.locale }),
    ...(input.notice === undefined ? {} : { restartNotice: input.notice }),
    flowBinding: flowBindingOf(secret),
    csrfKey,
    signInTransaction: (input.signInTransaction ??
      null) as InteractionRecord['signInTransaction'],
    revision: 0,
    createdAt: now,
    expiresAt: input.expiresAt ?? now + lifetimeMs(),
  };
  // A sign-in with a wallet (#620), and "Not you?" and "Use another account"
  // beside a sign-in's step (#619).
  const record = await withOfferedAlternatives(request, draft);
  try {
    await insertInteraction(request.server, interactionIdHash(id), record);
  } catch (error) {
    // The request, or the request with its first step, is too large to hold
    // through a ceremony.
    if (
      error instanceof InteractionRequestTooLargeError ||
      error instanceof InteractionRecordTooLargeError
    ) {
      throw new InvalidRequestError('authorization request is too large');
    }
    throw error;
  }
  setFlowCookie(
    reply,
    nextFlowSecrets(input.secrets, {
      remove: input.replace?.secret,
      add: secret,
    }),
    env.INTERACTION_TTL
  );
  await emitInteractionEvent(
    request,
    record,
    'urn:qauth:event:interaction.created:v1-rc.0',
    {
      interaction: record.ref,
      purpose: record.purpose,
      step: record.step.name,
      ...(input.replace === undefined ? {} : { replaces: input.replace.ref }),
    }
  );
  return { id, expiresAt: record.expiresAt };
}

/**
 * Start an interaction for an authorization request, in the request's realm,
 * bound to this browser: the record, a new secret in the flow cookie, and the
 * `interaction.created` event. Until its first answer is processed, the
 * interaction lives `INTERACTION_UNANSWERED_TTL_MS` at most.
 *
 * @throws {InvalidRequestError} when the request and the first step are too
 *   large to hold (`INTERACTION_MAX_RECORD_BYTES`)
 */
export async function startInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  input: StartInteractionInput
): Promise<StartedInteraction> {
  const { request: authorization, ...rest } = input;
  return createInteraction(request, reply, {
    ...rest,
    target: { purpose: 'authorization', request: authorization },
    secrets: readFlowSecrets(request),
  });
}

/** The input of {@link startLogoutInteraction}. */
export interface StartLogoutInteractionInput {
  /** The checked logout request: the client, the return URI and `state`. */
  readonly request: LogoutRequest;
  /** The `logout_confirm` step. */
  readonly step: InteractionStep;
  /** The step's personal data: the accounts signed in on this browser. */
  readonly personal: InteractionPersonalData;
  /** The browser session the logout ends once the person confirms it. */
  readonly carriedSession: CarriedSession;
  /** Who the client is, when the request named one. */
  readonly client?: ClientDisplay;
}

/**
 * Start the confirmation of an RP-initiated logout (#675, ADR-019 Decision
 * 4): an interaction of purpose `logout` at the `logout_confirm` step, in the
 * request's realm, bound to this browser as {@link startInteraction} binds
 * one. Nothing ends until the person answers it. Its transaction is empty:
 * nobody proves anything at a logout.
 */
export async function startLogoutInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  input: StartLogoutInteractionInput
): Promise<StartedInteraction> {
  const { request: logout, ...rest } = input;
  return createInteraction(request, reply, {
    ...rest,
    target: { purpose: 'logout', request: logout },
    secrets: readFlowSecrets(request),
  });
}

/** The input of {@link startMailedPassInteraction}. */
export interface StartMailedPassInteractionInput {
  /** The start the pass is for, and its hash: never the pass. */
  readonly request: MailedPassRequest;
  /** The first step: the start's path marker. */
  readonly step: InteractionStep;
}

/**
 * Start the interaction a mailed pass link opens (#637, ADR-017 Decision 5):
 * an interaction of purpose `mailed_pass`, in the request's realm, bound to
 * this browser by a flow secret of its own, as {@link startInteraction} binds
 * one. It holds the pass's hash for the start it carries; opening the link
 * does not spend the pass, only that start does. It names no client, and its
 * transaction is empty.
 *
 * Its answers run that start on the sign-in engine, as the hosted pages run
 * a reset (#642) or a registration (#640), for no client: the Interaction
 * API binds its rounds to `MAILED_PASS_ENGINE_CLIENT_ID`, mails only the
 * address the pass is bound to, and hands the pass's hash to the send caps
 * with every code of the start. It finishes for the account it reset or
 * registered, with no browser session (`registered`), or, for a
 * registration whose address an account holds by then, with none
 * (`finished`); the pass is then spent. A cancel ends it, and nothing is
 * spent. A user switch is refused, as at every interaction
 * that is not an authorization's.
 */
export async function startMailedPassInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  input: StartMailedPassInteractionInput
): Promise<StartedInteraction> {
  return createInteraction(request, reply, {
    step: input.step,
    target: { purpose: 'mailed_pass', request: input.request },
    secrets: readFlowSecrets(request),
  });
}

/** The input of {@link startAccountInteraction}. */
export interface StartAccountInteractionInput {
  /** What the interaction is for, and where it goes on to. */
  readonly request: AccountRequest;
  /** The first step: the identifier step, or the engine's passkey-first round. */
  readonly step: InteractionStep;
  readonly personal?: InteractionPersonalData;
  /** The engine's transaction of a passkey-first first step (#651). */
  readonly signInTransaction?: SignInTransaction;
  /** The browser session it started with, when there was one. */
  readonly carriedSession?: CarriedSession;
  /**
   * Who the interaction is for, when it asks for no sign-in: the browser
   * session of a wallet link (#620), as a device code entry's. A finish needs
   * that session to be live (#963).
   */
  readonly transaction?: InteractionTransaction;
  /** The upstream link its sign-in holds (#670), when one follows a refused link (#1081). */
  readonly upstreamLink?: UpstreamLink;
  /**
   * The flow secrets the browser keeps: those a finished interaction left
   * when the account interaction follows it (#1388), else the request's flow
   * cookie's.
   */
  readonly secrets?: readonly string[];
}

/**
 * Start an interaction of an account that no app's request started (#844): a
 * sign-in or a wallet link, of purpose `account`, in the request's realm,
 * bound to this browser as {@link startInteraction} binds one. It names no
 * client, and a sign-in's transaction starts empty: whoever opened it signs
 * in in it. A wallet link (#620) is for the browser session it was started
 * with, whose transaction it holds. It goes on to the path its request names,
 * or ends on the page that says how it ended.
 *
 * @throws {InvalidRequestError} as {@link startInteraction}
 */
export async function startAccountInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  input: StartAccountInteractionInput
): Promise<StartedInteraction> {
  const { request: account, secrets, ...rest } = input;
  return createInteraction(request, reply, {
    ...rest,
    target: { purpose: 'account', request: account },
    secrets: secrets ?? readFlowSecrets(request),
  });
}

/** The input of {@link startAdminEnrolmentInteraction}. */
export interface StartAdminEnrolmentInteractionInput {
  /** The enrolment the token named, the account, and the ceremony's keys. */
  readonly request: AdminEnrolmentRequest;
  /** The `admin_enrolment` step, with the creation options of its ceremony. */
  readonly step: InteractionStep;
  /** The step's personal data: the user entity of the passkey. */
  readonly personal: InteractionPersonalData;
  /**
   * The absolute expiry: the enrolment's, when it comes before
   * `INTERACTION_TTL` from now, so the interaction never outlives its token.
   */
  readonly expiresAt: number;
}

/**
 * Start an admin enrolment (#621; ADR-019 Decision 7): an interaction of
 * purpose `admin_enrolment` at its one step, in the request's realm, bound
 * to this browser as {@link startInteraction} binds one. It names no client,
 * and its transaction stays empty: nobody signs in. It expires at
 * `expiresAt` at the latest, and sooner while nobody has answered it.
 *
 * @throws {InvalidRequestError} as {@link startInteraction}
 */
export async function startAdminEnrolmentInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  input: StartAdminEnrolmentInteractionInput
): Promise<StartedInteraction> {
  return createInteraction(request, reply, {
    step: input.step,
    personal: input.personal,
    target: { purpose: 'admin_enrolment', request: input.request },
    secrets: readFlowSecrets(request),
    expiresAt: Math.min(input.expiresAt, Date.now() + lifetimeMs()),
  });
}

/** The input of {@link startAccountSetupInteraction}. */
export interface StartAccountSetupInteractionInput {
  /** The link the token named, the account, and the passkey ceremony's keys. */
  readonly request: AccountSetupRequest;
  /** The `account_setup` step, with what it offers. */
  readonly step: InteractionStep;
  /** The step's personal data: the address, and the passkey's user entity. */
  readonly personal: InteractionPersonalData;
  /**
   * The absolute expiry: the link's, when it comes before `INTERACTION_TTL`
   * from now, so the interaction never outlives its token.
   */
  readonly expiresAt: number;
}

/**
 * Start an account set-up (#1388; ADR-019 Decision 7, ADR-020 §3): an
 * interaction of purpose `account_setup` at its one step, in the request's
 * realm, bound to this browser as {@link startInteraction} binds one. It
 * names no client, and its transaction stays empty: nobody signs in. It
 * expires at `expiresAt` at the latest, and sooner while nobody has answered
 * it.
 *
 * @throws {InvalidRequestError} as {@link startInteraction}
 */
export async function startAccountSetupInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  input: StartAccountSetupInteractionInput
): Promise<StartedInteraction> {
  return createInteraction(request, reply, {
    step: input.step,
    personal: input.personal,
    target: { purpose: 'account_setup', request: input.request },
    secrets: readFlowSecrets(request),
    expiresAt: Math.min(input.expiresAt, Date.now() + lifetimeMs()),
  });
}

/** The input of {@link startApprovalInteraction}. */
export interface StartApprovalInteractionInput {
  /** The approval the URL named, and the browser session that opened it. */
  readonly request: ApprovalRequest;
  /** The `approval` step, with the request options of the factor's challenge. */
  readonly step: InteractionStep;
  /**
   * The absolute expiry: the approval's, when it comes before
   * `INTERACTION_TTL` from now, so the interaction never outlives it.
   */
  readonly expiresAt: number;
}

/**
 * Start an approval (#617; ADR-019 Decision 7): an interaction of purpose
 * `approval` at its one step, in the request's realm, bound to this browser
 * as {@link startInteraction} binds one. It names no client, holds no
 * personal data of its own (the personal-data read takes the operation from
 * the stored approval), and its transaction stays empty: nobody signs in. It
 * expires at `expiresAt` at the latest, and sooner while nobody has answered
 * it.
 *
 * @throws {InvalidRequestError} as {@link startInteraction}
 */
export async function startApprovalInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  input: StartApprovalInteractionInput
): Promise<StartedInteraction> {
  return createInteraction(request, reply, {
    step: input.step,
    personal: {},
    target: { purpose: 'approval', request: input.request },
    secrets: readFlowSecrets(request),
    expiresAt: Math.min(input.expiresAt, Date.now() + lifetimeMs()),
  });
}

/** The input of {@link startDeviceInteraction}. */
export interface StartDeviceInteractionInput {
  /** The code entry, or the device authorization a user code named. */
  readonly request: DeviceRequest;
  /** `device_code`, `device_confirm` or `consent`. */
  readonly step: InteractionStep;
  readonly personal?: InteractionPersonalData;
  /** The browser session the code entry is for: its user, `sid` and authentication time. */
  readonly transaction: InteractionTransaction;
  /** That session, carried in as a consent's is (#964). */
  readonly carriedSession: CarriedSession;
  /** Who the client is, once a user code named its authorization (#593). */
  readonly client?: ClientDisplay;
  /**
   * The flow secrets the browser keeps: a finished interaction's, when this
   * one follows it on the same reply; absent, the request's flow cookie.
   */
  readonly secrets?: readonly string[];
  /**
   * The absolute expiry of the finished interaction this one follows, when
   * there is one: continuing never extends it. The device authorization's own
   * expiry is not it: an answer after the codes expired must still be able to
   * say so (helpers/device-entry.ts).
   */
  readonly expiresAt?: number;
  /** The language the person chose in the interaction this one follows (#1365). */
  readonly locale?: string;
}

/**
 * Start an interaction of the device code entry (#660; RFC 8628 §3.3,
 * ADR-020 §3), in the request's realm, bound to this browser as
 * {@link startInteraction} binds one: for a signed-in browser, whose session
 * the transaction holds, at `device_code`, `device_confirm` or the consent.
 * Each step after the code entry is an interaction of its own, as a consent
 * after a sign-in is: an answer never changes what an interaction is for.
 *
 * @throws {InvalidRequestError} as {@link startInteraction}
 */
export async function startDeviceInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  input: StartDeviceInteractionInput
): Promise<StartedInteraction> {
  const lifetime = Date.now() + lifetimeMs();
  return createInteraction(request, reply, {
    step: input.step,
    personal: input.personal ?? {},
    transaction: input.transaction,
    carriedSession: input.carriedSession,
    ...(input.client === undefined ? {} : { client: input.client }),
    target: { purpose: 'device', request: input.request },
    secrets: input.secrets ?? readFlowSecrets(request),
    expiresAt:
      input.expiresAt === undefined
        ? lifetime
        : Math.min(input.expiresAt, lifetime),
    ...(input.locale === undefined ? {} : { locale: input.locale }),
  });
}

/**
 * Start the next interaction of an authorization request whose interaction
 * just finished (#628), on the same reply: when finishing the request needs
 * the person again, such as a consent after the sign-in. As
 * {@link startInteraction}, except that the flow cookie is built from the
 * secrets the finish left (its own secret is gone), and the new interaction
 * keeps the finished one's absolute expiry: one authorization request has one
 * lifetime, and continuing never extends it. Its first step read shows the
 * notice the finish left, once (#650).
 *
 * @throws {InvalidRequestError} as {@link startInteraction}
 */
export async function continueInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  after: InteractionContinuation,
  input: StartInteractionInput
): Promise<StartedInteraction> {
  const { request: authorization, ...rest } = input;
  return createInteraction(request, reply, {
    ...rest,
    target: { purpose: 'authorization', request: authorization },
    secrets: after.secrets,
    expiresAt: after.expiresAt,
    ...(after.locale === undefined ? {} : { locale: after.locale }),
    ...(after.notice === undefined ? {} : { notice: after.notice }),
  });
}

/**
 * Start the next interaction of an authorization or an account interaction
 * that just finished, at `step` (#1081), on the same reply, and return the
 * URL of its ceremony page: when what the finish found must reach the
 * person as a step, such as a refused link (#670). As
 * {@link continueInteraction}, for either purpose: the flow cookie is built
 * from the secrets the finish left, and the new interaction keeps the
 * finished one's absolute expiry. It holds no sign-in: the step's only way
 * out is the cancel, which ends the request as any cancel does.
 *
 * @throws {InvalidRequestError} as {@link startInteraction}
 */
export async function continueAtStep(
  request: FastifyRequest,
  reply: FastifyReply,
  finished: Extract<
    InteractionFinished,
    { readonly purpose: 'authorization' | 'account' }
  >,
  step: InteractionStep
): Promise<string> {
  const next = await createInteraction(request, reply, {
    target:
      finished.purpose === 'authorization'
        ? { purpose: 'authorization', request: finished.request }
        : { purpose: 'account', request: finished.request },
    step,
    secrets: finished.continuation.secrets,
    expiresAt: finished.continuation.expiresAt,
    ...(finished.continuation.locale === undefined
      ? {}
      : { locale: finished.continuation.locale }),
    ...(finished.continuation.notice === undefined
      ? {}
      : { notice: finished.continuation.notice }),
  });
  return buildRealmUrl(requestRealm(request), ceremonyPagePath(next.id));
}

/**
 * The current step, for anyone holding the interaction id: the ceremony app's
 * server reads it while the proxy strips QAuth's cookies. No personal data,
 * and no change to the interaction, but for `takeNotice`: the Interaction
 * API's step read takes the notice a form post left (#1081, #650), which it
 * shows once.
 *
 * @throws {InteractionExpiredError} for an id that names no live interaction
 */
export async function readInteractionStep(
  request: FastifyRequest,
  id: unknown,
  options: { readonly takeNotice?: boolean } = {}
): Promise<InteractionView> {
  const { record, idHash } = await locate(request, id);
  const view = viewOf(record);
  if (options.takeNotice !== true) return view;
  // The notice a form post left (#1081, #650, #1369) is shown by one read
  // only: this one takes it, whoever reads.
  const notice = await takeRestartNotice(
    request.server.redis,
    request.log,
    record,
    idHash
  );
  if (notice === undefined) return view;
  return notice === 'throttled' && record.noticeRetryAfter !== undefined
    ? { ...view, notice, retryAfter: record.noticeRetryAfter }
    : { ...view, notice };
}

/**
 * How a personal read treats what is shown once (#650): a new recovery-code
 * set's codes.
 *
 * - `take`: the read shows them, and is the one read that does: the first such
 *   read takes them, and the interaction keeps them no longer. A later one
 *   gets {@link AlreadyShownError}. The personal read and the download of the
 *   Interaction API, and the hosted page that shows the set.
 * - `peek`: the same answer, but nothing is taken: a `HEAD`, whose answer has
 *   no body.
 *
 * Without it, a read never sees them: the step's personal data reads as empty.
 */
export type ShownOnceRead = 'take' | 'peek';

/**
 * The current step's personal data, such as the account chooser's list: only
 * for the browser whose flow cookie binds the interaction. A new
 * recovery-code set's codes are shown once, and only to a read that asks for
 * them ({@link ShownOnceRead}).
 *
 * @throws {InteractionExpiredError} as {@link readInteractionStep}, and when
 *   the flow cookie does not bind the interaction
 * @throws {AlreadyShownError} for a read that asks for the codes of a set
 *   another read took
 */
export async function readInteractionPersonalData(
  request: FastifyRequest,
  id: unknown,
  options: { readonly shownOnce?: ShownOnceRead } = {}
): Promise<InteractionPersonalView> {
  const bound = await locateBound(request, id);
  const { record } = bound;
  const data =
    record.step.name === RECOVERY_CODES_STEP
      ? await shownOnceCodes(request, bound, options.shownOnce)
      : await shownPersonalData(request, record);
  return {
    step: record.step.name,
    data,
    current: record.step,
    ...(record.purpose === 'approval' ? { approval: record.request } : {}),
  };
}

/**
 * The codes of the current `recovery_codes` step, for the download (#650):
 * the same read as the personal read's, sharing its one take.
 *
 * @throws {InteractionExpiredError} as {@link readInteractionPersonalData}
 * @throws {AlreadyShownError} once another read took the codes, or while
 *   another step is current
 */
export async function readRecoveryCodes(
  request: FastifyRequest,
  id: unknown,
  read: ShownOnceRead
): Promise<readonly string[]> {
  const bound = await locateBound(request, id);
  if (bound.record.step.name !== RECOVERY_CODES_STEP)
    throw new AlreadyShownError();
  const codes = (await shownOnceCodes(request, bound, read))['codes'];
  if (
    !Array.isArray(codes) ||
    !codes.every((code) => typeof code === 'string')
  ) {
    throw new Error('the recovery_codes step holds no set of codes');
  }
  return codes;
}

/**
 * The current step of the interaction this browser owns, with the wallet
 * presentation it shows, if any (#620): what the reads of the presentation in
 * progress start from (`wallet-interaction.ts`).
 *
 * @throws {InteractionExpiredError} when the id names no live interaction or
 *   the flow cookie does not bind it
 */
export async function readBoundInteraction(
  request: FastifyRequest,
  id: unknown
): Promise<Pick<InteractionRecord, 'realmId' | 'step' | 'walletFlow'>> {
  const { record } = await locateBound(request, id);
  return record;
}

/** The key of a `totp_setup` step, as its personal data holds it (#653, #654). */
export interface TotpSetupKey {
  /** The shared secret, 160 bits in base32, unpadded. */
  readonly secret: string;
  /** The same secret as an `otpauth://` URI, for the QR code. */
  readonly otpauthUri: string;
}

/**
 * The key of the current `totp_setup` step, for the QR code and the key as
 * text the Interaction API serves a page without JavaScript (#654): the
 * step's personal data, opened again from the ciphertext the transaction
 * holds, as the personal read opens it. Both reads need the flow cookie as
 * the personal read does, so the secret reaches no one but the browser that
 * started the interaction.
 *
 * @throws {InteractionExpiredError} as {@link readInteractionPersonalData}
 * @throws {AlreadyShownError} while another step is current
 */
export async function readTotpSetupKey(
  request: FastifyRequest,
  id: unknown
): Promise<TotpSetupKey> {
  const { record } = await locateBound(request, id);
  if (record.step.name !== TOTP_SETUP_STEP) {
    throw new AlreadyShownError('No TOTP key is shown for the current step.');
  }
  const personal = await shownPersonalData(request, record);
  const { secret, otpauth_uri: otpauthUri } = personal;
  if (typeof secret !== 'string' || typeof otpauthUri !== 'string') {
    throw new Error('the totp_setup step holds no key');
  }
  return { secret, otpauthUri };
}

/** Whether a read took the codes of the `recovery_codes` step `step` (#650). */
export function recoveryCodesShown(
  step: Pick<InteractionStep, 'params'>
): boolean {
  return step.params['shown'] === true;
}

/**
 * A new recovery-code set's codes, shown once (#650; ADR-017 Decision 8): the
 * first read that takes them gets them, and the interaction keeps them no
 * longer. The take is a turn like an answer's: it takes the interaction's
 * turn, writes the same state at the same revision with the codes gone and
 * the step's params saying `shown`, and gives the turn back in the same
 * write. The step and its CSRF value stay, so the confirmation that ends the
 * step is the same answer; a read that lost the turn to another read, or to
 * an answer, gets {@link AlreadyShownError}. The record holds the codes sealed
 * (#1869): they are opened before the write that drops them, so a signer that
 * fails, as a write that fails, keeps the codes and gives the turn back. The
 * restart notice a form post left is not written again: the step read that
 * drew the page took it.
 *
 * A read that does not ask for the codes gets no personal data.
 */
async function shownOnceCodes(
  request: FastifyRequest,
  bound: Bound<InteractionRecord>,
  read: ShownOnceRead | undefined
): Promise<InteractionPersonalData> {
  const { record, idHash } = bound;
  if (read === undefined) return {};
  if (recoveryCodesShown(record.step)) throw new AlreadyShownError();
  const { redis, signer } = request.server;
  if (read === 'peek') return heldRecoveryCodes(signer, record);
  const current = await takeBound(request, bound);
  if (current === null) throw new AlreadyShownError();
  if (
    current.step.name !== RECOVERY_CODES_STEP ||
    recoveryCodesShown(current.step)
  ) {
    // Another read took them between the two reads of the record.
    await returnInteractionTurn(redis, current, idHash, current.revision);
    throw new AlreadyShownError();
  }
  const {
    restartNotice: _taken,
    noticeRetryAfter: _wait,
    sealedCodes: _sealed,
    ...kept
  } = current;
  let shown: InteractionPersonalData;
  let written: boolean;
  try {
    shown = await heldRecoveryCodes(signer, current);
    written = await writeInteractionState(request.server, idHash, {
      ...kept,
      step: {
        ...current.step,
        params: { ...current.step.params, shown: true },
      },
      personal: {},
    });
  } catch (error) {
    // Nothing was written, so the codes stay: give the turn back, as an
    // answer that fails does, or no answer could end the step.
    await giveTurnBack(request, current, idHash);
    throw error;
  }
  if (!written) throw new InteractionExpiredError();
  return shown;
}

/**
 * A record's personal data as its step shows it. The TOTP set-up's secret
 * and URI are kept nowhere (#653): they are opened again from the ciphertext
 * the sign-in transaction holds, for this read alone. A set-up step with no
 * held secret is an engine bug, and fails the read.
 */
async function shownPersonalData(
  request: FastifyRequest,
  record: InteractionRecord
): Promise<InteractionPersonalData> {
  if (record.step.name === SELECT_ACCOUNT_STEP)
    return chooserPersonalData(request, record);
  // The link that opens the wallet is kept with the presentation, never here (#620).
  if (record.step.name === WALLET_PRESENTATION_STEP) {
    return walletPresentationPersonal(request.server, record);
  }
  // The values are the account's, read now, or what a refused answer typed
  // (#1506). A sign-in the account no longer takes, whose next answer would
  // end it, reads none of them.
  if (record.step.name === PROFILE_STEP) {
    const { subject, createdAt, ownPasswordChange } =
      record.signInTransaction ?? {};
    if (subject === undefined || createdAt === undefined) {
      throw new Error('a profile step with no account');
    }
    const signIn = {
      subject,
      createdAt,
      ...(ownPasswordChange !== undefined && { ownPasswordChange }),
    };
    if (!(await signInStands(request.server, record.realmId, signIn))) {
      refuse(request, 'account_changed');
    }
    return profileStepPersonal(
      request.server,
      record.realmId,
      subject,
      record.personal
    );
  }
  if (record.step.name !== TOTP_SETUP_STEP) return record.personal;
  const sealed = record.signInTransaction?.totpEnrolment?.sealed;
  const userId = record.signInTransaction?.subject;
  const identifier = record.personal['identifier'];
  if (
    sealed === undefined ||
    userId === undefined ||
    typeof identifier !== 'string'
  ) {
    throw new Error('a totp_setup step with no TOTP secret held');
  }
  const display = await totpSetupDisplay(request.server, {
    realm: requestRealm(request),
    userId,
    identifier,
    sealed,
  });
  return {
    ...record.personal,
    secret: display.secret,
    otpauth_uri: display.otpauthUri,
  };
}

/**
 * The account chooser's list (#657) as the browser holds its accounts now,
 * not as the step was shown: an account signed out since, from this browser
 * or by its sessions ending elsewhere, is no longer listed, so a page read
 * again after a sign-out on a shared browser names nobody who left it. The
 * references are the same as the step's, under the interaction's key. With no
 * account left, the read gets the answer an ended interaction gets; a list
 * that could not be read is a failure instead, which the page can try again.
 */
async function chooserPersonalData(
  request: FastifyRequest,
  record: InteractionRecord
): Promise<InteractionPersonalData> {
  const { server } = request;
  const accounts = await readBrowserAccounts(server, request);
  const choices = await accountChoicesOf(
    server,
    accounts.sessions,
    accounts.active?.sid ?? null
  );
  if (choices.length === 0) refuse(request, 'session_ended');
  return accountChooserPersonal(record.csrfKey, choices);
}

/** The `amr` list with `added` appended, each value once. */
function withAmr(
  amr: readonly string[],
  added: readonly string[] = []
): string[] {
  return [...new Set([...amr, ...added])];
}

/**
 * What an answer names: the interaction id, and the step view it answers, by
 * the CSRF value of that view (the Interaction API, #616) or by its revision
 * (a caller that checked the view itself, such as this module's tests).
 */
export type InteractionAnswerTarget =
  | { readonly id: unknown; readonly csrf: unknown }
  | { readonly id: unknown; readonly revision: number };

/**
 * Answer the current step: take the state, let the engine `decide`, and write
 * what it decided. Only the browser holding the flow cookie may answer, and
 * only the step view the answer names. A CSRF value that is not the current
 * view's is refused (`refuseForbidden`) after the cookie is checked and before
 * the turn is taken.
 *
 * - `step`: the next state is written (the revision moves on) and its view
 *   returned.
 * - `authenticated`: the user is proved. A new browser session with a new
 *   `sid` is created and its cookie set (whatever session cookie the browser
 *   sent: the session-fixation defence), and the interaction is bound to a new
 *   flow secret that replaces the old one in the cookie. One subject per
 *   transaction: a transaction that already proved another user refuses. A
 *   browser that loses this response keeps only the old secret, so its retry
 *   gets the uniform `interaction_expired` and the ceremony starts over: the
 *   transport (#616) must submit credential steps by `fetch`, or guard a form
 *   post against a double submit, so a second click never sends the answer
 *   again with the old cookie.
 * - `registered`: a new account (#640), or a password reset (#642). The interaction ends as at
 *   `finished`, and its transaction names the account (`registered: true`)
 *   with no session, no `amr` and no `auth_time`: the request is decided for
 *   it, and its code carries neither.
 * - `finished`: the interaction ends; its secret leaves the cookie, and the
 *   request and the transaction go back to the caller, which completes or
 *   denies the authorization request (#628), or continues it in a next
 *   interaction ({@link continueInteraction}). Only while the browser session
 *   the sign-in started is live (#963): a finish after it ended gets the
 *   answer an ended interaction gets, and the interaction stays at its step.
 * - `choose_account`: an answer to the account chooser (#657). The reference
 *   it names is resolved against the browser's session cookie as it is now
 *   ({@link settleAccountChoice}): a live session of the browser finishes the
 *   interaction for that session, which the browser then acts as, or, for a
 *   sign-out of that account (#658), ends, and the chooser is written again
 *   with the accounts left; anything else writes the chooser again with
 *   `account_unavailable`.
 *
 * Each processed answer is audited (`interaction.answered`).
 *
 * @throws {InteractionExpiredError} when the id names no live interaction or
 *   the flow cookie does not bind it
 */
export async function answerInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  answer: InteractionAnswerTarget,
  decide: (state: InteractionState) => Promise<InteractionDecision>
): Promise<InteractionAnswerResult> {
  const bound = await locateBound(request, answer.id);
  let revision: number;
  if ('csrf' in answer) {
    if (!matchesInteractionCsrf(bound.record, answer.csrf)) {
      await refuseForbidden(request, 'csrf', bound.record);
    }
    revision = bound.record.revision;
  } else {
    if (bound.record.revision !== answer.revision) return { kind: 'stale' };
    revision = answer.revision;
  }
  const taken = await takeBound(request, bound, revision);
  if (taken === null) return { kind: 'stale' };

  // From here the turn is taken. Until the next state is written (or the
  // interaction deleted), a failure gives the turn back, so the interaction
  // stays at its step, unchanged, and never reads as live while no one can
  // answer it. Past its expiry the turn stays taken: the sweep reports it.
  // A browser session created for an answer that was not written is ended.
  const settled: Settlement = { done: false };
  try {
    await noteRoundStart(request);
    return await settleAnswer(request, reply, bound, taken, decide, settled);
  } catch (error) {
    // The turn first: it is what keeps the interaction answerable. Each step
    // of the clean-up is on its own, so one that fails skips no other, and
    // the answer fails with its own error.
    if (!settled.done) await giveTurnBack(request, taken, bound.idHash);
    if (settled.session !== undefined) {
      await bestEffort(
        request,
        'end the session of an answer that was not written',
        () =>
          endUnusedSession(
            request,
            settled.session as { realmId: string; sid: string }
          )
      );
    }
    throw error;
  }
}

/**
 * Run a clean-up step, and log rather than throw when it fails: the request
 * is already failing, or has already done what it was for.
 */
async function bestEffort(
  request: FastifyRequest,
  what: string,
  step: () => Promise<void>
): Promise<void> {
  try {
    await step();
  } catch (error) {
    request.log.warn({ err: error }, `interaction clean-up failed: ${what}`);
  }
}

/**
 * Give the turn of `taken` back after a failure, so the interaction stays at
 * its step and can be answered again. Only while the interaction is live and
 * Redis still holds the state it was taken for: when a write whose reply was
 * lost did land, the record has moved on and the turn of the new state is
 * already there, so nothing is given back.
 */
async function giveTurnBack(
  request: FastifyRequest,
  taken: InteractionRecord,
  idHash: string
): Promise<void> {
  if (interactionDeadline(taken) <= Date.now()) return;
  await bestEffort(request, 'give the turn back', async () => {
    const { redis } = request.server;
    const current = await readInteractionRecord(
      redis,
      request.log,
      taken.realmId,
      idHash
    );
    if (
      current === null ||
      current.ref !== taken.ref ||
      current.revision !== taken.revision
    ) {
      return;
    }
    await returnInteractionTurn(redis, current, idHash, taken.revision);
  });
}

/** How far {@link settleAnswer} got, for the clean-up of a failure. */
interface Settlement {
  /** The next state is written or the interaction deleted: nothing to give back. */
  done: boolean;
  /** A browser session created for the answer and not yet in the next state. */
  session?: { readonly realmId: string; readonly sid: string };
}

/**
 * End a browser session that an answer created but whose interaction state
 * was never written: no browser holds its cookie. Ended as `sign_out`, the
 * closest of the recorded reasons: the session ends before anyone used it.
 * QAuth ends it, not the user: the `system` actor (#550).
 */
async function endUnusedSession(
  request: FastifyRequest,
  session: { readonly realmId: string; readonly sid: string }
): Promise<void> {
  await endBrowserSession(
    request.server,
    session.realmId,
    session.sid,
    'sign_out',
    {
      type: 'system',
    }
  );
}

/**
 * Whether the browser session the interaction's sign-in started is still live,
 * for a finish (#963): the session service holds it in the interaction's
 * realm, for the interaction's user, before its end and its idle limit. A
 * sign-out in another tab, a sign-out everywhere, a revoke and a user switch
 * that ended it each leave it not live. A transaction with no session, where
 * nobody authenticated, has none to check. A session service that cannot
 * answer throws: the finish fails, closed, and the turn is given back.
 */
async function signInSessionIsLive(
  request: FastifyRequest,
  taken: InteractionRecord
): Promise<boolean> {
  const { sid, userId } = taken.transaction;
  if (sid === undefined) return true;
  const session = await request.server.sessionService.get({
    realmId: taken.realmId,
    sid,
  });
  return session !== null && session.userId === userId;
}

/** What the engine sees of a record whose turn an answer took. */
function stateOf(taken: InteractionRecord): InteractionState {
  const fields = {
    step: taken.step,
    personal: taken.personal,
    transaction: taken.transaction,
    signInTransaction: taken.signInTransaction,
    revision: taken.revision,
    // Written only by `createInteraction`, from `clientDisplay`'s output.
    ...(taken.client === undefined
      ? {}
      : { client: taken.client as unknown as ClientDisplay }),
    ...(taken.walletFlow === undefined ? {} : { walletFlow: taken.walletFlow }),
  };
  if (taken.purpose === 'authorization') {
    return {
      ...fields,
      purpose: 'authorization',
      request: taken.request,
      ...(taken.upstreamLink === undefined
        ? {}
        : { upstreamLink: taken.upstreamLink }),
    };
  }
  if (taken.purpose === 'account') {
    return {
      ...fields,
      purpose: 'account',
      request: taken.request,
      ...(taken.upstreamLink === undefined
        ? {}
        : { upstreamLink: taken.upstreamLink }),
      ...(taken.carriedSession === undefined
        ? {}
        : { carriedSession: taken.carriedSession }),
    };
  }
  if (taken.purpose === 'admin_enrolment') {
    return { ...fields, purpose: 'admin_enrolment', request: taken.request };
  }
  if (taken.purpose === 'account_setup') {
    return { ...fields, purpose: 'account_setup', request: taken.request };
  }
  if (taken.purpose === 'approval') {
    return { ...fields, purpose: 'approval', request: taken.request };
  }
  if (taken.purpose === 'device') {
    return { ...fields, purpose: 'device', request: taken.request };
  }
  if (taken.purpose === 'mailed_pass') {
    return { ...fields, purpose: 'mailed_pass', request: taken.request };
  }
  return {
    ...fields,
    purpose: 'logout',
    request: taken.request,
    ...(taken.carriedSession === undefined
      ? {}
      : { carriedSession: taken.carriedSession }),
  };
}

/** The result of an answer that finished `taken`, by its purpose. */
function finishedOf(
  taken: InteractionRecord,
  transaction: InteractionTransaction,
  continuation: InteractionContinuation,
  upstreamLink?: UpstreamLink
): InteractionFinished {
  if (taken.purpose === 'authorization') {
    return {
      kind: 'finished',
      purpose: 'authorization',
      request: taken.request,
      transaction,
      continuation,
      ...(upstreamLink === undefined ? {} : { upstreamLink }),
    };
  }
  if (taken.purpose === 'account') {
    return {
      kind: 'finished',
      purpose: 'account',
      request: taken.request,
      transaction,
      continuation,
      ...(upstreamLink === undefined ? {} : { upstreamLink }),
    };
  }
  if (taken.purpose === 'admin_enrolment') {
    return {
      kind: 'finished',
      purpose: 'admin_enrolment',
      request: taken.request,
      transaction,
      continuation,
    };
  }
  if (taken.purpose === 'account_setup') {
    return {
      kind: 'finished',
      purpose: 'account_setup',
      request: taken.request,
      transaction,
      continuation,
    };
  }
  if (taken.purpose === 'approval') {
    return {
      kind: 'finished',
      purpose: 'approval',
      request: taken.request,
      transaction,
      continuation,
    };
  }
  if (taken.purpose === 'device') {
    return {
      kind: 'finished',
      purpose: 'device',
      request: taken.request,
      transaction,
      continuation,
    };
  }
  if (taken.purpose === 'mailed_pass') {
    return {
      kind: 'finished',
      purpose: 'mailed_pass',
      request: taken.request,
      transaction,
      continuation,
    };
  }
  return {
    kind: 'finished',
    purpose: 'logout',
    request: taken.request,
    ...(taken.carriedSession === undefined
      ? {}
      : { carriedSession: taken.carriedSession }),
    transaction,
    continuation,
  };
}

/** {@link answerInteraction} once the turn is taken: decide, then write what was decided. */
async function settleAnswer(
  request: FastifyRequest,
  reply: FastifyReply,
  bound: Bound,
  taken: InteractionRecord,
  decide: (state: InteractionState) => Promise<InteractionDecision>,
  settled: Settlement
): Promise<InteractionAnswerResult> {
  const { redis } = request.server;
  let decision = await decide(Object.freeze(stateOf(taken)));
  // The engine may take a while (a password hash): an interaction that
  // expired meanwhile is not answered. The turn stays taken; the sweep reports it.
  if (interactionDeadline(taken) <= Date.now()) refuse(request, 'expired');
  const answered = (
    outcome: 'next_step' | 'authenticated' | 'finished',
    record: InteractionRecord
  ) =>
    emitInteractionEvent(
      request,
      record,
      'urn:qauth:event:interaction.answered:v1-rc.0',
      {
        interaction: record.ref,
        step: taken.step.name,
        outcome,
      }
    );

  if (decision.kind === 'choose_account') {
    // The account chooser's answer (#657): the account chosen, or the
    // chooser again, when it cannot be used or was signed out of (#658).
    const settledChoice = await settleAccountChoice(
      request,
      reply,
      taken,
      decision
    );
    if (settledChoice.kind === 'step') {
      decision = settledChoice;
    } else {
      const { accounts, session } = settledChoice;
      // The browser acts as the account the person chose: its next request
      // without a hint goes on with it (#548). Before the record is deleted,
      // so a signer that cannot answer fails the answer with the turn given back.
      await selectBrowserAccount(request.server, reply, accounts, session.sid);
      const owned = await deleteInteraction(redis, taken, bound.idHash);
      settled.done = true;
      // The sweep claimed it first and reports it expired: it does not finish.
      if (!owned) refuse(request, 'expired');
      const secrets = nextFlowSecrets(bound.secrets, { remove: bound.secret });
      setFlowCookie(reply, secrets, env.INTERACTION_TTL);
      // The session chosen, as a consent's transaction holds the browser's:
      // the choice proves no authenticator, so it adds no `amr`.
      const chosen: InteractionTransaction = {
        userId: session.userId,
        sid: session.sid,
        authTime: session.authTime,
        amr: [],
      };
      await answered('finished', { ...taken, transaction: chosen });
      return finishedOf(taken, chosen, continuationOf(taken, secrets));
    }
  }

  if (decision.kind === 'finished') {
    // The request completes under the session the sign-in started: one that
    // has ended since is refused before anything ends (#963). Nothing is
    // written, so the turn is given back.
    if (!(await signInSessionIsLive(request, taken)))
      refuse(request, 'session_ended');
    const owned = await deleteInteraction(redis, taken, bound.idHash);
    settled.done = true;
    // The sweep claimed it first and reports it expired: it does not finish.
    if (!owned) refuse(request, 'expired');
    const secrets = nextFlowSecrets(bound.secrets, { remove: bound.secret });
    setFlowCookie(reply, secrets, env.INTERACTION_TTL);
    await answered('finished', taken);
    return finishedOf(
      taken,
      taken.transaction,
      continuationOf(taken, secrets),
      heldLinkOf(taken)
    );
  }

  if (decision.kind === 'registered') {
    // Only an authorization interaction in which nobody has signed in, and
    // the start a mailed pass carries (#637), register or reset (an account
    // page's never does, #844): an engine bug otherwise, thrown before
    // anything is written.
    if (
      (taken.purpose !== 'authorization' && taken.purpose !== 'mailed_pass') ||
      taken.transaction.userId !== undefined
    ) {
      throw new Error(
        'a registration or a reset finishes an authorization nobody signed in to, or a mailed pass start'
      );
    }
    const owned = await deleteInteraction(redis, taken, bound.idHash);
    settled.done = true;
    // The sweep claimed it first and reports it expired: it does not finish.
    // The account stays; its owner signs in with it.
    if (!owned) refuse(request, 'expired');
    const secrets = nextFlowSecrets(bound.secrets, { remove: bound.secret });
    setFlowCookie(reply, secrets, env.INTERACTION_TTL);
    const registered: InteractionTransaction = {
      userId: decision.userId,
      amr: [],
      registered: true,
      sessionEpoch: decision.sessionEpoch,
    };
    await answered('finished', { ...taken, transaction: registered });
    return finishedOf(taken, registered, continuationOf(taken, secrets));
  }

  if (taken.purpose === 'logout') {
    // A logout's only step is its confirmation, which finishes it: nobody
    // signs in and no other step follows. An engine bug, thrown before
    // anything is written, so the turn is given back.
    throw new Error('a logout interaction has no step after its confirmation');
  }

  if (decision.kind === 'step') {
    const step = interactionStepSchema.parse(decision.step);
    const drafted: InteractionRecord = {
      ...withoutStateNotes(withUpstreamLink(taken, decision.upstreamLink)),
      ...(decision.restartNotice === undefined
        ? {}
        : { restartNotice: decision.restartNotice }),
      ...(decision.walletFlow === undefined
        ? {}
        : { walletFlow: decision.walletFlow }),
      step,
      ...refusalTraceOf(request, step),
      personal: decision.personal ?? {},
      transaction: {
        ...taken.transaction,
        amr: withAmr(taken.transaction.amr, decision.amr),
      },
      ...(decision.signInTransaction === undefined
        ? {}
        : {
            // The engine's own type, read-only; the record's schema checks it
            // again when the state is written.
            signInTransaction:
              decision.signInTransaction as InteractionRecord['signInTransaction'],
          }),
      revision: taken.revision + 1,
    };
    const next = await withOfferedAlternatives(request, drafted);
    const written = await writeInteractionState(
      request.server,
      bound.idHash,
      next
    );
    settled.done = true;
    // The record was gone (the expiry sweep took it): nothing to answer.
    if (!written) refuse(request, 'expired');
    await answered('next_step', next);
    return { kind: 'step', view: viewOf(next) };
  }

  if (taken.purpose === 'admin_enrolment') {
    // An admin enrolment stores a passkey and signs nobody in (#621): its
    // answer finishes it or shows its step again. An engine bug otherwise,
    // thrown before anything is written, so the turn is given back.
    throw new Error('an admin enrolment signs nobody in');
  }
  if (taken.purpose === 'account_setup') {
    // An account set-up stores a password or a passkey and signs nobody in
    // (#1388): its answer finishes it or shows its step again.
    throw new Error('an account set-up signs nobody in');
  }
  if (taken.purpose === 'approval') {
    // An approval gives or declines an approval and signs nobody in (#617):
    // its answer finishes it or shows its step again.
    throw new Error('an approval signs nobody in');
  }
  if (taken.purpose === 'device') {
    // A device code entry is for the browser's session (#660): a browser that
    // is signed out signs in first, in an account interaction. Its answer
    // finishes it or shows its step again.
    throw new Error('a device code entry signs nobody in');
  }
  if (taken.purpose === 'mailed_pass') {
    // The start a mailed pass carries is a reset or a registration (#637),
    // which signs nobody in: its answer shows the next step or finishes it
    // for the account (`registered`).
    throw new Error('a mailed pass start signs nobody in');
  }
  const { signIn } = decision;
  const step =
    decision.step === undefined
      ? undefined
      : interactionStepSchema.parse(decision.step);
  if (
    taken.transaction.userId !== undefined &&
    taken.transaction.userId !== signIn.userId
  ) {
    // An engine bug, never a user's doing: the user switch starts a new
    // interaction. Thrown before anything is written: the turn is given back
    // and the interaction stays with the first user.
    throw new Error(
      'an interaction has one subject; switch users with a new interaction'
    );
  }
  // The session holds what this sign-in proved and when (#662): the methods
  // and the time every code minted under it carries to the tokens, and the
  // upstream provider it went through (#1176).
  const session = await createBrowserSession(request.server, request, {
    realmId: taken.realmId,
    userId: signIn.userId,
    ...(signIn.identifier === undefined
      ? {}
      : { identifier: signIn.identifier }),
    ...(signIn.assuranceLevel === undefined
      ? {}
      : { assuranceLevel: signIn.assuranceLevel }),
    ...(signIn.issuedAt === undefined ? {} : { issuedAt: signIn.issuedAt }),
    ...(signIn.authTime === undefined ? {} : { authTime: signIn.authTime }),
    amr: signIn.amr,
    ...(signIn.recoveryCodeUsed === true ? { recoveryCodeUsed: true } : {}),
    ...(signIn.newCredentialIds === undefined
      ? {}
      : { newCredentialIds: signIn.newCredentialIds }),
    ...(signIn.upstream === undefined ? {} : { upstream: signIn.upstream }),
    ...(signIn.silentSignIn === true ? { silentSignIn: true } : {}),
  });
  settled.session = { realmId: session.realmId, sid: session.sid };
  // The password changed, or a credential went, while this answer was
  // checked: the refusal ends the session just created.
  if (
    signIn.issuedAt !== undefined &&
    (await signInOvertaken(request.server, taken.realmId, signIn.userId, {
      receivedAt: signIn.issuedAt,
      began: roundStartOf(request),
      ownChange: signIn.ownPasswordChange,
    }))
  ) {
    refuse(request, 'session_ended');
  }
  // Signed now, with the realm's cookie key from the signer (#493): a signer
  // that cannot answer fails the answer here, before the record is bound to a
  // new secret, and the session just created ends with the turn given back.
  // The cookie lists the browser's other accounts too (#548); what the
  // sign-in displaces from it ends once the answer is settled.
  const addition = await addBrowserAccount(request.server, request, session);
  const sessionCookie = addition.cookie;
  const proved: InteractionTransaction = {
    userId: signIn.userId,
    sid: session.sid,
    authTime: session.authTime,
    amr: withAmr(taken.transaction.amr, signIn.amr),
  };
  if (step === undefined) {
    // The sign-in finishes the interaction (#616): it ends as a finish does,
    // under the session just created, whose cookie goes with the answer.
    const owned = await deleteInteraction(redis, taken, bound.idHash);
    settled.done = true;
    // The sweep claimed it first and reports it expired: the session ends
    // with the refusal, and nothing finishes.
    if (!owned) refuse(request, 'expired');
    settled.session = undefined;
    reply.header('Set-Cookie', sessionCookie);
    const secrets = nextFlowSecrets(bound.secrets, { remove: bound.secret });
    setFlowCookie(reply, secrets, env.INTERACTION_TTL);
    await answered('finished', { ...taken, transaction: proved });
    await endReplacedSession(request, taken, session.sid);
    await endDisplacedSessions(request.server, addition);
    // A recovery code that completed the sign-in (#650): the request's next
    // interaction, a consent after it, says the code is used up, once.
    return finishedOf(
      taken,
      proved,
      continuationOf(
        taken,
        secrets,
        signIn.recoveryCodeUsed === true ? 'recovery_code_used' : undefined
      ),
      heldLinkOf(withUpstreamLink(taken, decision.upstreamLink))
    );
  }
  const secret = mintFlowSecret();
  const drafted: InteractionRecord = {
    ...withoutStateNotes(withUpstreamLink(taken, decision.upstreamLink)),
    step,
    ...refusalTraceOf(request, step),
    personal: decision.personal ?? {},
    transaction: proved,
    // The sign-in is complete: a later one in this interaction starts afresh.
    signInTransaction: null,
    flowBinding: flowBindingOf(secret),
    revision: taken.revision + 1,
  };
  // As at a next step: once someone signed in, the switch leaves that account.
  const next = await withOfferedAlternatives(request, drafted);
  const written = await writeInteractionState(
    request.server,
    bound.idHash,
    next
  );
  settled.done = true;
  if (!written) refuse(request, 'expired');
  settled.session = undefined;
  // Both cookies together, before anything else can fail: the record is now
  // bound to the new secret, and a browser without it could not go on.
  reply.header('Set-Cookie', sessionCookie);
  setFlowCookie(
    reply,
    nextFlowSecrets(bound.secrets, { remove: bound.secret, add: secret }),
    env.INTERACTION_TTL
  );
  await answered('authenticated', next);
  await endReplacedSession(request, taken, session.sid);
  await endDisplacedSessions(request.server, addition);
  return { kind: 'step', view: viewOf(next), signedIn: proved };
}

/**
 * Resolve an answer to the account chooser (#657) against the browser as it
 * is now: the sessions its session cookie lists (`listBrowserAccounts`, which
 * drops the ended ones from the cookie), never the list the step showed. The
 * reference must name one of them under this interaction's key
 * (`namesSession`), and the session is read again as a use: one that ended in
 * between is no choice.
 *
 * - The account: the session, with the accounts it was found among.
 * - The account, to sign out of (`signOut`, #658): its session ends as a
 *   sign-out by the account, in this browser alone, and leaves the cookie,
 *   which keeps the others ({@link signOutListedAccount}); then the chooser
 *   again, with no error and the accounts left. A browser whose accounts
 *   cannot be read fails the answer and ends nothing (`strict`): the person is
 *   never shown an account as signed out while it is not. A failure after the
 *   session ended gives the turn back as any other: the answer sent again
 *   finds the account gone.
 * - Anything else (a reference of no listed session, a session that ended):
 *   the chooser again, with `account_unavailable` and the accounts left. The
 *   same answer whatever the reference was.
 *
 * When the browser holds no account any more, the last two go on to the
 * request's sign-in at its first step instead, in this interaction, as
 * `prompt=select_account` starts it for a browser with no account.
 *
 * Only an authorization interaction at the chooser, in which nobody has
 * signed in, takes a choice: an engine bug otherwise, thrown before anything
 * is written.
 */
async function settleAccountChoice(
  request: FastifyRequest,
  reply: FastifyReply,
  taken: InteractionRecord,
  decision: Extract<InteractionDecision, { kind: 'choose_account' }>
): Promise<
  | {
      readonly kind: 'chosen';
      readonly accounts: BrowserAccounts;
      readonly session: BrowserSession;
    }
  | Extract<InteractionDecision, { kind: 'step' }>
> {
  if (
    taken.purpose !== 'authorization' ||
    taken.step.name !== SELECT_ACCOUNT_STEP ||
    taken.transaction.userId !== undefined
  ) {
    throw new Error(
      'only the account chooser of an authorization nobody signed in to is answered'
    );
  }
  const { server } = request;
  const accounts = await listBrowserAccounts(server, request, reply, {
    strict: decision.signOut,
  });
  const listed = accounts.sessions.find((session) =>
    namesSession(taken.csrfKey, session.sid, decision.account)
  );
  let signedOut = false;
  if (listed !== undefined && decision.signOut) {
    signedOut = await signOutListedAccount(request, reply, taken, listed);
  } else if (listed !== undefined) {
    // Read again as a use: the listing read it without one.
    const used = await server.sessionService.get({
      realmId: taken.realmId,
      sid: listed.sid,
    });
    if (used !== null && used.userId === listed.userId) {
      return { kind: 'chosen', accounts, session: used };
    }
  }
  const left = accounts.sessions.filter(
    (session) => session.sid !== listed?.sid
  );
  const active =
    accounts.active?.sid === listed?.sid
      ? (left[0]?.sid ?? null)
      : accounts.active?.sid;
  const choices = await accountChoicesOf(server, left, active ?? null);
  if (choices.length === 0) {
    return { kind: 'step', personal: {}, ...(await decision.signInStep()) };
  }
  return {
    kind: 'step',
    step: accountChooserStep(signedOut ? undefined : ACCOUNT_UNAVAILABLE),
    personal: accountChooserPersonal(taken.csrfKey, choices),
  };
}

/**
 * Sign the browser out of one account the chooser lists (#658): its session
 * ends as a sign-out by the account, which queues the back-channel logout of
 * the clients it served, and leaves the cookie (`signOutBrowserAccount`,
 * #548). Recorded as `user.signed_out` with its `sid`, when this answer ended
 * it: a sign-out that won in another tab recorded its own.
 *
 * @returns whether the account is signed out of the browser: `false` for a
 *   session the service no longer holds
 */
async function signOutListedAccount(
  request: FastifyRequest,
  reply: FastifyReply,
  taken: InteractionRecord,
  session: BrowserSession
): Promise<boolean> {
  const outcome = await signOutBrowserAccount(
    request.server,
    request,
    reply,
    session
  );
  if (outcome === 'ended') {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.signed_out:v1-rc.0',
      { sid: session.sid },
      {
        realmId: taken.realmId,
        clientId: eventClientIdOf(taken),
        userId: session.userId,
        actor: 'user',
      }
    );
  }
  return outcome !== 'not_found';
}

/**
 * `taken` without the restart notice (#1081), its wait (#1369), the trace id
 * (#1106), the wallet presentation (#620) and the sealed recovery codes (#1869)
 * of its state: a next state keeps none of them, and writes its own.
 */
function withoutStateNotes(taken: InteractionRecord): InteractionRecord {
  if (
    taken.restartNotice === undefined &&
    taken.noticeRetryAfter === undefined &&
    taken.traceId === undefined &&
    taken.walletFlow === undefined &&
    taken.sealedCodes === undefined
  ) {
    return taken;
  }
  const rest = { ...taken };
  delete rest.restartNotice;
  delete rest.noticeRetryAfter;
  delete rest.traceId;
  delete rest.walletFlow;
  delete rest.sealedCodes;
  return rest;
}

/**
 * The trace id a state written with `step` keeps (#1106; ADR-019 Decision
 * 7): for a step with an `error`, the id of the request that refused it,
 * which its log lines carry, so the ceremony page can show it and an
 * operator find the request. Nothing for a step without one, or for a
 * request id a `trace_id` cannot carry, such as an over-long one a client
 * sent in the request-id header.
 */
function refusalTraceOf(
  request: Pick<FastifyRequest, 'id'>,
  step: InteractionStep
): { readonly traceId?: string } {
  return step.error !== undefined && isTraceId(request.id)
    ? { traceId: request.id }
    : {};
}

/** The upstream link an authorization or an account record holds, if any (#670, #844). */
function heldLinkOf(record: InteractionRecord): UpstreamLink | undefined {
  return record.purpose === 'authorization' || record.purpose === 'account'
    ? record.upstreamLink
    : undefined;
}

/**
 * `taken` with the upstream link a decision keeps (#670): `undefined` keeps
 * the stored one, `null` ends it, a link replaces it. Only an authorization
 * or an account interaction holds one; a link for another is an engine bug,
 * thrown before anything is written.
 */
function withUpstreamLink(
  taken: InteractionRecord,
  link: UpstreamLink | null | undefined
): InteractionRecord {
  if (link === undefined) return taken;
  if (taken.purpose !== 'authorization' && taken.purpose !== 'account') {
    throw new Error(
      'only an authorization or an account interaction holds an upstream link'
    );
  }
  if (link !== null) return { ...taken, upstreamLink: link };
  const rest = { ...taken };
  delete rest.upstreamLink;
  return rest;
}

/**
 * A second authentication in one interaction (step-up) replaces the session
 * the first created: the browser's cookie no longer names it, so it ends.
 */
async function endReplacedSession(
  request: FastifyRequest,
  taken: InteractionRecord,
  sid: string
): Promise<void> {
  const replaced = taken.transaction.sid;
  if (replaced !== undefined && replaced !== sid) {
    await bestEffort(
      request,
      'end the session a later authentication replaced',
      () => endUnusedSession(request, { realmId: taken.realmId, sid: replaced })
    );
  }
}

/**
 * {@link deleteInteraction} for a cancel or a user switch that holds the
 * turn. When the delete fails (Redis briefly down), the turn is given back,
 * so the interaction is left as it was rather than live and unanswerable.
 */
async function deleteTaken(
  request: FastifyRequest,
  taken: InteractionRecord,
  idHash: string
): Promise<boolean> {
  try {
    return await deleteInteraction(request.server.redis, taken, idHash);
  } catch (error) {
    await giveTurnBack(request, taken, idHash);
    throw error;
  }
}

/**
 * End an interaction at the request of the browser that started it: the
 * record is taken, its secret leaves the flow cookie, and the cancel is
 * audited. The caller sends the client `access_denied` (#616, #628).
 *
 * @param proof - the CSRF value of the current step view, which the
 *   Interaction API's cancel carries (#616); a value that is not it is
 *   refused as {@link answerInteraction} refuses one. Absent for a caller that
 *   checked the request itself, such as this module's tests.
 * @throws {InteractionExpiredError} as {@link answerInteraction}
 */
export async function cancelInteraction(
  request: FastifyRequest,
  reply: FastifyReply,
  id: unknown,
  proof?: { readonly csrf: unknown }
): Promise<InteractionCancelResult> {
  const bound = await locateBound(request, id);
  if (
    proof !== undefined &&
    !matchesInteractionCsrf(bound.record, proof.csrf)
  ) {
    await refuseForbidden(request, 'csrf', bound.record);
  }
  const taken = await takeBound(request, bound);
  if (taken === null) return { kind: 'stale' };
  // The sweep claimed it first and reports it expired: it is not cancelled.
  if (!(await deleteTaken(request, taken, bound.idHash)))
    refuse(request, 'expired');
  setFlowCookie(
    reply,
    nextFlowSecrets(bound.secrets, { remove: bound.secret }),
    env.INTERACTION_TTL
  );
  await emitInteractionEvent(
    request,
    taken,
    'urn:qauth:event:interaction.cancelled:v1-rc.0',
    {
      interaction: taken.ref,
      step: taken.step.name,
      reason: 'user',
    }
  );
  if (taken.purpose === 'authorization') {
    return {
      kind: 'cancelled',
      purpose: 'authorization',
      request: taken.request,
    };
  }
  if (taken.purpose === 'account') {
    return { kind: 'cancelled', purpose: 'account', request: taken.request };
  }
  if (taken.purpose === 'admin_enrolment') {
    return {
      kind: 'cancelled',
      purpose: 'admin_enrolment',
      request: taken.request,
    };
  }
  if (taken.purpose === 'account_setup') {
    return {
      kind: 'cancelled',
      purpose: 'account_setup',
      request: taken.request,
    };
  }
  if (taken.purpose === 'approval') {
    return { kind: 'cancelled', purpose: 'approval', request: taken.request };
  }
  if (taken.purpose === 'device') {
    return { kind: 'cancelled', purpose: 'device', request: taken.request };
  }
  if (taken.purpose === 'mailed_pass') {
    return {
      kind: 'cancelled',
      purpose: 'mailed_pass',
      request: taken.request,
    };
  }
  return {
    kind: 'cancelled',
    purpose: 'logout',
    request: taken.request,
    ...(taken.carriedSession === undefined
      ? {}
      : { carriedSession: taken.carriedSession }),
  };
}

/** What {@link setInteractionLocale} did. */
export type InteractionLocaleResult =
  /** Another request held the interaction's turn: nothing was written. */
  | { readonly kind: 'stale' }
  /** The choice is kept: the step view as it now is, with it. */
  | { readonly kind: 'set'; readonly view: InteractionView };

/**
 * Keep the language the person chose for the interaction's pages (#1365):
 * every step read returns it as `chosenLocale` from then on, and a choice
 * made again replaces it. Only the browser whose flow cookie binds the
 * interaction may choose, with the CSRF value of the current step view, which
 * is checked as an answer's is: a value that is not it gets the generic `403`
 * (`refuseForbidden`), and nothing is written. Any live interaction takes a
 * choice.
 *
 * It answers no step. As the take of a new recovery-code set's codes does,
 * it takes the interaction's turn, writes the same state at the same revision
 * with the choice, and gives the turn back in the same write, so the step, its
 * CSRF value and the interaction's deadline stay as they were (an unanswered
 * interaction keeps its short one), and the step's own form still answers it.
 * The restart notice is not written again: the step read that drew the page
 * took it. A write that fails gives the turn back; a request that lost the turn
 * to an answer writes nothing (`stale`).
 *
 * @param choice.locale - a language tag in the form the contract carries,
 *   which the caller checked (`isLocaleTag`); the record's schema refuses any
 *   other
 * @throws {InteractionExpiredError} for an id that names no live interaction,
 *   or whose flow cookie does not bind it
 * @throws {ForbiddenError} for a CSRF value that is not the current step view's
 */
export async function setInteractionLocale(
  request: FastifyRequest,
  id: unknown,
  choice: { readonly csrf: unknown; readonly locale: string }
): Promise<InteractionLocaleResult> {
  const bound = await locateBound(request, id);
  if (!matchesInteractionCsrf(bound.record, choice.csrf)) {
    await refuseForbidden(request, 'csrf', bound.record);
  }
  const taken = await takeBound(request, bound);
  if (taken === null) return { kind: 'stale' };
  const { restartNotice: _shown, noticeRetryAfter: _wait, ...kept } = taken;
  const next: InteractionRecord = { ...kept, locale: choice.locale };
  let written: boolean;
  try {
    written = await writeInteractionState(request.server, bound.idHash, next);
  } catch (error) {
    // Nothing was written: the turn goes back, or no answer could take it.
    await giveTurnBack(request, taken, bound.idHash);
    throw error;
  }
  if (!written) refuse(request, 'expired');
  return { kind: 'set', view: viewOf(next) };
}

/**
 * Why the server refused a form post to the current step (#1369), as the
 * next step read says it: too many attempts, with the wait in seconds, or a
 * store the answer needs that could not answer.
 */
export type AnswerRefusal =
  | {
      readonly notice: Extract<RefusalNotice, 'throttled'>;
      readonly retryAfter: number;
    }
  | { readonly notice: Extract<RefusalNotice, 'unavailable'> };

/**
 * Keep the refusal of a form post for the next step read (#1369). The answer
 * route refused the post with `429` or `503` and answers it with `303` back
 * to the ceremony page, whose step read shows the refusal once, as it shows a
 * restart notice (#1081): a page without JavaScript then shows the wait, or
 * that the service could not answer, on the step instead of a problem
 * document.
 *
 * It answers nothing. As a language choice does ({@link setInteractionLocale}),
 * it takes the interaction's turn, writes the same state at the same revision
 * with the refusal as its notice, and gives the turn back in the same write:
 * the step, its CSRF value and the interaction's deadline stay as they were,
 * and the step's own form answers it again once the wait is over.
 *
 * Only the browser that owns the interaction, answering the step it shows,
 * leaves a refusal: the flow cookie must bind the interaction and the CSRF
 * value must be the current step view's. Anything else keeps nothing, and is
 * neither refused nor audited here: the caller answers the refusal as it is,
 * a problem document, as it answered every refusal before. So a request that
 * holds only the interaction id cannot put a refusal on another person's page.
 *
 * @returns whether the refusal was kept: `false` for an id that names no live
 *   interaction, a flow cookie that does not bind it, another CSRF value,
 *   and a turn another request holds
 * @throws what the store throws; the turn taken is given back first
 */
export async function noteAnswerRefusal(
  request: FastifyRequest,
  id: unknown,
  answer: { readonly csrf: unknown; readonly refusal: AnswerRefusal }
): Promise<boolean> {
  let bound: Bound;
  let taken: InteractionRecord | null;
  try {
    bound = await locateBound(request, id);
    if (!matchesInteractionCsrf(bound.record, answer.csrf)) return false;
    taken = await takeBound(request, bound);
  } catch (error) {
    // No live interaction this browser owns: nothing to keep.
    if (error instanceof InteractionExpiredError) return false;
    throw error;
  }
  if (taken === null) return false;
  const { restartNotice: _shown, noticeRetryAfter: _wait, ...kept } = taken;
  const next: InteractionRecord = {
    ...kept,
    restartNotice: answer.refusal.notice,
    ...(answer.refusal.notice === 'throttled'
      ? { noticeRetryAfter: answer.refusal.retryAfter }
      : {}),
  };
  try {
    return await writeInteractionState(request.server, bound.idHash, next);
  } catch (error) {
    // Nothing was written: the turn goes back, or no answer could take it.
    await giveTurnBack(request, taken, bound.idHash);
    throw error;
  }
}

/** Who a user switch leaves, and the sessions of theirs the interaction holds. */
interface SwitchedUser {
  readonly userId: string;
  readonly sids: readonly string[];
}

/**
 * The account a "Not you?" switch leaves (#896, #964): the account the screen
 * shows, and no other. That is the user who signed in during the interaction
 * or the one the transaction is for (a consent for the signed-in browser,
 * #628); while nobody has, the user the sign-in's first factor proved, else
 * the account the identifier the person gave names. Its sessions the record
 * holds: the transaction's, and the carried-in one when it is that account's.
 * A carried session of another account stays: the screen does not show it,
 * whether someone else signed in over it during the interaction or the person
 * gave another identifier. `undefined` when the record holds no session of the
 * account shown, or the screen shows none yet.
 *
 * The identifier is looked up only when the interaction carried a session in
 * and nobody has signed in during it: otherwise the record holds no session
 * the lookup could match. It is the lookup the sign-in engine makes for that
 * identifier (`findByIdentifier`), so a shown identifier names the account a
 * sign-in with it would.
 */
async function switchedUserOf(
  request: FastifyRequest,
  record: InteractionRecord
): Promise<SwitchedUser | undefined> {
  const { userId, sid } = record.transaction;
  const carried = record.carriedSession;
  const shown =
    userId ??
    (carried === undefined ? undefined : await signInUserOf(request, record));
  if (shown === undefined) return undefined;
  const sids = new Set<string>();
  if (userId !== undefined && sid !== undefined) sids.add(sid);
  if (carried !== undefined && carried.userId === shown) sids.add(carried.sid);
  return sids.size === 0 ? undefined : { userId: shown, sids: [...sids] };
}

/**
 * The user the sign-in in progress shows, before it completes: the one its
 * first factor proved, else the one whose password credential holds the
 * identifier it was given, if any. `undefined` before the sign-in has an
 * identifier, as at a discoverable passkey.
 */
async function signInUserOf(
  request: FastifyRequest,
  record: InteractionRecord
): Promise<string | undefined> {
  const signIn = record.signInTransaction;
  if (signIn === null) return undefined;
  if (signIn.subject !== undefined) return signIn.subject;
  if (signIn.identifier === undefined) return undefined;
  const credential =
    await request.server.repositories.userCredentials.findByRealmProviderSub(
      record.realmId,
      PASSWORD_PROVIDER_TYPE,
      signIn.identifier
    );
  return credential?.userId;
}

/**
 * End the browser sessions a "Not you?" switch leaves behind (#896, #964):
 * those of the account the screen shows ({@link switchedUserOf}), whether a
 * sign-in during the interaction started them or the interaction started for
 * an already signed-in browser and carried its session in, and the session
 * the browser's cookie names when that is a later one of the same account,
 * such as a sign-in again in another tab. Kept, any of them would sign the
 * browser in as that account wherever the person goes next, should they
 * abandon the new ceremony: on a shared device, the next person or the next
 * client would get the previous user's session. That is the common "Not
 * you?": the screen names the signed-in user, and someone else is at the
 * keyboard. A session of an account the screen does not show stays: the
 * person did not say they are not that account. The ceremony app's label says
 * that the switch signs out.
 *
 * "Use another account" (a switch at the `select_account` step, #658, or
 * with the `add_account` signal) ends nothing: it adds an account, and the
 * browser's accounts stay signed in (ADR-019 Decision 3, #548). "Not you?" is
 * a sign-out of the account it leaves alone: its sessions the cookie lists,
 * not only the active one, end, and the cookie keeps the other accounts.
 *
 * The person ends them as that account, as a sign-out does: the switch is
 * made by the browser that holds the flow cookie of the interaction, which
 * the carried-in session came from as well. Ended while the switch holds the
 * turn and before the interaction is deleted: when the account lookup or an
 * end fails, or the session service cannot read the cookie's session, the
 * turn is given back and the interaction stays as it was, so a retry switches
 * again; the switch never goes on while a session it ends is still live.
 * Ending a session twice is safe, so a retry ends nothing new.
 *
 * @returns `undefined` when the switch ends nothing ("Use another account",
 *   or no session of the account shown); otherwise the account it left and
 *   the sessions it ended that the browser's cookie lists, which leave it
 */
async function endSwitchedSessions(
  request: FastifyRequest,
  taken: InteractionRecord,
  idHash: string,
  via: InteractionSwitchSignal
): Promise<
  { readonly userId: string; readonly forget: readonly string[] } | undefined
> {
  if (via === 'add_account' || taken.step.name === SELECT_ACCOUNT_STEP)
    return undefined;
  const { realmId } = taken;
  try {
    const switched = await switchedUserOf(request, taken);
    if (switched === undefined) return undefined;
    const { userId, sids } = switched;
    for (const sid of sids)
      await endFirstUserSession(request, realmId, sid, userId);
    // The sessions of that account the browser's cookie lists, a later one
    // too (a sign-in again in another tab): they end, and leave the cookie,
    // which keeps the other accounts (#548).
    const forget: string[] = [];
    for (const sid of await switchCookieSessionIds(request, realmId)) {
      if (sids.includes(sid)) {
        forget.push(sid);
        continue;
      }
      const later = await request.server.sessionService.get({
        realmId,
        sid,
        touch: false,
      });
      if (later === null || later.userId !== userId) continue;
      await endFirstUserSession(request, realmId, sid, userId);
      forget.push(sid);
    }
    return { userId, forget };
  } catch (error) {
    await giveTurnBack(request, taken, idHash);
    throw error;
  }
}

/** End one of the left user's sessions at a user switch: a sign-out by that user. */
async function endFirstUserSession(
  request: FastifyRequest,
  realmId: string,
  sid: string,
  userId: string
): Promise<void> {
  await endBrowserSession(
    request.server,
    realmId,
    sid,
    'sign_out',
    { type: 'user', id: userId },
    userId
  );
}

/**
 * The sessions the browser's session cookie lists at a user switch (#548),
 * or none when it lists none that verifies. Best effort (#493): the cookie
 * verifies only with the realm's cookie keys, and a signer this process
 * cannot reach must not fail a switch. Then this is empty, logged: the
 * sessions the interaction holds still end, the cookie stays, and the next
 * page that reads it drops the sessions that have ended.
 */
async function switchCookieSessionIds(
  request: FastifyRequest,
  realmId: string
): Promise<readonly string[]> {
  try {
    const contents = await readSessionCookie(
      request.server,
      realmId,
      readCookie(request, SESSION_COOKIE_NAME)
    );
    return contents?.sessionIds ?? [];
  } catch (error) {
    request.log.warn(
      { reason: error instanceof Error ? error.name : 'unknown_error' },
      'the session cookie could not be checked at a user switch; it stays, and only the sessions the interaction held were ended'
    );
    return [];
  }
}

/**
 * Drop the sessions a user switch ended from the browser's session cookie,
 * keeping its other accounts (#548); a cookie left with none is cleared.
 * Best effort (#493), as {@link switchCookieSessionIds}: the sessions have
 * ended, and the next page that reads the cookie drops them.
 */
async function forgetSwitchedSessions(
  request: FastifyRequest,
  reply: FastifyReply,
  sids: readonly string[]
): Promise<void> {
  try {
    await forgetBrowserSessions(request.server, request, reply, sids);
  } catch (error) {
    request.log.warn(
      { reason: error instanceof Error ? error.name : 'unknown_error' },
      'the session cookie could not be written at a user switch; it stays'
    );
  }
}

/**
 * The user switch ("Not you?", "Use another account"; #619, #658): end this
 * interaction and start a new one for the same authorization request, at the
 * identifier step, bound to a new flow secret that replaces this one's.
 * Nothing proved here carries over (ADR-017, one subject per transaction):
 * the new transaction is empty, the new interaction carries no session, and
 * its identifier step pre-fills nothing (the contract: no `login_hint` after
 * an account switch).
 *
 * The Interaction API's answer route makes it (#619), for an answer whose
 * `type` is a switch signal (`interaction-switch.ts`), after the checks every
 * answer gets, in their order: the media type, the body cap and the form
 * (the route's parsers), the realm origin, the body's bound (the route), then
 * here, as {@link answerInteraction}: the id, the flow cookie and the CSRF
 * value of the current step view, a wrong one refused with the generic `403`
 * and `request.csrf_rejected` (`refuseForbidden`). Only then is the signal
 * checked: an `add_account` the current step does not offer, or a switch
 * answer with another member, is an `invalid_answer` and nothing changes; an
 * `identifier` the step does not offer as the switch is an ordinary answer
 * (`answer`). A switch can sign the browser out of the session it was signed
 * in with before the interaction, so a cross-site or replayed request must
 * never reach it.
 *
 * Which sessions end depends on the step the switch is made at (#964):
 *
 * - "Not you?", at any step but the account chooser: the sessions of the
 *   account the screen shows end, and no other account's, as a sign-out by
 *   that account. That is the session a sign-in during the interaction
 *   started (#896); the browser session the interaction started for
 *   (`carriedSession`: a consent or a sign-in again for an already signed-in
 *   browser), when the screen shows its account: the consent's user, or,
 *   while nobody has signed in during it, the account the sign-in's first
 *   factor proved or its identifier names; and the session the browser's
 *   cookie lists when it is a later one of that account. They leave the
 *   cookie, which keeps the browser's other accounts and is cleared only
 *   when none is left (#548), and `interaction.cancelled` records it
 *   (`sessionEnded`), about that account.
 * - "Use another account" (#548), at the `select_account` step, or with the
 *   `add_account` signal beside a consent or a sign-in asked for again: no session ends,
 *   and the browser's accounts stay signed in.
 *
 * A switch while the screen shows no account with a session the interaction
 * holds (a browser that was not signed in, before anyone signed in; or
 * another identifier than the carried-in account's) ends no session. The old
 * id gets the generic expired answer from now on. The new interaction keeps
 * the request's absolute expiry: one authorization request has one lifetime,
 * and switching never extends it.
 *
 * @throws {InteractionExpiredError} as {@link answerInteraction}
 * @throws {ForbiddenError} for a CSRF value that is not the current step
 *   view's (with `input.answer`)
 * @throws {InvalidAnswerError} for a switch the step does not offer, or a
 *   switch answer with another member (with `input.answer`)
 */
export async function switchInteractionUser(
  request: FastifyRequest,
  reply: FastifyReply,
  id: unknown,
  input: InteractionSwitchInput = {}
): Promise<InteractionSwitchResult> {
  const via = input.via ?? 'identifier';
  const { answer } = input;
  const bound = await locateBound(request, id);
  if (answer !== undefined) {
    if (!matchesInteractionCsrf(bound.record, answer.csrf)) {
      await refuseForbidden(request, 'csrf', bound.record);
    }
    if (!offeredSwitchSignals(bound.record).includes(via)) {
      // An identifier the step does not offer as the switch is an answer to
      // it, for the step view whose CSRF value it carried.
      if (via === 'identifier')
        return { kind: 'answer', revision: bound.record.revision };
      throw new InvalidAnswerError('the step does not offer this switch');
    }
    checkSwitchAnswer(answer.fields, via);
  }
  // A logout's confirmation shows the account it signs out; there is no
  // other account to switch to (#675).
  if (bound.record.purpose !== 'authorization') refuse(request, 'unknown');
  const first: SwitchedSignInStart =
    input.firstStep === undefined
      ? { step: { name: IDENTIFIER_STEP, params: {}, alternatives: [] } }
      : await input.firstStep(bound.record.request);
  // The engine's first round comes with its transaction (#651).
  if (
    interactionStepSchema.parse(first.step).name !== IDENTIFIER_STEP &&
    first.signInTransaction === undefined
  ) {
    throw new Error(
      'a user switch starts at the identifier step, or at the first sign-in round'
    );
  }
  const taken = await takeBound(request, bound);
  // The record the turn was taken for is the one located: the same purpose.
  if (taken === null || taken.purpose !== 'authorization')
    return { kind: 'stale' };
  // The left user's sessions end first. When the sweep claimed the
  // interaction meanwhile, they stay ended: the person asked to leave them,
  // and the cookie that names one is cleared on its next read.
  const ended = await endSwitchedSessions(request, taken, bound.idHash, via);
  if (!(await deleteTaken(request, taken, bound.idHash)))
    refuse(request, 'expired');
  if (ended !== undefined && ended.forget.length > 0) {
    await forgetSwitchedSessions(request, reply, ended.forget);
  }
  await emitInteractionEvent(
    request,
    taken,
    'urn:qauth:event:interaction.cancelled:v1-rc.0',
    {
      interaction: taken.ref,
      step: taken.step.name,
      reason: 'user_switch',
      ...(ended === undefined ? {} : { sessionEnded: true }),
    },
    ended?.userId ?? taken.transaction.userId ?? null
  );
  const started = await createInteraction(request, reply, {
    target: { purpose: 'authorization', request: taken.request },
    ...first,
    secrets: bound.secrets,
    replace: { secret: bound.secret, ref: taken.ref },
    // One authorization request, one absolute lifetime: switching users
    // never extends it. The language chosen is not carried (#1365): the
    // sign-in starts again, maybe for another person at the browser, from
    // the browser's own languages.
    expiresAt: taken.expiresAt,
  });
  return { kind: 'switched', ...started };
}
