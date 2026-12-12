import type { Interaction, StepParams } from '@qauth-labs/shared-interaction-client';
import type { ComponentType } from 'react';

import { ConsentScreen } from './consent/consent-screen';
import { CONSENT_STEP } from './consent/steps';
import { LogoutConfirmScreen } from './logout/logout-confirm-screen';
import { LOGOUT_CONFIRM_STEP } from './logout/steps';
import { RecoveryCodeScreen } from './recovery/recovery-code-screen';
import { RecoveryCodesScreen } from './recovery/recovery-codes-screen';
import { RECOVERY_CODE_STEP, RECOVERY_CODES_STEP } from './recovery/steps';
import { FactorScreen } from './reset/factor-screen';
import { ForgotPasswordScreen } from './reset/forgot-password-screen';
import { isFactorWithoutSwitch, TOTP_STEP, WEBAUTHN_GET_STEP } from './reset/steps';
import { METHOD_FORMS } from './sign-in/another-way';
import { IdentifierScreen } from './sign-in/identifier-screen';
import { PasswordScreen } from './sign-in/password-screen';
import { IDENTIFIER_STEP, PASSWORD_RESET_STEP, PASSWORD_STEP } from './sign-in/steps';
import { ChallengeScreen } from './sign-up/challenge-screen';
import { CodeScreen } from './sign-up/code-screen';
import { NewPasswordScreen } from './sign-up/new-password-screen';
import { PasskeyOfferScreen } from './sign-up/passkey-offer-screen';
import {
  CAPTCHA_STEP,
  EMAIL_CODE_STEP,
  isPasskeyFirstRegistration,
  NEW_PASSWORD_STEP,
  WEBAUTHN_CREATE_STEP,
} from './sign-up/steps';

/** What a screen is given: the interaction id of the page's path and the step read. */
export interface ScreenProps {
  /** The interaction id, as the page's path carried it and the step read accepted it. */
  readonly interactionId: string;
  /** The interaction as its current step shows it: no personal data. */
  readonly interaction: Interaction;
}

/**
 * A screen: the part of a ceremony page that shows one step and holds its form
 * (`components/step-form.tsx`). It renders inside the page shell, which draws
 * the realm's brand around it, on the server only.
 */
export type CeremonyScreen = ComponentType<ScreenProps>;

/**
 * The screen of each step, by its full step name (`urn:qauth:ia:<name>:v1-rc.0`).
 * A step with no entry here, a step of another version of the contract or a
 * step the contract does not name, shows the error page (ADR-019 Decision 6,
 * "a page shows its error page for a step it does not know").
 *
 * Each screen registers itself here in the pull request that builds it (the
 * epic #584), with its page, flow and budget in apps/ui-checks. The sign-in
 * screens (#619): the identifier step and the password step. The consent
 * (#630), which the device authorization grant reuses (#661). The sign-up
 * screens (#644): the email code, the new password and the bot challenge,
 * which a sign-in, a verification and a reset show too, and a registration's
 * passkey-first offer (`webauthn_create`), whose passkey control the passkey
 * screens add (#652). The confirmation of an RP-initiated logout (#708).
 * "Use a recovery code" and "Save your recovery codes" (#650). The password
 * reset's own screens (#645): "Forgot password", and the factor page that
 * asks for the account's passkey or TOTP code before its password is set
 * again; its code and its new password are the sign-up screens'.
 */
export const SCREENS: ReadonlyMap<string, CeremonyScreen> = new Map<string, CeremonyScreen>([
  [IDENTIFIER_STEP, IdentifierScreen],
  [PASSWORD_STEP, PasswordScreen],
  [CONSENT_STEP, ConsentScreen],
  [EMAIL_CODE_STEP, CodeScreen],
  [NEW_PASSWORD_STEP, NewPasswordScreen],
  [CAPTCHA_STEP, ChallengeScreen],
  [WEBAUTHN_CREATE_STEP, PasskeyOfferScreen],
  [LOGOUT_CONFIRM_STEP, LogoutConfirmScreen],
  [RECOVERY_CODE_STEP, RecoveryCodeScreen],
  [RECOVERY_CODES_STEP, RecoveryCodesScreen],
  [PASSWORD_RESET_STEP, ForgotPasswordScreen],
  [WEBAUTHN_GET_STEP, FactorScreen],
  [TOTP_STEP, FactorScreen],
]);

/**
 * The steps whose screen draws from the read's params of the step itself: a
 * read without them is one the page cannot show, so it shows the error page.
 * The consent says what the person would allow from them, and never guesses;
 * the code how many digits it has and why it was sent, the new password the
 * length rule, and the bot challenge its puzzle.
 */
const NEEDS_PARAMS: ReadonlySet<string> = new Set([
  CONSENT_STEP,
  EMAIL_CODE_STEP,
  NEW_PASSWORD_STEP,
  CAPTCHA_STEP,
]);

/**
 * The steps a screen shows in one of their uses alone, by what the read
 * offers beside them: `webauthn_create` is a registration's passkey-first
 * offer only with the address step beside it. Its other uses (the enrolment
 * after a sign-in, the passkey a recovery code binds) have no screen until
 * the passkey screens (#652), so they show the error page. `webauthn_get` and
 * `totp` are a reset's factor page (#645) only with no account switch beside
 * them; a sign-in's second factor, which offers one, shows the error page
 * until the passkey (#652) and TOTP (#654) screens. Until the passkey's own
 * control fills the page (#652), `webauthn_get` has a page only while a way
 * this app draws is offered beside it (`METHOD_FORMS`): a page with nothing
 * to do would leave the person stuck, so it shows the error page instead.
 */
const SHOWN_ONLY: ReadonlyMap<string, (alternatives: readonly string[]) => boolean> = new Map([
  [
    WEBAUTHN_CREATE_STEP,
    (alternatives: readonly string[]) =>
      isPasskeyFirstRegistration({ step: WEBAUTHN_CREATE_STEP, alternatives }),
  ],
  [
    WEBAUTHN_GET_STEP,
    (alternatives: readonly string[]) =>
      isFactorWithoutSwitch({ step: WEBAUTHN_GET_STEP, alternatives }) &&
      alternatives.some((step) => METHOD_FORMS.has(step)),
  ],
  [
    TOTP_STEP,
    (alternatives: readonly string[]) => isFactorWithoutSwitch({ step: TOTP_STEP, alternatives }),
  ],
]);

/**
 * The screen registered for `step`, or none: none also for a step whose
 * screen needs its params (`NEEDS_PARAMS`) when the read's `params` hold none
 * for it, and for a step a screen shows in one use alone (`SHOWN_ONLY`) when
 * the read's `alternatives` say it is another. Both are required, so the
 * loader, the route and the renderer, which each ask, decide alike.
 */
export function screenFor(
  step: string,
  params: StepParams | undefined,
  alternatives: readonly string[]
): CeremonyScreen | undefined {
  if (NEEDS_PARAMS.has(step) && params?.[step as keyof StepParams] === undefined) return undefined;
  if (SHOWN_ONLY.get(step)?.(alternatives) === false) return undefined;
  return SCREENS.get(step);
}
