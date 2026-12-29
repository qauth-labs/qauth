import type {
  Interaction,
  StepParams,
} from '@qauth-labs/shared-interaction-client';
import type { ComponentType } from 'react';

import type { PageBrand } from '../brand';
import { AdminEnrolmentScreen } from './admin-enrolment/admin-enrolment-screen';
import { ADMIN_ENROLMENT_STEP } from './admin-enrolment/steps';
import { ApprovalScreen } from './approval/approval-screen';
import { APPROVAL_STEP } from './approval/steps';
import { ConsentScreen } from './consent/consent-screen';
import { CONSENT_STEP } from './consent/steps';
import { DeviceCodeScreen } from './device/code-screen';
import { DeviceConfirmScreen } from './device/confirm-screen';
import { DEVICE_CODE_STEP, DEVICE_CONFIRM_STEP } from './device/steps';
import { LogoutConfirmScreen } from './logout/logout-confirm-screen';
import { LOGOUT_CONFIRM_STEP } from './logout/steps';
import { PasskeyCreateScreen } from './passkey/enrol-screen';
import { PasskeyGetScreen } from './passkey/passkey-screen';
import { ProfileScreen } from './profile/profile-screen';
import { PROFILE_STEP } from './profile/steps';
import { RecoveryCodeScreen } from './recovery/recovery-code-screen';
import { RecoveryCodesScreen } from './recovery/recovery-codes-screen';
import { RECOVERY_CODE_STEP, RECOVERY_CODES_STEP } from './recovery/steps';
import { ForgotPasswordScreen } from './reset/forgot-password-screen';
import { TOTP_STEP, WEBAUTHN_GET_STEP } from './reset/steps';
import { SelectAccountScreen } from './select-account/select-account-screen';
import { SELECT_ACCOUNT_STEP } from './select-account/steps';
import { AccountSetupScreen } from './setup/account-setup-screen';
import { ACCOUNT_SETUP_STEP } from './setup/steps';
import { IdentifierScreen } from './sign-in/identifier-screen';
import { PasswordScreen } from './sign-in/password-screen';
import {
  IDENTIFIER_STEP,
  PASSWORD_RESET_STEP,
  PASSWORD_STEP,
  UPSTREAM_STEP,
} from './sign-in/steps';
import { ChallengeScreen } from './sign-up/challenge-screen';
import { CodeScreen } from './sign-up/code-screen';
import { NewPasswordScreen } from './sign-up/new-password-screen';
import {
  CAPTCHA_STEP,
  EMAIL_CODE_STEP,
  NEW_PASSWORD_STEP,
  WEBAUTHN_CREATE_STEP,
} from './sign-up/steps';
import { TotpSetupScreen } from './totp/setup-screen';
import { TOTP_SETUP_STEP } from './totp/steps';
import { TotpScreen } from './totp/totp-screen';
import { UPSTREAM_LINK_STEP } from './upstream/steps';
import { UpstreamLinkScreen } from './upstream/upstream-link-screen';
import { UpstreamScreen } from './upstream/upstream-screen';
import { WalletPresentationScreen } from './wallet/presentation-screen';
import { WalletResultScreen } from './wallet/result-screen';
import {
  WALLET_LINK_STEP,
  WALLET_PRESENTATION_STEP,
  WALLET_RESULT_STEP,
  WALLET_STEP,
} from './wallet/steps';
import { WalletLinkScreen } from './wallet/wallet-link-screen';
import { WalletScreen } from './wallet/wallet-screen';

/** What a screen is given: the interaction id of the page's path and the step read. */
export interface ScreenProps {
  /** The interaction id, as the page's path carried it and the step read accepted it. */
  readonly interactionId: string;
  /** The interaction as its current step shows it: no personal data. */
  readonly interaction: Interaction;
  /**
   * The realm's brand, which the shell draws around the screen. A screen takes
   * one thing of it: the realm's own heading of the sign-in page.
   */
  readonly brand?: Pick<PageBrand, 'title' | 'stringsLang'>;
  /**
   * The URL of the hosted bot challenge's frame on the challenge host
   * (`server/challenge-frame.ts`, #1021), when the step is a hosted challenge
   * the app can show there: the bot challenge's screen frames it. Unset for
   * every other step.
   */
  readonly challengeFrame?: string;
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
 * which a sign-in, a verification and a reset show too. The confirmation of
 * an RP-initiated logout (#708). "Use a recovery code" and "Save your
 * recovery codes" (#650). The password reset's own screens (#645): "Forgot
 * password", and the factor page that asks for the account's passkey or TOTP
 * code before its password is set again; its code and its new password are
 * the sign-up screens'. The passkey screens (#652): `webauthn_get` (the
 * passkey-first sign-in, the account's passkey after its password or a
 * recovery code, and the reset's factor page) and `webauthn_create` (a
 * registration's passkey-first offer, and the enrolment, offered or
 * required). The TOTP screens (#654): `totp` (a sign-in's code, and the
 * reset's factor page) and `totp_setup`. The set-up of an account an admin
 * created (#1388): `account_setup`, a password or a passkey. The approval of
 * a security operation (#622): `approval`, approved with a passkey or
 * declined; and the first passkey of an admin account the break-glass CLI
 * created: `admin_enrolment`. The wallet screens (#620): `wallet`, a sign-in
 * with a wallet's credential; `wallet_link`, a link of one to the signed-in
 * person's account; and, of both, `wallet_presentation`, the wait for the
 * wallet, and `wallet_result`, how it ended. The account chooser (#658):
 * `select_account`, for `prompt=select_account`. The device authorization
 * grant's (#661): `device_code`, the code entry, and `device_confirm`, the
 * confirmation, which the consent always follows. The upstream identity
 * providers' (#639, #670): `upstream`, a sign-in a provider did not complete,
 * and `upstream_link`, whether the identity it proved starts an account or
 * joins one. The person's profile details (#1506): `profile`, the fields of
 * the realm's user profile schema the person edits.
 *
 * `registry.test.ts` holds the map to the contract: every step the
 * Interaction API serves has a screen here, save the path markers.
 */
export const SCREENS: ReadonlyMap<string, CeremonyScreen> = new Map<
  string,
  CeremonyScreen
>([
  [IDENTIFIER_STEP, IdentifierScreen],
  [PASSWORD_STEP, PasswordScreen],
  [CONSENT_STEP, ConsentScreen],
  [EMAIL_CODE_STEP, CodeScreen],
  [NEW_PASSWORD_STEP, NewPasswordScreen],
  [CAPTCHA_STEP, ChallengeScreen],
  [WEBAUTHN_CREATE_STEP, PasskeyCreateScreen],
  [LOGOUT_CONFIRM_STEP, LogoutConfirmScreen],
  [RECOVERY_CODE_STEP, RecoveryCodeScreen],
  [RECOVERY_CODES_STEP, RecoveryCodesScreen],
  [PASSWORD_RESET_STEP, ForgotPasswordScreen],
  [WEBAUTHN_GET_STEP, PasskeyGetScreen],
  [TOTP_STEP, TotpScreen],
  [TOTP_SETUP_STEP, TotpSetupScreen],
  [ACCOUNT_SETUP_STEP, AccountSetupScreen],
  [APPROVAL_STEP, ApprovalScreen],
  [ADMIN_ENROLMENT_STEP, AdminEnrolmentScreen],
  [WALLET_STEP, WalletScreen],
  [WALLET_LINK_STEP, WalletLinkScreen],
  [WALLET_PRESENTATION_STEP, WalletPresentationScreen],
  [WALLET_RESULT_STEP, WalletResultScreen],
  [SELECT_ACCOUNT_STEP, SelectAccountScreen],
  [DEVICE_CODE_STEP, DeviceCodeScreen],
  [DEVICE_CONFIRM_STEP, DeviceConfirmScreen],
  [UPSTREAM_STEP, UpstreamScreen],
  [UPSTREAM_LINK_STEP, UpstreamLinkScreen],
  [PROFILE_STEP, ProfileScreen],
]);

/**
 * The steps whose screen draws from the read's params of the step itself: a
 * read without them is one the page cannot show, so it shows the error page.
 * The consent says what the person would allow from them, and never guesses;
 * the code how many digits it has and why it was sent, the new password the
 * length rule, the bot challenge its puzzle, and the account set-up what it
 * offers; the approval and the admin enrolment their passkey's options;
 * the wallet's wait and its result what they are about; and the device's
 * code how many letters it has, and its confirmation the code to compare;
 * and the upstream steps the providers they name; and the profile its
 * fields.
 */
const NEEDS_PARAMS: ReadonlySet<string> = new Set([
  CONSENT_STEP,
  EMAIL_CODE_STEP,
  NEW_PASSWORD_STEP,
  CAPTCHA_STEP,
  ACCOUNT_SETUP_STEP,
  APPROVAL_STEP,
  ADMIN_ENROLMENT_STEP,
  WALLET_PRESENTATION_STEP,
  WALLET_RESULT_STEP,
  DEVICE_CODE_STEP,
  DEVICE_CONFIRM_STEP,
  UPSTREAM_STEP,
  UPSTREAM_LINK_STEP,
  PROFILE_STEP,
]);

/**
 * The screen registered for `step`, or none: none also for a step whose
 * screen needs its params (`NEEDS_PARAMS`) when the read's `params` hold none
 * for it. Both are required, so the loader, the route and the renderer, which
 * each ask, decide alike.
 */
export function screenFor(
  step: string,
  params: StepParams | undefined
): CeremonyScreen | undefined {
  if (
    NEEDS_PARAMS.has(step) &&
    params?.[step as keyof StepParams] === undefined
  )
    return undefined;
  return SCREENS.get(step);
}
