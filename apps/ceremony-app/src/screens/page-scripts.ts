import {
  APPROVAL_SCRIPT_URL,
  CHALLENGE_SCRIPT_URL,
  CONSENT_SCRIPT_URL,
  DEVICE_CODE_SCRIPT_URL,
  DEVICE_CONFIRM_SCRIPT_URL,
  HOSTED_CHALLENGE_SCRIPT_URL,
  PASSKEY_SCRIPT_URL,
  PROFILE_SCRIPT_URL,
  RECOVERY_CODES_SCRIPT_URL,
  RESEND_SCRIPT_URL,
  SELECT_ACCOUNT_SCRIPT_URL,
  SIGN_IN_SCRIPT_URL,
  SIGN_OUT_SCRIPT_URL,
  WALLET_SCRIPT_URL,
} from '../enhance/scripts';
import { ADMIN_ENROLMENT_STEP } from './admin-enrolment/steps';
import { APPROVAL_STEP } from './approval/steps';
import { CONSENT_STEP } from './consent/steps';
import { DEVICE_CODE_STEP, DEVICE_CONFIRM_STEP } from './device/steps';
import { LOGOUT_CONFIRM_STEP } from './logout/steps';
import { PROFILE_STEP } from './profile/steps';
import { RECOVERY_CODE_STEP, RECOVERY_CODES_STEP } from './recovery/steps';
import { TOTP_STEP, WEBAUTHN_GET_STEP } from './reset/steps';
import { SELECT_ACCOUNT_STEP } from './select-account/steps';
import { ACCOUNT_SETUP_STEP } from './setup/steps';
import {
  IDENTIFIER_STEP,
  PASSWORD_RESET_STEP,
  PASSWORD_STEP,
  UPSTREAM_STEP,
} from './sign-in/steps';
import {
  CAPTCHA_STEP,
  EMAIL_CODE_STEP,
  NEW_PASSWORD_STEP,
  WEBAUTHN_CREATE_STEP,
} from './sign-up/steps';
import { TOTP_SETUP_STEP } from './totp/steps';
import { UPSTREAM_LINK_STEP } from './upstream/steps';
import { WALLET_PRESENTATION_STEP, WALLET_RESULT_STEP } from './wallet/steps';

/**
 * The steps whose pages load the sign-in script (`enhance/sign-in.js`): the
 * sign-in screens' (#619); the consent's (#630), whose page names the
 * signed-in account once the script has read it; and the sign-up screens'
 * (#644): the passkey-first offer's address form, the code (its address, its
 * resend's wait) and the new password (its account); and "use a recovery
 * code" (#650): its account, and a throttled answer's wait; and the password
 * reset's own (#645): "Forgot password" and the factor page, whose answers
 * show a throttled answer's wait; and the TOTP screens (#654): the account
 * they name, the set-up's key as text, and a throttled answer's wait; and
 * the account set-up's (#1388): the address its password is for; and the
 * approval's and the admin enrolment's (#622): the request an approval
 * approves, which the approval script draws, and the user entity of the
 * admin's first passkey; and both send their passkey's answer through it;
 * and the page of a refused upstream sign-in, whose address form is the
 * identifier page's; and the page that links an upstream account, which names
 * the account at the provider.
 *
 * Never the `recovery_codes` step's: the sign-in script reads the personal
 * data, which there takes the set's codes. Its page loads its own script.
 */
const SIGN_IN_SCRIPT_STEPS: ReadonlySet<string> = new Set([
  IDENTIFIER_STEP,
  PASSWORD_STEP,
  CONSENT_STEP,
  WEBAUTHN_CREATE_STEP,
  EMAIL_CODE_STEP,
  NEW_PASSWORD_STEP,
  RECOVERY_CODE_STEP,
  PASSWORD_RESET_STEP,
  WEBAUTHN_GET_STEP,
  TOTP_STEP,
  TOTP_SETUP_STEP,
  ACCOUNT_SETUP_STEP,
  APPROVAL_STEP,
  ADMIN_ENROLMENT_STEP,
  UPSTREAM_STEP,
  UPSTREAM_LINK_STEP,
]);

/** A script the page names in its head: a file of the realm origin, deferred. */
export interface PageScript {
  readonly src: string;
  readonly defer: true;
}

/**
 * The steps whose pages hold a passkey control (#652): their own, the
 * account set-up's (#1388), the approval's and the admin enrolment's (#622),
 * and any page whose read offers `webauthn_get` beside its step, which "Try
 * another way" lists.
 */
const PASSKEY_STEPS: ReadonlySet<string> = new Set([
  WEBAUTHN_GET_STEP,
  WEBAUTHN_CREATE_STEP,
  ACCOUNT_SETUP_STEP,
  APPROVAL_STEP,
  ADMIN_ENROLMENT_STEP,
]);

/**
 * The scripts the page of `step` names in its head, beside the theme's, which
 * every page names: the sign-in script for the steps above, and after it the
 * passkey script (`enhance/passkey.js`, #652) on a page with a passkey
 * control (a passkey step's, or one whose `alternatives` offer
 * `webauthn_get`), and the resend timer (`enhance/resend.js`) on the
 * `email_code` page; the bot
 * challenge's (`enhance/challenge.js`) for the `captcha` step, or, when its
 * page frames a hosted provider's challenge (`framesChallenge`, #1021), the
 * hosted challenge's (`enhance/hosted-challenge.js`); the sign-out
 * script (`enhance/sign-out.js`) for the `logout_confirm` step; the account
 * chooser's (`enhance/select-account.js`, #658) for the `select_account`
 * step; the recovery
 * codes script (`enhance/recovery-codes.js`) alone for the `recovery_codes`
 * step (#650); the approval script (`enhance/approval.js`, #622) after the
 * sign-in and passkey scripts on the `approval` step's page; the wallet script
 * (`enhance/wallet.js`, #620) after the sign-in script on the pages that wait
 * for a wallet and say how it ended; the device code's
 * (`enhance/device-code.js`) and the device confirmation's
 * (`enhance/device-confirm.js`, #661), each after the sign-in script on its
 * step's page; the consent's (`enhance/consent.js`) after the sign-in script on
 * the `consent` step's, and before the device confirmation's own; the profile script (`enhance/profile.js`, #1506) before the
 * sign-in script, which sends its answer, on the `profile` step's; and none for any other. The start page's route asks for them only when the app shows a
 * screen for the step; its error page loads the copy script alone.
 */
export function pageScripts(
  step: string,
  alternatives: readonly string[] = [],
  framesChallenge = false
): readonly PageScript[] {
  if (step === APPROVAL_STEP) {
    return [
      { src: SIGN_IN_SCRIPT_URL, defer: true },
      { src: PASSKEY_SCRIPT_URL, defer: true },
      { src: APPROVAL_SCRIPT_URL, defer: true },
    ];
  }
  if (step === EMAIL_CODE_STEP) {
    return [
      { src: SIGN_IN_SCRIPT_URL, defer: true },
      { src: RESEND_SCRIPT_URL, defer: true },
    ];
  }
  if (step === PROFILE_STEP) {
    return [
      { src: PROFILE_SCRIPT_URL, defer: true },
      { src: SIGN_IN_SCRIPT_URL, defer: true },
    ];
  }
  if (step === WALLET_PRESENTATION_STEP || step === WALLET_RESULT_STEP) {
    return [
      { src: SIGN_IN_SCRIPT_URL, defer: true },
      { src: WALLET_SCRIPT_URL, defer: true },
    ];
  }
  if (step === DEVICE_CODE_STEP) {
    return [
      { src: SIGN_IN_SCRIPT_URL, defer: true },
      { src: DEVICE_CODE_SCRIPT_URL, defer: true },
    ];
  }
  if (step === DEVICE_CONFIRM_STEP) {
    return [
      { src: SIGN_IN_SCRIPT_URL, defer: true },
      // Before the script that lets Continue go: it must be there to hold it.
      { src: CONSENT_SCRIPT_URL, defer: true },
      { src: DEVICE_CONFIRM_SCRIPT_URL, defer: true },
    ];
  }
  if (step === CONSENT_STEP) {
    return [
      { src: SIGN_IN_SCRIPT_URL, defer: true },
      { src: CONSENT_SCRIPT_URL, defer: true },
    ];
  }
  if (SIGN_IN_SCRIPT_STEPS.has(step)) {
    return PASSKEY_STEPS.has(step) || alternatives.includes(WEBAUTHN_GET_STEP)
      ? [
          { src: SIGN_IN_SCRIPT_URL, defer: true },
          { src: PASSKEY_SCRIPT_URL, defer: true },
        ]
      : [{ src: SIGN_IN_SCRIPT_URL, defer: true }];
  }
  if (step === CAPTCHA_STEP) {
    return [
      {
        src: framesChallenge
          ? HOSTED_CHALLENGE_SCRIPT_URL
          : CHALLENGE_SCRIPT_URL,
        defer: true,
      },
    ];
  }
  if (step === LOGOUT_CONFIRM_STEP)
    return [{ src: SIGN_OUT_SCRIPT_URL, defer: true }];
  if (step === SELECT_ACCOUNT_STEP)
    return [{ src: SELECT_ACCOUNT_SCRIPT_URL, defer: true }];
  if (step === RECOVERY_CODES_STEP)
    return [{ src: RECOVERY_CODES_SCRIPT_URL, defer: true }];
  return [];
}
