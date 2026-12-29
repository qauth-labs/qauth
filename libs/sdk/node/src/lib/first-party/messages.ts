import type { StepErrorOf, StepName, StepView } from './steps.js';

/**
 * The English message catalogue of the first-party steps (#717, ADR-017
 * Decision 13): what an app may show for each step, and for each error of a
 * step. An app that speaks other languages, or that has its own words,
 * translates by the same keys. Published as `messages.en.json` for backends in
 * other languages.
 */

/**
 * A key of {@link FIRST_PARTY_MESSAGES}: `<step>.title`, `<step>.error.<error>`
 * for each error the step can show, and a few of their own.
 *
 * @experimental
 */
export type FirstPartyMessageKey =
  | `${StepName}.title`
  | { [N in StepName]: `${N}.error.${StepErrorOf<N>}` }[StepName]
  | `new_password.reason.${'too_short' | 'too_long' | 'blocklisted' | 'too_weak'}`
  | `failed.${'session_expired' | 'throttled' | 'unavailable' | 'invalid_input' | 'web_refused'}`
  | 'redirect_to_web.title';

/**
 * The English messages. `{minLength}`, `{maxLength}`, `{length}` and
 * `{retryAfter}` stand for the members of the same name.
 *
 * @experimental
 */
export const FIRST_PARTY_MESSAGES: Readonly<
  Record<FirstPartyMessageKey, string>
> = Object.freeze({
  'identifier.title': 'Enter your email address',
  'identifier.error.invalid_format':
    'Enter a full email address, such as name@example.com.',
  'password.title': 'Enter your password',
  'password.error.invalid_credentials':
    'The email address or the password is not right.',
  'password.error.invalid_format':
    'Enter your email address and your password.',
  'email_code.title': 'Enter the {length}-digit code we emailed you',
  'email_code.error.invalid_credentials':
    'That code is not right. Check the latest email.',
  'email_code.error.code_expired': 'That code has expired. Ask for a new one.',
  'email_code.error.invalid_format': 'The code has {length} digits.',
  'new_password.title': 'Choose a new password',
  'new_password.error.password_rejected':
    'That password cannot be used. Choose another one.',
  'new_password.error.invalid_format':
    'Choose a password of {minLength} to {maxLength} characters.',
  'new_password.reason.too_short': 'Use at least {minLength} characters.',
  'new_password.reason.too_long': 'Use at most {maxLength} characters.',
  'new_password.reason.blocklisted':
    'This is your current password, a common one, or one that has appeared in a data breach.',
  'new_password.reason.too_weak': 'This password is too easy to guess.',
  'password_reset.title': 'Reset your password',
  'password_reset.error.invalid_format':
    'Enter a full email address, such as name@example.com.',
  'captcha.title': 'Checking that you are not a robot',
  'captcha.error.captcha_failed': 'The check did not pass. Try again.',
  'captcha.error.invalid_format': 'The check did not pass. Try again.',
  'webauthn_get.title': 'Sign in with your passkey',
  'webauthn_get.error.invalid_credentials':
    'That passkey did not work. Try again.',
  'webauthn_get.error.invalid_format': 'That passkey did not work. Try again.',
  'webauthn_create.title': 'Create a passkey',
  'webauthn_create.error.invalid_credentials':
    'The passkey was not created. Try again.',
  'webauthn_create.error.invalid_format':
    'Give the passkey a name of at most 64 characters.',
  'totp.title': 'Enter the code from your authenticator app',
  'totp.error.invalid_credentials':
    'That code is not right. Wait for the next one and try again.',
  'totp.error.invalid_format': 'The code has {length} digits.',
  'redirect_to_web.title': 'Continue in your browser',
  'failed.session_expired': 'Your sign-in has ended. Start again.',
  'failed.throttled': 'Too many attempts. Try again in {retryAfter} seconds.',
  'failed.unavailable': 'Sign-in is not available now. Try again in a moment.',
  'failed.invalid_input': 'Check your email address and your password.',
  'failed.web_refused':
    'The sign-in in your browser was not finished. Try again.',
});

/**
 * The messages of `view`, in English or from `catalogue`: its title, and
 * below it why the last answer was not accepted.
 *
 * @experimental
 */
export function firstPartyMessage(
  view: StepView,
  catalogue: Readonly<Record<string, string>> = FIRST_PARTY_MESSAGES
): { readonly title: string; readonly errors: readonly string[] } {
  const values = view as unknown as Record<string, unknown>;
  const message = (key: string): string =>
    (
      catalogue[key] ??
      FIRST_PARTY_MESSAGES[key as FirstPartyMessageKey] ??
      key
    ).replace(/\{([a-zA-Z]+)\}/g, (whole, name: string) =>
      typeof values[name] === 'number' ? String(values[name] as number) : whole
    );
  const reasons = view.type === 'new_password' ? (view.reasons ?? []) : [];
  return {
    title: message(`${view.type}.title`),
    errors:
      view.error === undefined
        ? []
        : reasons.length > 0
          ? reasons.map((reason) => message(`new_password.reason.${reason}`))
          : [message(`${view.type}.error.${view.error}`)],
  };
}
