import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  AUTHENTICATOR_APP_PATH,
  authenticatorAppOf,
  type ConsoleAuthenticatorApp,
  PREVIEW_TOTP_SECRET,
  TOTP_CONFIRM_ACTION,
  TOTP_ENROL_ACTION,
  TOTP_REMOVE_ACTION,
  TOTP_SECRET,
  totpConfirmedOf,
  totpConfirmInputOf,
  type TotpSetUp,
} from '../components/authenticator-app-data';
import { isDateTime } from '../components/recovery-codes-data';
import { type AccountAction, FreshSignInNeeded } from './account-actions';
import { AccountApiError, accountApiOf } from './account-api';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { FRESH_SIGN_IN_SECONDS } from './passkeys';
import { qrCodePathOf } from './qr-code';
import { currentRequest } from './request-context';

export { TOTP_CONFIRM_ACTION, TOTP_ENROL_ACTION, TOTP_REMOVE_ACTION };

/**
 * THE AUTHENTICATOR APP PAGE'S DATA AND ITS CHANGES (#687, ACC-07; ADR-020
 * §3, ADR-017 Decision 8): what `/security/authenticator-app` reads of the
 * account API (`account.signInMethods.get`), and its three changes, all on
 * the console's server. Each needs a recent sign-in with the account's
 * strongest factor, or one that used a recovery code in place of a lost one,
 * which the account API asks for itself (the runner's challenge), and each
 * refuses an act-chain token, which the console never holds.
 *
 * - Start (`account.totp.enrollment.create`): a new secret, which binds
 *   nothing yet. The console draws its `otpauth://` URI as a QR code here, on
 *   its server, and answers the page the secret, the code and when the
 *   set-up lapses: never the URI, which no link or address of the page
 *   carries. An account with an app, an unclaimed account and one with no
 *   address the app could show are refused (`conflict`). No mailed code is
 *   asked of a first factor: the account decides, never a channel (ADR-017
 *   Decision 8, amended 2026-11-08), so the API answers
 *   `emailCode: "not_required"` and the page sends none.
 * - Confirm (`account.totp.enrollment.confirm`): the first code binds the
 *   secret; a wrong one binds nothing (`invalid_code`) and counts on the
 *   account's failure ladder. The account's first factor beyond its password
 *   answers its first recovery codes, which the page shows once. The realm
 *   sends the "authenticator app added" notice.
 * - Remove (`account.totp.delete`): refuses the last second factor the realm
 *   requires of the account (`second_factor_required`); the realm sends the
 *   "authenticator app removed" notice.
 */

/**
 * The oldest sign-in a set-up starts with, in seconds: the account API asks
 * a recent sign-in of the confirmation as well, so three of its five minutes
 * are left to scan the code and type the first one.
 */
export const SET_UP_SIGN_IN_SECONDS = FRESH_SIGN_IN_SECONDS - 180;

/** The longest `otpauth://` URI the account contract answers. */
const OTPAUTH_URI_MAX_LENGTH = 1024;

/**
 * The account contract's `TotpEnrollment.otpauthUri` (`[!#-;=?-~]`): printable
 * ASCII but a space, `"`, `<` and `>`, spelled out.
 */
const OTPAUTH_URI =
  /^otpauth:\/\/totp\/[!#$%&'()*+,\-./0-9:;=?@A-Z[\\\]^_`a-z{|}~]+$/;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Whether the signed-in person's account has an authenticator app, from the
 * account API, on the server. A session that ended, or a token the API no
 * longer takes, sends the browser to the signed-out page; any other failure
 * fails the route, whose error state names the request's trace id and whose
 * cause goes to the log.
 */
export async function loadAuthenticatorApp(): Promise<ConsoleAuthenticatorApp> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  const api = accountApiOf(person.session, settings.accountApiUrl);
  let methods: unknown;
  try {
    ({ data: methods } = await api.call('GET', '/sign-in-methods'));
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    throw error;
  }
  const app = authenticatorAppOf(methods);
  if (app === undefined) {
    throw new Error(
      'the account API answered sign-in methods the console cannot read'
    );
  }
  return app;
}

/**
 * The set-up `enrollment`, the account API's answer to its start, as the
 * page shows it: the secret, its `otpauth://` URI drawn as a QR code (none
 * when it does not fit one: the secret as text still adds the app), and when
 * it lapses. Anything else is an answer the console cannot read.
 */
function setUpOf(enrollment: unknown): TotpSetUp {
  const secret = isRecord(enrollment) ? enrollment['secret'] : undefined;
  const uri = isRecord(enrollment) ? enrollment['otpauthUri'] : undefined;
  const expiresAt = isRecord(enrollment) ? enrollment['expiresAt'] : undefined;
  if (
    typeof secret !== 'string' ||
    !TOTP_SECRET.test(secret) ||
    typeof uri !== 'string' ||
    uri.length > OTPAUTH_URI_MAX_LENGTH ||
    !OTPAUTH_URI.test(uri) ||
    !isDateTime(expiresAt)
  ) {
    throw new Error(
      'the account API answered an enrolment the console cannot read'
    );
  }
  const qr = qrCodePathOf(uri);
  return { secret, ...(qr === undefined ? {} : { qr }), expiresAt };
}

/**
 * Start a set-up (`account.totp.enrollment.create`). A sign-in older than
 * {@link SET_UP_SIGN_IN_SECONDS} is asked to be renewed first
 * ({@link FreshSignInNeeded}), so the set-up can be confirmed before the
 * sign-in is too old for it; the account API asks for the account's
 * strongest factor itself. The action takes no input, so the runner keeps
 * nothing of the person's while the sign-in is on its way, and the shell's
 * resume answers the set-up to the page, on `/security/authenticator-app`
 * alone: no other page shows the key (`page`, #1838).
 */
export const TOTP_ENROL: AccountAction = {
  async run(api, _input, { signIn }) {
    const { authTime } = signIn;
    if (
      authTime !== undefined &&
      Math.floor(Date.now() / 1000) - authTime > SET_UP_SIGN_IN_SECONDS
    ) {
      throw new FreshSignInNeeded(SET_UP_SIGN_IN_SECONDS);
    }
    const { data } = await api.call('POST', '/totp/enrollment');
    return setUpOf(data);
  },
  page: AUTHENTICATOR_APP_PATH,
};

/**
 * Confirm the set-up with its first code (`account.totp.enrollment.confirm`).
 * A sign-in that grew too old meanwhile is refused, not kept for a new one
 * (`refusedOnChallenge`): the code would be stale once it came back, and the
 * page has forgotten the secret by then; the page offers to start again.
 */
export const TOTP_CONFIRM: AccountAction = {
  input: totpConfirmInputOf,
  async run(api, input) {
    const { code } = input as { readonly code: string };
    const { data } = await api.call('POST', '/totp/enrollment/confirm', {
      code,
    });
    const confirmed = totpConfirmedOf(data);
    if (confirmed === undefined) {
      throw new Error(
        'the account API answered a confirmation the console cannot read'
      );
    }
    return confirmed;
  },
  refusedOnChallenge: true,
};

/** Remove the account's authenticator app (`account.totp.delete`). */
export const TOTP_REMOVE: AccountAction = {
  async run(api) {
    await api.call('DELETE', '/totp');
    return { removed: true };
  },
};

/**
 * The set-up the checks' build shows by `?state=`, with a secret no account
 * holds, drawn here as a real set-up is: every other build drops it with the
 * route code that calls it.
 */
export function previewSetUp(): TotpSetUp {
  return setUpOf({
    secret: PREVIEW_TOTP_SECRET,
    otpauthUri: `otpauth://totp/Example%20Realm:person%40example.com?secret=${PREVIEW_TOTP_SECRET}&issuer=Example%20Realm&algorithm=SHA1&digits=6&period=30`,
    expiresAt: '2026-12-21T09:40:00Z',
  });
}
