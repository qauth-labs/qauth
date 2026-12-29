import type { AccountActions } from './account-actions';
import { ACCOUNT_DELETE, ACCOUNT_DELETE_ACTION } from './account-deletion';
import {
  ADDRESS_CHANGE_CONFIRM,
  ADDRESS_CHANGE_CONFIRM_ACTION,
  ADDRESS_CHANGE_START,
  ADDRESS_CHANGE_START_ACTION,
} from './addresses';
import {
  TOTP_CONFIRM,
  TOTP_CONFIRM_ACTION,
  TOTP_ENROL,
  TOTP_ENROL_ACTION,
  TOTP_REMOVE,
  TOTP_REMOVE_ACTION,
} from './authenticator-app';
import {
  CONNECTED_APP_REMOVE,
  CONNECTED_APP_REMOVE_ACTION,
} from './connected-apps';
import {
  LINKED_ACCOUNT_ADD,
  LINKED_ACCOUNT_ADD_ACTION,
  LINKED_ACCOUNT_REMOVE,
  LINKED_ACCOUNT_REMOVE_ACTION,
  WALLET_ADD,
  WALLET_ADD_ACTION,
  WALLET_REMOVE,
  WALLET_REMOVE_ACTION,
} from './linked-sign-ins';
import {
  PASSKEY_ADD,
  PASSKEY_ADD_ACTION,
  PASSKEY_REMOVE,
  PASSKEY_REMOVE_ACTION,
  PASSKEY_RENAME,
  PASSKEY_RENAME_ACTION,
} from './passkeys';
import { PROFILE_UPDATE, PROFILE_UPDATE_ACTION } from './profile';
import {
  RECOVERY_CODES_REGENERATE,
  RECOVERY_CODES_REGENERATE_ACTION,
} from './recovery-codes';
import {
  SECURITY_LOG_REPORT,
  SECURITY_LOG_REPORT_ACTION,
} from './security-log';
import {
  SESSION_END,
  SESSION_END_ACTION,
  SESSIONS_END_ALL,
  SESSIONS_END_ALL_ACTION,
  SESSIONS_END_OTHERS,
  SESSIONS_END_OTHERS_ACTION,
} from './sessions';
import { PASSWORD_CHANGE, PASSWORD_CHANGE_ACTION } from './sign-in-methods';

/**
 * The actions of the console's sections, by name (`account-actions.ts`).
 *
 * The shell (#684) ships the route, the runner and the fresh-authentication
 * challenge; each section that changes something adds its own action here as
 * it is built (ACC-04 to ACC-12). Any other name is answered
 * `404 unknown_action`.
 *
 * - `password.change` (#685): the sign-in and security section's password
 *   change (`sign-in-methods.ts`).
 * - `sessions.end`, `sessions.endOthers` and `sessions.endAll` (#688): the
 *   sessions section's ending of one session, signing out everywhere else,
 *   and signing out everywhere (`sessions.ts`).
 * - `passkeys.add`, `passkeys.rename` and `passkeys.remove` (#686): the
 *   passkeys page's set-up of a new passkey on the realm, and the rename and
 *   the removal of one (`passkeys.ts`).
 * - `totp.enrol`, `totp.confirm` and `totp.remove` (#687): the authenticator
 *   app page's set-up, its confirmation with a first code, and the removal
 *   of the app (`authenticator-app.ts`).
 * - `recoveryCodes.regenerate` (#687): the recovery codes page's new set,
 *   which stops the old one (`recovery-codes.ts`).
 * - `securityLog.report` (#689): the security log's "This wasn't me" on a
 *   sign-in (`security-log.ts`).
 * - `addressChange.start` and `addressChange.confirm` (#690): the address
 *   page's start of a change, which mails a code to the new address, and its
 *   completion with that code (`addresses.ts`).
 * - `profile.update` (#698): the profile section's change of the person's own
 *   details (`profile.ts`).
 * - `connectedApps.remove` (#691): the connected apps section's removal of an
 *   app's access (`connected-apps.ts`).
 * - `linkedAccounts.add`, `linkedAccounts.remove`, `wallets.add` and
 *   `wallets.remove` (#1507): the linked sign-ins page's link of an account at
 *   another provider or of a wallet, on the realm, and the removal of one
 *   (`linked-sign-ins.ts`).
 * - `account.delete` (#692): the account deletion page's deletion, which ends
 *   the console's sign-in with the account (`account-deletion.ts`).
 */
export const ACCOUNT_ACTIONS: AccountActions = Object.freeze({
  [PASSWORD_CHANGE_ACTION]: PASSWORD_CHANGE,
  [SESSION_END_ACTION]: SESSION_END,
  [SESSIONS_END_OTHERS_ACTION]: SESSIONS_END_OTHERS,
  [SESSIONS_END_ALL_ACTION]: SESSIONS_END_ALL,
  [PASSKEY_ADD_ACTION]: PASSKEY_ADD,
  [PASSKEY_RENAME_ACTION]: PASSKEY_RENAME,
  [PASSKEY_REMOVE_ACTION]: PASSKEY_REMOVE,
  [TOTP_ENROL_ACTION]: TOTP_ENROL,
  [TOTP_CONFIRM_ACTION]: TOTP_CONFIRM,
  [TOTP_REMOVE_ACTION]: TOTP_REMOVE,
  [RECOVERY_CODES_REGENERATE_ACTION]: RECOVERY_CODES_REGENERATE,
  [SECURITY_LOG_REPORT_ACTION]: SECURITY_LOG_REPORT,
  [ADDRESS_CHANGE_START_ACTION]: ADDRESS_CHANGE_START,
  [ADDRESS_CHANGE_CONFIRM_ACTION]: ADDRESS_CHANGE_CONFIRM,
  [PROFILE_UPDATE_ACTION]: PROFILE_UPDATE,
  [CONNECTED_APP_REMOVE_ACTION]: CONNECTED_APP_REMOVE,
  [LINKED_ACCOUNT_ADD_ACTION]: LINKED_ACCOUNT_ADD,
  [LINKED_ACCOUNT_REMOVE_ACTION]: LINKED_ACCOUNT_REMOVE,
  [WALLET_ADD_ACTION]: WALLET_ADD,
  [WALLET_REMOVE_ACTION]: WALLET_REMOVE,
  [ACCOUNT_DELETE_ACTION]: ACCOUNT_DELETE,
});
