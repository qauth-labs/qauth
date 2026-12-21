import type { AccountActions } from './account-actions';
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
 */
export const ACCOUNT_ACTIONS: AccountActions = Object.freeze({
  [PASSWORD_CHANGE_ACTION]: PASSWORD_CHANGE,
});
