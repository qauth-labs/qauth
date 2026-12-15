import type { AccountActions } from './account-actions';

/**
 * The actions of the console's sections, by name (`account-actions.ts`).
 *
 * The shell (#684) ships the route, the runner and the fresh-authentication
 * challenge; each section that changes something adds its own action here as
 * it is built (ACC-04 to ACC-12): the password change, a passkey's removal,
 * the authenticator app, the sessions, the deletion. Until then the route
 * answers every name `404 unknown_action`.
 */
export const ACCOUNT_ACTIONS: AccountActions = Object.freeze({});
