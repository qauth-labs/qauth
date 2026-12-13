/**
 * The refusal of an admin's change of an account through the admin API's
 * account operations (`users.create`, `users.update`, `users.disable`,
 * `users.enable`; ADR-020 §3, issue #1322), answered as a problem document
 * (`api-conventions/error-classes.ts`).
 *
 * Kept free of imports so the error registry, and with it the error handler,
 * can load it without loading a route.
 */

/**
 * Why an account is not changed as the call asks:
 *
 * - `service_account`: it is a service account's account (#522), marked or
 *   bound. The service account is switched, and its names are its own,
 *   through its own path.
 * - `administrator`: it holds an admin grant that is not revoked. Disabling
 *   or enabling an admin is the administration's own matter, under the
 *   two-admin rule (#521), which a switch of the account would bypass.
 * - `mail_unavailable`: the realm cannot send mail from this server, so the
 *   invitation would reach nobody: it has no transport, or this server
 *   cannot open its secret (an `admin` node split from the `api` role). Set
 *   the realm's mail transport, or create the account without an address.
 */
export type AccountAdministrationRefusal = 'service_account' | 'administrator' | 'mail_unavailable';

const MESSAGES: Readonly<Record<AccountAdministrationRefusal, string>> = Object.freeze({
  service_account:
    "The account is a service account's: change the service account through its own operations instead.",
  administrator:
    'The account holds an admin grant: an admin is disabled or enabled through the admin operations, under the two-admin rule.',
  mail_unavailable:
    'The realm cannot send mail from this server, so the invitation would reach no one: set its mail transport first, or create the account without an address.',
});

/**
 * An account change the admin API does not make as the account or the realm
 * stands: `409`, the `conflict` problem document. Nothing is changed, and no
 * approval is filed for it.
 */
export class AccountAdministrationConflictError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(readonly refusal: AccountAdministrationRefusal) {
    super(MESSAGES[refusal]);
    this.name = 'AccountAdministrationConflictError';
  }
}
