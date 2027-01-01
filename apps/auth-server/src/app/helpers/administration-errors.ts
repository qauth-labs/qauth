/**
 * The refusals of the administration of admins through the admin API
 * (ADR-019 Decision 7, issue #1320), answered as a problem document
 * (`api-conventions/error-classes.ts`).
 *
 * Kept free of imports so the error registry, and with it the error handler,
 * can load it without loading a route.
 */

/**
 * Why an administration operation is refused as the realm or the account
 * stands:
 *
 * - `no_issuer`: the realm has no issuer, so no enrolment link can be built
 *   for it.
 * - `realm_disabled`: the realm is disabled, so its enrolment page signs no
 *   one in.
 * - `service_account`: the account is a service account's: it holds no
 *   credential, and is managed as a service account.
 * - `not_an_admin`: the account holds no admin grant, revoked or not (for
 *   `admins.delete`) or none that is not revoked (for a change of its
 *   credentials): it is an account of the realm, managed through the account
 *   operations.
 * - `holds_grants`: the account still holds an admin grant: each is removed
 *   first with `adminGrants.delete`, under the two-admin rule, which
 *   deleting the account would bypass.
 * - `agent_owner`: the account owns an agent, as `users.delete` refuses it
 *   (#1664).
 * - `grant_exists`: the account holds this role on this realm already.
 * - `role_in_use`: a grant names the custom role, a revoked one included,
 *   which the two-admin rule reads: the role is disabled instead.
 * - `role_disabled`: the custom role is disabled, so a grant of it gives
 *   nothing.
 * - `account_disabled`: the account is disabled, so its person could not
 *   sign in through a new enrolment link.
 * - `workload_trusted`: the realm's policies still trust a workload issuer to
 *   act as the service account, by its name: a later one of the same name
 *   would be acted as.
 */
export type AdministrationRefusal =
  | 'no_issuer'
  | 'realm_disabled'
  | 'service_account'
  | 'not_an_admin'
  | 'holds_grants'
  | 'agent_owner'
  | 'grant_exists'
  | 'role_in_use'
  | 'role_disabled'
  | 'account_disabled'
  | 'workload_trusted';

const MESSAGES: Readonly<Record<AdministrationRefusal, string>> = Object.freeze(
  {
    no_issuer:
      'The realm has no issuer, so no enrolment link can be built for it.',
    realm_disabled:
      'The realm is disabled: enable it before an admin enrols in it.',
    service_account:
      "The account is a service account's: it holds no credential, and the service account operations manage it.",
    not_an_admin:
      'The account holds no admin grant: it is managed through the account operations, not as an admin.',
    holds_grants:
      'The account still holds an admin grant: remove each one first with adminGrants.delete, under the two-admin rule.',
    agent_owner: 'The account owns an agent, so it is not deleted.',
    grant_exists: 'The account holds this role on this realm already.',
    role_in_use:
      'A grant names this role, a revoked one included, and the two-admin rule reads it: disable the role instead.',
    role_disabled:
      'The role is disabled: a grant of it gives nothing until it is enabled.',
    account_disabled:
      'The account is disabled: enable it before its person enrols through a new link.',
    workload_trusted:
      "The realm's policy admin.workloadIssuers still trusts an issuer to act as this service account: remove its entries first, or disable the service account.",
  }
);

/**
 * An administration operation refused as things stand: `409`, the `conflict`
 * problem document. Nothing is changed, and no approval is filed for it.
 */
export class AdministrationConflictError extends Error {
  readonly refusal: AdministrationRefusal;
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(refusal: AdministrationRefusal) {
    super(MESSAGES[refusal]);
    this.refusal = refusal;
    this.name = 'AdministrationConflictError';
  }
}
