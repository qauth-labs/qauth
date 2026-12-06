/**
 * The refusals of the admin API's realm lifecycle operations (ADR-019
 * Decisions 1 and 7, issue #694), answered as a problem document
 * (`api-conventions/error-classes.ts`).
 *
 * Kept free of imports so the error registry, and with it the error handler,
 * can load it without loading a route.
 */

/**
 * Why a realm lifecycle operation leaves the realm as it is:
 *
 * - `operator_realm`: the realm is the operator realm, whose admins
 *   administer every realm. It is never disabled or deleted.
 * - `issuer_host_permanent`: the host is the realm's issuer host. It is
 *   permanent (ADR-019 Decision 1), so no operation removes or changes it;
 *   it goes only with the realm.
 */
export type RealmLifecycleRefusal = 'operator_realm' | 'issuer_host_permanent';

const MESSAGES: Readonly<Record<RealmLifecycleRefusal, string>> = Object.freeze({
  operator_realm:
    'The realm is the operator realm, whose admins administer every realm: it is never disabled or deleted.',
  issuer_host_permanent:
    "The host is the realm's issuer host, which is permanent: no operation removes or changes it, and it goes only with the realm.",
});

/**
 * A realm lifecycle operation the realm does not allow as it stands: `409`,
 * the `conflict` problem document. Nothing changes, and no approval is filed
 * for it.
 */
export class RealmLifecycleConflictError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(readonly refusal: RealmLifecycleRefusal) {
    super(MESSAGES[refusal]);
    this.name = 'RealmLifecycleConflictError';
  }
}
