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
 * - `operator_realm_not_split`: the deployment is in simple mode, where the
 *   default realm is the operator realm. Adding a second realm splits the
 *   two (ADR-019 Decision 1): the operator-realm split
 *   (`realms.operator.split`) comes first.
 * - `operator_realm_split`: the operator realm is already a realm of its
 *   own, next to another realm, so there is nothing to split.
 * - `last_realm_beside_operator`: the realm is the only one beside the
 *   operator realm. Once split, a deployment keeps one, so the split is
 *   never undone and never runs again; the realm is not deleted.
 * - `default_realm`: the realm is the one the server creates at start when it
 *   is missing (#1836). Deleted, it would come back empty, with new keys, or
 *   stop the start when another realm has its host by then. It is deleted once
 *   the server is set up for another default realm.
 */
export type RealmLifecycleRefusal =
  | 'operator_realm'
  | 'issuer_host_permanent'
  | 'operator_realm_not_split'
  | 'operator_realm_split'
  | 'last_realm_beside_operator'
  | 'default_realm';

const MESSAGES: Readonly<Record<RealmLifecycleRefusal, string>> = Object.freeze(
  {
    operator_realm:
      'The realm is the operator realm, whose admins administer every realm: it is never disabled or deleted.',
    issuer_host_permanent:
      "The host is the realm's issuer host, which is permanent: no operation removes or changes it, and it goes only with the realm.",
    operator_realm_not_split:
      'The default realm is still the operator realm: split the operator realm from it first (realms.operator.split), which gives the operator realm a host of its own; realms are added after that.',
    operator_realm_split:
      'The operator realm is already a realm of its own, next to the deployment’s other realms: there is nothing to split.',
    last_realm_beside_operator:
      'The realm is the only realm beside the operator realm. Once the operator realm is split from the default realm, the deployment keeps a realm beside it: this one is not deleted.',
    default_realm:
      'The realm is the default realm, which the server creates at start when it is missing: deleted, it would come back empty, with new keys. To delete it, first set DEFAULT_REALM_NAME and JWT_ISSUER to another realm and its issuer, and restart the server.',
  }
);

/**
 * A realm lifecycle operation the realm does not allow as it stands: `409`,
 * the `conflict` problem document. Nothing changes, and no approval is filed
 * for it.
 */
export class RealmLifecycleConflictError extends Error {
  readonly refusal: RealmLifecycleRefusal;
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(refusal: RealmLifecycleRefusal) {
    super(MESSAGES[refusal]);
    this.refusal = refusal;
    this.name = 'RealmLifecycleConflictError';
  }
}
