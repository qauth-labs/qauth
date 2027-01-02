/**
 * Why the credential service gives no credential (ADR-014 §9, #1716).
 *
 * What asks for credentials acts on the code: it asks the person for an approval,
 * tries again or gives up. So the list is closed, and a rule that refuses for a new
 * reason adds its code here.
 */

/**
 * The refusals that say what stands in the way, as the `code` of the problem
 * document and the `reason` of the record have them:
 *
 * - `resource_outside_ceiling`, `permission_outside_ceiling`: the token does not
 *   hold it. An approval of the person can.
 * - `outside_registered_rights`: an operator did not register the agent type for it,
 *   or does not any more. No approval lifts that.
 * - `no_identity`: there is no identity on the platform to get the credential from.
 * - `binding_not_assigned`: the agent's identity there is not assigned to the
 *   agent's present owner.
 * - `account_not_listed`: the resource is on an account the agent's owner did not
 *   list.
 * - `approval_only`: the owner keeps the resource closed until they approve.
 * - `upstream_unavailable`: the platform did not answer, does not know the resource,
 *   takes no more calls for now, or gave something that cannot be handed out.
 */
export const CREDENTIAL_REFUSAL_CODES = [
  'resource_outside_ceiling',
  'permission_outside_ceiling',
  'outside_registered_rights',
  'no_identity',
  'binding_not_assigned',
  'account_not_listed',
  'approval_only',
  'upstream_unavailable',
] as const;

export type CredentialRefusalCode = (typeof CREDENTIAL_REFUSAL_CODES)[number];

/**
 * Every `reason` a refused request is recorded with: the codes above, and those
 * whose answer has a code of its own already, as any other endpoint's.
 *
 * - `empty_list`, `several_installations`: the request cannot be made so (`422`).
 * - the others: the access token is not taken (`401`). It is for another audience;
 *   the ledger has no row of it; its row is revoked, or names another key; it expired
 *   while the request waited; or the person or the client no longer stands behind it.
 * - `caller_gone`: whoever asked hung up, and nobody reads an answer.
 */
export const CREDENTIAL_REFUSAL_REASONS = [
  ...CREDENTIAL_REFUSAL_CODES,
  'empty_list',
  'several_installations',
  'caller_gone',
  'token_for_another_audience',
  'token_unknown',
  'token_revoked',
  'token_expired',
  'token_of_another_key',
  'token_holder_refused',
] as const;

export type CredentialRefusalReason =
  (typeof CREDENTIAL_REFUSAL_REASONS)[number];

/** Whether the problem document of a refusal for `reason` has it as its `code`. */
export const isCredentialRefusalCode = (
  reason: CredentialRefusalReason
): reason is CredentialRefusalCode =>
  (CREDENTIAL_REFUSAL_CODES as readonly string[]).includes(reason);
