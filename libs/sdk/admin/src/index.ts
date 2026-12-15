/**
 * `@qauth-labs/admin`: a typed client of the QAuth Admin API (#669, ADR-018
 * §6, ADR-019 Decision 7). The operations, their requests and their answers
 * are generated from the admin API's OpenAPI document; a small hand-written
 * layer authenticates as a service account (or sends the token a signed-in
 * admin's session holds), binds the token to a DPoP key,
 * pages through lists, throws typed errors and waits for human approvals.
 */
export {
  ADMIN_API_VERSION,
  type AdminOperationFunctions,
  type AdminOperations,
} from './generated/admin-api.js';
/** The types of the admin API's schemas, one per component of its document: `AdminSchemas.AdminRealm`. */
export type * as AdminSchemas from './generated/admin-types.js';
export {
  type AccessTokenAuth,
  ADMIN_AUDIENCE,
  ADMIN_SCOPES,
  type AdminAuth,
  type AdminScope,
  CLIENT_ASSERTION_ALGORITHMS,
  type PrivateKeyJwtAuth,
  type WorkloadTokenAuth,
} from './lib/auth.js';
export {
  type AdminClient,
  type AdminClientOptions,
  createAdminClient,
  isSecurityOperation,
  type WaitForApprovalOptions,
} from './lib/client.js';
export {
  DPOP_ALGORITHMS,
  type DpopAlgorithm,
  type DpopKey,
  dpopProof,
  type DpopProofRequest,
  generateDpopKey,
  importDpopKey,
} from './lib/dpop.js';
export {
  AdminApiError,
  AdminConfigurationError,
  AdminError,
  AdminResponseError,
  AdminTokenError,
  ApprovalError,
  type ApprovalErrorReason,
  type ConfigurationErrorCode,
  type ProblemField,
  type TokenErrorCode,
} from './lib/errors.js';
export {
  type ListOperation,
  type ListRequest,
  type Page,
  pages,
  paginate,
} from './lib/pagination.js';
export type {
  AdminOperationId,
  AdminResult,
  Approval,
  CallInit,
  FetchLike,
  FiledApproval,
  OperationData,
  OperationOutcome,
  OperationRequest,
  PendingApproval,
  SecurityCallInit,
} from './lib/types.js';
