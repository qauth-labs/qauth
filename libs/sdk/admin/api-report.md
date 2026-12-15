# API report: `@qauth-labs/admin`

Every name each entry point exports. `src/api-report.test.ts` compares this
list with the entry points and fails when they differ, so a change to the
public API always changes this file in the same pull request. A name marked
`(type)` exists only for TypeScript.

## `@qauth-labs/admin`

The admin API client (`src/index.ts`). It imports `jose` and nothing else.
The operations, their requests and their answers are generated from the
admin API's OpenAPI document (`src/generated/`); a new operation of the API
adds no name here, only a function of `AdminClient` and an entry of
`AdminOperations`.

- `AccessTokenAuth` (type)
- `ADMIN_API_VERSION`
- `ADMIN_AUDIENCE`
- `ADMIN_SCOPES`
- `AdminApiError`
- `AdminAuth` (type)
- `AdminClient` (type)
- `AdminClientOptions` (type)
- `AdminConfigurationError`
- `AdminError`
- `AdminOperationFunctions` (type)
- `AdminOperationId` (type)
- `AdminOperations` (type)
- `AdminResponseError`
- `AdminResult` (type)
- `AdminSchemas` (type)
- `AdminScope` (type)
- `AdminTokenError`
- `Approval` (type)
- `ApprovalError`
- `ApprovalErrorReason` (type)
- `CallInit` (type)
- `CLIENT_ASSERTION_ALGORITHMS`
- `ConfigurationErrorCode` (type)
- `createAdminClient`
- `DPOP_ALGORITHMS`
- `DpopAlgorithm` (type)
- `DpopKey` (type)
- `dpopProof`
- `DpopProofRequest` (type)
- `FetchLike` (type)
- `FiledApproval` (type)
- `generateDpopKey`
- `importDpopKey`
- `isSecurityOperation`
- `ListOperation` (type)
- `ListRequest` (type)
- `OperationData` (type)
- `OperationOutcome` (type)
- `OperationRequest` (type)
- `Page` (type)
- `pages`
- `paginate`
- `PendingApproval` (type)
- `PrivateKeyJwtAuth` (type)
- `ProblemField` (type)
- `SecurityCallInit` (type)
- `TokenErrorCode` (type)
- `WaitForApprovalOptions` (type)
- `WorkloadTokenAuth` (type)
