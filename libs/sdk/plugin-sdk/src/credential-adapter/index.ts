/**
 * `@qauth-labs/plugin-sdk/credential-adapter` — what a credential adapter is
 * written against (#1657, ADR-014 §9): the contract
 * `qauth-credential-adapter/1-rc.0`. A credential adapter teaches QAuth one
 * outside platform, such as a code host, so that an agent gets a short-lived
 * credential there that can do only what the agent may.
 *
 * EXPERIMENTAL. It is one of the two contracts of QAuth's plugin API, the
 * experimental item `plugin-api` (ADR-018 §4): public and documented, but
 * outside the 1.0 stability promise, so it may change in a minor release. A
 * breaking change to anything this entry point exports raises
 * {@link CREDENTIAL_ADAPTER_CONTRACT_VERSION}, and QAuth does not load an
 * adapter written against another version.
 *
 * It holds the `CredentialAdapter` interface and the types it uses, the
 * contract's constants, its errors, the static checks, and the manifest a
 * package's build writes. The contract test kit is at
 * `@qauth-labs/plugin-sdk/testing/credential-adapter`.
 *
 * @packageDocumentation
 */
export type * from './adapter.js';
export * from './contract.js';
export {
  CredentialAdapterContractError,
  CredentialAdapterError,
  credentialAdapterErrorCode,
} from './errors.js';
export type { CredentialAdapterManifest } from './manifest.js';
export {
  credentialAdapterManifest,
  credentialAdapterManifestProblems,
} from './manifest.js';
export { credentialAdapterProblems } from './validate.js';
