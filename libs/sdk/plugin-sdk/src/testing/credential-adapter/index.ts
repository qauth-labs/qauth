/**
 * `@qauth-labs/plugin-sdk/testing/credential-adapter` — test support for
 * authors of credential adapters (#1657, EXPERIMENTAL): the contract test kit,
 * `checkCredentialAdapter`, which checks an adapter against the contract in any
 * test runner, on a platform the author brings.
 *
 * Never imported by another entry point: while the kit runs, it replaces the
 * global `fetch` and the `connect` of Node's sockets, and it refuses to run
 * with `NODE_ENV=production`.
 *
 * @packageDocumentation
 */
export { checkCredentialAdapter } from './kit.js';
export type {
  CredentialAdapterKitAnswerOptions,
  CredentialAdapterKitCredentialRequest,
  CredentialAdapterKitReport,
  CredentialAdapterKitScenario,
} from './scenario.js';
