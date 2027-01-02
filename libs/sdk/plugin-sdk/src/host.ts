/**
 * `@qauth-labs/plugin-sdk/host` — the host's half of the AuthMethod contract
 * (#599): what QAuth's server runs around a method, and what the contract
 * test kit runs the same way, so a method meets in its tests exactly what the
 * server does.
 *
 * - the engine's checks around the two calls it makes into a method
 *   (`startUpstreamStep`, `completeUpstreamStep`) and the host's binding check
 *   before it hands a callback its transaction (`presentedUpstreamBinding`,
 *   `upstreamBindingMatches`);
 * - the context a method is handed for one realm (`createAuthMethodContext`),
 *   over the host's egress client, signer and logger;
 * - the parameters a route handler sees (`authMethodParameters`);
 * - the registry's snapshot and route checks;
 * - what the server does with a plugin's manifest in place of its code
 *   (#950): its checks, the config checked against its JSON Schema, and the
 *   secret members of a config;
 * - what the answers of a credential adapter are held to (#1716), as the
 *   contract test kit holds them.
 *
 * EXPERIMENTAL, like the contract. A plugin does not import this entry point:
 * it needs only the main one and `@qauth-labs/plugin-sdk/testing`.
 *
 * @packageDocumentation
 */

export { readAnswer as readCredentialAdapterAnswer } from './credential-adapter/answers.js';
export {
  configJsonSchemaIssues,
  configJsonSchemaProblems,
  configWithSchemaDefaults,
  unknownConfigMembers,
} from './lib/config-json-schema.js';
export * from './lib/context.js';
export * from './lib/engine.js';
export { authMethodPluginManifestProblems } from './lib/manifest.js';
export { authMethodParameters } from './lib/parameters.js';
export {
  AUTH_METHOD_SECRET_SEGMENT_PATTERN,
  type AuthMethodSecretPath,
  authMethodSecretPaths,
  configMemberAt,
  configSpellsMemberOf,
  MAX_AUTH_METHOD_SECRET_LENGTH,
  MAX_AUTH_METHOD_SECRET_MEMBERS,
  type RepeatedSecretMember,
  repeatedSecretMembers,
  withConfigMembers,
  withoutConfigMembers,
} from './lib/secret-members.js';
export {
  authMethodSnapshot,
  authMethodTypeProblems,
  declaresAuthMethodContract,
  routeProblems,
} from './lib/validate.js';
