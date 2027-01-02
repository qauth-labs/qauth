import { configJsonSchemaProblems } from '../lib/config-json-schema.js';
import { configSchemaDocument } from '../lib/config-schema-document.js';
import { AuthMethodContractError } from '../lib/errors.js';
import { authMethodSecretPaths } from '../lib/secret-members.js';
import type { CredentialAdapter } from './adapter.js';
import {
  CREDENTIAL_ADAPTER_CONTRACT,
  CREDENTIAL_ADAPTER_EXPORT,
} from './contract.js';
import { CredentialAdapterContractError } from './errors.js';
import {
  credentialAdapterContractProblems,
  credentialAdapterDeletableProblems,
  credentialAdapterNameProblems,
  credentialAdapterProblems,
} from './validate.js';

/**
 * THE MANIFEST OF A CREDENTIAL ADAPTER'S PACKAGE (#1657, EXPERIMENTAL): what
 * the adapter is, as data, shipped beside its code as `qauth-plugin.json` at
 * the package's root. QAuth reads it before it runs any code of the package,
 * and does not load a package whose manifest it refuses.
 *
 * It has no format id of its own, as a sign-in method's manifest has: its
 * members are part of the contract, so `contract` is their version too.
 *
 * @experimental
 */

/**
 * The manifest. {@link credentialAdapterManifest} makes it from the package's
 * exports; none of it is written by hand.
 *
 * @experimental
 */
export interface CredentialAdapterManifest {
  /** The contract the adapter is written against. */
  readonly contract: typeof CREDENTIAL_ADAPTER_CONTRACT;
  /** The adapter's `name`. */
  readonly name: string;
  /**
   * The adapter's `deletable`. With `false`, nothing ends a credential before it
   * expires, which an operator should know before the adapter runs.
   */
  readonly deletable: boolean;
  /**
   * The JSON Schema (2020-12) of the config an operator writes, as Zod writes
   * it for the input of the adapter's `configSchema`.
   */
  readonly configSchema: Readonly<Record<string, unknown>>;
}

const MANIFEST_MEMBERS: ReadonlySet<string> = new Set([
  'contract',
  'name',
  'deletable',
  'configSchema',
]);

/**
 * The manifest of the package whose exports are `plugin`: what its build writes
 * to `qauth-plugin.json`.
 *
 * ```ts
 * // build-manifest.ts, run once the package is compiled
 * import { writeFileSync } from 'node:fs';
 * import {
 *   CREDENTIAL_ADAPTER_MANIFEST_FILE,
 *   credentialAdapterManifest,
 * } from '@qauth-labs/plugin-sdk/credential-adapter';
 * import * as plugin from './index.js';
 *
 * writeFileSync(
 *   CREDENTIAL_ADAPTER_MANIFEST_FILE,
 *   `${JSON.stringify(credentialAdapterManifest(plugin), null, 2)}\n`
 * );
 * ```
 *
 * @param plugin the package's exports, `credentialAdapter` among them
 * @throws CredentialAdapterContractError when the adapter fails its static
 *   checks, or its config schema marks a secret or holds a part that cannot be
 *   checked from JSON Schema
 * @experimental
 */
export function credentialAdapterManifest(
  plugin: Readonly<Record<string, unknown>>
): CredentialAdapterManifest {
  const exported = plugin[CREDENTIAL_ADAPTER_EXPORT];
  if (exported === undefined) {
    throw new CredentialAdapterContractError('The package', [
      `it must export ${CREDENTIAL_ADAPTER_EXPORT}`,
    ]);
  }
  const problems = credentialAdapterProblems(exported);
  if (problems.length > 0) {
    throw new CredentialAdapterContractError(
      'The credential adapter',
      problems
    );
  }
  const { name, deletable, configSchema } = exported as CredentialAdapter;
  const subject = `The manifest of ${name}`;
  // First: it says which part of the schema has no JSON Schema form.
  const secrets = secretMemberProblems(name, configSchema);
  if (secrets.length > 0)
    throw new CredentialAdapterContractError(subject, secrets);
  const config = configSchemaDocument(configSchema);
  // As the file will hold it, whatever the metadata of the schema holds.
  const manifest = JSON.parse(
    JSON.stringify({
      contract: CREDENTIAL_ADAPTER_CONTRACT,
      name,
      deletable,
      configSchema: config.document,
    })
  ) as CredentialAdapterManifest;
  const manifestProblems = [
    ...credentialAdapterManifestProblems(manifest),
    ...config.problems,
  ];
  if (manifestProblems.length > 0)
    throw new CredentialAdapterContractError(subject, manifestProblems);
  return manifest;
}

/**
 * Every problem of `value`, the parsed `qauth-plugin.json` of a package, one
 * sentence each. A manifest of another contract, or of none, is refused for
 * that alone: what else it holds is another contract's.
 *
 * @experimental
 */
export function credentialAdapterManifestProblems(value: unknown): string[] {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return ['it is not an object'];
  }
  const manifest = value as Record<string, unknown>;
  const contract = credentialAdapterContractProblems(manifest['contract']);
  if (contract.length > 0) return contract;
  const { configSchema } = manifest;
  const schemaProblems = configJsonSchemaProblems(configSchema);
  return [
    ...Object.keys(manifest)
      .filter((member) => !MANIFEST_MEMBERS.has(member))
      .map(
        (member) =>
          `it holds ${JSON.stringify(member.slice(0, 64))}, which is no member of a manifest`
      ),
    ...credentialAdapterNameProblems(manifest['name']),
    ...credentialAdapterDeletableProblems(manifest['deletable']),
    ...schemaProblems,
    ...(schemaProblems.length === 0 && marksSecret(configSchema)
      ? [SECRET_IN_CONFIG]
      : []),
  ];
}

const SECRET_IN_CONFIG =
  "configSchema marks a member writeOnly: an adapter's config holds no secret, as QAuth would store and show it in the clear";

/**
 * The problems of the secret marks of a config schema, on its input and its
 * output side, and of a schema whose marks cannot be read.
 */
function secretMemberProblems(
  name: string,
  configSchema: CredentialAdapter['configSchema']
): readonly string[] {
  try {
    return authMethodSecretPaths({ type: name, configSchema }).length > 0
      ? [SECRET_IN_CONFIG]
      : [];
  } catch (error) {
    if (error instanceof AuthMethodContractError) return error.problems;
    throw error;
  }
}

/** Whether a JSON Schema marks any part of itself `writeOnly`. */
function marksSecret(node: unknown): boolean {
  if (typeof node !== 'object' || node === null) return false;
  return Object.entries(node).some(
    ([keyword, value]) =>
      (keyword === 'writeOnly' && value === true) || marksSecret(value)
  );
}
