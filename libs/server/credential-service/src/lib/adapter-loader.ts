import {
  CREDENTIAL_ADAPTER_CONTRACT,
  CREDENTIAL_ADAPTER_EXPORT,
  CREDENTIAL_ADAPTER_MANIFEST_FILE,
  type CredentialAdapter,
  type CredentialAdapterManifest,
  credentialAdapterManifestProblems,
  credentialAdapterProblems,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import {
  isMissingPluginPackage,
  MAX_PLUGIN_MANIFEST_BYTES,
  pluginExport,
  PluginPackageError,
  type PluginPackageProblem,
  readPluginManifest,
} from '@qauth-labs/server-federation';

/**
 * THE CREDENTIAL ADAPTERS OF A DEPLOYMENT (ADR-014 §9, ADR-019 Decision 12, #1716):
 * the npm packages that `AGENT_CREDENTIAL_ADAPTERS` lists, which the operator
 * installed. They follow the rules of the sign-in plugins: the manifest is read
 * before any code runs, a package loads only while `PLUGIN_API_ENABLED` is on, and
 * one that cannot be used stops the boot. None is QAuth's own, and no source of the
 * server names one.
 *
 * An adapter is trusted code that runs in the process, so the switches decide whose
 * code is imported at all, and the role of the process where.
 */

/** A listed package that is not loaded, and why. */
export interface SkippedCredentialAdapter {
  readonly package: string;
  readonly reason: 'plugin-api-off' | 'authority-tree-off';
}

/** An adapter whose code this process runs. */
export interface LoadedCredentialAdapter {
  /** The npm package it was loaded from. */
  readonly package: string;
  readonly adapter: CredentialAdapter;
}

export interface LoadCredentialAdaptersOptions {
  /** `AGENT_CREDENTIAL_ADAPTERS`, in order. */
  readonly packages: readonly string[];
  /** `AUTHORITY_TREE_ENABLED`: without it nobody could ask for a credential. */
  readonly authorityTreeEnabled: boolean;
  /** `PLUGIN_API_ENABLED`. */
  readonly pluginApiEnabled: boolean;
  /** Replaces the dynamic `import()`, for tests. */
  readonly importPackage?: (packageName: string) => Promise<unknown>;
  /** Replaces the reading of the installed package's manifest, for tests. */
  readonly readManifest?: (packageName: string) => Promise<string>;
}

export interface LoadedCredentialAdapters {
  /** By name, which is the one in the route and in an agent type's rights. */
  readonly adapters: ReadonlyMap<string, LoadedCredentialAdapter>;
  readonly skipped: readonly SkippedCredentialAdapter[];
}

/** A listed package cannot be used: the boot fails. */
export class CredentialAdapterPackageError extends Error {
  override readonly name = 'CredentialAdapterPackageError';
  readonly packageName: string;
  /** Every problem found, one sentence each. */
  readonly problems: readonly string[];

  constructor(packageName: string, problems: readonly string[]) {
    super(
      `The credential adapter package ${packageName} cannot be loaded:\n- ${problems.join('\n- ')}`
    );
    this.packageName = packageName;
    this.problems = Object.freeze([...problems]);
  }
}

const PACKAGE_PROBLEMS: Readonly<Record<PluginPackageProblem, string>> = {
  'not-installed':
    'it is not installed: install it with the deployment, or remove it from AGENT_CREDENTIAL_ADAPTERS',
  'no-manifest': `it ships no ${CREDENTIAL_ADAPTER_MANIFEST_FILE}, which the server reads before it runs its code: install a version of the adapter built for ${CREDENTIAL_ADAPTER_CONTRACT}`,
  'manifest-too-large': `its ${CREDENTIAL_ADAPTER_MANIFEST_FILE} is larger than ${MAX_PLUGIN_MANIFEST_BYTES} bytes`,
};

/** The first line of an error's message, for the operator's log. */
const firstLineOf = (error: unknown): string =>
  error instanceof Error
    ? (error.message.split('\n', 1)[0] ?? '')
    : 'the package threw a value that is no Error';

/**
 * Load the adapters of this deployment. With a switch off, nothing of a package is
 * read, and each is answered among `skipped`, for the boot to log why.
 *
 * @throws {CredentialAdapterPackageError} when a package is not installed, ships no
 *   manifest or one the server refuses, is written against another contract, fails
 *   as it is imported, exports no adapter or one that breaks the contract, is not
 *   what its manifest says, or has the name of an adapter before it
 */
export async function loadCredentialAdapters({
  packages,
  authorityTreeEnabled,
  pluginApiEnabled,
  importPackage = (packageName) => import(packageName),
  readManifest = (packageName) =>
    readPluginManifest(packageName, CREDENTIAL_ADAPTER_MANIFEST_FILE),
}: LoadCredentialAdaptersOptions): Promise<LoadedCredentialAdapters> {
  const skipped: SkippedCredentialAdapter[] = [];
  const manifests = new Map<string, CredentialAdapterManifest>();
  for (const packageName of packages) {
    // Strict `=== true`: these decide whether the code of a package runs at all.
    if (authorityTreeEnabled !== true)
      skipped.push({ package: packageName, reason: 'authority-tree-off' });
    else if (pluginApiEnabled !== true)
      skipped.push({ package: packageName, reason: 'plugin-api-off' });
    else
      manifests.set(packageName, await manifestOf(packageName, readManifest));
  }

  // Every manifest is checked first: one that is refused keeps all code from running.
  const packageOf = new Map<string, string>();
  for (const [packageName, { name }] of manifests) {
    const other = packageOf.get(name);
    if (other !== undefined)
      throw new CredentialAdapterPackageError(packageName, [
        `its name ${name} is the name of ${other}: two adapters cannot share one`,
      ]);
    packageOf.set(name, packageName);
  }
  const adapters = new Map<string, LoadedCredentialAdapter>();
  for (const [packageName, manifest] of manifests)
    adapters.set(manifest.name, {
      package: packageName,
      adapter: await importAdapter(packageName, manifest, importPackage),
    });
  return { adapters, skipped };
}

/** The log line of a skipped package. */
export function skippedCredentialAdapterMessage({
  package: packageName,
  reason,
}: SkippedCredentialAdapter): string {
  return reason === 'authority-tree-off'
    ? `The credential adapter ${packageName} is not loaded: the Authority Tree is off, and only its agents get credentials. Set AUTHORITY_TREE_ENABLED=true to load it, or remove it from AGENT_CREDENTIAL_ADAPTERS`
    : `The credential adapter ${packageName} is not loaded: the experimental plugin API is off. Set PLUGIN_API_ENABLED=true to load it, or remove it from AGENT_CREDENTIAL_ADAPTERS`;
}

async function manifestOf(
  packageName: string,
  readManifest: (packageName: string) => Promise<string>
): Promise<CredentialAdapterManifest> {
  const refused = (problem: string) =>
    new CredentialAdapterPackageError(packageName, [problem]);
  let text: string;
  try {
    text = await readManifest(packageName);
  } catch (error) {
    if (error instanceof PluginPackageError)
      throw refused(PACKAGE_PROBLEMS[error.problem]);
    throw refused(
      `its ${CREDENTIAL_ADAPTER_MANIFEST_FILE} cannot be read: ${firstLineOf(error)}`
    );
  }
  let manifest: unknown;
  try {
    manifest = JSON.parse(text);
  } catch {
    throw refused(`its ${CREDENTIAL_ADAPTER_MANIFEST_FILE} is not JSON`);
  }
  const problems = credentialAdapterManifestProblems(manifest);
  if (problems.length > 0)
    throw new CredentialAdapterPackageError(
      packageName,
      problems.map(
        (problem) =>
          `its ${CREDENTIAL_ADAPTER_MANIFEST_FILE} is refused: ${problem}`
      )
    );
  return manifest as CredentialAdapterManifest;
}

async function importAdapter(
  packageName: string,
  manifest: CredentialAdapterManifest,
  importPackage: (packageName: string) => Promise<unknown>
): Promise<CredentialAdapter> {
  let module: unknown;
  try {
    module = await importPackage(packageName);
  } catch (error) {
    throw new CredentialAdapterPackageError(packageName, [
      isMissingPluginPackage(error, packageName)
        ? PACKAGE_PROBLEMS['not-installed']
        : `importing it failed: ${firstLineOf(error)}`,
    ]);
  }
  const exported = pluginExport(module, CREDENTIAL_ADAPTER_EXPORT);
  if (exported === undefined)
    throw new CredentialAdapterPackageError(packageName, [
      `it exports no ${CREDENTIAL_ADAPTER_EXPORT}`,
    ]);
  const problems = credentialAdapterProblems(exported);
  if (problems.length > 0)
    throw new CredentialAdapterPackageError(packageName, problems);
  const adapter = exported as CredentialAdapter;
  const drift = (['name', 'deletable'] as const).filter(
    (member) => adapter[member] !== manifest[member]
  );
  if (drift.length > 0)
    throw new CredentialAdapterPackageError(packageName, [
      `its ${CREDENTIAL_ADAPTER_MANIFEST_FILE} does not describe its code (${drift.join(', ')}): build the package again and ship the manifest its build writes`,
    ]);
  return adapter;
}
