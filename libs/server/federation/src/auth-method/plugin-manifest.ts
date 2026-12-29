import { open } from 'node:fs/promises';
import { findPackageJSON } from 'node:module';
import { dirname, join } from 'node:path';

import {
  AUTH_METHOD_CONTRACT,
  AUTH_METHOD_CONTRACT_NAME,
  AUTH_METHOD_PLUGIN_MANIFEST_FILE,
  type AuthMethodPluginManifest,
  UPSTREAM_OIDC_METHOD_ID,
} from '@qauth-labs/plugin-sdk';
import { authMethodPluginManifestProblems } from '@qauth-labs/plugin-sdk/host';

/**
 * THE PLUGINS, DESCRIBED (#950): what a plugin package says of itself in its
 * manifest, `qauth-plugin.json`, read without running any of its code.
 *
 * Every process that knows the deployment's plugins reads the manifests: the
 * packages `AUTH_METHOD_PLUGINS` lists, a package outside the server's
 * first-party list only while `PLUGIN_API_ENABLED` is on. A process that
 * serves the admin API needs no more: the id, the secret members and the
 * config's JSON Schema are data. It may hold the signer's keys, so the code
 * never runs there. A process that serves sign-in goes on to import the
 * packages (`loadAuthMethodPlugins`), and refuses one whose code is not what
 * its manifest says.
 *
 * A package that is not installed, ships no manifest or a malformed one, is
 * written against another contract version, takes a reserved name or repeats
 * another plugin's `id` or `type` fails the boot, before any code runs.
 *
 * @experimental
 */

/**
 * The largest manifest read, in bytes: a config schema is a few kilobytes.
 *
 * @experimental
 */
export const MAX_AUTH_METHOD_PLUGIN_MANIFEST_BYTES = 256 * 1024;

/**
 * Reads the text of a package's `qauth-plugin.json`, by package name. The
 * production one reads the file of the installed package; replaceable for
 * tests.
 *
 * @experimental
 */
export type ReadAuthMethodPluginManifest = (
  packageName: string
) => Promise<string>;

/**
 * One listed plugin as its manifest describes it: what the admin side knows
 * of it. It holds no function, so nothing of the plugin's code can be
 * reached through it.
 *
 * @experimental
 */
export interface DescribedAuthMethodPlugin extends Omit<
  AuthMethodPluginManifest,
  'format'
> {
  /** The npm package that ships it. */
  readonly package: string;
  /** It is on the server's first-party list. */
  readonly firstParty: boolean;
}

/**
 * Options of {@link describeAuthMethodPlugins}.
 *
 * @experimental
 */
export interface DescribeAuthMethodPluginsOptions {
  /** The packages to describe, in order: `AUTH_METHOD_PLUGINS`. */
  readonly packages: readonly string[];
  /** `PLUGIN_API_ENABLED`: whether a package outside {@link firstParty} counts. */
  readonly pluginApiEnabled: boolean;
  /** The first-party packages, which count whatever the switch says. */
  readonly firstParty: readonly string[];
  /** Replaces the reading of the installed package's file, for tests. */
  readonly readManifest?: ReadAuthMethodPluginManifest;
}

/**
 * A listed package that is not used, and why.
 *
 * - `plugin-api-off`: it is not first-party, and `PLUGIN_API_ENABLED` is off.
 *
 * @experimental
 */
export interface SkippedAuthMethodPlugin {
  readonly package: string;
  readonly reason: 'plugin-api-off';
}

/**
 * What {@link describeAuthMethodPlugins} answers.
 *
 * @experimental
 */
export interface DescribedAuthMethodPlugins {
  /** The plugins, in the order listed. */
  readonly described: readonly DescribedAuthMethodPlugin[];
  /** The listed packages of which nothing was read. */
  readonly skipped: readonly SkippedAuthMethodPlugin[];
}

/**
 * A listed plugin package cannot be used: the boot fails. The message names
 * the package and every problem; it never holds a config value.
 *
 * @experimental
 */
export class AuthMethodPluginError extends Error {
  /** The package, when the problem is one package's. */
  readonly packageName: string | undefined;
  /** Every problem found, one sentence each. */
  readonly problems: readonly string[];

  constructor(packageName: string | undefined, problems: readonly string[]) {
    const subject =
      packageName === undefined
        ? 'The AuthMethod plugins cannot be loaded'
        : `The AuthMethod plugin package ${packageName} cannot be loaded`;
    super(`${subject}:\n- ${problems.join('\n- ')}`);
    this.name = 'AuthMethodPluginError';
    this.packageName = packageName;
    this.problems = Object.freeze([...problems]);
    Object.setPrototypeOf(this, AuthMethodPluginError.prototype);
  }
}

/**
 * Whether `error` says that `packageName` itself is missing, rather than a
 * package the plugin imports. Node quotes the missing name on the first line
 * of the message (the same rule as the KEK provider loader).
 *
 * @experimental
 */
export function isMissingAuthMethodPlugin(
  error: unknown,
  packageName: string
): boolean {
  if (!(error instanceof Error)) return false;
  const code = (error as NodeJS.ErrnoException).code;
  if (code !== 'ERR_MODULE_NOT_FOUND' && code !== 'MODULE_NOT_FOUND')
    return false;
  const [firstLine = ''] = error.message.split('\n', 1);
  return (
    firstLine.includes(`'${packageName}'`) ||
    firstLine.includes(`"${packageName}"`)
  );
}

/**
 * The problem of a package that is not installed.
 *
 * @experimental
 */
export const AUTH_METHOD_PLUGIN_NOT_INSTALLED =
  'it is not installed: install it with the deployment, or remove it from AUTH_METHOD_PLUGINS';

/**
 * What is wrong with the contract version `contract` a plugin declares, or
 * `undefined` for this server's: checked first and on its own, so a plugin
 * written for another version says so, whatever else it breaks.
 *
 * @experimental
 */
export function authMethodPluginContractProblem(
  contract: unknown,
  declaredBy: string
): string | undefined {
  if (contract === AUTH_METHOD_CONTRACT) return undefined;
  if (
    typeof contract === 'string' &&
    contract.startsWith(`${AUTH_METHOD_CONTRACT_NAME}/`)
  ) {
    return `it is written against the contract ${contract.slice(0, 64)}, and this server implements ${AUTH_METHOD_CONTRACT}: install a version of the plugin built for ${AUTH_METHOD_CONTRACT}`;
  }
  return `its ${declaredBy} names no contract version: it must declare contract ${AUTH_METHOD_CONTRACT}`;
}

/**
 * The text of an installed package's manifest. The package is found by the
 * rules of the `import()` that would load it, from this module, and nothing
 * of it is run: `findPackageJSON` reads the file system alone.
 */
const readInstalledManifest: ReadAuthMethodPluginManifest = async (
  packageName
) => {
  // Throws, as `import()` rejects, for a package that is not installed.
  const packageJson = findPackageJSON(packageName, __filename);
  if (packageJson === undefined) {
    throw new AuthMethodPluginError(packageName, [
      AUTH_METHOD_PLUGIN_NOT_INSTALLED,
    ]);
  }
  const file = await open(
    join(dirname(packageJson), AUTH_METHOD_PLUGIN_MANIFEST_FILE)
  ).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
    throw new AuthMethodPluginError(packageName, [
      `it ships no ${AUTH_METHOD_PLUGIN_MANIFEST_FILE}, the manifest the server reads in place of its code: install a version of the plugin built for ${AUTH_METHOD_CONTRACT}`,
    ]);
  });
  try {
    const { size } = await file.stat();
    if (size > MAX_AUTH_METHOD_PLUGIN_MANIFEST_BYTES) {
      throw new AuthMethodPluginError(packageName, [
        `its ${AUTH_METHOD_PLUGIN_MANIFEST_FILE} is larger than ${MAX_AUTH_METHOD_PLUGIN_MANIFEST_BYTES} bytes`,
      ]);
    }
    return await file.readFile('utf8');
  } finally {
    await file.close();
  }
};

/**
 * The names a plugin may not take: those of the generic upstream OpenID
 * Connect client (#601), its id `oidc` and its provider types
 * `oidc_<alias>`. A plugin under one would share the client's credentials
 * (`user_credentials.provider_type`) and its callback URLs.
 */
function reservedNameProblems({
  id,
  type,
}: Pick<AuthMethodPluginManifest, 'id' | 'type'>) {
  const problems: string[] = [];
  if (id === UPSTREAM_OIDC_METHOD_ID) {
    problems.push(
      `its id ${id} is the generic upstream OpenID Connect client's, which no plugin may take`
    );
  }
  // Every type the rank takes for the generic client's, which ranks with
  // `oidc_*` by its prefix (#671): `oidc_` and `oidc__corp` too, which no
  // provider alias makes.
  if (type.startsWith('oidc_')) {
    problems.push(
      `its type ${type} is in the generic upstream OpenID Connect client's namespace (oidc_<alias>), which no plugin may take`
    );
  }
  return problems;
}

/** `value`, plain JSON data, frozen at every depth. */
function frozen<T>(value: T): T {
  if (typeof value === 'object' && value !== null) {
    for (const item of Object.values(value)) frozen(item);
    Object.freeze(value);
  }
  return value;
}

/** Read and check one package's manifest. */
async function describePackage(
  packageName: string,
  firstParty: boolean,
  readManifest: ReadAuthMethodPluginManifest
): Promise<DescribedAuthMethodPlugin> {
  const file = AUTH_METHOD_PLUGIN_MANIFEST_FILE;
  let text: string;
  try {
    text = await readManifest(packageName);
  } catch (error) {
    if (error instanceof AuthMethodPluginError) throw error;
    if (isMissingAuthMethodPlugin(error, packageName)) {
      throw new AuthMethodPluginError(packageName, [
        AUTH_METHOD_PLUGIN_NOT_INSTALLED,
      ]);
    }
    throw new AuthMethodPluginError(packageName, [
      `its ${file} cannot be read: ${error instanceof Error ? error.message.split('\n', 1)[0] : 'unknown error'}`,
    ]);
  }
  let manifest: unknown;
  try {
    manifest = JSON.parse(text);
  } catch {
    throw new AuthMethodPluginError(packageName, [`its ${file} is not JSON`]);
  }
  const contract =
    typeof manifest === 'object' && manifest !== null
      ? (manifest as Record<string, unknown>)['contract']
      : undefined;
  const versionProblem = authMethodPluginContractProblem(contract, file);
  if (versionProblem !== undefined)
    throw new AuthMethodPluginError(packageName, [versionProblem]);
  const problems = authMethodPluginManifestProblems(manifest);
  if (problems.length > 0) {
    throw new AuthMethodPluginError(
      packageName,
      problems.map((problem) => `its ${file} is refused: ${problem}`)
    );
  }
  const { format: _format, ...described } =
    manifest as AuthMethodPluginManifest;
  const reserved = reservedNameProblems(described);
  if (reserved.length > 0)
    throw new AuthMethodPluginError(packageName, reserved);
  return frozen({ package: packageName, firstParty, ...described });
}

/**
 * Describe the plugins `AUTH_METHOD_PLUGINS` lists (#950), in order, from
 * their manifests. No code of a package runs.
 *
 * A first-party package always counts. Any other counts only with
 * `pluginApiEnabled`; without it nothing of the package is read, and it is
 * answered among `skipped`, for the boot to log why.
 *
 * @throws AuthMethodPluginError when a package is listed twice, is not
 *   installed, ships no manifest or one the server refuses
 *   (`authMethodPluginManifestProblems`), is written against another
 *   contract version, takes the generic upstream OpenID Connect client's id
 *   or a type with its `oidc_` prefix ({@link UPSTREAM_OIDC_METHOD_ID}), or
 *   repeats the `id` or the `type` of a plugin before it
 * @experimental
 */
export async function describeAuthMethodPlugins(
  options: DescribeAuthMethodPluginsOptions
): Promise<DescribedAuthMethodPlugins> {
  const readManifest = options.readManifest ?? readInstalledManifest;
  const firstParty = new Set(options.firstParty);
  const listed = new Set<string>();
  const described: DescribedAuthMethodPlugin[] = [];
  const skipped: SkippedAuthMethodPlugin[] = [];

  for (const packageName of options.packages) {
    if (listed.has(packageName)) {
      throw new AuthMethodPluginError(packageName, [
        'AUTH_METHOD_PLUGINS lists it twice',
      ]);
    }
    listed.add(packageName);

    const isFirstParty = firstParty.has(packageName);
    // Strict `=== true`: this decides whose code is imported at all.
    if (!isFirstParty && options.pluginApiEnabled !== true) {
      skipped.push(
        Object.freeze({ package: packageName, reason: 'plugin-api-off' })
      );
      continue;
    }

    const plugin = await describePackage(
      packageName,
      isFirstParty,
      readManifest
    );
    const sameId = described.find((other) => other.id === plugin.id);
    if (sameId !== undefined) {
      throw new AuthMethodPluginError(packageName, [
        `its id ${plugin.id} is the id of ${sameId.package}: two plugins cannot share an id`,
      ]);
    }
    const sameType = described.find((other) => other.type === plugin.type);
    if (sameType !== undefined) {
      throw new AuthMethodPluginError(packageName, [
        `its type ${plugin.type} is the type of ${sameType.package}: two plugins cannot share a type`,
      ]);
    }
    described.push(plugin);
  }

  return Object.freeze({
    described: Object.freeze(described),
    skipped: Object.freeze(skipped),
  });
}

/**
 * The log line of a skipped package, which the boot writes at `warn`.
 *
 * @experimental
 */
export function skippedAuthMethodPluginMessage(
  skipped: SkippedAuthMethodPlugin
): string {
  return `The AuthMethod plugin ${skipped.package} is not loaded: it is not a first-party plugin, and the experimental plugin API is off. Set PLUGIN_API_ENABLED=true to load it, or remove it from AUTH_METHOD_PLUGINS`;
}
