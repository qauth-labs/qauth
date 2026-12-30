import { isDeepStrictEqual } from 'node:util';

import {
  assertAuthMethod,
  AUTH_METHOD_PLUGIN_EXPORT,
  AUTH_METHOD_PLUGIN_MANIFEST_FILE,
  type AuthMethod,
  AuthMethodContractError,
  type AuthMethodPluginKind,
  UPSTREAM_OIDC_PRESET_EXPORT,
  type UpstreamClientAssertion,
  type UpstreamOidcPreset,
  upstreamOidcPresetProblems,
} from '@qauth-labs/plugin-sdk';
import {
  authMethodSecretPaths,
  authMethodSnapshot,
} from '@qauth-labs/plugin-sdk/host';

import {
  AUTH_METHOD_PLUGIN_NOT_INSTALLED,
  authMethodPluginContractProblem,
  AuthMethodPluginError,
  type DescribedAuthMethodPlugin,
  isMissingAuthMethodPlugin,
} from './plugin-manifest';

/**
 * THE PLUGIN LOADER (ADR-019 Decision 12, ADR-018 §4, issue #600).
 *
 * A plugin is an npm package the operator installs with the deployment and
 * lists in `AUTH_METHOD_PLUGINS`. At boot the server reads each listed
 * package's manifest (`describeAuthMethodPlugins`, #950), which says which
 * packages count at all; a process that serves sign-in (`web`) then imports
 * each of them here, checks the contract version its method is written
 * against, holds the method to the whole AuthMethod contract, and holds the
 * code to the manifest. A package that exports no method, breaks the
 * contract or is not what its manifest says fails the boot. The admin API,
 * which reads the manifests alone, can then enable, configure and disable an
 * installed plugin per realm; it never uploads or edits plugin code.
 *
 * Plugin code is trusted code that runs in-process: a package's own code
 * runs as it is imported. The loader cannot sandbox it, so the switch and the
 * first-party list decide whose code is imported at all, and the role of the
 * process where: never beside the admin API alone.
 *
 * A package exports one of two things (#671):
 *
 * - `authMethod`: an AuthMethod it built itself;
 * - `upstreamOidcPreset`: an upstream OpenID Connect preset, the facts and
 *   claim rules of one provider (`defineUpstreamOidcPreset` of the plugin
 *   SDK). The loader checks it, then builds the method on the server's own
 *   OpenID Connect client (`buildUpstreamOidcPreset`): the protocol code is
 *   the server's, so a plugin in its own repository carries none of it.
 *
 * Either way the method is then held to the whole AuthMethod contract.
 *
 * @experimental
 */

/**
 * Imports a plugin package by name. The production one is `import()`;
 * replaceable for tests.
 *
 * @experimental
 */
export type ImportAuthMethodPlugin = (packageName: string) => Promise<unknown>;

const importPackage: ImportAuthMethodPlugin = (packageName) =>
  import(packageName);

/**
 * Options of {@link loadAuthMethodPlugins}.
 *
 * @experimental
 */
export interface LoadAuthMethodPluginsOptions {
  /** The plugins to load, as `describeAuthMethodPlugins` described them. */
  readonly described: readonly DescribedAuthMethodPlugin[];
  /** Replaces the dynamic `import()`, for tests. */
  readonly importPackage?: ImportAuthMethodPlugin;
  /**
   * Builds the method of a package that exports an upstream OpenID Connect
   * preset: the server's `createUpstreamOidcPresetMethod`
   * (`@qauth-labs/server-upstream-oidc`), which this library cannot import.
   * Without it, such a package fails the boot.
   */
  readonly buildUpstreamOidcPreset?: BuildUpstreamOidcPreset;
}

/**
 * Builds the method of an upstream OpenID Connect preset (#671). It throws a
 * `TypeError` for a preset it cannot build.
 *
 * @experimental
 */
export type BuildUpstreamOidcPreset = (
  preset: UpstreamOidcPreset
) => AuthMethod;

/**
 * One installed plugin: its package and the method it registers.
 *
 * @experimental
 */
export interface InstalledAuthMethodPlugin {
  /** The npm package it was loaded from. */
  readonly package: string;
  /** It is on the server's first-party list. */
  readonly firstParty: boolean;
  /** The method's `id`: what the admin API names the plugin by. */
  readonly id: string;
  /** The method's `type`: its registry key and the segment of its route prefix. */
  readonly type: string;
  /** The method, as the registry keeps it: a frozen snapshot, checked against the contract. */
  readonly method: AuthMethod;
  /** The paths of its config's secret members, which stay write-only. */
  readonly secretPaths: readonly string[];
  /** How its method was built. */
  readonly kind: AuthMethodPluginKind;
  /**
   * The names of the authorization response members its callback reads, which
   * its `form_post` bounce carries on in the callback's URL: a preset's
   * `responseMembers`. None for an `authMethod`.
   */
  readonly responseMembers: readonly string[];
  /** The preset's `clientAssertions`, as its manifest names them (#950). */
  readonly clientAssertions?: readonly UpstreamClientAssertion[];
}

/** The export `name` of a module, or `undefined`. */
function exported(module: unknown, name: string): unknown {
  if (typeof module !== 'object' || module === null) return undefined;
  const direct = (module as Record<string, unknown>)[name];
  if (direct !== undefined) return direct;
  // A CommonJS package imported from ESM arrives under `default`.
  const fallback = (module as { default?: unknown }).default;
  return typeof fallback === 'object' && fallback !== null
    ? (fallback as Record<string, unknown>)[name]
    : undefined;
}

/**
 * The method of a package's `upstreamOidcPreset`: the preset checked, then
 * built on the server's client.
 */
function presetMethod(
  packageName: string,
  preset: unknown,
  build: BuildUpstreamOidcPreset | undefined
): { readonly method: unknown; readonly responseMembers: readonly string[] } {
  const problems = upstreamOidcPresetProblems(preset);
  if (problems.length > 0)
    throw new AuthMethodPluginError(packageName, problems);
  if (build === undefined) {
    throw new AuthMethodPluginError(packageName, [
      `it exports an ${UPSTREAM_OIDC_PRESET_EXPORT}, and this server builds no upstream OpenID Connect preset`,
    ]);
  }
  const checked = preset as UpstreamOidcPreset;
  let method: unknown;
  try {
    method = build(checked);
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    // The builder lists its problems one to a `- ` line, under a heading.
    const lines = error.message.split('\n');
    const listed = lines
      .filter((line) => line.startsWith('- '))
      .map((line) => line.slice(2));
    throw new AuthMethodPluginError(
      packageName,
      (listed.length > 0 ? listed : [lines[0]]).map(
        (reason) =>
          `its ${UPSTREAM_OIDC_PRESET_EXPORT} cannot be built: ${reason}`
      )
    );
  }
  return {
    method,
    responseMembers: Object.freeze(Object.keys(checked.responseMembers ?? {})),
  };
}

/**
 * The members of `plugin`'s manifest its code does not bear out. The config's
 * JSON Schema is not among them: another version of Zod may write the same
 * schema in other words, and a config the code refuses is refused at every
 * use whatever the manifest says.
 */
function manifestDrift(
  plugin: DescribedAuthMethodPlugin,
  code: Pick<
    DescribedAuthMethodPlugin,
    | 'kind'
    | 'id'
    | 'type'
    | 'displayName'
    | 'secretPaths'
    | 'secretDestinationMembers'
    | 'clientAssertions'
  >
): string[] {
  return Object.entries(code)
    .filter(
      ([name, value]) =>
        !isDeepStrictEqual(
          plugin[name as keyof DescribedAuthMethodPlugin],
          // As the manifest's file holds it.
          value === undefined ? undefined : JSON.parse(JSON.stringify(value))
        )
    )
    .map(([name]) => name);
}

/** Load one package: import it and check what it exports. */
async function loadPackage(
  described: DescribedAuthMethodPlugin,
  importer: ImportAuthMethodPlugin,
  buildPreset: BuildUpstreamOidcPreset | undefined
): Promise<InstalledAuthMethodPlugin> {
  const packageName = described.package;
  let module: unknown;
  try {
    module = await importer(packageName);
  } catch (error) {
    if (isMissingAuthMethodPlugin(error, packageName)) {
      throw new AuthMethodPluginError(packageName, [
        AUTH_METHOD_PLUGIN_NOT_INSTALLED,
      ]);
    }
    throw new AuthMethodPluginError(packageName, [
      `importing it failed: ${error instanceof Error ? error.message.split('\n', 1)[0] : 'the package threw a value that is not an Error'}`,
    ]);
  }

  const exportedMethod = exported(module, AUTH_METHOD_PLUGIN_EXPORT);
  const exportedPreset = exported(module, UPSTREAM_OIDC_PRESET_EXPORT);
  if (exportedMethod !== undefined && exportedPreset !== undefined) {
    throw new AuthMethodPluginError(packageName, [
      `it exports both ${AUTH_METHOD_PLUGIN_EXPORT} and ${UPSTREAM_OIDC_PRESET_EXPORT}: a plugin package exports one of them`,
    ]);
  }
  const kind: AuthMethodPluginKind =
    exportedPreset !== undefined ? 'upstream-oidc-preset' : 'auth-method';
  const exportName =
    kind === 'auth-method'
      ? AUTH_METHOD_PLUGIN_EXPORT
      : UPSTREAM_OIDC_PRESET_EXPORT;
  const exportedValue =
    kind === 'auth-method' ? exportedMethod : exportedPreset;
  if (typeof exportedValue !== 'object' || exportedValue === null) {
    throw new AuthMethodPluginError(packageName, [
      `it exports no ${AUTH_METHOD_PLUGIN_EXPORT}: a plugin package exports its AuthMethod as ${AUTH_METHOD_PLUGIN_EXPORT}, or an upstream OpenID Connect preset as ${UPSTREAM_OIDC_PRESET_EXPORT}`,
    ]);
  }
  const versionProblem = authMethodPluginContractProblem(
    (exportedValue as Record<string, unknown>)['contract'],
    exportName
  );
  if (versionProblem !== undefined) {
    throw new AuthMethodPluginError(packageName, [versionProblem]);
  }
  let candidate: unknown = exportedValue;
  let responseMembers: readonly string[] = Object.freeze([]);
  if (kind === 'upstream-oidc-preset') {
    ({ method: candidate, responseMembers } = presetMethod(
      packageName,
      exportedValue,
      buildPreset
    ));
  }

  // The snapshot the registry keeps, held to the whole contract, and the
  // secret members of its config, read once from that snapshot.
  let method: AuthMethod;
  let secretPaths: string[];
  try {
    if (typeof candidate !== 'object' || candidate === null) {
      throw new AuthMethodContractError('The method', ['it is not an object']);
    }
    const snapshot = authMethodSnapshot(candidate);
    assertAuthMethod(snapshot);
    method = snapshot;
    secretPaths = authMethodSecretPaths(method);
  } catch (error) {
    if (error instanceof AuthMethodContractError) {
      throw new AuthMethodPluginError(packageName, error.problems);
    }
    throw error;
  }
  const preset =
    kind === 'auth-method' ? undefined : (exportedValue as UpstreamOidcPreset);
  const drift = manifestDrift(described, {
    kind,
    id: method.id,
    type: method.type,
    displayName: method.display.name,
    secretPaths,
    secretDestinationMembers: (preset ?? method).secretDestinationMembers,
    clientAssertions: preset?.clientAssertions,
  });
  if (drift.length > 0) {
    throw new AuthMethodPluginError(packageName, [
      `its ${AUTH_METHOD_PLUGIN_MANIFEST_FILE} does not describe its code (${drift.join(', ')}): the admin API reads the manifest and sign-in runs the code, so build the package again and ship the manifest its build writes`,
    ]);
  }
  return Object.freeze({
    package: packageName,
    firstParty: described.firstParty,
    id: method.id,
    type: method.type,
    method,
    secretPaths: Object.freeze([...secretPaths]),
    kind,
    responseMembers,
    ...(described.clientAssertions === undefined
      ? {}
      : { clientAssertions: described.clientAssertions }),
  });
}

/**
 * Import the code of the plugins `described` (#600), in order. Only a process
 * that serves sign-in calls it.
 *
 * @throws AuthMethodPluginError when a package is not installed, fails as it
 *   is imported, exports neither an `authMethod` nor an `upstreamOidcPreset`
 *   (or both), exports a preset that fails its checks or that the server
 *   cannot build, is written against another contract version, does not meet
 *   the contract, marks a secret config member the server cannot keep
 *   write-only, or is not what its manifest says
 * @experimental
 */
export async function loadAuthMethodPlugins(
  options: LoadAuthMethodPluginsOptions
): Promise<readonly InstalledAuthMethodPlugin[]> {
  const importer = options.importPackage ?? importPackage;
  const installed: InstalledAuthMethodPlugin[] = [];
  for (const plugin of options.described) {
    installed.push(
      await loadPackage(plugin, importer, options.buildUpstreamOidcPreset)
    );
  }
  return Object.freeze(installed);
}
