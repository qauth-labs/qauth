import { open } from 'node:fs/promises';
import { findPackageJSON } from 'node:module';
import { dirname, join } from 'node:path';

/**
 * A PLUGIN'S PACKAGE (#950, #1716): how the server finds an installed plugin and
 * reads the manifest at its root, whichever contract the plugin is of. None of the
 * package's code runs.
 *
 * @experimental
 */

/**
 * The largest manifest read, in bytes: a config schema is a few kilobytes.
 *
 * @experimental
 */
export const MAX_PLUGIN_MANIFEST_BYTES = 256 * 1024;

/**
 * Why the manifest of a package cannot be had.
 *
 * @experimental
 */
export type PluginPackageProblem =
  | 'not-installed'
  | 'no-manifest'
  | 'manifest-too-large';

/**
 * A package has no manifest the server could read.
 *
 * @experimental
 */
export class PluginPackageError extends Error {
  override readonly name = 'PluginPackageError';
  readonly problem: PluginPackageProblem;

  constructor(packageName: string, problem: PluginPackageProblem) {
    super(`the plugin package ${packageName}: ${problem}`);
    this.problem = problem;
  }
}

/**
 * Whether `error` says that `packageName` itself is missing, rather than a
 * package the plugin imports. Node quotes the missing name on the first line
 * of the message (the same rule as the KEK provider loader).
 *
 * @experimental
 */
export function isMissingPluginPackage(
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
 * The text of `file` at the root of an installed package. The package is found by
 * the rules of the `import()` that would load it, from this module, and nothing
 * of it is run: `findPackageJSON` reads the file system alone.
 *
 * @throws {PluginPackageError} when the package is not installed, or has no such
 *   file or one over {@link MAX_PLUGIN_MANIFEST_BYTES}
 * @experimental
 */
export async function readPluginManifest(
  packageName: string,
  file: string
): Promise<string> {
  let packageJson: string | undefined;
  try {
    packageJson = findPackageJSON(packageName, __filename);
  } catch (error) {
    if (!isMissingPluginPackage(error, packageName)) throw error;
  }
  if (packageJson === undefined)
    throw new PluginPackageError(packageName, 'not-installed');
  const manifest = await open(join(dirname(packageJson), file)).catch(
    (error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOENT') throw error;
      throw new PluginPackageError(packageName, 'no-manifest');
    }
  );
  try {
    const { size } = await manifest.stat();
    if (size > MAX_PLUGIN_MANIFEST_BYTES)
      throw new PluginPackageError(packageName, 'manifest-too-large');
    return await manifest.readFile('utf8');
  } finally {
    await manifest.close();
  }
}

/**
 * The export `name` of a plugin's module, or `undefined`.
 *
 * @experimental
 */
export function pluginExport(module: unknown, name: string): unknown {
  if (typeof module !== 'object' || module === null) return undefined;
  const direct = (module as Record<string, unknown>)[name];
  if (direct !== undefined) return direct;
  // A CommonJS package imported from ESM arrives under `default`.
  const fallback = (module as { default?: unknown }).default;
  return typeof fallback === 'object' && fallback !== null
    ? (fallback as Record<string, unknown>)[name]
    : undefined;
}
