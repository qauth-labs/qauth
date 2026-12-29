import {
  authMethodPluginManifest,
  type ImportAuthMethodPlugin,
  type ReadAuthMethodPluginManifest,
} from '@qauth-labs/server-federation';

/**
 * TEST SUPPORT — plugin packages in memory (#600, #950): each a module, with
 * the manifest the package's build would ship beside it, as the plugin
 * runtime's test support takes them. A name it does not hold is "not
 * installed", as Node answers.
 *
 * A module whose exports the SDK makes no manifest of (one that breaks the
 * contract) needs one in `manifests`, by package name: what its author
 * shipped, whatever the code is.
 */
export function pluginPackages(
  modules: Readonly<Record<string, unknown>>,
  manifests: Readonly<Record<string, unknown>> = {}
): {
  readonly importPackage: ImportAuthMethodPlugin;
  readonly readManifest: ReadAuthMethodPluginManifest;
} {
  const module = (name: string): unknown => {
    if (Object.hasOwn(modules, name)) return modules[name];
    const error = new Error(
      `Cannot find package '${name}' imported from /app/main.js`
    );
    (error as NodeJS.ErrnoException).code = 'ERR_MODULE_NOT_FOUND';
    throw error;
  };
  return {
    importPackage: async (name) => module(name),
    readManifest: async (name) => {
      const exports = module(name) as Record<string, unknown>;
      return JSON.stringify(
        Object.hasOwn(manifests, name)
          ? manifests[name]
          : authMethodPluginManifest(exports)
      );
    },
  };
}
