const { cpSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { createRequire } = require('node:module');
const { dirname, join, resolve } = require('node:path');

/**
 * The esbuild options of a KEK adapter's build (`keys-<name>:bundle`): one
 * folder to install as `node_modules/@qauth-labs/keys-<name>` beside the auth
 * server's bundle.
 *
 * Node strips no types under `node_modules`, so the adapter is compiled, with
 * QAuth's libraries and every npm package it uses in its `index.js`. An npm
 * package the target names `external` is copied beside it instead, for its
 * native addon.
 */
const installablePackage = {
  name: 'installable-package',
  setup(build) {
    const {
      absWorkingDir,
      entryPoints,
      external = [],
      outfile,
    } = build.initialOptions;
    const packageJson = join(
      resolve(absWorkingDir, entryPoints[0]),
      '../../package.json'
    );
    const out = dirname(resolve(absWorkingDir, outfile));
    build.onEnd(({ errors }) => {
      if (errors.length > 0) return;
      const { name } = JSON.parse(readFileSync(packageJson, 'utf8'));
      const manifest = {
        name,
        private: true,
        type: 'commonjs',
        main: 'index.js',
      };
      writeFileSync(
        join(out, 'package.json'),
        `${JSON.stringify(manifest, null, 2)}\n`
      );

      rmSync(join(out, 'node_modules'), { recursive: true, force: true });
      for (const dependency of external) {
        const from = dirname(
          createRequire(packageJson).resolve(`${dependency}/package.json`)
        );
        cpSync(from, join(out, 'node_modules', dependency), {
          recursive: true,
          dereference: true,
          filter: (file) => !/\.[cm]?ts$/.test(file),
        });
      }
    });
  },
};

module.exports = {
  // `import.meta` is empty in a CommonJS bundle, and the type check allows it.
  logOverride: { 'empty-import-meta': 'error' },
  keepNames: true,
  outExtension: { '.js': '.js' },
  plugins: [installablePackage],
};
