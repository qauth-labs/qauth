const {
  cpSync,
  globSync,
  readFileSync,
  rmSync,
  writeFileSync,
} = require('node:fs');
const { createRequire } = require('node:module');
const { basename, dirname, join, relative, resolve } = require('node:path');

/**
 * The esbuild options of the server's build (`auth-server:build`).
 *
 * The build is one folder that Node runs alone: `main.js` and one file for
 * each operator command, with every library and npm package bundled into
 * each, and beside them what a bundle cannot hold. The image ships that folder
 * and nothing else, so what is copied here is what reaches production.
 */

const WORKSPACE = resolve(__dirname, '../..');

// `import.meta` is empty in a CommonJS bundle. The type check allows it, so the
// build refuses it; `__filename` works in both.
const LOG_OVERRIDE = { 'empty-import-meta': 'error' };

/** The folder of the npm package `name`, as `importer` (from the workspace's root) finds it. */
function packageDir(name, importer) {
  const { resolve: find } = createRequire(
    join(WORKSPACE, importer, 'package.json')
  );
  let dir = dirname(find(name));
  while (dir !== dirname(dir)) {
    try {
      if (
        JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')).name ===
        name
      )
        return dir;
    } catch {
      // No package.json here, or not one that names a package: look further up.
    }
    dir = dirname(dir);
  }
  throw new Error(`${name}: no package folder found from ${importer}`);
}

/**
 * Put beside the bundle the files it reads at run time.
 *
 * - `node_modules/zod`: outside the bundle (`external` in project.json),
 *   because an AuthMethod plugin takes the server's own Zod from there.
 * - `node_modules/@node-rs/argon2` and the native builds of it that are
 *   installed: a bundle cannot hold a native addon.
 * - `swagger-ui/static`: the files Swagger UI serves at `/docs`.
 * - `ui-assets/`: the design system's two stylesheets and its fonts, each
 *   under its package's name, where `uiAssetSources` in
 *   `src/app/helpers/ui-assets.ts` looks for them.
 * - `qauth-crypto-native.*.node` with its `.sha256`: the native ML-DSA
 *   binding, where it has been built (`crypto-native:build-native`).
 *   `libs/core/crypto-native/src/addon.ts` looks for it there.
 *
 * `egress-exchange.js`, the program of the egress pool's fetch processes, and
 * `smtp-session.js`, the program of the SMTP processes, are compiled here too
 * rather than as entry points: each is a library's file, which
 * `libs/server/egress/src/lib/process-pool.ts` reads as text and
 * `libs/server/email/src/lib/providers/smtp-process.ts` runs. So is
 * `png-reencode.js`, the program of the thread that re-encodes uploaded
 * pictures, which `src/app/admin/images/png-reencoder.ts` starts.
 *
 * Not `assets` of the build target: `@nx/esbuild` copies no file that git
 * ignores, and most of these are.
 */
function copyRuntimeFiles(out) {
  const copy = (from, to, filter) =>
    cpSync(from, join(out, to), { recursive: true, dereference: true, filter });

  // In place of the app's own package.json, which `@nx/esbuild` copies and
  // which lists what the workspace installs: the output is CommonJS, whatever
  // folder it lies in.
  writeFileSync(
    join(out, 'package.json'),
    `${JSON.stringify({ name: '@qauth-labs/auth-server', private: true, type: 'commonjs' }, null, 2)}\n`
  );

  rmSync(join(out, 'node_modules'), { recursive: true, force: true });
  // Node runs the JavaScript alone: no types, and no TypeScript sources.
  const zod = packageDir('zod', 'apps/auth-server');
  copy(
    zod,
    'node_modules/zod',
    (file) => file !== join(zod, 'src') && !/\.[cm]?ts$/.test(file)
  );
  const argon2 = packageDir('@node-rs/argon2', 'libs/server/password');
  for (const name of globSync('argon2*', { cwd: dirname(argon2) })) {
    copy(
      join(dirname(argon2), name),
      join('node_modules/@node-rs', name),
      (file) => !/\.[cm]?ts$/.test(file)
    );
  }

  copy(
    join(packageDir('@fastify/swagger-ui', 'apps/auth-server'), 'static'),
    'swagger-ui/static'
  );

  const { resolve: fromServer } = createRequire(__filename);
  copy(
    fromServer('@qauth-labs/ui/theme.css'),
    'ui-assets/@qauth-labs/ui/theme.css'
  );
  copy(
    fromServer('@qauth-labs/ui/base.css'),
    'ui-assets/@qauth-labs/ui/base.css'
  );
  for (const [name, stylesheet, fonts] of [
    ['@fontsource-variable/dm-sans', 'index.css', '*.woff2'],
    ['@fontsource-variable/jetbrains-mono', 'index.css', '*.woff2'],
    ['@fontsource/instrument-serif', '400.css', '*-400-normal.woff2'],
  ]) {
    const source = packageDir(name, 'libs/ui');
    for (const file of globSync(['LICENSE', stylesheet, `files/${fonts}`], {
      cwd: source,
    })) {
      copy(join(source, file), join('ui-assets', name, file));
    }
  }

  const native = join(WORKSPACE, 'libs/core/crypto-native');
  for (const file of globSync('qauth-crypto-native.*.{node,node.sha256}', {
    cwd: native,
  })) {
    copy(join(native, file), basename(file));
  }
}

/**
 * Name the npm packages inside the bundles: `bundled-packages/` holds the
 * package.json of each, with its licence files. A scan of the image lists the
 * packages whose package.json it finds, so without them neither the release's
 * SBOM nor an operator's scanner would know what the server is made of.
 */
function nameBundledPackages(out, { outputs }) {
  const folders = new Set();
  for (const { inputs } of Object.values(outputs)) {
    for (const [file, { bytesInOutput }] of Object.entries(inputs)) {
      const folder = /^.*node_modules\/(?:@[^/]+\/)?[^/]+/.exec(file)?.[0];
      if (folder !== undefined && bytesInOutput > 0)
        folders.add(join(WORKSPACE, folder));
    }
  }
  rmSync(join(out, 'bundled-packages'), { recursive: true, force: true });
  for (const folder of folders) {
    const { name, version } = JSON.parse(
      readFileSync(join(folder, 'package.json'), 'utf8')
    );
    const files = globSync('*', { cwd: folder }).filter((file) =>
      /^(?:package\.json|(?:licen[cs]e|notice|copying)(?:[.-].*)?)$/i.test(file)
    );
    for (const file of files) {
      cpSync(
        join(folder, file),
        join(out, 'bundled-packages', `${name}@${version}`, file),
        {
          recursive: true,
          dereference: true,
        }
      );
    }
  }
}

const runtimeFiles = {
  name: 'runtime-files',
  setup(build) {
    const { absWorkingDir = WORKSPACE, outdir } = build.initialOptions;
    const out = resolve(absWorkingDir, outdir);
    build.initialOptions.metafile = true;
    build.onEnd(async ({ errors, metafile }) => {
      if (errors.length > 0) return;
      copyRuntimeFiles(out);
      nameBundledPackages(out, metafile);
      for (const [source, name] of [
        ['libs/server/egress/src/lib/exchange.ts', 'egress-exchange.js'],
        [
          'libs/server/email/src/lib/providers/smtp-session.ts',
          'smtp-session.js',
        ],
        [
          'apps/auth-server/src/app/admin/images/png-upload.ts',
          'png-reencode.js',
        ],
      ]) {
        await build.esbuild.build({
          entryPoints: [join(WORKSPACE, source)],
          outfile: join(out, name),
          bundle: true,
          platform: 'node',
          target: 'esnext',
          format: 'cjs',
          logOverride: LOG_OVERRIDE,
        });
      }
    });

    // Swagger UI finds its files from its own `__dirname`, which in a bundle is
    // the bundle's folder: point it at the copy.
    build.onLoad(
      { filter: /[\\/]@fastify[\\/]swagger-ui[\\/].*\.js$/ },
      ({ path }) => {
        const contents = readFileSync(path, 'utf8');
        if (!contents.includes('__dirname')) return;
        const dir = relative(
          packageDir('@fastify/swagger-ui', 'apps/auth-server'),
          dirname(path)
        );
        const copied = `require('node:path').join(__dirname, 'swagger-ui', ${JSON.stringify(dir)})`;
        return {
          contents: contents.replaceAll('__dirname', copied),
          loader: 'js',
        };
      }
    );
  },
};

module.exports = {
  logOverride: LOG_OVERRIDE,
  // esbuild renames a class whose name is taken in the bundle. The `name` of
  // an error or a constructor must stay: logs and a few checks read it.
  keepNames: true,
  outExtension: { '.js': '.js' },
  plugins: [runtimeFiles],
};
