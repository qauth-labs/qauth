// Build the native PKCS#11 binding of @qauth-labs/keys-pkcs11 (ADR-019
// Decision 9, #579): pkcs11js's addon, compiled with node-gyp.
//
// pnpm does not run pkcs11js's install script (`allowBuilds` in
// pnpm-workspace.yaml), so no install, image or CI job that does not use an
// HSM needs a C++ toolchain. Run this where the adapter is used: the signer's
// image, CI's unit job, or a developer's machine.
//
//   node libs/keys/pkcs11/scripts/build-binding.mjs [--force]
//
// Needs Python 3, make and a C++17 compiler. It compiles against the headers
// of the Node that runs it when that Node has them (an official build does),
// so nothing is downloaded, with the node-gyp that ships inside that Node's
// npm, or the one `npm_config_node_gyp` names. The addon uses Node-API, so a
// later Node major loads it without a rebuild. Without --force an addon that
// already loads is kept.

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';

const require = createRequire(import.meta.url);
const force = process.argv.includes('--force');

const bindingDir = dirname(require.resolve('pkcs11js/package.json'));
const addon = join(bindingDir, 'build', 'Release', 'pkcs11.node');

function loads() {
  try {
    return typeof require('pkcs11js').PKCS11 === 'function';
  } catch {
    return false;
  }
}

if (!force && existsSync(addon) && loads()) {
  console.log(`pkcs11js: the binding is built (${addon})`);
  process.exit(0);
}

/** The node-gyp of the Node that runs this script, or the one npm or pnpm names. */
function nodeGyp() {
  const named = process.env.npm_config_node_gyp;
  if (named && existsSync(named)) return named;
  const prefix = resolve(
    dirname(process.execPath),
    process.platform === 'win32' ? '.' : '..'
  );
  const candidates = [
    join(
      prefix,
      'lib',
      'node_modules',
      'npm',
      'node_modules',
      'node-gyp',
      'bin',
      'node-gyp.js'
    ),
    join(
      prefix,
      'node_modules',
      'npm',
      'node_modules',
      'node-gyp',
      'bin',
      'node-gyp.js'
    ),
  ];
  return candidates.find((candidate) => existsSync(candidate));
}

const gyp = nodeGyp();
if (gyp === undefined) {
  console.error(
    'pkcs11js: no node-gyp found. Install Node with its bundled npm, or set npm_config_node_gyp to the path of node-gyp.js.'
  );
  process.exit(1);
}

const args = [gyp, 'rebuild', '--release'];
// The running Node's own headers, when it has them: no download.
const nodeDir = resolve(dirname(process.execPath), '..');
if (existsSync(join(nodeDir, 'include', 'node', 'node_api.h'))) {
  args.push(`--nodedir=${nodeDir}`);
}

const result = spawnSync(process.execPath, args, {
  cwd: bindingDir,
  stdio: 'inherit',
});
if (result.status !== 0) {
  console.error(
    'pkcs11js: the build failed. It needs Python 3, make and a C++17 compiler (Debian and Ubuntu: python3 make g++; Alpine: python3 make g++ linux-headers).'
  );
  process.exit(result.status ?? 1);
}
if (!loads()) {
  console.error(`pkcs11js: the build finished, but ${addon} does not load.`);
  process.exit(1);
}
console.log(`pkcs11js: built ${addon}`);
