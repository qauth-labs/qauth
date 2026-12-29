#!/usr/bin/env node
/**
 * Build the native ML-DSA-65 binding for this host from the pinned toolchain
 * and the locked crate sources, and write its `.sha256` sidecar (#277, #1196).
 *
 * This is the binding's one build recipe. The crypto-native workflow runs it on
 * every target of its matrix, the auth-server image's builder stage runs it for
 * the image's own platform, and `nx run crypto-native:build-native` runs it on
 * a developer's machine, so all three produce the binding the same way:
 *
 * - the dependencies are fetched strictly from `Cargo.lock` (`cargo fetch
 *   --locked`), the build runs offline, and the lock must be byte-identical
 *   afterwards: the napi CLI does not pass `--locked` on to cargo;
 * - the crypto library is built from the locked crate's own sources, never
 *   linked from a copy installed on the build host (its build otherwise looks
 *   for one through `OPENSSL_DIR` and pkg-config);
 * - on Linux the crypto library's C code is compiled with stack protection and
 *   checked libc calls, whatever the host compiler's defaults, and a binding
 *   without them fails the build;
 * - no incremental artefacts, `SOURCE_DATE_EPOCH` for the C sub-build, and the
 *   repository and cargo home paths remapped out of the binary (`/qauth`,
 *   `/cargo`), so the bytes do not depend on where the checkout or the cargo
 *   registry sits.
 *
 * Only the binding and its sidecar land in the package directory: the napi
 * CLI's JavaScript and type glue is written to a temporary directory and left
 * there. The auth server's build copies those two files beside its bundle.
 *
 * Usage: node scripts/build-addon.mjs [--reproducible=require|report] [--summary <file>]
 *
 *   --reproducible=require  rebuild from scratch into another target directory
 *                           and fail unless both bindings are byte-identical
 *   --reproducible=report   the same rebuild, reported but never failing
 *   --summary <file>        append one Markdown line about the binding, and the
 *                           rebuild's result, to this file
 *
 * Environment: `CARGO_TARGET_DIR` moves the target directory (the image build
 * keeps it out of the package); `SOURCE_DATE_EPOCH` defaults to the last
 * commit's time, or 0 where there is no git checkout.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const PREFIX = '[crypto-native]';
const crateDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(crateDir, '..', '..', '..');
const cargoHome = process.env.CARGO_HOME || join(homedir(), '.cargo');

const { values } = parseArgs({
  options: {
    reproducible: { type: 'string' },
    summary: { type: 'string' },
  },
  strict: true,
});
if (
  values.reproducible !== undefined &&
  !['require', 'report'].includes(values.reproducible)
) {
  fail(
    `--reproducible must be 'require' or 'report', got ${JSON.stringify(values.reproducible)}`
  );
}

function fail(message) {
  console.error(`${PREFIX} ${message}`);
  process.exit(1);
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

/** Run a command in the crate directory, its output on this process's. */
function run(command, args, env) {
  const result = spawnSync(command, args, {
    cwd: crateDir,
    env,
    stdio: 'inherit',
  });
  if (result.error) fail(`could not run ${command}: ${result.error.message}`);
  if (result.status !== 0) {
    fail(
      `${command} ${args.join(' ')} failed (${result.status ?? result.signal})`
    );
  }
}

/** The last commit's time, or undefined where there is no git checkout. */
function commitTime() {
  const result = spawnSync('git', ['log', '-1', '--pretty=%ct'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  const time = result.status === 0 ? result.stdout.trim() : '';
  return /^\d+$/.test(time) ? time : undefined;
}

/** RUSTFLAGS with the build paths remapped; the napi CLI adds musl's flag to it. */
function rustflags() {
  const flags = (process.env.RUSTFLAGS ?? '').split(/\s+/).filter(Boolean);
  for (const [from, to] of [
    [repoRoot, '/qauth'],
    [cargoHome, '/cargo'],
  ]) {
    // RUSTFLAGS is split on whitespace, so a path holding a space cannot be
    // passed: the build still works, but its bytes then carry that path.
    if (/\s/.test(from)) {
      console.warn(
        `${PREFIX} ${from} holds whitespace and is not remapped out of the binary`
      );
      continue;
    }
    flags.push(`--remap-path-prefix=${from}=${to}`);
  }
  return flags.join(' ');
}

/** The triple rustc builds for when no target is named, under the pinned toolchain. */
function hostTriple() {
  const result = spawnSync('rustc', ['-vV'], {
    cwd: crateDir,
    encoding: 'utf8',
  });
  const host =
    result.status === 0 ? /^host: (\S+)$/m.exec(result.stdout)?.[1] : undefined;
  if (host === undefined)
    fail('could not read the host triple from `rustc -vV`');
  return host;
}

/**
 * The napi CLI names a cross linker for some targets even when it builds on
 * that very target: `aarch64-unknown-linux-musl` gets `aarch64-linux-musl-gcc`,
 * which Alpine does not have. This recipe builds for the host only, so on
 * Linux it names the host's C compiler driver, `cc`, cargo's own default; the
 * napi CLI leaves a linker that is already set alone.
 */
function hostLinkerEnv() {
  if (process.platform !== 'linux') return {};
  const name = `CARGO_TARGET_${hostTriple().toUpperCase().replace(/-/g, '_')}_LINKER`;
  return process.env[name] ? {} : { [name]: 'cc' };
}

/**
 * Hardening of the crypto library's C code on Linux, named here rather than
 * left to the compiler: Ubuntu's and Alpine's gcc turn it on by default, and
 * Debian's, which builds the auth-server image's binding, does not (#1550).
 */
function linuxHardeningEnv() {
  if (process.platform !== 'linux') return {};
  const flags =
    '-fstack-protector-strong -fstack-clash-protection -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3';
  return {
    AWS_LC_SYS_CFLAGS: [process.env.AWS_LC_SYS_CFLAGS, flags]
      .filter(Boolean)
      .join(' '),
  };
}

const napiCli = join(
  dirname(
    createRequire(join(crateDir, 'package.json')).resolve(
      '@napi-rs/cli/package.json'
    )
  ),
  'dist',
  'cli.js'
);

const buildEnv = {
  ...process.env,
  CARGO_INCREMENTAL: '0',
  CARGO_NET_OFFLINE: 'true',
  SOURCE_DATE_EPOCH: process.env.SOURCE_DATE_EPOCH || commitTime() || '0',
  // Build the crypto library from the locked crate's sources; never link a
  // copy the build host happens to have installed.
  AWS_LC_SYS_USE_SYSTEM: '0',
  RUSTFLAGS: rustflags(),
  ...hostLinkerEnv(),
  ...linuxHardeningEnv(),
};

/**
 * Build once into `targetDir` (the default target directory when undefined)
 * and return the binding's file name and bytes.
 */
function build(targetDir) {
  const outDir = mkdtempSync(join(tmpdir(), 'qauth-crypto-native-out-'));
  try {
    const env =
      targetDir === undefined
        ? buildEnv
        : { ...buildEnv, CARGO_TARGET_DIR: targetDir };
    run(
      process.execPath,
      [
        napiCli,
        'build',
        '--platform',
        '--release',
        '--no-js',
        '--output-dir',
        outDir,
      ],
      env
    );
    const built = readdirSync(outDir).filter(
      (name) =>
        name.startsWith('qauth-crypto-native.') && name.endsWith('.node')
    );
    if (built.length !== 1) {
      fail(
        `expected one binding from the build, found ${JSON.stringify(built)}`
      );
    }
    return { name: built[0], bytes: readFileSync(join(outDir, built[0])) };
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
}

// A binding left from an earlier build would sit beside the new one.
for (const name of readdirSync(crateDir)) {
  if (/^qauth-crypto-native\..+\.node(\.sha256)?$/.test(name)) {
    rmSync(join(crateDir, name));
  }
}

run('rustc', ['--version'], process.env);
run('cargo', ['--version'], process.env);

const lockPath = join(crateDir, 'Cargo.lock');
const lockBefore = readFileSync(lockPath);
run('cargo', ['fetch', '--locked'], process.env);

const first = build(process.env.CARGO_TARGET_DIR || undefined);
if (!readFileSync(lockPath).equals(lockBefore)) {
  fail(
    'the build changed Cargo.lock: a dependency was resolved outside the lock'
  );
}

// The C library's function a stack-protected function calls: a binding that
// does not import it was compiled without the hardening above.
if (process.platform === 'linux' && !first.bytes.includes('__stack_chk_fail')) {
  fail(
    'the binding has no stack protection: the hardening flags did not reach its C code'
  );
}

const digest = sha256(first.bytes);
const bindingPath = join(crateDir, first.name);
writeFileSync(bindingPath, first.bytes);
// `sha256sum` format, so `sha256sum -c` reads the sidecar as it is.
writeFileSync(`${bindingPath}.sha256`, `${digest}  ${first.name}\n`, 'utf8');
console.log(`${PREFIX} ${digest}  ${first.name}`);

let probe = 'not probed';
if (values.reproducible !== undefined) {
  // Rebuild from nothing into a target directory at another path: catches
  // build paths that leak into the binary, embedded timestamps and
  // non-deterministic code generation.
  const rebuildDir = mkdtempSync(
    join(tmpdir(), 'qauth-crypto-native-rebuild-')
  );
  try {
    const second = build(rebuildDir);
    if (second.bytes.equals(first.bytes)) {
      probe =
        'reproducible: a rebuild into another target directory is byte-identical';
    } else {
      probe = `NOT reproducible: a rebuild into another target directory hashes to ${sha256(second.bytes)}`;
    }
  } finally {
    rmSync(rebuildDir, { recursive: true, force: true });
  }
  console.log(`${PREFIX} ${first.name} ${probe}`);
}

if (values.summary !== undefined) {
  appendFileSync(
    values.summary,
    `- \`${first.name}\`: sha256 \`${digest}\`; ${probe}\n`,
    'utf8'
  );
}

if (values.reproducible === 'require' && probe.startsWith('NOT')) {
  fail(`${first.name} is not reproducible, and this target requires it`);
}
