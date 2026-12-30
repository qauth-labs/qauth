#!/usr/bin/env node
/**
 * `nx run ui-checks:update-snapshots`: rewrite the visual check's baselines, those of libs/ui's
 * component gallery (`BASELINE_APP`), in the image CI runs the checks in, so the browser build and the fonts are CI's own.
 *
 * The working tree's files (tracked, and new ones git does not ignore) go into a fresh container
 * of that image on standard input; the container installs the workspace, runs the visual suite
 * with `--update-snapshots=all`, and sends the new baselines back on standard
 * output. Only when that succeeds is the gallery's directory under snapshots/ replaced, so a
 * baseline nothing makes any more goes too. The host's node_modules never enter the container
 * (they may be built for another system), and nothing in the container writes to the host.
 *
 * Needs Docker. The pnpm store is kept in a named volume, so a second run installs from it.
 *
 * The baselines of the state gallery (baselines/graph-states, #567) are made by delurio's engine and not
 * in that image, so `scripts/gallery.mts --update` rewrites them, where DELURIO_PROJECT names a project
 * at delur.io; without one they stay as they are, and the run says so. `--only components` or
 * `--only graph-states` rewrites the one kind.
 */
import { spawn, spawnSync } from 'node:child_process';
import {
  cpSync,
  createWriteStream,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { BASELINE_APP } from '../src/registry.ts';

/**
 * The image CI's UI checks run in (the `ui-checks-project` job): Playwright's, at the version
 * @playwright/test pins, by digest. Change both together (README).
 */
export const IMAGE =
  'mcr.microsoft.com/playwright:v1.65.1-noble@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579';

/** pnpm and Node as CI's job installs them. */
const PNPM = 'pnpm@12.14.0';
const NODE_MAJOR = 26;
const STORE_VOLUME = 'qauth-ui-checks-pnpm-store';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const WORKSPACE = join(ROOT, '../..');
const SNAPSHOTS = join(ROOT, 'snapshots');

function fail(message) {
  console.error(`update-snapshots: ${message}`);
  process.exit(1);
}

const { only } = parseArgs({ options: { only: { type: 'string' } } }).values;
if (only !== undefined && only !== 'components' && only !== 'graph-states') {
  fail(`--only is components or graph-states, not ${only}`);
}
if (only === 'graph-states' || (!only && process.env.DELURIO_PROJECT)) {
  const gallery = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts/gallery.mts'), '--update'],
    { cwd: ROOT, stdio: 'inherit' }
  );
  if (gallery.status !== 0)
    fail('the baselines of the state gallery could not be made');
  if (only) process.exit();
} else if (!only) {
  console.log(
    'update-snapshots: DELURIO_PROJECT is not set, so the baselines of the state gallery stay as they are'
  );
}

if (spawnSync('docker', ['version'], { stdio: 'ignore' }).status !== 0) {
  fail(
    'Docker is not running; the baselines are made in CI’s container image only'
  );
}

// The working tree as git sees it: tracked files that still exist, and new files it does not
// ignore: no node_modules, no dist.
const listed = spawnSync(
  'git',
  ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
  {
    cwd: WORKSPACE,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  }
);
if (listed.status !== 0) fail(`git ls-files failed: ${listed.stderr}`);
// A key or an environment file never goes into the container, tracked or not.
const SECRET = /(^|\/)(\.env[^/]*|[^/]+\.(pem|key|p12|pfx|jwk|kek))$/i;
const files = listed.stdout
  .split('\0')
  .filter(
    (file) =>
      file !== '' && !SECRET.test(file) && existsSync(join(WORKSPACE, file))
  );

// Runs in the container, from an empty /work. Everything but the final tar goes to stderr.
const script = `
set -euo pipefail
mkdir -p /work && cd /work
tar -x -f -
export CI=1
# Node as CI's job has it: the newest 26.x (the workspace's engines field), checked against the
# release's SHASUMS256.txt, in place of the Node the image carries.
case "$(uname -m)" in x86_64) arch=x64 ;; aarch64) arch=arm64 ;; *) echo "unknown CPU $(uname -m)" >&2; exit 1 ;; esac
base=https://nodejs.org/dist/latest-v${NODE_MAJOR}.x
curl -fsSL -o /tmp/SHASUMS256.txt "$base/SHASUMS256.txt"
name=$(grep -oE "node-v${NODE_MAJOR}\\.[0-9]+\\.[0-9]+-linux-$arch\\.tar\\.gz$" /tmp/SHASUMS256.txt)
curl -fsSL -o "/tmp/$name" "$base/$name"
(cd /tmp && grep " $name$" SHASUMS256.txt | sha256sum -c - >&2)
tar -x -z -f "/tmp/$name" -C /usr/local --strip-components=1
hash -r
npm install --global --silent ${PNPM} >&2
pnpm install --frozen-lockfile --store-dir /pnpm-store >&2
rm -rf apps/ui-checks/snapshots/${BASELINE_APP}
(cd apps/ui-checks && UI_CHECKS_APP=${BASELINE_APP} pnpm exec playwright test --project=visual --update-snapshots=all --reporter=line >&2)
tar -c -C apps/ui-checks/snapshots ${BASELINE_APP}
`;

const scratch = mkdtempSync(join(tmpdir(), 'qauth-ui-snapshots-'));
const archive = join(scratch, 'snapshots.tar');

const tar = spawn('tar', ['-c', '--null', '-T', '-', '-f', '-'], {
  cwd: WORKSPACE,
  stdio: ['pipe', 'pipe', 'inherit'],
});
tar.stdin.end(files.join('\0'));

const docker = spawn(
  'docker',
  [
    'run',
    '--rm',
    '-i',
    // CI's runners are x86-64; another CPU's Chromium draws other pixels (emulated if need be).
    '--platform',
    'linux/amd64',
    // Chromium's shared memory, without the host's IPC namespace.
    '--shm-size=2g',
    '--volume',
    `${STORE_VOLUME}:/pnpm-store`,
    IMAGE,
    'bash',
    '-c',
    script,
  ],
  { stdio: ['pipe', 'pipe', 'inherit'] }
);
tar.stdout.pipe(docker.stdin);

const [tarCode, dockerCode, written] = await Promise.all([
  new Promise((resolve) => tar.on('close', resolve)),
  new Promise((resolve) => docker.on('close', resolve)),
  // The archive is complete only once the file has taken every byte, which can be after Docker
  // has exited.
  pipeline(docker.stdout, createWriteStream(archive)).then(
    () => true,
    () => false
  ),
]);
const keep = (message) => {
  rmSync(scratch, { recursive: true, force: true });
  fail(`${message}; snapshots/ is unchanged`);
};
if (tarCode !== 0 || dockerCode !== 0 || !written) {
  keep(
    `the container run failed (tar ${tarCode}, docker ${dockerCode}, archive written ${written})`
  );
}

// Unpack beside snapshots/ first, and take only its PNG files, so a broken archive or a
// stray file leaves the baselines as they were.
const staged = join(scratch, 'out');
mkdirSync(staged);
const extracted = spawnSync(
  'tar',
  ['-x', '--no-same-owner', '-f', archive, '-C', staged],
  {
    stdio: 'inherit',
  }
);
if (extracted.status !== 0) keep('could not unpack the new baselines');
const dir = join(staged, BASELINE_APP);
if (!existsSync(dir)) keep('the container sent no baselines');
for (const entry of readdirSync(dir, { withFileTypes: true })) {
  if (!entry.isFile() || !/^[a-z0-9-]+\.png$/.test(entry.name)) {
    keep(
      `the container sent ${BASELINE_APP}/${entry.name}, which is not a baseline`
    );
  }
}
mkdirSync(SNAPSHOTS, { recursive: true });
rmSync(join(SNAPSHOTS, BASELINE_APP), { recursive: true, force: true });
cpSync(dir, join(SNAPSHOTS, BASELINE_APP), { recursive: true });
rmSync(scratch, { recursive: true, force: true });
console.log(
  'update-snapshots: rewrote the baselines; review them with git diff'
);
