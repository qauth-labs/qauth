import { type ChildProcess, execFile, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { cp, readFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { promisify } from 'node:util';

import type { Admin } from './admin-api';

/**
 * A throwaway Keycloak: started empty, stopped, and exported as an operator
 * exports one, with `kc.sh export` on the stopped server.
 */

/** The Keycloak the export is made with. Change the version and the digest together. */
export const VERSION = '26.8.4';
export const IMAGE = `quay.io/keycloak/keycloak:${VERSION}@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165`;

/** How long a start may take. It is seconds on an idle machine, and minutes on a busy one. */
const START_TIMEOUT_MS = 30 * 60_000;

export interface Keycloak {
  /** Start it, and answer its URL once it serves. */
  start(admin: Admin): Promise<string>;
  /** Stop it, and write the export of `realm` to the file `target`. */
  exportRealm(realm: string, target: string): Promise<void>;
  /** Remove what it left. */
  remove(): Promise<void>;
}

const run = promisify(execFile);

/**
 * This process's environment without the settings of a Keycloak, which would
 * point the throwaway one at a database that is in use, for example.
 */
const environment = (): NodeJS.ProcessEnv =>
  Object.fromEntries(
    Object.entries(process.env).filter(
      ([name]) => !/^(KC|KEYCLOAK|QUARKUS)_/.test(name)
    )
  );

const adminEnvironment = ({
  username,
  password,
}: Admin): NodeJS.ProcessEnv => ({
  ...environment(),
  KC_BOOTSTRAP_ADMIN_USERNAME: username,
  KC_BOOTSTRAP_ADMIN_PASSWORD: password,
});

/** Wait until the Keycloak at `url` serves; `isRunning` says whether waiting still makes sense. */
async function serving(
  url: string,
  isRunning: () => Promise<boolean>
): Promise<string> {
  const deadline = Date.now() + START_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const answer = await fetch(`${url}/realms/master`).catch(() => undefined);
    if (answer?.ok === true) return url;
    if (!(await isRunning()))
      throw new Error('Keycloak ended before it served');
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
  throw new Error(
    `Keycloak did not serve within ${START_TIMEOUT_MS / 60_000} minutes`
  );
}

/** Keycloak's own image. The server's data is in a volume, which the export reads once it has stopped. */
export function inDocker(): Keycloak {
  const name = `qauth-keycloak-sample-${randomBytes(4).toString('hex')}`;
  const exporter = `${name}-export`;
  const docker = async (...args: string[]) =>
    (await run('docker', args)).stdout.trim();
  const data = ['--volume', `${name}:/opt/keycloak/data`];
  return {
    async start(admin) {
      await run(
        'docker',
        [
          ...[
            'run',
            '--detach',
            '--name',
            name,
            ...data,
            '--publish',
            '127.0.0.1::8080',
          ],
          // By name alone, so that the password is in no process list.
          ...[
            '--env',
            'KC_BOOTSTRAP_ADMIN_USERNAME',
            '--env',
            'KC_BOOTSTRAP_ADMIN_PASSWORD',
          ],
          ...[IMAGE, 'start-dev'],
        ],
        { env: adminEnvironment(admin) }
      );
      const address = (await docker('port', name, '8080/tcp')).split('\n')[0];
      return serving(
        `http://${address}`,
        async () =>
          (await docker('inspect', '--format', '{{.State.Running}}', name)) ===
          'true'
      );
    },
    async exportRealm(realm, target) {
      await docker('stop', name);
      const file = `/tmp/${realm}.json`;
      await docker(
        ...['run', '--name', exporter, ...data, IMAGE],
        ...['export', '--file', file, '--realm', realm]
      );
      await docker('cp', `${exporter}:${file}`, target);
    },
    async remove() {
      await docker('rm', '--force', name, exporter).catch(() => undefined);
      await docker('volume', 'rm', '--force', name).catch(() => undefined);
    },
  };
}

/** A free TCP port of this host. */
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  if (address === null || typeof address === 'string')
    throw new Error('no free port');
  return address.port;
}

/**
 * The release of the same version unpacked at `home`, on this machine's Java,
 * for a machine without Docker. It runs from a copy in `workDirectory`, so
 * `home` stays as it was unpacked.
 */
export function unpacked(home: string, workDirectory: string): Keycloak {
  const copy = join(workDirectory, 'keycloak');
  const script = join(copy, 'bin', 'kc.sh');
  const log = join(workDirectory, 'keycloak.log');
  let server: ChildProcess | undefined;
  const ended = () => server?.exitCode !== null || server.signalCode !== null;
  const stop = async () => {
    if (server === undefined || ended()) return;
    const exit = new Promise((resolve) => server?.once('exit', resolve));
    // `kc.sh` becomes the server's process, so this is the server's own.
    server.kill('SIGTERM');
    await exit;
  };
  return {
    async start(admin) {
      await cp(home, copy, { recursive: true });
      const [port, management] = [await freePort(), await freePort()];
      server = spawn(
        script,
        [
          ...[
            'start-dev',
            '--http-host',
            '127.0.0.1',
            '--http-port',
            String(port),
          ],
          ...['--http-management-port', String(management)],
        ],
        { env: adminEnvironment(admin), stdio: ['ignore', 'pipe', 'inherit'] }
      );
      server.stdout?.pipe(createWriteStream(log));
      // Without a listener a script that is not there would end the process, not the wait.
      server.on('error', () => undefined);
      try {
        return await serving(`http://127.0.0.1:${port}`, async () => !ended());
      } catch (error) {
        const lines = (await readFile(log, 'utf8').catch(() => ''))
          .split('\n')
          .slice(-20);
        throw new Error(`${(error as Error).message}:\n${lines.join('\n')}`, {
          cause: error,
        });
      }
    },
    async exportRealm(realm, target) {
      await stop();
      await run(script, ['export', '--file', target, '--realm', realm], {
        env: environment(),
      });
    },
    // The copy goes with the working directory.
    remove: stop,
  };
}
