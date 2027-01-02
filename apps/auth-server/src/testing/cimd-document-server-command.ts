/**
 * TEST SUPPORT — runs `cimd-document-server.ts` for a delurio replay of
 * `graphs/flows/core/registration-cimd` (#611), whose binding starts and stops
 * it. From the repository root:
 *
 * ```console
 * pnpm --dir apps/auth-server exec tsx src/testing/cimd-document-server-command.ts <command>
 *
 *   certificates <directory> <address>   write ca.pem, server.pem and server-key.pem
 *   start <directory> <address> <port>   start the server, and end once it answers
 *   stop <directory> <address> <port>    stop it, and end once it does not
 * ```
 *
 * The CA is made before the server under test boots, since
 * `NODE_EXTRA_CA_CERTS=<directory>/ca.pem` is read at its start. `start` on a
 * server that runs, and `stop` on one that does not, change nothing. The
 * address is one of this machine's own.
 */
import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import {
  createCimdDocumentCertificates,
  startCimdDocumentServer,
} from './cimd-document-server';

/** How long `start` and `stop` wait for the server, in milliseconds. */
const DEADLINE_MS = 15_000;

interface Target {
  readonly directory: string;
  readonly address: string;
  readonly port: number;
}

/**
 * The status the server answers with, `undefined` when nothing listens there, or
 * `reset` when the connection was cut: a server that closes does that to one it
 * had not taken yet, just before nothing listens.
 */
function ask(
  target: Target,
  method: 'GET' | 'POST',
  path: string
): Promise<number | 'reset' | undefined> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        method,
        host: target.address,
        port: target.port,
        path,
        ca: readFileSync(join(target.directory, 'ca.pem')),
        agent: false,
        timeout: 2_000,
      },
      (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      }
    );
    req.on('timeout', () =>
      req.destroy(new Error('the document server does not answer'))
    );
    req.on('error', (error: NodeJS.ErrnoException) => {
      if (error.code === 'ECONNREFUSED') resolve(undefined);
      else if (error.code === 'ECONNRESET') resolve('reset');
      else reject(error);
    });
    req.end();
  });
}

async function waitUntil(target: Target, answers: boolean): Promise<void> {
  const deadline = Date.now() + DEADLINE_MS;
  const awaited = answers ? 200 : undefined;
  while ((await ask(target, 'GET', '/valid/ready.json')) !== awaited) {
    if (Date.now() > deadline) {
      throw new Error(
        `no ${answers ? 'answer from' : 'end of'} the document server at ${target.address}:${target.port}`
      );
    }
    await sleep(100);
  }
}

function writeCertificates(directory: string, address: string): void {
  const { ca, certificate, privateKey } =
    createCimdDocumentCertificates(address);
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, 'ca.pem'), ca);
  writeFileSync(join(directory, 'server.pem'), certificate);
  writeFileSync(join(directory, 'server-key.pem'), privateKey, { mode: 0o600 });
}

async function run(): Promise<void> {
  const [command, directory, address, port] = process.argv.slice(2);
  if (
    command === 'certificates' &&
    directory !== undefined &&
    address !== undefined
  ) {
    writeCertificates(directory, address);
    return;
  }
  if (
    directory === undefined ||
    address === undefined ||
    !/^[1-9][0-9]{0,4}$/.test(port ?? '')
  ) {
    throw new Error(
      'usage: certificates <directory> <address> | start|stop <directory> <address> <port>'
    );
  }
  const target: Target = { directory, address, port: Number(port) };

  switch (command) {
    case 'start': {
      const status = await ask(target, 'GET', '/valid/ready.json');
      if (typeof status === 'number') return;
      // The same runtime, with the loader tsx gave this process, running on its own.
      const args = [
        ...process.execArgv,
        __filename,
        'serve',
        directory,
        address,
        String(port),
      ];
      spawn(process.execPath, args, {
        detached: true,
        stdio: 'ignore',
      }).unref();
      await waitUntil(target, true);
      return;
    }
    case 'serve': {
      const server = await startCimdDocumentServer({
        address: target.address,
        port: target.port,
        certificates: {
          certificate: readFileSync(join(directory, 'server.pem'), 'utf8'),
          privateKey: readFileSync(join(directory, 'server-key.pem'), 'utf8'),
        },
      });
      await server.closed;
      return;
    }
    case 'stop': {
      if ((await ask(target, 'POST', '/stop')) === undefined) return;
      await waitUntil(target, false);
      return;
    }
    default:
      throw new Error(`no such command: ${command ?? ''}`);
  }
}

run().catch((error: unknown) => {
  process.stderr.write(
    `cimd-document-server: ${error instanceof Error ? error.message : String(error)}\n`
  );
  process.exitCode = 1;
});
