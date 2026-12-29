/**
 * THE ML-DSA-65 BACKEND OF THE REAL ENTRY POINT (issue #1197, ADR-005).
 *
 * Each case starts `src/main.ts` from source, under tsx, as a child
 * process: `main.ts` picks the ML-DSA-65 backend before it touches the
 * database, so a hybrid deployment's signer without the native binding stops
 * there, and the property is the exit.
 *
 * - With hybrid signing on, no binding and ML_DSA_BACKEND unset, a process
 *   that holds the signer (the default, every role) exits 1 with
 *   MlDsaBackendBootError, naming ML_DSA_BACKEND=typescript.
 * - With ML_DSA_BACKEND=typescript, the same process gets past the step,
 *   logging `ML-DSA-65 backend: typescript` and a warning that it is the
 *   weaker choice.
 *
 * The cases need a host with no native binding, which is every CI runner but
 * the native supply-chain one (the binding is built by `crypto-native:build-native`
 * alone). Where a binding is built, the server logs `ML-DSA-65 backend:
 * native` and the cases skip. With a binding, the published image proves the
 * other side: tools/pqc-interop/run-live.sh boots it with and without the
 * binding, and counts the signatures each backend made.
 *
 * No Docker: the step runs before the database and Redis are reached, and the
 * second case stops the server once the step has logged.
 */
import { type ChildProcess, spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { createServer } from 'node:net';
import path from 'node:path';

import { afterEach, beforeAll, describe, expect, it } from 'vitest';

import {
  generateJwtPem,
  type PemKeyPair,
  REQUIRED_TEST_ENVIRONMENT,
} from './testing/e2e-harness';

const APP_ROOT = path.resolve(process.cwd(), 'apps/auth-server');
const TSX_CLI = createRequire(path.join(APP_ROOT, 'package.json')).resolve(
  'tsx/cli'
);

/** A loopback port nothing listens on: the server never reaches it here. */
const UNREACHABLE = '127.0.0.1:9';

// The default hybrid mode, named: it enables ML-DSA-65 beside ML-DSA-87 (#1195).
// The process stops at the backend step, before any key variable is read, so
// the lone Ed25519 key below, which the key boot step would refuse with hybrid
// signing on, is never looked at.
const HYBRID = {
  SIGNING_ALGORITHM_MODE: 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
  HYBRID_SIGNING_ENABLED: 'true',
};

/** One pino line of the server's log. */
interface LogLine {
  readonly level: number;
  readonly msg: string;
  readonly err?: { readonly type?: string; readonly message?: string };
  readonly [field: string]: unknown;
}

interface StartedServer {
  lines(): LogLine[];
  readonly exited: Promise<number | null>;
  readonly child: ChildProcess;
}

const WARN = 40;
const ERROR = 50;

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      probe.close(() =>
        typeof address === 'object' && address !== null
          ? resolve(address.port)
          : reject(new Error('no port'))
      );
    });
  });
}

describe('the ML-DSA-65 backend of src/main.ts (#1197)', () => {
  let jwt: PemKeyPair | undefined;
  const servers: StartedServer[] = [];

  beforeAll(async () => {
    jwt = await generateJwtPem();
  });

  afterEach(async () => {
    for (const server of servers.splice(0)) {
      if (server.child.exitCode === null && server.child.signalCode === null) {
        server.child.kill('SIGKILL');
        await server.exited;
      }
    }
  });

  async function startServer(
    environment: Record<string, string>
  ): Promise<StartedServer> {
    if (jwt === undefined) throw new Error('no key pair');
    const port = await freePort();
    let internalPort = await freePort();
    while (internalPort === port) internalPort = await freePort();
    const child = spawn(process.execPath, [TSX_CLI, 'src/main.ts'], {
      cwd: APP_ROOT,
      env: {
        PATH: process.env['PATH'] ?? '',
        ...REQUIRED_TEST_ENVIRONMENT,
        LOG_LEVEL: 'info',
        HOST: '127.0.0.1',
        PORT: String(port),
        INTERNAL_PORT: String(internalPort),
        DATABASE_URL: `postgresql://qauth:qauth@${UNREACHABLE}/qauth`,
        REDIS_URL: `redis://${UNREACHABLE}/0`,
        JWT_PRIVATE_KEY: jwt.privateKey,
        JWT_PUBLIC_KEY: jwt.publicKey,
        ...environment,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const lines: LogLine[] = [];
    let partial = '';
    child.stdout?.on('data', (chunk: Buffer) => {
      partial += chunk.toString('utf8');
      const complete = partial.split('\n');
      partial = complete.pop() ?? '';
      for (const line of complete) {
        try {
          lines.push(JSON.parse(line) as LogLine);
        } catch {
          // Not a log line.
        }
      }
    });
    child.stderr?.resume();
    // 'close', not 'exit': the last log line, the refusal's, may still be in
    // the pipe when the process has exited.
    const exited = new Promise<number | null>((resolve) =>
      child.on('close', (code) => resolve(code))
    );
    const server = { lines: () => lines, exited, child };
    servers.push(server);
    return server;
  }

  /** Wait until `condition` holds or the process exits, whichever comes first. */
  async function until(
    server: StartedServer,
    condition: () => boolean,
    timeoutMs = 60_000
  ): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (!condition() && server.child.exitCode === null) {
      if (Date.now() > deadline) {
        throw new Error(
          'timed out; log so far:\n' +
            server
              .lines()
              .map((line) => JSON.stringify(line))
              .join('\n')
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }

  /** The boot line that names the backend, once there is one. */
  function backendLine(server: StartedServer): LogLine | undefined {
    return server
      .lines()
      .find((line) => line.msg.startsWith('ML-DSA-65 backend: '));
  }

  /** Skip the case on a host where a native binding is built: the server signs with it. */
  function skipWhereNative(
    server: StartedServer,
    ctx: { skip: (note?: string) => void }
  ): void {
    if (backendLine(server)?.['mlDsaBackend'] === 'native') {
      ctx.skip('a native ML-DSA-65 binding is built on this host');
    }
  }

  it('refuses to start a hybrid signer without the native binding, naming the setting that allows the TypeScript backend', async (ctx) => {
    const server = await startServer(HYBRID);

    await until(server, () => backendLine(server) !== undefined);
    skipWhereNative(server, ctx);

    expect(await server.exited).toBe(1);
    const failure = server
      .lines()
      .find(
        (line) => line.level === ERROR && line.msg === 'Failed to start server'
      );
    expect(failure?.err?.type).toBe('MlDsaBackendBootError');
    expect(failure?.err?.message).toContain('This process signs ML-DSA-65');
    expect(failure?.err?.message).toContain('set ML_DSA_BACKEND=typescript');
    expect(backendLine(server)).toBeUndefined();
  }, 90_000);

  it('starts the same signer on the TypeScript backend when ML_DSA_BACKEND=typescript, with a warning', async (ctx) => {
    const server = await startServer({
      ...HYBRID,
      ML_DSA_BACKEND: 'typescript',
    });

    const warned = () =>
      server
        .lines()
        .some(
          (line) => line.level === WARN && line['variable'] === 'ML_DSA_BACKEND'
        );
    await until(
      server,
      () => backendLine(server)?.['mlDsaBackend'] === 'native' || warned()
    );
    skipWhereNative(server, ctx);

    expect(backendLine(server)).toMatchObject({
      msg: 'ML-DSA-65 backend: typescript',
      mlDsaBackend: 'typescript',
      mlDsaEnabled: true,
      signs: true,
    });
    expect(warned()).toBe(true);
    expect(
      server.lines().some((line) => line.err?.type === 'MlDsaBackendBootError')
    ).toBe(false);
  }, 90_000);
});
