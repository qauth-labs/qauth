import { execFile } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { makeKeyPair } from '../admin-ci/src/key-pair.js';

/**
 * The Docker Compose stack the examples run against: docker-compose.yml with
 * examples/compose.examples.yml on top, under a project name of its own, on
 * ports picked free, then the examples' clients and service account
 * provisioned the way an operator provisions them, with the commands of the
 * auth-server image.
 */

/** The repository's root, the Compose project directory. */
export const WORKSPACE_ROOT = fileURLToPath(new URL('../../', import.meta.url));

/** This project's directory. */
export const EXAMPLES_DIR = join(WORKSPACE_ROOT, 'examples');

/** What the tests read of the stack (vitest's `provide`/`inject`). */
export interface StackInfo {
  /** The realm's issuer: http://localhost:<port>. */
  readonly issuer: string;
  /** The admin API, through the relay: http://127.0.0.1:<port>. */
  readonly adminUrl: string;
  /** Mailpit's page and API, which hold every mail QAuth sent. */
  readonly mailUrl: string;
  /** The master realm's id. */
  readonly realmId: string;
  /** Where the guarded API listens, the audience of its tokens. */
  readonly apiUrl: string;
  /** Where the BFF listens. */
  readonly bffUrl: string;
  /** The client_credentials client of the guarded API's test. */
  readonly apiCaller: {
    readonly clientId: string;
    readonly clientSecret: string;
  };
  /** The BFF's client. */
  readonly bff: { readonly clientId: string; readonly clientSecret: string };
  /** The admin CI example's service account. */
  readonly serviceAccount: {
    readonly clientId: string;
    readonly privateKeyFile: string;
  };
}

declare module 'vitest' {
  export interface ProvidedContext {
    stack: StackInfo;
  }
}

/** What a command printed, and how it ended. */
export interface CommandResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Run a command without a shell, and collect its output. */
export function run(
  command: string,
  args: readonly string[],
  options: {
    readonly cwd?: string;
    readonly env?: Readonly<Record<string, string>>;
    readonly timeoutMs?: number;
    /** What the command reads on its standard input. */
    readonly input?: string;
  } = {}
): Promise<CommandResult> {
  return new Promise((resolve) => {
    const child = execFile(
      command,
      args,
      {
        cwd: options.cwd ?? WORKSPACE_ROOT,
        env: { ...process.env, ...options.env },
        timeout: options.timeoutMs ?? 120_000,
        maxBuffer: 64 * 1024 * 1024,
        killSignal: 'SIGKILL',
      },
      (error, stdout, stderr) => {
        const failure = error as
          | (NodeJS.ErrnoException & { code?: unknown })
          | null;
        resolve({
          code:
            failure === null
              ? 0
              : typeof failure.code === 'number'
                ? failure.code
                : 1,
          stdout: String(stdout),
          stderr: String(stderr),
        });
      }
    );
    if (options.input !== undefined) {
      // A command that ended without reading it all says so by its exit code.
      child.stdin?.on('error', () => undefined);
      child.stdin?.end(options.input);
    }
  });
}

/** Whether `docker compose version --short` names Compose 2.24.4 or later. */
export function composeIsRecentEnough(version: string): boolean {
  const match = /^v?(\d+)\.(\d+)\.(\d+)/.exec(version.trim());
  if (match === null) return false;
  const [major, minor, patch] = match.slice(1).map(Number) as [
    number,
    number,
    number,
  ];
  if (major !== 2) return major > 2;
  if (minor !== 24) return minor > 24;
  return patch >= 4;
}

/** A TCP port nothing listens on right now. */
export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      server.close(() => {
        if (address !== null && typeof address === 'object')
          resolve(address.port);
        else reject(new Error('no port'));
      });
    });
  });
}

/**
 * The secret the seed command printed for a client: its report names each
 * created client on a line of two spaces and the id, then `secret:`.
 */
export function secretOf(seedOutput: string, clientId: string): string {
  const lines = seedOutput.split('\n');
  const at = lines.indexOf(`  ${clientId}`);
  const secret =
    at === -1
      ? undefined
      : /^\s+secret:\s+(\S+)$/.exec(lines[at + 1] ?? '')?.[1];
  if (secret === undefined)
    throw new Error(`the seed printed no secret for ${clientId}`);
  return secret;
}

/** Point a manifest written for the default ports at the ports of this run. */
export function retarget(
  manifest: string,
  apiUrl: string,
  bffUrl: string
): string {
  return manifest
    .replaceAll('http://localhost:4000', apiUrl)
    .replaceAll('http://localhost:4001', bffUrl);
}

/** Wait until `check` holds, for at most `timeoutMs`; an error counts as not yet. */
async function waitFor(
  what: string,
  check: () => Promise<boolean>,
  timeoutMs = 120_000
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown;
  while (Date.now() < deadline) {
    try {
      if (await check()) return;
    } catch (error) {
      last = error;
    }
    await delay(1_000);
  }
  throw new Error(`${what} did not answer within ${timeoutMs / 1000} s`, {
    cause: last,
  });
}

/** One run of the stack. */
export class Stack {
  private readonly project: string;
  private readonly env: Readonly<Record<string, string>>;
  readonly workDir: string;

  private constructor(
    project: string,
    env: Readonly<Record<string, string>>,
    workDir: string
  ) {
    this.project = project;
    this.env = env;
    this.workDir = workDir;
  }

  private compose(
    args: readonly string[],
    timeoutMs?: number,
    input?: string
  ): Promise<CommandResult> {
    return run(
      'docker',
      [
        'compose',
        '-p',
        this.project,
        '-f',
        'docker-compose.yml',
        '-f',
        'examples/compose.examples.yml',
        ...args,
      ],
      {
        env: this.env,
        ...(timeoutMs === undefined ? {} : { timeoutMs }),
        ...(input === undefined ? {} : { input }),
      }
    );
  }

  private async must(
    label: string,
    args: readonly string[],
    timeoutMs?: number,
    input?: string
  ): Promise<string> {
    const result = await this.compose(args, timeoutMs, input);
    if (result.code !== 0) {
      throw new Error(
        `${label} failed (${result.code}):\n${result.stderr}\n${result.stdout}`
      );
    }
    return result.stdout;
  }

  /**
   * Write a file into the auth server's `/tmp`, as the README does: the rest of
   * the container is read-only, and `docker compose cp` writes to neither.
   */
  private async writeTemporary(name: string, content: string): Promise<string> {
    const path = `/tmp/${name}`;
    await this.must(
      `writing ${path}`,
      ['exec', '-T', 'auth-server', 'sh', '-c', `cat > ${path}`],
      undefined,
      content
    );
    return path;
  }

  /** The last lines each service logged, for a failure's report. */
  async logs(): Promise<string> {
    const result = await this.compose(['logs', '--no-color', '--tail', '200']);
    return `${result.stdout}\n${result.stderr}`;
  }

  /**
   * Build the images from this checkout (the auth server's, the ceremony
   * app's and the migration runner's) and start the stack: `up` returns once
   * the auth server's and the ceremony app's health checks passed and the
   * realm origin and the relay, which wait on them, started. Then wait until both answer from here, and provision
   * what the examples sign in with.
   */
  static async start(): Promise<{ stack: Stack; info: StackInfo }> {
    // 2.24.4 is the first Compose that applies the overlay's `!override` to the
    // realm origin's ports; an older one keeps the base file's public mapping too.
    const docker = await run('docker', ['compose', 'version', '--short']);
    if (docker.code !== 0 || !composeIsRecentEnough(docker.stdout)) {
      throw new Error(
        `The examples' suite needs Docker with Compose 2.24.4 or later:\n${docker.stdout}${docker.stderr}`
      );
    }

    const [issuerPort, adminPort, mailPort, apiPort, bffPort] = [
      await freePort(),
      await freePort(),
      await freePort(),
      await freePort(),
      await freePort(),
    ];
    const project = `qauth-examples-${randomBytes(4).toString('hex')}`;
    const workDir = await mkdtemp(join(tmpdir(), `${project}-`));
    const stack = new Stack(
      project,
      {
        QAUTH_EXAMPLES_ISSUER_PORT: String(issuerPort),
        QAUTH_EXAMPLES_ADMIN_PORT: String(adminPort),
        QAUTH_EXAMPLES_MAIL_PORT: String(mailPort),
        // A /24 of its own, so a stack of docker-compose.yml already running
        // on this host does not collide with it.
        QAUTH_NETWORK_PREFIX: `172.30.${randomInt(100, 250)}`,
        DB_PASSWORD: randomBytes(24).toString('hex'),
        REDIS_PASSWORD: randomBytes(24).toString('hex'),
        KEK: randomBytes(32).toString('base64'),
        SESSION_COOKIE_SECRET: randomBytes(48).toString('base64'),
      },
      workDir
    );

    try {
      await stack.must(
        'docker compose up',
        [
          'up',
          '--detach',
          '--build',
          '--quiet-pull',
          'realm-origin',
          'admin-relay',
        ],
        // Three images on a cold runner.
        1_800_000
      );
      const issuer = `http://localhost:${issuerPort}`;
      const adminUrl = `http://127.0.0.1:${adminPort}`;
      // Through the realm origin, as every request of the examples goes.
      await waitFor(
        'the realm origin',
        async () => (await fetch(`${issuer}/ready`)).ok
      );
      // Any answer will do: the listener is up, and the relay reaches it.
      await waitFor(
        'the admin API',
        async () => (await fetch(adminUrl)).status > 0
      );
      const info = await stack.provision({
        issuer,
        adminUrl,
        mailUrl: `http://127.0.0.1:${mailPort}`,
        apiUrl: `http://localhost:${apiPort}`,
        bffUrl: `http://localhost:${bffPort}`,
      });
      return { stack, info };
    } catch (error) {
      const logs = await stack.logs().catch(() => '');
      await stack.stop();
      throw new Error(
        `${error instanceof Error ? error.message : String(error)}\n${logs}`,
        {
          cause: error,
        }
      );
    }
  }

  private async provision(urls: {
    readonly issuer: string;
    readonly adminUrl: string;
    readonly mailUrl: string;
    readonly apiUrl: string;
    readonly bffUrl: string;
  }): Promise<StackInfo> {
    // The clients, through the seed command, with the ports of this run.
    const manifest = retarget(
      await readFile(join(EXAMPLES_DIR, 'stack/clients.json'), 'utf8'),
      urls.apiUrl,
      urls.bffUrl
    );
    const manifestPath = await this.writeTemporary(
      'examples-clients.json',
      manifest
    );
    const seeded = await this.must('the seed command', [
      'exec',
      '-T',
      'auth-server',
      'node',
      'seed-oauth-clients.js',
      `--manifest=${manifestPath}`,
    ]);

    // The service account: a key pair made here, its public half to QAuth.
    const { privateJwk, publicJwks } = await makeKeyPair();
    const privateKeyFile = join(this.workDir, 'service-account.jwk');
    await writeFile(privateKeyFile, JSON.stringify(privateJwk), {
      mode: 0o600,
    });
    const jwksPath = await this.writeTemporary(
      'examples-admin-ci-jwks.json',
      JSON.stringify(publicJwks)
    );
    const serviceAccountId = 'examples-admin-ci';
    await this.must('the service-accounts command', [
      'exec',
      '-T',
      'auth-server',
      'node',
      'service-accounts.js',
      'create',
      '--name',
      serviceAccountId,
      '--client-id',
      serviceAccountId,
      '--jwks',
      jwksPath,
      '--grant',
      'viewer@master',
    ]);

    // The realm's id, which every admin path names.
    const realmId = (
      await this.must('reading the realm id', [
        'exec',
        '-T',
        'postgres',
        'psql',
        '-U',
        'qauth',
        '-d',
        'qauth',
        '-tAc',
        "SELECT id FROM realms WHERE name = 'master'",
      ])
    ).trim();
    if (!/^[0-9a-f-]{36}$/.test(realmId))
      throw new Error(`no realm id: "${realmId}"`);

    return {
      ...urls,
      realmId,
      apiCaller: {
        clientId: 'examples-api-caller',
        clientSecret: secretOf(seeded, 'examples-api-caller'),
      },
      bff: {
        clientId: 'examples-bff',
        clientSecret: secretOf(seeded, 'examples-bff'),
      },
      serviceAccount: { clientId: serviceAccountId, privateKeyFile },
    };
  }

  /** Stop the stack and remove its volumes and the run's files. */
  async stop(): Promise<void> {
    await this.compose(
      ['down', '--volumes', '--remove-orphans', '--timeout', '10'],
      300_000
    );
    await rm(this.workDir, { recursive: true, force: true });
  }
}
