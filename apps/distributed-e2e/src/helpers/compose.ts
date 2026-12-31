import { execFile } from 'node:child_process';
import { appendFile, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { call, type Endpoint } from './http';

/**
 * The reference distributed deployment, run with Docker Compose for one
 * suite: `deploy/reference/distributed/docker-compose.yml` as operators run
 * it, its secrets and certificates made by its own scripts, and the test
 * overlays of this project on top.
 */

/** The repository's root. */
export const WORKSPACE_ROOT = fileURLToPath(
  new URL('../../../../', import.meta.url)
);

/** The deployment's directory: its Compose file, scripts and proxy site. */
export const DEPLOY_DIR = join(WORKSPACE_ROOT, 'deploy/reference/distributed');

/** This project's directory, where the test overlays are. */
export const PROJECT_DIR = join(WORKSPACE_ROOT, 'apps/distributed-e2e');

/** The realm's host, as the Compose file and the proxy site name it. */
export const REALM_HOST = 'auth.example.com';

/** The realm's issuer. */
export const ISSUER = `https://${REALM_HOST}`;

/** The trust domain of the roles' certificates, as make-certs.sh names it. */
export const TRUST_DOMAIN = 'qauth.internal';

/** The SPIFFE ID of a role's certificate. */
export function roleSan(role: 'signer' | 'web' | 'api' | 'scraper'): string {
  return `spiffe://${TRUST_DOMAIN}/${role}`;
}

/** What a command printed, and how it ended. */
export interface CommandResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
  /** The command ran out of time and was stopped. */
  readonly timedOut: boolean;
}

/** Run a command without a shell, and collect its output. */
export function runCommand(
  command: string,
  args: readonly string[],
  options: {
    readonly cwd?: string;
    readonly timeoutMs?: number;
    readonly env?: Readonly<Record<string, string>>;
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
          | (NodeJS.ErrnoException & { killed?: boolean })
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
          timedOut: failure?.killed === true,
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

/** The images of a deployment. */
export interface DeploymentImages {
  readonly authServer: string;
  readonly ceremonyApp: string;
  readonly migrationRunner: string;
}

/** What a suite's deployment differs in. */
export interface DeploymentSettings {
  /** The Compose project name: its containers, network and volumes are named after it. */
  readonly project: string;
  /** The test overlays, file names in this project's directory, in order. */
  readonly overlays: readonly string[];
  /** The first three octets of the deployment's network, so two runs do not collide. */
  readonly networkPrefix: string;
  readonly images: DeploymentImages;
}

/** The ports the test overlay publishes on 127.0.0.1, by service. */
const PUBLISHED = {
  proxy: 443,
  mailpit: 8025,
  'web-1': 3000,
  'web-2': 3000,
  'api-1': 3000,
  'api-2': 3000,
  signer: 3000,
} as const;

/** The internal listeners the test overlay publishes. */
const PUBLISHED_INTERNAL = ['signer', 'web-1'] as const;

/** The port of a QAuth process's internal listener (`INTERNAL_PORT`). */
const INTERNAL_PORT = 3443;

/** A service of the deployment whose public port the test reaches. */
export type PublishedService = keyof typeof PUBLISHED;

/** The test CA files and role certificates, read once the scripts made them. */
export interface DeploymentCertificates {
  /** The internal CA every role trusts. */
  readonly internalCa: Buffer;
  /** The stand-in public CA of the realm host's certificate. */
  readonly publicCa: Buffer;
  readonly role: Readonly<
    Record<
      'web' | 'api' | 'scraper',
      { readonly cert: Buffer; readonly key: Buffer }
    >
  >;
}

/** One run of the deployment. */
export class Deployment {
  readonly settings: DeploymentSettings;
  /** Where the scripts wrote the secrets and certificates. */
  readonly workDir: string;
  private readonly envFile: string;
  readonly certificates: DeploymentCertificates;
  private readonly ports: ReadonlyMap<string, number>;

  private constructor(
    settings: DeploymentSettings,
    workDir: string,
    envFile: string,
    certificates: DeploymentCertificates,
    ports: ReadonlyMap<string, number>
  ) {
    this.settings = settings;
    this.workDir = workDir;
    this.envFile = envFile;
    this.certificates = certificates;
    this.ports = ports;
  }

  /**
   * Make the secrets and certificates with the deployment's own scripts, and
   * start it. The Compose file starts each service after what it depends on
   * is healthy, so once `up` returns every QAuth node answers `/ready`. Then
   * seed the client the flows sign up and get developer tokens with.
   *
   * @throws with the services' logs when the deployment does not start
   */
  static async start(settings: DeploymentSettings): Promise<Deployment> {
    const workDir = await mkdtemp(join(tmpdir(), `${settings.project}-`));
    mustSucceed(
      'scripts/make-secrets.sh',
      await runCommand('bash', [
        join(DEPLOY_DIR, 'scripts/make-secrets.sh'),
        workDir,
      ])
    );
    mustSucceed(
      'scripts/make-certs.sh',
      await runCommand('bash', [
        join(DEPLOY_DIR, 'scripts/make-certs.sh'),
        join(workDir, 'certs'),
      ])
    );

    // The scripts wrote .env with the database passwords; the test adds what
    // an operator adds: the images, the mail relay, the files' places.
    const envFile = join(workDir, '.env');
    const { uid, gid } = userInfo();
    const testEnv: Record<string, string> = {
      QAUTH_AUTH_SERVER_IMAGE: settings.images.authServer,
      QAUTH_CEREMONY_APP_IMAGE: settings.images.ceremonyApp,
      QAUTH_MIGRATION_RUNNER_IMAGE: settings.images.migrationRunner,
      QAUTH_CERTS_DIR: join(workDir, 'certs'),
      QAUTH_SECRETS_DIR: join(workDir, 'secrets'),
      QAUTH_NETWORK_PREFIX: settings.networkPrefix,
      // The scripts wrote the keys 0600 for this user: the QAuth containers
      // run as it (compose.e2e.yml), as an operator gives the files to uid 1001.
      QAUTH_E2E_USER: `${uid}:${gid}`,
      // Mailpit, the overlay's mail relay, on the deployment's network.
      SMTP_HOST: 'mailpit',
      SMTP_PORT: '1025',
      SMTP_SECURE: 'false',
      SMTP_USER: 'distributed-e2e',
      SMTP_PASSWORD: 'distributed-e2e',
      SMTP_ALLOW_PLAINTEXT: 'true',
      SMTP_ALLOWED_HOSTS: 'mailpit',
      ALLOW_SIGN_UP: 'true',
    };
    await appendFile(
      envFile,
      Object.entries(testEnv)
        .map(([name, value]) => `${name}=${value}\n`)
        .join('')
    );

    const read = (name: string) => readFile(join(workDir, 'certs', name));
    const certificates: DeploymentCertificates = {
      internalCa: await read('internal-ca.crt'),
      publicCa: await read('public-ca.crt'),
      role: {
        web: { cert: await read('web.crt'), key: await read('web.key') },
        api: { cert: await read('api.crt'), key: await read('api.key') },
        scraper: {
          cert: await read('scraper.crt'),
          key: await read('scraper.key'),
        },
      },
    };

    const starting = new Deployment(
      settings,
      workDir,
      envFile,
      certificates,
      new Map()
    );
    try {
      const up = await starting.compose(
        ['up', '--detach', '--quiet-pull'],
        15 * 60_000
      );
      if (up.code !== 0) {
        const logs = await starting.logs();
        throw new Error(
          `docker compose up failed (${up.code}):\n${up.stderr}\n\nThe services' logs:\n${logs}`
        );
      }
      const ports = new Map<string, number>();
      for (const [service, port] of Object.entries(PUBLISHED)) {
        ports.set(service, await starting.publishedPort(service, port));
      }
      for (const service of PUBLISHED_INTERNAL) {
        ports.set(
          `${service}:internal`,
          await starting.publishedPort(service, INTERNAL_PORT)
        );
      }
      const deployment = new Deployment(
        settings,
        workDir,
        envFile,
        certificates,
        ports
      );
      await deployment.waitFor(
        'the proxy',
        async () => (await deployment.proxyReachable()) === true,
        60_000
      );
      await deployment.seedClients();
      return deployment;
    } catch (error) {
      // Nothing is left behind by a deployment that did not start.
      await starting.remove();
      throw error;
    }
  }

  /** Run `docker compose` on this deployment, with the test overlays. */
  compose(
    args: readonly string[],
    timeoutMs = 120_000,
    input?: string
  ): Promise<CommandResult> {
    return runCommand(
      'docker',
      [
        'compose',
        '--project-name',
        this.settings.project,
        '--project-directory',
        DEPLOY_DIR,
        '--env-file',
        this.envFile,
        '--file',
        join(DEPLOY_DIR, 'docker-compose.yml'),
        ...this.settings.overlays.flatMap((overlay) => [
          '--file',
          join(PROJECT_DIR, overlay),
        ]),
        ...args,
      ],
      { timeoutMs, input }
    );
  }

  /** The host port Docker published for a service's port. */
  private async publishedPort(service: string, port: number): Promise<number> {
    const result = await this.compose(['port', service, String(port)]);
    const match = /:(\d+)\s*$/.exec(result.stdout.trim());
    if (result.code !== 0 || match?.[1] === undefined) {
      throw new Error(
        `No published port for ${service}:${port}: ${result.stderr}${result.stdout}`
      );
    }
    return Number(match[1]);
  }

  private port(key: string): number {
    const port = this.ports.get(key);
    if (port === undefined) throw new Error(`No published port for ${key}`);
    return port;
  }

  /** A node's public listener, over plain http, for the realm's host. */
  node(service: Exclude<PublishedService, 'proxy' | 'mailpit'>): Endpoint {
    return {
      name: service,
      origin: `http://127.0.0.1:${this.port(service)}`,
      host: REALM_HOST,
    };
  }

  /** The proxy, over https, for `host` (the realm's host by default). */
  proxy(
    host: string = REALM_HOST,
    options: { readonly anyName?: boolean } = {}
  ): Endpoint {
    return {
      name: host === REALM_HOST ? 'the proxy' : `the proxy as ${host}`,
      origin: `https://127.0.0.1:${this.port('proxy')}`,
      host,
      tls: {
        ca: this.certificates.publicCa,
        servername: host,
        ...(options.anyName ? { anyName: true } : {}),
      },
    };
  }

  /**
   * A process's internal listener, called with a role's certificate: the
   * signer's, which the other roles call, or web-1's, which serves its
   * metrics.
   */
  internal(
    service: (typeof PUBLISHED_INTERNAL)[number],
    as: 'web' | 'api' | 'scraper'
  ): Endpoint {
    const client = this.certificates.role[as];
    return {
      name: `${service}'s internal listener as ${as}`,
      origin: `https://127.0.0.1:${this.port(`${service}:internal`)}`,
      host: service,
      tls: {
        ca: this.certificates.internalCa,
        cert: client.cert,
        key: client.key,
        servername: service,
        uriSan: roleSan(service === 'signer' ? 'signer' : 'web'),
        internal: true,
      },
    };
  }

  /** Mailpit's HTTP API. */
  mailUrl(): string {
    return `http://127.0.0.1:${this.port('mailpit')}`;
  }

  /** Whether the proxy answers `/health`, without throwing. */
  private async proxyReachable(): Promise<boolean> {
    try {
      return (
        (await call(this.proxy(), '/health', { timeoutMs: 5_000 })).status ===
        200
      );
    } catch {
      return false;
    }
  }

  /** Poll `condition` until it holds, or fail naming `what`. */
  async waitFor(
    what: string,
    condition: () => Promise<boolean>,
    timeoutMs: number
  ): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (await condition()) return;
      await delay(1_000);
    }
    throw new Error(`${what} did not get ready within ${timeoutMs} ms`);
  }

  /** The health Docker reports for a service: `healthy`, `starting`, `unhealthy`, or ''. */
  async health(service: string): Promise<string> {
    const result = await this.compose([
      'ps',
      '--all',
      '--format',
      '{{.Health}}',
      service,
    ]);
    return result.stdout.trim();
  }

  /** Stop a service's container. */
  async stop(service: string): Promise<void> {
    mustSucceed(
      `docker compose stop ${service}`,
      await this.compose(['stop', service])
    );
  }

  /** Start a stopped service's container again, and wait until it is healthy. */
  async start(service: string, timeoutMs = 180_000): Promise<void> {
    mustSucceed(
      `docker compose start ${service}`,
      await this.compose(['start', service])
    );
    await this.waitFor(
      service,
      async () => (await this.health(service)) === 'healthy',
      timeoutMs
    );
  }

  /**
   * Run a one-off container of a service, with its configuration and
   * `environment` on top, and nothing it depends on: a process that is
   * expected to refuse to boot. A process that keeps running is stopped once
   * `timeoutMs` ran out, and the result says so.
   */
  runOnce(
    service: string,
    environment: Readonly<Record<string, string>>,
    timeoutMs = 120_000
  ): Promise<CommandResult> {
    return this.compose(
      [
        'run',
        '--rm',
        '--no-deps',
        '--no-TTY',
        ...Object.entries(environment).flatMap(([name, value]) => [
          '--env',
          `${name}=${value}`,
        ]),
        service,
      ],
      timeoutMs
    );
  }

  /**
   * Run one SQL statement in the deployment's database as `user`, with
   * psql in the Postgres container: unaligned rows, and psql's errors on
   * stderr.
   */
  psql(user: string, sql: string): Promise<CommandResult> {
    return this.compose([
      'exec',
      '--no-TTY',
      'postgres',
      'psql',
      '--no-psqlrc',
      '--username',
      user,
      '--dbname',
      'qauth',
      '--set',
      'ON_ERROR_STOP=1',
      '--tuples-only',
      '--no-align',
      '--command',
      sql,
    ]);
  }

  /**
   * Provision the clients of this project's `seed/clients.json`, as an
   * operator does: the seed command of the auth-server image, with the
   * database owner's credentials. The realm exists since the first boot. The
   * manifest goes in on standard input: the container is read-only but for its
   * `/tmp`, and `docker compose cp` writes to neither.
   */
  private async seedClients(): Promise<void> {
    const password = /^QAUTH_DB_OWNER_PASSWORD=(.+)$/m.exec(
      await readFile(this.envFile, 'utf8')
    )?.[1];
    if (password === undefined)
      throw new Error(`No QAUTH_DB_OWNER_PASSWORD in ${this.envFile}`);
    const manifest = '/tmp/distributed-e2e-clients.json';
    mustSucceed(
      'writing the seed manifest',
      await this.compose(
        ['exec', '--no-TTY', 'api-1', 'sh', '-c', `cat > ${manifest}`],
        undefined,
        await readFile(join(PROJECT_DIR, 'seed/clients.json'), 'utf8')
      )
    );
    mustSucceed(
      'seed-oauth-clients',
      await this.compose([
        'exec',
        '--no-TTY',
        '--env',
        `DATABASE_URL=postgresql://qauth:${password}@postgres:5432/qauth`,
        'api-1',
        'node',
        'seed-oauth-clients.js',
        `--manifest=${manifest}`,
      ])
    );
  }

  /** Run a command in a running service's container, without a TTY. */
  exec(service: string, command: readonly string[]): Promise<CommandResult> {
    return this.compose(['exec', '--no-TTY', service, ...command]);
  }

  /**
   * Whether `service`'s container opens a TCP connection to `host`:`port`
   * within 3 s: `connected`, or the reason it did not (`timeout`, or the
   * error code, such as `ENOTFOUND` for a name its networks do not know).
   * It runs Node in the container, so the service's image must have it.
   */
  async probe(service: string, host: string, port: number): Promise<string> {
    const script = [
      "const socket = require('node:net').connect({ host: process.argv[1], port: Number(process.argv[2]), timeout: 3000 });",
      "socket.on('connect', () => { console.log('connected'); process.exit(0); });",
      "socket.on('timeout', () => { console.log('timeout'); process.exit(0); });",
      "socket.on('error', (error) => { console.log(error.code ?? error.message); process.exit(0); });",
    ].join(' ');
    const result = await this.exec(service, [
      'node',
      '-e',
      script,
      host,
      String(port),
    ]);
    if (result.code !== 0) {
      throw new Error(
        `The probe in ${service} failed (${result.code}): ${result.stderr.trim()}`
      );
    }
    return result.stdout.trim();
  }

  /** The address `name` resolves to in `service`'s container. */
  async addressOf(service: string, name: string): Promise<string> {
    const result = await this.exec(service, [
      'node',
      '-e',
      "require('node:dns').promises.lookup(process.argv[1]).then((found) => console.log(found.address))",
      name,
    ]);
    if (result.code !== 0 || result.stdout.trim() === '') {
      throw new Error(
        `${name} does not resolve in ${service}: ${result.stderr.trim()}`
      );
    }
    return result.stdout.trim();
  }

  /** The last lines each service logged, for a failure report. */
  async logs(services: readonly string[] = [], tail = 150): Promise<string> {
    const result = await this.compose(
      [
        'logs',
        '--no-color',
        '--timestamps',
        '--tail',
        String(tail),
        ...services,
      ],
      60_000
    );
    return `${result.stdout}${result.stderr}`;
  }

  /**
   * Remove the deployment: its containers, network and volumes, and the
   * secrets and certificates the scripts wrote. `QAUTH_E2E_KEEP=1` leaves
   * it running, for a look after a failure; the line printed says how to
   * remove it then.
   */
  async remove(): Promise<void> {
    if (process.env['QAUTH_E2E_KEEP'] === '1') {
      console.warn(
        `QAUTH_E2E_KEEP=1: the deployment ${this.settings.project} is left running. Remove it with\n` +
          `  docker compose --project-name ${this.settings.project} down --volumes --remove-orphans\n` +
          `and delete ${this.workDir}.`
      );
      return;
    }
    await this.compose(
      ['down', '--volumes', '--remove-orphans', '--timeout', '5'],
      180_000
    );
    await rm(this.workDir, { recursive: true, force: true });
  }
}

/** Throw with the command's output unless it succeeded. */
function mustSucceed(what: string, result: CommandResult): void {
  if (result.code !== 0) {
    throw new Error(
      `${what} failed (${result.code}):\n${result.stderr}${result.stdout}`
    );
  }
}
