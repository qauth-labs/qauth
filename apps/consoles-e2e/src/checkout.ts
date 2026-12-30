import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { WORKSPACE_ROOT } from './config';

/** What a command printed, and how it ended. */
export interface CommandResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

interface RunOptions {
  readonly cwd: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly timeoutMs?: number;
}

/** Run a command with nothing on its stdin, and collect its output. It never rejects. */
export function run(
  command: string,
  args: readonly string[],
  { cwd, env, timeoutMs = 120_000 }: RunOptions
): Promise<CommandResult> {
  return new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let late = false;
    const timer = setTimeout(() => {
      late = true;
      child.kill('SIGKILL');
    }, timeoutMs);
    child.stdout.on('data', (chunk: Buffer) => out.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => err.push(chunk));
    const end = (code: number, reason = '') => {
      clearTimeout(timer);
      resolve({
        code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: `${Buffer.concat(err).toString('utf8')}${reason}`,
      });
    };
    child.on('error', (error) => end(127, error.message));
    child.on('close', (code) =>
      end(code ?? 1, late ? `\nstopped after ${timeoutMs} ms` : '')
    );
  });
}

/**
 * The variables an operator's shell needs for Docker, and nothing else of this
 * process: Compose reads the shell before `.env`, so Vitest's `NODE_ENV=test`
 * would reach the containers.
 */
const SHELL_VARIABLES = [
  'PATH',
  'HOME',
  'USER',
  'LANG',
  'TMPDIR',
  'XDG_RUNTIME_DIR',
  'DOCKER_HOST',
  'DOCKER_CONFIG',
  'DOCKER_CONTEXT',
] as const;

/** The Compose project of the run, so its volumes and network are its own. */
const PROJECT = 'qauth-consoles-e2e';

/** The host ports the stack publishes: the five the page names, Postgres and Redis. */
const PORTS = [3000, 3001, 3002, 3003, 3004, 5432, 6379];

/** Whether something on this machine already listens on `port`. */
function taken(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const server = createServer();
    server.once('error', () => resolve(true));
    server.listen(port, '0.0.0.0', () => server.close(() => resolve(false)));
  });
}

/** One container of the project, as `docker compose ps --format json` lists it. */
export interface ComposeContainer {
  readonly Service: string;
  readonly Publishers: ReadonlyArray<{
    readonly TargetPort: number;
    readonly PublishedPort: number;
    readonly URL: string;
  }> | null;
}

/** The parts of `docker compose config` the suite reads. */
export interface ComposeConfig {
  readonly services: Readonly<
    Record<
      string,
      {
        readonly container_name?: string;
        readonly environment?: Readonly<Record<string, string | null>>;
      }
    >
  >;
}

/**
 * An empty checkout: the repository's tracked files in a directory of their
 * own, where an operator would run the page's commands. The working tree's
 * version of each file, so a local change is tested before it is committed.
 */
export class Checkout {
  readonly directory: string;
  private readonly env: Readonly<Record<string, string | undefined>>;

  private constructor(
    directory: string,
    env: Readonly<Record<string, string | undefined>>
  ) {
    this.directory = directory;
    this.env = env;
  }

  static async create(): Promise<Checkout> {
    const directory = await mkdtemp(join(tmpdir(), 'qauth-consoles-e2e-'));
    const env = {
      ...Object.fromEntries(
        SHELL_VARIABLES.map((name) => [name, process.env[name]])
      ),
      COMPOSE_PROJECT_NAME: PROJECT,
    };
    const copied = await run(
      'bash',
      [
        '-euo',
        'pipefail',
        '-c',
        'git ls-files -z | tar --create --null --files-from=- | tar --extract --directory="$1"',
        'bash',
        directory,
      ],
      { cwd: WORKSPACE_ROOT, env }
    );
    if (copied.code !== 0)
      throw new Error(`the checkout was not copied: ${copied.stderr}`);
    return new Checkout(directory, env);
  }

  /** Run a shell script in the checkout, as an operator pastes it, and stop at the first failure. */
  shell(script: string, timeoutMs?: number): Promise<CommandResult> {
    return run('bash', ['-euo', 'pipefail', '-c', script], {
      cwd: this.directory,
      env: this.env,
      timeoutMs,
    });
  }

  /** Run `docker compose` in the checkout and return what it printed. */
  compose(...args: string[]): Promise<string> {
    return this.composeWith({}, ...args);
  }

  /** {@link compose}, with variables of its own beside the shell's. */
  private async composeWith(
    variables: Readonly<Record<string, string>>,
    ...args: string[]
  ): Promise<string> {
    const result = await run('docker', ['compose', ...args], {
      cwd: this.directory,
      env: { ...this.env, ...variables },
    });
    if (result.code !== 0) {
      throw new Error(
        `docker compose ${args.join(' ')} failed (${result.code}): ${result.stderr}`
      );
    }
    return result.stdout;
  }

  /**
   * What `docker compose config` renders, with the variables of `envFile`. The
   * example file leaves the stores' passwords blank, for which Compose stops,
   * so both get a value here; the shell's win over the file's.
   */
  async config(envFile: string): Promise<ComposeConfig> {
    const passwords = { DB_PASSWORD: 'not-used', REDIS_PASSWORD: 'not-used' };
    return JSON.parse(
      await this.composeWith(
        passwords,
        '--env-file',
        envFile,
        'config',
        '--format',
        'json'
      )
    );
  }

  /** The project's running containers. */
  async containers(): Promise<ComposeContainer[]> {
    const lines = (await this.compose('ps', '--format', 'json'))
      .split('\n')
      .filter(Boolean);
    // One object a line, or one array, by the Compose version.
    return lines.flatMap(
      (line) => JSON.parse(line) as ComposeContainer | ComposeContainer[]
    );
  }

  /**
   * What would stop the page's commands on this machine: a port in use, or a
   * container that holds a name docker-compose.yml gives its own.
   */
  async conflicts(): Promise<string[]> {
    const { services } = await this.config('.env.docker.example');
    const names = new Set(
      Object.values(services).map((service) => service.container_name)
    );
    const existing = await run(
      'docker',
      ['ps', '--all', '--format', '{{.Names}}'],
      {
        cwd: this.directory,
        env: this.env,
      }
    );
    const ports = await Promise.all(
      PORTS.map(async (port) =>
        (await taken(port)) ? [`port ${port} is in use`] : []
      )
    );
    return [
      ...existing.stdout
        .split('\n')
        .filter((name) => names.has(name))
        .map((name) => `a container named ${name} exists`),
      ...ports.flat(),
    ];
  }

  /** The state and the last log lines of every container, for a failure's report. */
  async report(): Promise<string> {
    const shown = await this.shell(
      'docker compose ps --all; docker compose logs --no-color --tail 40'
    );
    return `${shown.stdout}\n${shown.stderr}`;
  }

  /** Remove the stack, its volumes and images, and the directory. */
  async remove(): Promise<void> {
    const down = await this.shell(
      '[ ! -f .env ] || docker compose --profile consoles down --volumes --remove-orphans --rmi local',
      5 * 60_000
    );
    if (down.code !== 0)
      throw new Error(`the stack was not removed: ${down.stderr}`);
    await rm(this.directory, { recursive: true, force: true });
  }
}

/** Why Docker cannot run the page's commands here, or undefined when it can. */
export async function dockerProblem(): Promise<string | undefined> {
  const options = { cwd: WORKSPACE_ROOT, env: process.env };
  const compose = await run(
    'docker',
    ['compose', 'version', '--short'],
    options
  );
  if (compose.code !== 0)
    return `Docker Compose is required: ${compose.stderr.trim()}`;
  if (!composeIsRecentEnough(compose.stdout)) {
    return `Docker Compose 2.24.4 or newer is required, not ${compose.stdout.trim()}`;
  }
  const daemon = await run(
    'docker',
    ['info', '--format', '{{.ServerVersion}}'],
    options
  );
  return daemon.code === 0
    ? undefined
    : `no Docker daemon answers: ${daemon.stderr.trim()}`;
}

/** Whether `docker compose version --short` names 2.24.4 or newer, which the page asks for. */
export function composeIsRecentEnough(version: string): boolean {
  const match = /^v?(\d+)\.(\d+)\.(\d+)/.exec(version.trim());
  if (match === null) return false;
  const [major, minor, patch] = match.slice(1).map(Number) as [
    number,
    number,
    number,
  ];
  if (major !== 2) return major > 2;
  return minor > 24 || (minor === 24 && patch >= 4);
}
