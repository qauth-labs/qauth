import { mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { createTestEgressClient } from '@qauth-labs/fastify-plugin-egress';
import { testPrimaryCredential } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { exportJWK, generateKeyPair } from 'jose';

import { ADMIN_LISTENER_ENVIRONMENT } from './admin-dpop';
import type { TestApprovalFactor } from './approval-factor';
import {
  baseEnvironment,
  bootAuthServer,
  type BootAuthServerOptions,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  type PemKeyPair,
} from './e2e-harness';
import { ageAdminAccount } from './two-admin';

/**
 * TEST SUPPORT — the `qauth` CLI against a running server (#532): the auth
 * server on a port of its own for its token endpoint, its admin listener on
 * another, at the URL ADMIN_API_BASE_URL names, and the CLI
 * (`apps/cli/src/cli.ts`) in process, which reaches both over real HTTP. With
 * it, who runs an import and who approves one: a service account of the
 * operator realm, and a human admin.
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..');

/** The CLI's runtime (`apps/cli/src/runtime.ts`). */
interface CliRuntime {
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly fetch: typeof fetch;
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly stdoutIsTerminal: boolean;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

type RunCli = (argv: readonly string[], runtime: CliRuntime) => Promise<number>;

/** `runCli` of `apps/cli/src/cli.ts`, loaded by its path: no project imports an application. */
async function loadCli(): Promise<RunCli> {
  const path = join(REPO_ROOT, 'apps', 'cli', 'src', 'cli.ts');
  const module = (await import(
    /* @vite-ignore */ pathToFileURL(path).href
  )) as {
    runCli: RunCli;
  };
  return module.runCli;
}

/** A free TCP port on this host. */
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  if (address === null || typeof address === 'string')
    throw new Error('no port');
  return address.port;
}

/** A run of `qauth` that has started. */
export interface RunningCli {
  /** Its exit code, once it has ended. */
  readonly done: Promise<number>;
  readonly stdout: () => string;
  readonly stderr: () => string;
}

/** A booted server and the CLI that calls it. */
export interface ServerWithCli {
  readonly booted: BootedAuthServer;
  /** The operator realm's issuer: the auth server's public listener. */
  readonly issuer: string;
  /** The admin listener's URL, as ADMIN_API_BASE_URL names it. */
  readonly adminUrl: string;
  /** Start one run of `qauth`, against this server, with `env` beside the admin URL and issuer. */
  start(
    argv: readonly string[],
    env: Readonly<Record<string, string>>,
    fetchImpl?: typeof fetch
  ): RunningCli;
  /** Run `qauth` to its end. */
  run(
    argv: readonly string[],
    env: Readonly<Record<string, string>>,
    fetchImpl?: typeof fetch
  ): Promise<{ code: number; stdout: string; stderr: string }>;
}

/** Boot the server with both listeners on ports of their own, and load the CLI. */
export async function bootServerWithCli(
  infra: E2eInfrastructure,
  jwt: PemKeyPair,
  extra: Readonly<Record<string, string>> = {},
  options: BootAuthServerOptions = {}
): Promise<ServerWithCli> {
  const [port, adminPort] = [await freePort(), await freePort()];
  const issuer = `http://localhost:${port}`;
  const adminUrl = `http://127.0.0.1:${adminPort}`;
  const booted = await bootAuthServer(
    {
      ...baseEnvironment(infra, jwt),
      ...ADMIN_LISTENER_ENVIRONMENT,
      JWT_ISSUER: issuer,
      ADMIN_API_BASE_URL: adminUrl,
      ...extra,
    },
    {
      // The server's own operation registry and admin routes; its outbound
      // calls through the client that reaches a local fixture.
      adminListener: async () => ({}),
      egressClientFactory: createTestEgressClient,
      ...options,
    }
  );
  await booted.app.listen({ host: 'localhost', port });
  await booted.admin?.listen({ host: '127.0.0.1', port: adminPort });
  const runCli = await loadCli();

  const start: ServerWithCli['start'] = (
    argv,
    env,
    fetchImpl = globalThis.fetch
  ) => {
    const out: string[] = [];
    const err: string[] = [];
    const done = runCli(argv, {
      env: { QAUTH_ADMIN_URL: adminUrl, QAUTH_ISSUER: issuer, ...env },
      fetch: fetchImpl,
      stdout: (text) => out.push(text),
      stderr: (text) => err.push(text),
      // Captured, as a CI job's log is.
      stdoutIsTerminal: false,
      now: () => Date.now(),
      // The CLI reads an approval every five seconds; four times a second here,
      // which keeps several imports under the listener's 100 calls a minute.
      sleep: (ms) =>
        new Promise((resolve) => setTimeout(resolve, Math.min(ms, 250))),
    });
    return { done, stdout: () => out.join(''), stderr: () => err.join('') };
  };
  return {
    booted,
    issuer,
    adminUrl,
    start,
    run: async (argv, env, fetchImpl) => {
      const running = start(argv, env, fetchImpl);
      const code = await running.done;
      return { code, stdout: running.stdout(), stderr: running.stderr() };
    },
  };
}

/** The operator realm: the default realm of the harness. */
export async function operatorRealm(
  app: FastifyInstance
): Promise<{ id: string }> {
  const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
  if (!realm?.isOperator) throw new Error('operator realm missing');
  return { id: realm.id };
}

/**
 * A service account of the operator realm with `role` on `realmId`, as the
 * host's `service-accounts create` makes one, and its key file: the private
 * JWK on disk, mode 0600, its public half in the client's key set.
 */
export async function operatorServiceAccount(
  app: FastifyInstance,
  realmId: string,
  role: 'viewer' | 'editor' | 'security-admin',
  name = 'ci-realm-import'
): Promise<{ userId: string; keyDir: string; env: Record<string, string> }> {
  const operator = await operatorRealm(app);
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  const created = await app.repositories.serviceAccounts.create({
    realmId: operator.id,
    name,
    clientId: name,
    jwks: { keys: [{ ...(await exportJWK(publicKey)), kid: 'sa-1' }] },
    createdBy: null,
  });
  await app.repositories.adminGrants.create({
    userId: created.userId,
    role: { kind: 'built-in', name: role },
    targetRealmId: realmId,
    createdBy: null,
  });
  const dir = mkdtempSync(join(tmpdir(), 'qauth-cli-key-'));
  const keyFile = join(dir, 'service-account.jwk.json');
  writeFileSync(
    keyFile,
    JSON.stringify({ ...(await exportJWK(privateKey)), kid: 'sa-1' }),
    {
      mode: 0o600,
    }
  );
  return {
    userId: created.userId,
    keyDir: dir,
    env: { QAUTH_KEY_FILE: keyFile, QAUTH_CLIENT_ID: name },
  };
}

/** Who approves a request: an account, and the realm it is of. */
export interface HumanApprover {
  readonly realmId: string;
  readonly accountId: string;
}

/** A human admin of the operator realm who may approve on `realmId`. */
export async function humanApprover(
  app: FastifyInstance,
  realmId: string
): Promise<HumanApprover> {
  const operator = await operatorRealm(app);
  const accountId = (
    await app.repositories.users.create(
      { realmId: operator.id },
      testPrimaryCredential()
    )
  ).id;
  await app.repositories.adminGrants.create({
    userId: accountId,
    role: { kind: 'built-in', name: 'security-admin' },
    targetRealmId: realmId,
    createdBy: null,
  });
  // Held long before the request, as the two-admin rule asks of an approver.
  await ageAdminAccount(app.dbPool, accountId);
  return { realmId: operator.id, accountId };
}

/** Give `approvalId` the approver's approval with the test factor, as the approval page does. */
export async function approveRequest(
  app: FastifyInstance,
  test: TestApprovalFactor,
  realmId: string,
  approvalId: string,
  approver: HumanApprover
) {
  // Imported after the boot, which resets the modules.
  const engine = await import('../app/admin/approvals/engine');
  const decision = {
    realmId,
    approvalId,
    approver,
    sessionIssuedAtMs: Date.now(),
  };
  const { challenge } = await engine.startApproval(app, test.factor, decision);
  return engine.completeApproval(app, test.factor, {
    ...decision,
    response: test.answer(challenge, approver),
  });
}

/** The approval the CLI printed it filed. */
export function filedApprovalId(stdout: string): string {
  const match = /Approval ([0-9a-f-]{36}) is pending/.exec(stdout);
  if (match?.[1] === undefined) throw new Error(`no approval in:\n${stdout}`);
  return match[1];
}

/** Wait until `check` holds, for at most 30 seconds. */
export async function eventually(
  check: () => boolean,
  what: string
): Promise<void> {
  const deadline = Date.now() + 30_000;
  while (!check()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}
