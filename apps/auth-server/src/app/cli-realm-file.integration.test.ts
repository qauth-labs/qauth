import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { createTestEgressClient } from '@qauth-labs/fastify-plugin-egress';
import {
  type LocalHttpsFixture,
  startLocalHttpsFixture,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import { requireDockerOrSkip, testPrimaryCredential } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import {
  calculateJwkThumbprint,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { ADMIN_LISTENER_ENVIRONMENT } from '../testing/admin-dpop';
import type { TestApprovalFactor } from '../testing/approval-factor';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  provisionRealmKeys,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { ageAdminAccount } from '../testing/two-admin';

/**
 * THE `qauth` CLI AGAINST A RUNNING SERVER (#532, ADR-018 §5, ADR-019
 * Decision 7, ADR-020 fork G), with a real Postgres and Redis: the auth
 * server listens on a port of its own for its token endpoint, and its admin
 * listener on another, at the URL ADMIN_API_BASE_URL names. The CLI
 * (`apps/cli/src/cli.ts`) runs in process, loaded by its path as the account
 * suite loads the developer portal's client, and reaches both over real HTTP
 * with `fetch`, as from an operator's laptop or a CI job. One test per
 * acceptance criterion of #532 that needs a server; the CLI's own unit tests
 * (`apps/cli`) cover the argument errors.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..');
const APPLY = 'realms.imports.apply';
const WORKLOAD_AUDIENCE = 'https://auth.example.com/ci';
const WORKLOAD_SUBJECT = 'repo:acme/realms:ref:refs/heads/main';
/** A client secret hash the seeded client stores. */
const SECRET_HASH = `$argon2id$v=19$m=19456,t=2,p=1$${'c2FsdC1vZi10aGUtdGVzdA'}$seeded`;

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
  const module = (await import(/* @vite-ignore */ pathToFileURL(path).href)) as {
    runCli: RunCli;
  };
  return module.runCli;
}

/** A user of a Keycloak export, as far as their roles go. */
interface KeycloakPerson {
  readonly id: string;
  readonly username?: string;
  readonly serviceAccountClientId?: string;
}

/** What `apps/cli` makes of an export (`migrate/keycloak/convert.ts`), as far as the suite reads it. */
interface KeycloakConversion {
  readonly file: Readonly<Record<string, unknown>> & {
    readonly clients?: readonly Record<string, unknown>[];
  };
  assignmentsOf(
    person: KeycloakPerson,
    options: { readonly federated: boolean }
  ): {
    readonly groups: readonly string[];
    readonly roles: readonly { readonly role: string; readonly client_id?: string }[];
  };
}

const KEYCLOAK_FIXTURES = join(REPO_ROOT, 'apps', 'cli', 'fixtures', 'keycloak');

/** The realm `acme` of the Keycloak export `source`, converted by the CLI's own code, loaded by its path. */
async function convertKeycloakExport(source: string): Promise<KeycloakConversion> {
  const directory = join(REPO_ROOT, 'apps', 'cli', 'src', 'commands', 'migrate', 'keycloak');
  const load = (name: string) =>
    import(/* @vite-ignore */ pathToFileURL(join(directory, name)).href) as Promise<unknown>;
  const { readKeycloakExport } = (await load('read-export.ts')) as {
    readKeycloakExport: (path: string, realm: string) => Promise<unknown>;
  };
  const { convertKeycloakRealm } = (await load('convert.ts')) as {
    convertKeycloakRealm: (source: unknown) => Promise<KeycloakConversion>;
  };
  return convertKeycloakRealm(await readKeycloakExport(join(KEYCLOAK_FIXTURES, source), 'acme'));
}

/** The people of the realm `acme` in the export `source`, and whether each is one of a user storage provider. */
function peopleOf(source: string): [name: string, person: KeycloakPerson, federated: boolean][] {
  const path = join(KEYCLOAK_FIXTURES, source);
  const paths = source.endsWith('.json')
    ? [path]
    : readdirSync(path).map((name) => join(path, name));
  return paths
    .flatMap((file) => [JSON.parse(readFileSync(file, 'utf8'))].flat() as Record<string, unknown>[])
    .filter((document) => document['realm'] === 'acme')
    .flatMap((document) =>
      ['users', 'federatedUsers'].flatMap((member) =>
        ((document[member] ?? []) as KeycloakPerson[]).map((user) => ({
          user,
          federated: member === 'federatedUsers',
        }))
      )
    )
    .filter(({ user }) => user.serviceAccountClientId === undefined)
    .map(({ user, federated }) => [user.username ?? user.id.replace(/^.*:/, ''), user, federated]);
}

/** A free TCP port on this host. */
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  if (address === null || typeof address === 'string') throw new Error('no port');
  return address.port;
}

/** Wait until `check` holds, for at most 30 seconds. */
async function eventually(check: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 30_000;
  while (!check()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let fixture: LocalHttpsFixture | undefined;
let dockerUp = false;
/** The CI issuer's signing key: the fixture serves its public half. */
let issuerKey: { privateKey: CryptoKey; jwk: JWK };

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  issuerKey = { privateKey, jwk: { ...(await exportJWK(publicKey)), kid: 'ci-2026' } };
  const served = await startLocalHttpsFixture();
  const origin = served.origin;
  served.handler = (req, _body, res) => {
    const document =
      req.url === '/.well-known/openid-configuration'
        ? { issuer: origin, jwks_uri: `${origin}/jwks` }
        : req.url === '/jwks'
          ? { keys: [issuerKey.jwk] }
          : undefined;
    res.writeHead(document === undefined ? 404 : 200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(document ?? {}));
  };
  fixture = served;
}, 240_000);

afterAll(async () => {
  await fixture?.close();
  await infra?.teardown();
});

describe('the qauth CLI against a running server (#532, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let runCli: RunCli;
  let test: TestApprovalFactor;
  /** The operator realm's issuer: the auth server's public listener. */
  let issuer = '';
  /** The admin listener's URL, as ADMIN_API_BASE_URL names it. */
  let adminUrl = '';
  /** Every line the server logged, at every level. */
  const logged: string[] = [];

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    const [port, adminPort] = [await freePort(), await freePort()];
    issuer = `http://localhost:${port}`;
    adminUrl = `http://127.0.0.1:${adminPort}`;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        JWT_ISSUER: issuer,
        ADMIN_API_BASE_URL: adminUrl,
      },
      {
        // The server's own operation registry and admin routes; the CI
        // issuer's documents through the client that reaches the fixture.
        adminListener: async () => ({}),
        egressClientFactory: createTestEgressClient,
        logStream: { write: (line) => logged.push(line) },
        logLevel: 'debug',
      }
    );
    await booted.app.listen({ host: 'localhost', port });
    await booted.admin?.listen({ host: '127.0.0.1', port: adminPort });
    runCli = await loadCli();
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } = await import('../testing/approval-factor');
    test = createTestApprovalFactor();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function operatorRealm(): Promise<{ id: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.isOperator) throw new Error('operator realm missing');
    return { id: realm.id };
  }

  /** A realm of the test's own, with its keys. */
  async function tenant(name: string): Promise<{ id: string; name: string }> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return { id: realm.id, name };
  }

  /** A client of `realmId` as the seed manifest or the admin API stores it. */
  async function operatorClient(realmId: string) {
    return app().repositories.oauthClients.create({
      realmId,
      clientId: 'portal',
      clientSecretHash: SECRET_HASH,
      name: 'Portal',
      redirectUris: ['https://portal.example.com/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      scopes: ['openid', 'profile'],
      tokenEndpointAuthMethod: 'client_secret_basic',
      provisionedByOperator: true,
    } as Parameters<FastifyInstance['repositories']['oauthClients']['create']>[0]);
  }

  /**
   * A service account of the operator realm with `role` on `realmId`, as the
   * host's `service-accounts create` makes one, and its key file: the private
   * JWK on disk, mode 0600, its public half in the client's key set.
   */
  async function serviceAccount(
    realmId: string,
    role: 'viewer' | 'editor' | 'security-admin',
    name = 'ci-realm-import'
  ) {
    const operator = await operatorRealm();
    const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
    const created = await app().repositories.serviceAccounts.create({
      realmId: operator.id,
      name,
      clientId: name,
      jwks: { keys: [{ ...(await exportJWK(publicKey)), kid: 'sa-1' }] },
      createdBy: null,
    });
    await app().repositories.adminGrants.create({
      userId: created.userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realmId,
      createdBy: null,
    });
    const dir = mkdtempSync(join(tmpdir(), 'qauth-cli-key-'));
    const keyFile = join(dir, 'service-account.jwk.json');
    writeFileSync(keyFile, JSON.stringify({ ...(await exportJWK(privateKey)), kid: 'sa-1' }), {
      mode: 0o600,
    });
    return {
      userId: created.userId,
      keyDir: dir,
      env: { QAUTH_KEY_FILE: keyFile, QAUTH_CLIENT_ID: name },
    };
  }

  /** A human admin of the operator realm who may approve on `realmId`. */
  async function humanApprover(realmId: string) {
    const operator = await operatorRealm();
    const accountId = (
      await app().repositories.users.create({ realmId: operator.id }, testPrimaryCredential())
    ).id;
    await app().repositories.adminGrants.create({
      userId: accountId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: realmId,
      createdBy: null,
    });
    // Held long before the request, as the two-admin rule asks of an approver.
    await ageAdminAccount(app().dbPool, accountId);
    return { realmId: operator.id, accountId };
  }

  /** Give `approvalId` the approver's approval with the test factor, as the approval page does. */
  async function approve(
    realmId: string,
    approvalId: string,
    approver: { realmId: string; accountId: string }
  ) {
    const engine = await import('./admin/approvals/engine');
    const decision = { realmId, approvalId, approver, sessionIssuedAtMs: Date.now() };
    const { challenge } = await engine.startApproval(app(), test.factor, decision);
    return engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, approver),
    });
  }

  /** One run of `qauth`, against this server, with `env` beside the admin URL and issuer. */
  function qauth(
    argv: string[],
    env: Record<string, string>,
    fetchImpl: typeof fetch = globalThis.fetch
  ) {
    const out: string[] = [];
    const err: string[] = [];
    const runtime: CliRuntime = {
      env: { QAUTH_ADMIN_URL: adminUrl, QAUTH_ISSUER: issuer, ...env },
      fetch: fetchImpl,
      stdout: (text) => out.push(text),
      stderr: (text) => err.push(text),
      // Captured, as a CI job's log is.
      stdoutIsTerminal: false,
      now: () => Date.now(),
      // The CLI reads an approval every five seconds; a tenth of one here.
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, Math.min(ms, 100))),
    };
    const done = runCli(argv, runtime);
    return {
      done,
      stdout: () => out.join(''),
      stderr: () => err.join(''),
    };
  }

  /** Run `qauth` to its end. */
  async function run(argv: string[], env: Record<string, string>, fetchImpl?: typeof fetch) {
    const running = qauth(argv, env, fetchImpl);
    const code = await running.done;
    return { code, stdout: running.stdout(), stderr: running.stderr() };
  }

  /** The approval the CLI printed it filed. */
  function filedApprovalId(stdout: string): string {
    const match = /Approval ([0-9a-f-]{36}) is pending/.exec(stdout);
    if (match === null) throw new Error(`no approval in:\n${stdout}`);
    return match[1];
  }

  /** A realm file on disk, in a directory of its own. */
  function realmFileAt(file: unknown): { path: string; dir: string } {
    const dir = mkdtempSync(join(tmpdir(), 'qauth-cli-realm-'));
    const path = join(dir, 'realm.json');
    writeFileSync(path, JSON.stringify(file, null, 2));
    return { path, dir };
  }

  type RealmFile = { clients?: Record<string, unknown>[] } & Record<string, unknown>;

  /** The realm file the admin API exports, through the CLI. */
  async function exported(realmId: string, env: Record<string, string>): Promise<RealmFile> {
    const result = await run(['realm', 'export', '--realm', realmId], env);
    expect(result.code, result.stderr).toBe(0);
    return JSON.parse(result.stdout) as RealmFile;
  }

  /** `file` with the client `portal` edited. */
  const editPortal = (
    file: RealmFile,
    edit: (entry: Record<string, unknown>) => Record<string, unknown>
  ): RealmFile => ({
    ...file,
    clients: (file.clients ?? []).map((entry) =>
      entry['client_id'] === 'portal' ? edit(entry) : entry
    ),
  });

  const widen = (entry: Record<string, unknown>) => ({
    ...entry,
    redirect_uris: ['https://portal.example.com/callback', 'https://portal.example.com/other'],
  });

  async function auditRows(realmId: string) {
    const { rows } = await app().dbPool.query<{
      operation_id: string;
      actor_kind: string;
      actor_id: string;
      outcome: string;
    }>(
      `SELECT operation_id, actor_kind::text AS actor_kind, actor_id, outcome::text AS outcome
         FROM admin_audit_log WHERE realm_id = $1 ORDER BY seq`,
      [realmId]
    );
    return rows;
  }

  async function approvalsOf(realmId: string) {
    const { rows } = await app().dbPool.query<{ id: string; status: string }>(
      'SELECT id, status::text AS status FROM admin_approvals WHERE realm_id = $1 ORDER BY created_at',
      [realmId]
    );
    return rows;
  }

  // Acceptance criterion 1 of #532.
  it('exports a realm, and the diff of that file plans nothing and exits 0', async () => {
    const realm = await tenant('alpha');
    await operatorClient(realm.id);
    const sa = await serviceAccount(realm.id, 'viewer');
    const dir = mkdtempSync(join(tmpdir(), 'qauth-cli-export-'));
    const out = join(dir, 'alpha.realm.json');

    const exportedRun = await run(['realm', 'export', '--realm', realm.id, '--out', out], sa.env);
    expect(exportedRun.code, exportedRun.stderr).toBe(0);
    expect(JSON.parse(readFileSync(out, 'utf8'))).toMatchObject({
      format: 'urn:qauth:realm-file:v1-rc.0',
      realm: 'alpha',
      clients: [expect.objectContaining({ client_id: 'portal' })],
    });

    const diffed = await run(
      ['realm', 'diff', '--realm', realm.id, '--file', out, '--exit-code'],
      sa.env
    );
    expect(diffed.code, diffed.stderr).toBe(0);
    expect(diffed.stdout).toContain(`Import plan for realm ${realm.id}`);
    expect(diffed.stdout).toContain('No change: the file matches the realm.');

    const asJson = await run(
      ['realm', 'diff', '--realm', realm.id, '--file', out, '--json'],
      sa.env
    );
    expect(asJson.code, asJson.stderr).toBe(0);
    expect(JSON.parse(asJson.stdout)).toMatchObject({ realmId: realm.id, changes: [] });
  });

  // Acceptance criterion 2 of #532.
  it('exits 4 from diff --exit-code for a changed file, and changes nothing', async () => {
    const realm = await tenant('bravo');
    await operatorClient(realm.id);
    const sa = await serviceAccount(realm.id, 'viewer');
    const renamed = editPortal(await exported(realm.id, sa.env), (entry) => ({
      ...entry,
      name: 'Customer portal',
    }));
    const { path } = realmFileAt(renamed);

    const diffed = await run(
      ['realm', 'diff', '--realm', realm.id, '--file', path, '--exit-code'],
      sa.env
    );
    expect(diffed.code, diffed.stderr).toBe(4);
    expect(diffed.stdout).toContain('1 change: 0 loosening (marked !), 0 tightening, 1 neutral');
    expect(diffed.stdout).toContain('~ portal name: "Portal" → "Customer portal"');
    const row = await app().repositories.oauthClients.findByClientId(realm.id, 'portal');
    expect(row?.name).toBe('Portal');
  });

  // Acceptance criterion 3 of #532.
  it('imports a display-only change at once, with no approval', async () => {
    const realm = await tenant('charlie');
    await operatorClient(realm.id);
    const sa = await serviceAccount(realm.id, 'editor');
    const renamed = editPortal(await exported(realm.id, sa.env), (entry) => ({
      ...entry,
      name: 'Customer portal',
    }));
    const { path } = realmFileAt(renamed);

    const imported = await run(['realm', 'import', '--realm', realm.id, '--file', path], sa.env);
    expect(imported.code, imported.stderr).toBe(0);
    expect(imported.stdout).toMatch(/Applied plan [A-Za-z0-9_-]{43}: 1 change to realm/);
    expect(await approvalsOf(realm.id)).toEqual([]);
    const row = await app().repositories.oauthClients.findByClientId(realm.id, 'portal');
    expect(row?.name).toBe('Customer portal');
    expect((await auditRows(realm.id)).at(-1)).toMatchObject({
      operation_id: APPLY,
      actor_kind: 'service_account',
      actor_id: sa.userId,
      outcome: 'succeeded',
    });
  });

  // Acceptance criterion 4 of #532: without --wait.
  it('files the approval of a security change, prints its URL and exits 3; applies with --approval once approved', async () => {
    const realm = await tenant('delta');
    await operatorClient(realm.id);
    const sa = await serviceAccount(realm.id, 'security-admin');
    const approver = await humanApprover(realm.id);
    const widened = editPortal(await exported(realm.id, sa.env), widen);
    const { path } = realmFileAt(widened);

    const refused = await run(
      ['realm', 'import', '--realm', realm.id, '--file', path, '--reason', 'Ticket OPS-532'],
      sa.env
    );
    expect(refused.code, refused.stderr).toBe(3);
    const approvalId = filedApprovalId(refused.stdout);
    // The page is on the realm the service account lives in: the operator realm's.
    expect(refused.stdout).toMatch(
      new RegExp(`Approve it at: https?://\\S+/approvals/${realm.id}/${approvalId}\\n`)
    );
    expect(await approvalsOf(realm.id)).toEqual([{ id: approvalId, status: 'pending' }]);
    const before = await app().repositories.oauthClients.findByClientId(realm.id, 'portal');
    expect(before?.redirectUris).toEqual(['https://portal.example.com/callback']);

    expect((await approve(realm.id, approvalId, approver)).status).toBe('approved');
    const applied = await run(
      ['realm', 'import', '--realm', realm.id, '--file', path, '--approval', approvalId],
      sa.env
    );
    expect(applied.code, applied.stderr).toBe(0);
    const row = await app().repositories.oauthClients.findByClientId(realm.id, 'portal');
    expect(row?.redirectUris).toEqual([
      'https://portal.example.com/callback',
      'https://portal.example.com/other',
    ]);
    expect(await approvalsOf(realm.id)).toEqual([{ id: approvalId, status: 'consumed' }]);
  });

  // Acceptance criterion 4 of #532: with --wait and the test factor.
  it('waits with --wait until a human approves, then applies', async () => {
    const realm = await tenant('echo');
    await operatorClient(realm.id);
    const sa = await serviceAccount(realm.id, 'security-admin');
    const approver = await humanApprover(realm.id);
    const { path } = realmFileAt(editPortal(await exported(realm.id, sa.env), widen));

    const running = qauth(
      ['realm', 'import', '--realm', realm.id, '--file', path, '--wait'],
      sa.env
    );
    await eventually(() => running.stdout().includes('Approve it at: '), 'the approval URL');
    await eventually(() => running.stderr().includes('Waiting for the approval'), 'the wait');
    const approvalId = filedApprovalId(running.stdout());
    expect((await approve(realm.id, approvalId, approver)).status).toBe('approved');

    expect(await running.done, running.stderr()).toBe(0);
    expect(running.stdout()).toMatch(/Applied plan [A-Za-z0-9_-]{43}: 1 change to realm/);
    const row = await app().repositories.oauthClients.findByClientId(realm.id, 'portal');
    expect(row?.redirectUris).toContain('https://portal.example.com/other');
  });

  // Acceptance criterion 5 of #532.
  it('sends each admin call with the DPoP proof of the key its token is bound to, and the server takes it', async () => {
    const realm = await tenant('foxtrot');
    const sa = await serviceAccount(realm.id, 'viewer');
    const sent: { url: string; headers: Record<string, string>; status: number }[] = [];
    const recording = (async (input: string | URL | Request, init?: RequestInit) => {
      const response = await globalThis.fetch(input, init);
      sent.push({
        url: String(input),
        headers: { ...(init?.headers as Record<string, string>) },
        status: response.status,
      });
      return response;
    }) as typeof fetch;

    const result = await run(['realm', 'export', '--realm', realm.id], sa.env, recording);
    expect(result.code, result.stderr).toBe(0);

    const token = sent.find((request) => request.url === `${issuer}/oauth/token`);
    const call = sent.find((request) => request.url.startsWith(adminUrl));
    expect(token?.status).toBe(200);
    expect(call?.status).toBe(200);
    expect(call?.url).toBe(`${adminUrl}/admin/v1-rc.0/realms/${realm.id}/realm-file`);
    const accessToken = (call?.headers['authorization'] ?? '').replace(/^DPoP /, '');
    const proofHeader = (proof: string | undefined) =>
      JSON.parse(Buffer.from((proof ?? '').split('.')[0], 'base64url').toString()) as {
        typ: string;
        alg: string;
        jwk: JWK;
      };
    const callProof = proofHeader(call?.headers['dpop']);
    expect(callProof).toMatchObject({ typ: 'dpop+jwt', alg: 'ES256' });
    expect(proofHeader(token?.headers['dpop']).jwk).toEqual(callProof.jwk);
    expect(decodeJwtClaims(accessToken)).toMatchObject({
      sub: sa.userId,
      client_id: 'ci-realm-import',
      aud: 'urn:qauth:aud:admin:v1-rc.0',
      cnf: { jkt: await calculateJwkThumbprint(callProof.jwk, 'sha256') },
    });
    expect((await auditRows(realm.id)).at(-1)).toMatchObject({
      operation_id: 'realms.export',
      actor_kind: 'service_account',
      actor_id: sa.userId,
      outcome: 'succeeded',
    });
  });

  // Acceptance criterion 6 of #532.
  it("prints a created client's secret once on stdout, and no file, log line or row holds it", async () => {
    const realm = await tenant('golf');
    const sa = await serviceAccount(realm.id, 'security-admin');
    const approver = await humanApprover(realm.id);
    const { path, dir } = realmFileAt({
      realm: realm.name,
      clients: [
        {
          client_id: 'billing',
          name: 'Billing',
          grant_types: ['client_credentials'],
          // A file's default is ['code'], which only authorization_code takes.
          response_types: [],
          scopes: ['billing:read'],
        },
      ],
    });
    logged.length = 0;

    // Standard output is captured, as a CI log is: the secret is printed only when asked.
    const running = qauth(
      ['realm', 'import', '--realm', realm.id, '--file', path, '--wait', '--print-secrets'],
      sa.env
    );
    await eventually(() => running.stdout().includes('Approve it at: '), 'the approval URL');
    expect((await approve(realm.id, filedApprovalId(running.stdout()), approver)).status).toBe(
      'approved'
    );
    expect(await running.done, running.stderr()).toBe(0);

    const stdout = running.stdout();
    const match =
      /----- BEGIN QAUTH CLIENT SECRETS -----\nclient_id: billing\nid: [0-9a-f-]{36}\nclient_secret: ([0-9a-f]{64})\n----- END QAUTH CLIENT SECRETS -----\n$/.exec(
        stdout
      );
    if (match === null) throw new Error(`no secret block in:\n${stdout}`);
    const secret = match[1];
    expect(stdout.split(secret)).toHaveLength(2);
    expect(running.stderr()).not.toContain(secret);

    // No file: the realm file's directory and the key's hold what they held.
    expect(readdirSync(dir)).toEqual(['realm.json']);
    expect(readFileSync(path, 'utf8')).not.toContain(secret);
    expect(readdirSync(sa.keyDir)).toEqual(['service-account.jwk.json']);
    // No log line, audit row, event or approval.
    expect(logged.length).toBeGreaterThan(0);
    expect(logged.join('\n')).not.toContain(secret);
    for (const table of ['admin_audit_log', 'events', 'admin_approvals']) {
      const { rows } = await app().dbPool.query<{ row: string }>(
        `SELECT t::text AS row FROM ${table} t WHERE t.realm_id = $1`,
        [realm.id]
      );
      expect(rows.map((row) => row.row).join('\n')).not.toContain(secret);
    }
    const row = await app().repositories.oauthClients.findByClientId(realm.id, 'billing');
    expect(await app().passwordHasher.verifyPassword(row?.clientSecretHash ?? '', secret)).toBe(
      true
    );
  });

  // Acceptance criterion 8 of #532: the CI example of operate/realm-file.md.
  it('runs the guide’s CI example with exchanged workload tokens: import --wait, then diff --exit-code', async () => {
    const realm = await tenant('hotel');
    await operatorClient(realm.id);
    const saName = 'ci-realm-import';
    // The CI job holds no key: the service account's is never used here.
    const sa = await serviceAccount(realm.id, 'security-admin', saName);
    const approver = await humanApprover(realm.id);
    const operator = await operatorRealm();
    const current = await app().policyStore.get(operator.id);
    if (current === undefined) throw new Error('no policies for the operator realm');
    const ciIssuer = fixture?.origin ?? '';
    await app().policyStore.update(
      operator.id,
      {
        admin: {
          workloadIssuers: [
            {
              issuer: ciIssuer,
              audience: WORKLOAD_AUDIENCE,
              subject: WORKLOAD_SUBJECT,
              serviceAccount: saName,
            },
          ],
        },
      },
      { expectedVersion: current.version }
    );
    app().realmHostCache.clear();

    /** A fresh workload token, as the job's `workload_token` asks its CI platform for one. */
    const workloadToken = async () => {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({
        iss: ciIssuer,
        sub: WORKLOAD_SUBJECT,
        aud: WORKLOAD_AUDIENCE,
        iat: now,
        nbf: now - 5,
        exp: now + 300,
        jti: crypto.randomUUID(),
      })
        .setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid: 'ci-2026' })
        .sign(issuerKey.privateKey);
    };

    // The repository's realm file: the realm's, with the change under review.
    const base = editPortal(await exported(realm.id, sa.env), widen);
    const { path } = realmFileAt(base);

    // Job "import": QAUTH_WORKLOAD_TOKEN=$(workload_token) qauth realm import … --wait
    const importing = qauth(
      [
        'realm',
        'import',
        '--realm',
        realm.id,
        '--file',
        path,
        '--wait',
        '--reason',
        'Merged in acme/realms at 1a2b3c4',
      ],
      { QAUTH_WORKLOAD_TOKEN: await workloadToken() }
    );
    await eventually(() => importing.stdout().includes('Approve it at: '), 'the approval URL');
    expect((await approve(realm.id, filedApprovalId(importing.stdout()), approver)).status).toBe(
      'approved'
    );
    expect(await importing.done, importing.stderr()).toBe(0);
    expect(fixture?.requests.map((request) => request.url)).toEqual(
      expect.arrayContaining(['/.well-known/openid-configuration', '/jwks'])
    );
    // The first apply, with no approval, was refused, and recorded as denied.
    expect(
      (await auditRows(realm.id)).filter(
        (row) => row.operation_id === APPLY && row.outcome === 'succeeded'
      )
    ).toEqual([expect.objectContaining({ actor_kind: 'service_account', actor_id: sa.userId })]);

    // Job "drift": QAUTH_WORKLOAD_TOKEN=$(workload_token) qauth realm diff … --exit-code
    const drift = await run(['realm', 'diff', '--realm', realm.id, '--file', path, '--exit-code'], {
      QAUTH_WORKLOAD_TOKEN: await workloadToken(),
    });
    expect(drift.code, drift.stderr).toBe(0);
    expect(drift.stdout).toContain('No change: the file matches the realm.');
  });

  // Acceptance criterion 4 of #1337: the dry run of `qauth realm import` is
  // `qauth realm diff`, and the server reads the file with the realm file's parser.
  it.each([
    ['24', 'india', 'keycloak-24.json'],
    ['25', 'juliett', 'keycloak-25'],
    ['26', 'kilo', 'keycloak-26.json'],
  ])(
    'plans the realm file qauth migrate keycloak made of a Keycloak %s export',
    async (_, name, source) => {
      const realm = await tenant(name);
      const sa = await serviceAccount(realm.id, 'viewer');
      const out = join(mkdtempSync(join(tmpdir(), 'qauth-cli-migrate-')), 'out');
      const converted = await run(
        [
          'migrate',
          'keycloak',
          join(REPO_ROOT, 'apps', 'cli', 'fixtures', 'keycloak', source),
          '--realm',
          'acme',
          '--out',
          out,
        ],
        {}
      );
      expect(converted.code, converted.stderr).toBe(0);
      const path = join(out, 'realm.json');
      const file = JSON.parse(readFileSync(path, 'utf8')) as RealmFile;
      const clientIds = (file.clients ?? []).map((entry) => entry['client_id']);
      expect(clientIds).toContain('web-app');

      const diff = ['realm', 'diff', '--realm', realm.id, '--file', path];
      const planned = await run(diff, sa.env);
      expect(planned.code, planned.stderr).toBe(0);
      expect(planned.stdout).toContain(`Import plan for realm ${realm.id}`);
      expect(planned.stdout).toContain('Secrets to set on the realm itself: mail.smtp.password');

      const asJson = await run([...diff, '--json'], sa.env);
      expect(asJson.code, asJson.stderr).toBe(0);
      const { changes } = JSON.parse(asJson.stdout) as {
        changes: { section: string; key: string; op: string }[];
      };
      const created = changes.filter(({ section, op }) => section === 'clients' && op === 'create');
      expect(created.map(({ key }) => key).sort()).toEqual([...clientIds].sort());
    }
  );

  // The integration criterion of #1338. No command imports users with their
  // roles yet (#1343), so the test gives each person what the converter says.
  it.each([
    ['24', 'lima', 'keycloak-24.json', ['jane', 'omar']],
    ['25', 'mike', 'keycloak-25', ['jane', 'lena', 'omar']],
    ['26', 'november', 'keycloak-26.json', ['jane', 'omar']],
  ])(
    'leaves each person of a Keycloak %s export the roles they have there, once its realm file is imported',
    async (_, name, source, expected) => {
      const realm = await tenant(name);
      const sa = await serviceAccount(realm.id, 'security-admin');
      const approver = await humanApprover(realm.id);
      const { file, assignmentsOf } = await convertKeycloakExport(source);
      // The realm's policies are left out: with them the plan has more lines than
      // one approval shows, so an operator imports them first. The realms of this
      // suite have no P-384 key, so no client asks for ES384.
      const { path } = realmFileAt({
        realm: file['realm'],
        clients: (file.clients ?? []).map((client) => ({
          ...client,
          id_token_signed_response_alg: undefined,
        })),
        roles: file['roles'],
        groups: file['groups'],
      });

      const running = qauth(
        ['realm', 'import', '--realm', realm.id, '--file', path, '--wait', '--print-secrets'],
        sa.env
      );
      await Promise.race([
        eventually(() => running.stdout().includes('Approve it at: '), 'the approval URL'),
        // An import the server refuses ends at once: say why, not that time ran out.
        running.done.then((code) => {
          throw new Error(`the import ended with ${code}:\n${running.stderr()}`);
        }),
      ]);
      const approved = await approve(realm.id, filedApprovalId(running.stdout()), approver);
      expect(approved.status).toBe('approved');
      expect(await running.done, running.stderr()).toBe(0);

      const { users, roles, groups } = app().repositories;
      const realmRoles = await roles.listByRealm(realm.id);
      const realmGroups = await groups.listByRealm(realm.id);
      const roleIdOf = (role: string, clientId: string | null) => {
        const found = realmRoles.find((row) => row.name === role && row.clientId === clientId);
        if (found === undefined) throw new Error(`the import made no role ${role}`);
        return found.id;
      };
      const effective: Record<string, string[]> = {};
      for (const [person, user, federated] of peopleOf(source)) {
        const { id } = await users.create({ realmId: realm.id }, testPrimaryCredential());
        const assigned = assignmentsOf(user, { federated });
        for (const { role, client_id } of assigned.roles) {
          await roles.assignToUser(realm.id, id, roleIdOf(role, client_id ?? null));
        }
        // A new account is in the default groups already, and stays in the person's own alone.
        expect(realmGroups.map((group) => group.name)).toEqual(
          expect.arrayContaining([...assigned.groups])
        );
        for (const group of realmGroups) {
          if (assigned.groups.includes(group.name)) {
            await groups.addMember(realm.id, group.id, id);
          } else {
            await groups.removeMember(realm.id, group.id, id);
          }
        }
        const access = await roles.effectiveAccessOf(realm.id, id);
        effective[person] = access.roles
          .map((role) => (role.clientId === null ? role.name : `${role.clientId}/${role.name}`))
          .sort();
      }

      // Worked out by hand from the fixtures, without Keycloak's own roles.
      const inKeycloak = JSON.parse(
        readFileSync(join(KEYCLOAK_FIXTURES, 'effective-roles.json'), 'utf8')
      ) as Record<string, string[]>;
      expect(Object.keys(effective).sort()).toEqual(expected);
      for (const person of expected) expect(effective[person], person).toEqual(inKeycloak[person]);
    }
  );
});
