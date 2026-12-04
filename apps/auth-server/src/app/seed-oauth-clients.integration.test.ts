import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE SEED SCRIPT ON THE REALM FILE (issue #533), against a real Postgres:
 * `db:seed-oauth-clients` as its process runs it (`runSeedProcess`), in this
 * one, against the booted server's database.
 *
 * - A client the realm holds is skipped without `--rotate` or `--sync`.
 * - `--rotate` issues a new secret, printed once, that verifies against the
 *   stored hash, and writes the entry's fields.
 * - `--sync` writes the fields and leaves the secret hash as it was.
 * - `--dry-run` prints the plan and changes nothing but its audit row.
 * - A file's `policies` are applied, through the policy store.
 * - Each run writes one admin audit row, actor kind `host_operator`, with
 *   the operating-system user and the host.
 *
 * Every test names clients of its own, so the realm the server booted with
 * serves them all. Locally the suite skips when no Docker daemon is
 * reachable; on CI it fails (`requireDockerOrSkip`).
 */

const OPERATOR = Object.freeze({
  name: 'seed-operator',
  uid: 4343,
  loginUid: 1000,
  sudoUser: 'alice',
  host: 'db-host-1',
});

interface AuditRow {
  readonly actor_kind: string;
  readonly actor_id: string;
  readonly actor_realm_id: string | null;
  readonly operation_id: string;
  readonly operation_class: string;
  readonly effects: string[];
  readonly masked_diff: { readonly after: Record<string, Record<string, unknown>> };
  readonly trace_id: string | null;
}

interface ClientRow {
  readonly name: string;
  readonly client_secret_hash: string;
  readonly scopes: string[];
  readonly provisioned_by_operator: boolean;
}

describe('db:seed-oauth-clients on the realm file (#533)', () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  let suffix = 0;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer(baseEnvironment(infra, await generateJwtPem()));
    const realm = await server.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error(`no realm ${E2E_REALM_NAME}`);
    realmId = realm.id;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  const app = (): FastifyInstance => {
    if (!server) throw new Error('server not booted');
    return server.app;
  };

  /** A client id no other test uses. */
  const clientId = (name: string) => `seed-${name}-${++suffix}`;

  /** Run the seed as an operator runs it, with `file` as the manifest. */
  async function seed(file: Record<string, unknown>, ...flags: string[]) {
    if (!infra) throw new Error('infrastructure not started');
    const { runSeedProcess } = await import('./helpers/seed-oauth-clients-command');
    const dir = mkdtempSync(path.join(tmpdir(), 'qauth-seed-'));
    const manifest = path.join(dir, 'manifest.json');
    writeFileSync(manifest, JSON.stringify(file));
    const out: string[] = [];
    const err: string[] = [];
    try {
      const code = await runSeedProcess(
        [`--manifest=${manifest}`, ...flags],
        { DATABASE_URL: infra.postgres.connectionString },
        { out: (line) => out.push(line), err: (line) => err.push(line) },
        { operator: () => OPERATOR }
      );
      return { code, stdout: out.join('\n'), stderr: err.join('\n') };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  /** The secret the report printed for `id`, from its block. */
  function printedSecret(stdout: string, id: string): string | undefined {
    const lines = stdout.split('\n');
    const at = lines.indexOf(`  ${id}`);
    if (at < 0) return undefined;
    const line = lines.slice(at + 1).find((candidate) => candidate.startsWith('    secret:'));
    return line?.split(/\s+/)[2];
  }

  async function clientRow(id: string): Promise<ClientRow | undefined> {
    const { rows } = await app().dbPool.query<ClientRow>(
      `SELECT name, client_secret_hash, scopes, provisioned_by_operator
         FROM oauth_clients WHERE realm_id = $1 AND client_id = $2`,
      [realmId, id]
    );
    return rows[0];
  }

  async function auditRows(): Promise<AuditRow[]> {
    const { rows } = await app().dbPool.query<AuditRow>(
      `SELECT actor_kind, actor_id, actor_realm_id, operation_id, operation_class, effects,
              masked_diff, trace_id
         FROM admin_audit_log WHERE realm_id = $1 ORDER BY seq`,
      [realmId]
    );
    return rows;
  }

  /** What the run left in the realm: its row, its clients and its events. */
  async function realmState(): Promise<string> {
    const { rows } = await app().dbPool.query<{ text: string }>(
      `SELECT (SELECT r::text FROM realms r WHERE r.id = $1)
           || (SELECT coalesce(string_agg(c::text, '|' ORDER BY c.client_id), '') FROM oauth_clients c WHERE c.realm_id = $1)
           || (SELECT count(*)::text FROM events e WHERE e.realm_id = $1) AS text`,
      [realmId]
    );
    return rows[0]?.text ?? '';
  }

  const entry = (id: string, fields: Record<string, unknown> = {}) => ({
    client_id: id,
    name: 'Report worker',
    grant_types: ['client_credentials'],
    scopes: ['reports:read'],
    ...fields,
  });

  it('creates a client with a secret that verifies, and records the run with the operating-system user', async () => {
    const id = clientId('created');
    const before = (await auditRows()).length;
    const run = await seed({ realm: E2E_REALM_NAME, clients: [entry(id)] });
    expect(run.code, `${run.stdout}\n${run.stderr}`).toBe(0);
    expect(run.stdout).toContain(
      `Seeded realm "${E2E_REALM_NAME}": 1 created, 0 rotated, 0 skipped.`
    );

    const secret = printedSecret(run.stdout, id);
    const stored = await clientRow(id);
    expect(stored?.provisioned_by_operator).toBe(true);
    expect(secret).toMatch(/^[0-9a-f]{64}$/);
    expect(
      await app().passwordHasher.verifyPassword(stored?.client_secret_hash ?? '', secret ?? '')
    ).toBe(true);

    const audit = await auditRows();
    expect(audit).toHaveLength(before + 1);
    const row = audit[audit.length - 1];
    expect(row).toMatchObject({
      actor_kind: 'host_operator',
      actor_id: 'seed-operator',
      actor_realm_id: null,
      operation_id: 'realms.imports.apply',
      operation_class: 'security',
    });
    expect(row?.masked_diff.after['run']).toMatchObject({
      command: 'db:seed-oauth-clients',
      operatingSystemUser: { name: 'seed-operator', uid: 4343, loginUid: 1000, sudoUser: 'alice' },
      host: 'db-host-1',
    });
    expect(JSON.stringify(row)).not.toContain(secret);
  });

  it('skips an existing client without --rotate or --sync', async () => {
    const id = clientId('skipped');
    expect((await seed({ realm: E2E_REALM_NAME, clients: [entry(id)] })).code).toBe(0);
    const before = await clientRow(id);
    const audit = (await auditRows()).length;

    const run = await seed({ realm: E2E_REALM_NAME, clients: [entry(id, { name: 'Renamed' })] });
    expect(run.code, run.stderr).toBe(0);
    expect(run.stdout).toContain('0 created, 0 rotated, 1 skipped.');
    expect(run.stdout).not.toContain('secret:');
    expect(await clientRow(id)).toEqual(before);
    // The run that changed nothing is recorded too, as a read.
    const rows = await auditRows();
    expect(rows).toHaveLength(audit + 1);
    expect(rows[rows.length - 1]?.operation_class).toBe('read');
  });

  it('--rotate issues a new secret and writes the listed fields', async () => {
    const id = clientId('rotated');
    const first = await seed({ realm: E2E_REALM_NAME, clients: [entry(id)] });
    const oldSecret = printedSecret(first.stdout, id);
    const before = await clientRow(id);

    const run = await seed(
      {
        realm: E2E_REALM_NAME,
        clients: [entry(id, { name: 'Renamed', scopes: ['reports:write'] })],
      },
      '--rotate'
    );
    expect(run.code, run.stderr).toBe(0);
    expect(run.stdout).toContain('0 created, 1 rotated, 0 skipped.');
    const newSecret = printedSecret(run.stdout, id);
    expect(newSecret).toBeDefined();
    expect(newSecret).not.toBe(oldSecret);

    const after = await clientRow(id);
    expect(after).toMatchObject({ name: 'Renamed', scopes: ['reports:write'] });
    expect(after?.client_secret_hash).not.toBe(before?.client_secret_hash);
    expect(
      await app().passwordHasher.verifyPassword(after?.client_secret_hash ?? '', newSecret ?? '')
    ).toBe(true);
    expect(
      await app().passwordHasher.verifyPassword(after?.client_secret_hash ?? '', oldSecret ?? '')
    ).toBe(false);
  });

  it('--sync writes the fields and leaves the secret hash unchanged', async () => {
    const id = clientId('synced');
    await seed({ realm: E2E_REALM_NAME, clients: [entry(id)] });
    const before = await clientRow(id);

    const run = await seed(
      { realm: E2E_REALM_NAME, clients: [entry(id, { name: 'Synced name' })] },
      '--sync'
    );
    expect(run.code, run.stderr).toBe(0);
    expect(run.stdout).toContain('0 created, 1 synced, 0 skipped.');
    expect(run.stdout).not.toContain('secret:');
    const after = await clientRow(id);
    expect(after?.name).toBe('Synced name');
    expect(after?.client_secret_hash).toBe(before?.client_secret_hash);
  });

  it('--dry-run prints the plan and changes nothing', async () => {
    const id = clientId('planned');
    const state = await realmState();
    const audit = (await auditRows()).length;

    const run = await seed({ realm: E2E_REALM_NAME, clients: [entry(id)] }, '--dry-run');
    expect(run.code, run.stderr).toBe(0);
    expect(run.stdout).toContain(`Import plan for realm ${realmId}`);
    expect(run.stdout).toContain(`+ ${id}`);
    expect(run.stdout).toContain('Nothing was changed.');
    expect(run.stdout).not.toContain('secret:');
    expect(await clientRow(id)).toBeUndefined();
    expect(await realmState()).toBe(state);

    const rows = await auditRows();
    expect(rows).toHaveLength(audit + 1);
    expect(rows[rows.length - 1]).toMatchObject({
      actor_kind: 'host_operator',
      operation_id: 'realms.imports.plan',
      operation_class: 'read',
    });
  });

  it('applies the policies a file holds', async () => {
    const { readImportState } = await import('./admin/imports/state');
    const { POLICIES_SECTION } = await import('./admin/imports/policies-section');
    const read = await readImportState(
      app(),
      { id: realmId, name: E2E_REALM_NAME },
      { systemClientId: 'system', isCimdClientId: () => false },
      undefined
    );
    const policies = POLICIES_SECTION.export(read) as Record<string, Record<string, unknown>>;
    const minLength = (policies['password']?.['minLength'] as number) + 1;

    const run = await seed({
      realm: E2E_REALM_NAME,
      policies: { ...policies, password: { ...policies['password'], minLength } },
    });
    expect(run.code, `${run.stdout}\n${run.stderr}`).toBe(0);

    const snapshot = await app().policyStore.get(realmId);
    expect(snapshot?.version).toBe(read.policiesVersion + 1);
    expect(
      (snapshot?.policies as Record<string, Record<string, unknown>>)['password']?.['minLength']
    ).toBe(minLength);
    const audit = await auditRows();
    const row = audit[audit.length - 1];
    expect(row?.operation_id).toBe('realms.imports.apply');
    expect(row?.masked_diff.after['import']?.['changes']).toEqual([
      expect.objectContaining({ section: 'policies', path: 'password.minLength' }),
    ]);
  });
});
