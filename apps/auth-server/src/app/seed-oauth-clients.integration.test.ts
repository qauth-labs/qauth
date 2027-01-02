import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
import { plantTree } from '../testing/planted-trees';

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
 * - A client `--sync` gives a lower agent mode loses the agents above it, and
 *   the run and its dry run say how many (#1725).
 * - Each run writes one admin audit row, actor kind `host_operator`, with
 *   the operating-system user and the host; a run that fails, a `failed`
 *   row of its own.
 * - What the seed always kept: a client that authenticates without a secret
 *   gets none (#1138), an entry may not lift a stored
 *   `client_credentials_scopes` (#891), and only `--rotate` takes on a client
 *   no operator path is known to have written.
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
  readonly masked_diff: {
    readonly after: Record<string, Record<string, unknown>>;
  };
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
    server = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
    const realm =
      await server.app.repositories.realms.findByName(E2E_REALM_NAME);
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
    const { runSeedProcess } =
      await import('./helpers/seed-oauth-clients-command');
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

  it('puts a new secret in a file, not on standard output, where that is stored', async () => {
    if (!infra) throw new Error('infrastructure not started');
    const { runSeedProcess } =
      await import('./helpers/seed-oauth-clients-command');
    const dir = mkdtempSync(path.join(tmpdir(), 'qauth-seed-'));
    const manifest = path.join(dir, 'manifest.json');
    const secretsPath = path.join(dir, 'secrets.txt');
    const id = clientId('stored-output');
    writeFileSync(
      manifest,
      JSON.stringify({
        realm: E2E_REALM_NAME,
        clients: [
          { client_id: id, name: id, grant_types: ['client_credentials'] },
        ],
      })
    );
    const lines: string[] = [];
    const line = (text: string) => lines.push(text);
    const run = (...flags: string[]) =>
      runSeedProcess(
        [`--manifest=${manifest}`, ...flags],
        {
          DATABASE_URL: infra?.postgres.connectionString,
          QAUTH_OUTPUT_IS_STORED: 'true',
        },
        { out: line, err: line },
        { operator: () => OPERATOR }
      );
    let own: string | undefined;
    try {
      expect(await run(`--secrets-file=${secretsPath}`)).toBe(0);
      const secret = printedSecret(readFileSync(secretsPath, 'utf8'), id);
      expect(secret).toMatch(/\S{32}/);
      expect(lines.join('\n')).not.toContain(secret as string);

      // A second run over the same file changes nothing.
      expect(await run('--rotate', `--secrets-file=${secretsPath}`)).toBe(2);
      expect(printedSecret(readFileSync(secretsPath, 'utf8'), id)).toBe(secret);

      // Without the flag, a file of its own.
      lines.length = 0;
      expect(await run('--rotate')).toBe(0);
      own = /^The secrets are in (\S+),/m.exec(lines.join('\n'))?.[1];
      const rotated = printedSecret(readFileSync(own as string, 'utf8'), id);
      expect(rotated).toMatch(/\S{32}/);
      expect(rotated).not.toBe(secret);
      expect(lines.join('\n')).not.toContain(rotated as string);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      if (own !== undefined)
        rmSync(path.dirname(own), { recursive: true, force: true });
    }
  });

  /** The secret the report printed for `id`, from its block. */
  function printedSecret(stdout: string, id: string): string | undefined {
    const lines = stdout.split('\n');
    const at = lines.indexOf(`  ${id}`);
    if (at < 0) return undefined;
    const line = lines
      .slice(at + 1)
      .find((candidate) => candidate.startsWith('    secret:'));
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
      await app().passwordHasher.verifyPassword(
        stored?.client_secret_hash ?? '',
        secret ?? ''
      )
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
      operatingSystemUser: {
        name: 'seed-operator',
        uid: 4343,
        loginUid: 1000,
        sudoUser: 'alice',
      },
      host: 'db-host-1',
    });
    expect(JSON.stringify(row)).not.toContain(secret);
  });

  it('skips an existing client without --rotate or --sync', async () => {
    const id = clientId('skipped');
    expect(
      (await seed({ realm: E2E_REALM_NAME, clients: [entry(id)] })).code
    ).toBe(0);
    const before = await clientRow(id);
    const audit = (await auditRows()).length;

    const run = await seed({
      realm: E2E_REALM_NAME,
      clients: [entry(id, { name: 'Renamed' })],
    });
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
      await app().passwordHasher.verifyPassword(
        after?.client_secret_hash ?? '',
        newSecret ?? ''
      )
    ).toBe(true);
    expect(
      await app().passwordHasher.verifyPassword(
        after?.client_secret_hash ?? '',
        oldSecret ?? ''
      )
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

  it('--sync retires the secret of a client its entry moves off a secret', async () => {
    const id = clientId('retired');
    const created = await seed({ realm: E2E_REALM_NAME, clients: [entry(id)] });
    const secret = printedSecret(created.stdout, id);
    expect(secret).toBeDefined();

    const run = await seed(
      {
        realm: E2E_REALM_NAME,
        clients: [
          entry(id, {
            token_endpoint_auth_method: 'private_key_jwt',
            jwks_uri: 'https://worker.example.com/jwks.json',
          }),
        ],
      },
      '--sync'
    );
    expect(run.code, run.stderr).toBe(0);
    expect(run.stdout).toContain(`Secret retired`);
    const after = await clientRow(id);
    expect(
      await app().passwordHasher.verifyPassword(
        after?.client_secret_hash ?? '',
        secret ?? ''
      )
    ).toBe(false);
    const seedSection = (await auditRows()).at(-1)?.masked_diff.after['seed'];
    expect(seedSection?.['secretRetired']).toEqual([id]);
  });

  it('creates a private_key_jwt and a public client with no secret, and --rotate replaces their hash (#1138)', async () => {
    const keyed = clientId('keyed');
    const spa = clientId('spa');
    const file = {
      realm: E2E_REALM_NAME,
      clients: [
        entry(keyed, {
          token_endpoint_auth_method: 'private_key_jwt',
          jwks_uri: 'https://worker.example.com/jwks.json',
        }),
        entry(spa, {
          grant_types: ['authorization_code'],
          redirect_uris: ['https://spa.example.com/callback'],
          token_endpoint_auth_method: 'none',
        }),
      ],
    };

    const created = await seed(file);
    expect(created.code, created.stderr).toBe(0);
    expect(created.stdout).not.toContain('secret:');
    expect(created.stdout).toContain(
      `  ${keyed}: created, no secret (authenticates with private_key_jwt)`
    );
    expect(created.stdout).toContain(
      `  ${spa}: created, no secret (authenticates with none)`
    );
    const before = await clientRow(keyed);

    const rotated = await seed(file, '--rotate');
    expect(rotated.code, rotated.stderr).toBe(0);
    expect(rotated.stdout).not.toContain('secret:');
    expect(rotated.stdout).toContain(
      `  ${keyed}: rotated, no secret (authenticates with private_key_jwt)`
    );
    const after = await clientRow(keyed);
    expect(after?.client_secret_hash).toMatch(/^\$argon2id\$/);
    expect(after?.client_secret_hash).not.toBe(before?.client_secret_hash);
  });

  it('refuses an entry that would lift a stored client_credentials_scopes, and writes one that names it (#891)', async () => {
    const id = clientId('limited');
    const limited = entry(id, {
      scopes: ['reports:read', 'reports:write'],
      client_credentials_scopes: ['reports:read'],
    });
    await seed({ realm: E2E_REALM_NAME, clients: [limited] });
    const before = await clientRow(id);

    const unlimited = entry(id, { scopes: ['reports:read', 'reports:write'] });
    for (const flag of ['--sync', '--rotate']) {
      const refused = await seed(
        { realm: E2E_REALM_NAME, clients: [{ ...unlimited, name: 'Lifted' }] },
        flag
      );
      expect(refused.code, flag).toBe(1);
      expect(refused.stderr).toContain(id);
      expect(refused.stderr).toContain('client_credentials_scopes');
      expect(refused.stdout).not.toContain('secret:');
      expect(await clientRow(id)).toEqual(before);
    }

    const synced = await seed(
      { realm: E2E_REALM_NAME, clients: [{ ...limited, name: 'Kept limit' }] },
      '--sync'
    );
    expect(synced.code, synced.stderr).toBe(0);
    expect((await clientRow(id))?.name).toBe('Kept limit');
  });

  it('refuses a client no operator path is known to have written under --sync, and --rotate vouches for it', async () => {
    const id = clientId('orphan');
    await seed({ realm: E2E_REALM_NAME, clients: [entry(id)] });
    await app().dbPool.query(
      `UPDATE oauth_clients SET provisioned_by_operator = false
        WHERE realm_id = $1 AND client_id = $2`,
      [realmId, id]
    );
    const renamed = {
      realm: E2E_REALM_NAME,
      clients: [entry(id, { name: 'Vouched' })],
    };

    const refused = await seed(renamed, '--sync');
    expect(refused.code).toBe(1);
    expect(refused.stderr).toContain(id);
    expect(await clientRow(id)).toMatchObject({
      name: 'Report worker',
      provisioned_by_operator: false,
    });

    const vouched = await seed(renamed, '--rotate');
    expect(vouched.code, vouched.stderr).toBe(0);
    expect(vouched.stdout).toContain('Vouched for');
    expect(await clientRow(id)).toMatchObject({
      name: 'Vouched',
      provisioned_by_operator: true,
    });
  });

  it('--dry-run prints the plan and changes nothing', async () => {
    const id = clientId('planned');
    const state = await realmState();
    const audit = (await auditRows()).length;

    const run = await seed(
      { realm: E2E_REALM_NAME, clients: [entry(id)] },
      '--dry-run'
    );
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

  it('--sync ends the agents of a client the file gives a lower mode, and says how many (#1725)', async () => {
    const id = clientId('lowered');
    const file = (max_agent_mode: string) => ({
      realm: E2E_REALM_NAME,
      clients: [
        {
          client_id: id,
          name: id,
          is_agent: true,
          max_agent_mode,
          token_endpoint_auth_method: 'private_key_jwt',
          jwks_uri: `https://${id}.example.com/jwks.json`,
          grant_types: ['authorization_code', 'refresh_token'],
          redirect_uris: [`https://${id}.example.com/callback`],
        },
      ],
    });
    const created = await seed(file('exec'));
    expect(created.code, created.stderr).toBe(0);
    const tree = await plantTree(app(), realmId, {
      root: { client: 'another' },
      lowered: { client: id, under: 'root', scope: ['agent:exec'] },
      'below lowered': { client: 'another', under: 'lowered' },
      within: { client: id, under: 'root' },
    });
    const warning = 'the import ends 2 live agent nodes at once';

    const planned = await seed(file('readonly'), '--sync', '--dry-run');
    expect(planned.code, planned.stderr).toBe(0);
    expect(planned.stdout).toContain(warning);
    expect(await tree.left()).toHaveLength(4);

    const applied = await seed(file('readonly'), '--sync');
    expect(applied.code, applied.stderr).toBe(0);
    expect(applied.stderr).toContain(warning);
    expect(await tree.left()).toEqual(['root', 'within']);
    expect(await tree.reasons()).toEqual(['agent_mode_lowered']);
  });

  it('applies the policies a file holds', async () => {
    const { readImportState } = await import('./admin/imports/state');
    const { POLICIES_SECTION } =
      await import('./admin/imports/policies-section');
    const read = await readImportState(
      app(),
      { id: realmId, name: E2E_REALM_NAME },
      { systemClientId: 'system', isCimdClientId: () => false },
      undefined
    );
    const policies = POLICIES_SECTION.export(read) as Record<
      string,
      Record<string, unknown>
    >;
    const minLength = (policies['password']?.['minLength'] as number) + 1;

    const run = await seed({
      realm: E2E_REALM_NAME,
      policies: {
        ...policies,
        password: { ...policies['password'], minLength },
      },
    });
    expect(run.code, `${run.stdout}\n${run.stderr}`).toBe(0);

    const snapshot = await app().policyStore.get(realmId);
    expect(snapshot?.version).toBe(read.policiesVersion + 1);
    const stored = snapshot?.policies as
      | Record<string, Record<string, unknown>>
      | undefined;
    expect(stored?.['password']?.['minLength']).toBe(minLength);
    const row = (await auditRows()).at(-1);
    if (row === undefined) throw new Error('no audit row');
    expect(row.operation_id).toBe('realms.imports.apply');
    expect(row.masked_diff.after['import']?.['changes']).toEqual([
      expect.objectContaining({
        section: 'policies',
        path: 'password.minLength',
      }),
    ]);
  });

  it('refuses policies on a realm whose policies are not stored, and records the failed run', async () => {
    const { readImportState } = await import('./admin/imports/state');
    const { POLICIES_SECTION } =
      await import('./admin/imports/policies-section');
    const read = await readImportState(
      app(),
      { id: realmId, name: E2E_REALM_NAME },
      { systemClientId: 'system', isCimdClientId: () => false },
      undefined
    );
    const policies = POLICIES_SECTION.export(read) as Record<
      string,
      Record<string, unknown>
    >;
    // A realm no server has booted against, as CI's seeding step makes one.
    const name = `seed-bare-${++suffix}`;
    const { rows } = await app().dbPool.query<{ id: string }>(
      'INSERT INTO realms (name) VALUES ($1) RETURNING id',
      [name]
    );
    const bare = rows[0]?.id ?? '';
    const state = async () =>
      (
        await app().dbPool.query<{ text: string }>(
          `SELECT r::text AS text FROM realms r WHERE r.id = $1`,
          [bare]
        )
      ).rows[0]?.text;
    const before = await state();

    const run = await seed({ realm: name, policies });
    expect(run.code).toBe(1);
    expect(run.stderr).toContain('has no stored policies yet');
    expect(run.stderr).toContain(
      'The failed run is recorded in the admin audit log.'
    );
    expect(await state()).toBe(before);

    const { rows: audit } = await app().dbPool.query<
      AuditRow & { readonly outcome: string }
    >(
      `SELECT actor_kind, actor_id, actor_realm_id, operation_id, operation_class, effects,
              masked_diff, trace_id, outcome
         FROM admin_audit_log WHERE realm_id = $1 ORDER BY seq`,
      [bare]
    );
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({
      actor_kind: 'host_operator',
      actor_id: OPERATOR.name,
      actor_realm_id: null,
      operation_id: 'realms.imports.apply',
      outcome: 'failed',
    });
    expect(audit[0]?.masked_diff.after['seed']).toMatchObject({
      mode: 'create',
      dryRun: false,
      failure: 'SeedPoliciesNotStoredError',
    });
    expect(audit[0]?.masked_diff.after['run']).toMatchObject({
      operatingSystemUser: { name: OPERATOR.name, uid: OPERATOR.uid },
      host: OPERATOR.host,
    });
  });
});
