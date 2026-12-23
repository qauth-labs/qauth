import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { requireDockerOrSkip, testPrimaryCredential } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type CookieJar,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { convertKeycloakExport, peopleOf } from '../testing/keycloak-export';

/**
 * THE USER IMPORT (issue #648) against a real Postgres: `db:import-users` as
 * its process runs it (`runImportProcess`), against the booted server's
 * database.
 *
 * - An imported person signs in with the password they already have, also one
 *   whose text is not in NFC: its hash is verified as typed.
 * - The address is verified only when the record says the source proved the
 *   identity.
 * - Each account has one `user.imported` event, with the source subject and
 *   without the address or the hash.
 * - A rerun creates nothing and reports the same `sub`s; a dry run writes
 *   nothing to the database.
 * - A record that is not imported is in the report, and an address registered
 *   here before is never mapped to a source subject.
 * - An account may keep the id it had at the source (#1341): it is the `sub`
 *   of its ID token. Without one it gets a UUIDv7. An id that is not free, in
 *   any realm, is refused.
 * - One import runs in a realm at a time.
 *
 * Every test names addresses of its own, so one realm serves them all.
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const OPERATOR = Object.freeze({
  name: 'import-operator',
  uid: 4343,
  loginUid: 1000,
  sudoUser: null,
  host: 'db-host-1',
});

/** A password with a decomposed `é`: its NFC form is other bytes. */
const DECOMPOSED_PASSWORD = 'Cafe\u0301-Correct-Horse-42!';
const BCRYPT = '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW';

interface AccountRow {
  readonly user_id: string;
  readonly is_primary: boolean;
  readonly credential_data: Record<string, unknown>;
  readonly attribute_source: string;
  readonly attribute_verified: boolean;
  readonly enabled: boolean;
  readonly first_name: string | null;
  readonly last_name: string | null;
}

interface EventRow {
  readonly subject_id: string;
  readonly category: string;
  readonly actor_type: string;
  readonly actor_id: string;
  readonly data: Record<string, unknown>;
}

describe('db:import-users (#648)', () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  let directory = '';
  let files = 0;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    directory = mkdtempSync(path.join(tmpdir(), 'qauth-import-'));
    infra = await startE2eInfrastructure();
    server = await bootAuthServer(baseEnvironment(infra, await generateJwtPem()));
    const realm = await server.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error(`no realm ${E2E_REALM_NAME}`);
    realmId = realm.id;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
    if (directory !== '') rmSync(directory, { recursive: true, force: true });
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  const app = (): FastifyInstance => {
    if (!server) throw new Error('server not booted');
    return server.app;
  };

  /** Run the import as an operator runs it, over `records`, and read its report. */
  async function importRecords(
    records: readonly Record<string, unknown>[],
    ...flags: string[]
  ): Promise<{ code: number; output: string; reportPath: string; report: unknown[] }> {
    if (!infra) throw new Error('infrastructure not started');
    const { runImportProcess } = await import('./helpers/import-users-command');
    files += 1;
    const file = path.join(directory, `users-${files}.jsonl`);
    const reportPath = path.join(directory, `report-${files}.jsonl`);
    writeFileSync(file, records.map((record) => `${JSON.stringify(record)}\n`).join(''));
    const output: string[] = [];
    const print = (line: string) => output.push(line);
    const code = await runImportProcess(
      [`--realm=${E2E_REALM_NAME}`, `--file=${file}`, `--report=${reportPath}`, ...flags],
      { DATABASE_URL: infra.postgres.connectionString },
      { out: print, err: print },
      { operator: () => OPERATOR, batchSize: 2 }
    );
    const report = readFileSync(reportPath, 'utf8')
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => JSON.parse(line) as unknown);
    return { code, output: output.join('\n'), reportPath, report };
  }

  /** The password account that holds `email`, with its address attribute. */
  async function accountsOf(email: string): Promise<AccountRow[]> {
    const { rows } = await app().dbPool.query<AccountRow>(
      `SELECT c.user_id, c.is_primary, c.credential_data,
              a.source AS attribute_source, a.verified AS attribute_verified,
              u.enabled, u.first_name, u.last_name
         FROM user_credentials c
         JOIN users u ON u.id = c.user_id
         JOIN user_attributes a ON a.user_id = c.user_id AND a.attr_key = 'email'
        WHERE c.realm_id = $1 AND c.provider_type = 'password' AND c.external_sub = $2`,
      [realmId, email]
    );
    return rows;
  }

  async function importedEvents(subs: readonly string[]): Promise<EventRow[]> {
    const { rows } = await app().dbPool.query<EventRow>(
      `SELECT subject_id, category, actor_type, actor_id, data
         FROM events
        WHERE realm_id = $1 AND type = 'urn:qauth:event:user.imported:v1-rc.0'
          AND subject_id = ANY($2)`,
      [realmId, subs]
    );
    return rows;
  }

  /** How many rows the import could have written. */
  async function rowCounts(): Promise<Record<string, string>> {
    const { rows } = await app().dbPool.query<Record<string, string>>(
      `SELECT (SELECT count(*) FROM users) AS users,
              (SELECT count(*) FROM user_credentials) AS credentials,
              (SELECT count(*) FROM user_attributes) AS attributes,
              (SELECT count(*) FROM events) AS events,
              (SELECT count(*) FROM admin_audit_log) AS audit`
    );
    return rows[0] as Record<string, string>;
  }

  /** The `sub` of the ID token an app gets for the person whose browser holds `jar`. */
  async function idTokenSubjectOf(jar: CookieJar, userId: string): Promise<unknown> {
    const clientId = `import-app-${userId}`;
    const redirectUri = 'https://app.import.example/callback';
    const scopes = ['openid'];
    const client = await app().repositories.oauthClients.create({
      realmId,
      clientId,
      clientSecretHash: await app().passwordHasher.hashPassword('import-app-secret'),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'An app of the source',
      redirectUris: [redirectUri],
      scopes,
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
    });
    await app().repositories.oauthConsents.upsertGrant(realmId, userId, client.id, scopes);
    const pkce = pkcePair();
    const authorized = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: redirectUri,
        scope: scopes.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'import-state',
      }).toString()}`,
      headers: { cookie: jar.header() ?? '' },
    });
    const code = new URL(String(authorized.headers['location'])).searchParams.get('code');
    if (code === null) throw new Error(`no code: ${authorized.headers['location']}`);
    const exchanged = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: clientId,
        client_secret: 'import-app-secret',
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(exchanged.statusCode, exchanged.body).toBe(200);
    return decodeJwtClaims(exchanged.json<{ id_token: string }>().id_token)['sub'];
  }

  const subOf = (entry: unknown) => (entry as { readonly sub: string }).sub;

  it('imports people who then sign in with the password they already have', async () => {
    const password = 'Old-Password-Of-Ada-42!';
    const { code, report } = await importRecords([
      {
        email: 'Ada@import.example',
        identity_proved: true,
        password_hash: await app().passwordHasher.hashPassword(password),
        source_subject: 'src-ada',
      },
      {
        // The source hashed the password as it was typed.
        email: 'zoe@import.example',
        identity_proved: true,
        password_hash: await app().passwordHasher.hashPassword(DECOMPOSED_PASSWORD),
      },
    ]);

    expect(code).toBe(0);
    const [ada] = await accountsOf('ada@import.example');
    const [zoe] = await accountsOf('zoe@import.example');
    expect(report).toEqual([
      { line: 1, status: 'imported', source_subject: 'src-ada', sub: ada?.user_id },
      { line: 2, status: 'imported', sub: zoe?.user_id },
    ]);

    await expect(signInWithPassword(app(), 'ada@import.example', password)).resolves.toBeDefined();
    await expect(
      signInWithPassword(app(), 'zoe@import.example', DECOMPOSED_PASSWORD)
    ).resolves.toBeDefined();
    await expect(
      signInWithPassword(app(), 'ada@import.example', 'Another-Password-42!')
    ).rejects.toThrow();
  });

  it('marks the address verified only when the record says the source proved the identity', async () => {
    const hash = await app().passwordHasher.hashPassword('Old-Password-42!');
    await importRecords([
      { email: 'proved@import.example', identity_proved: true, password_hash: hash },
      { email: 'unproved@import.example', identity_proved: false, password_hash: hash },
    ]);

    for (const [email, verified] of [
      ['proved@import.example', true],
      ['unproved@import.example', false],
    ] as const) {
      expect(await accountsOf(email)).toEqual([
        {
          user_id: expect.any(String),
          is_primary: true,
          // No normalisation marker and no set time: neither is known.
          credential_data: { password_hash: hash, email_verified: verified },
          attribute_source: 'self_reported',
          attribute_verified: verified,
          enabled: true,
          first_name: null,
          last_name: null,
        },
      ]);
    }
  });

  it('records each account as one user.imported event that holds no hash and no address', async () => {
    const hash = await app().passwordHasher.hashPassword('Old-Password-42!');
    const { report } = await importRecords([
      {
        email: 'event-a@import.example',
        identity_proved: true,
        password_hash: hash,
        source_subject: 'src-event-a',
      },
      { email: 'event-b@import.example', identity_proved: false, password_hash: hash },
      { email: 'event-c@import.example', identity_proved: true, password_hash: BCRYPT },
    ]);

    const events = await importedEvents([subOf(report[0]), subOf(report[1])]);
    expect(events).toHaveLength(2);
    const bySubject = new Map(events.map((event) => [event.subject_id, event]));
    expect(bySubject.get(subOf(report[0]))).toEqual({
      subject_id: subOf(report[0]),
      category: 'admin',
      actor_type: 'operator_cli',
      actor_id: OPERATOR.name,
      data: { sourceSubject: 'src-event-a', identityProved: true },
    });
    expect(bySubject.get(subOf(report[1]))?.data).toEqual({ identityProved: false });

    const { rows } = await app().dbPool.query<{ row: string }>(
      `SELECT events::text AS row FROM events
        WHERE type = 'urn:qauth:event:user.imported:v1-rc.0'`
    );
    for (const { row } of rows) expect(row).not.toMatch(/argon2|import\.example/);
    // The admin events' hash chain still verifies.
    await expect(app().repositories.events.verifyChain(realmId)).resolves.toMatchObject({
      ok: true,
    });
  });

  it('creates nothing on a rerun, and reports the same subs', async () => {
    const hash = await app().passwordHasher.hashPassword('Old-Password-42!');
    const records = ['a', 'b', 'c'].map((name) => ({
      email: `rerun-${name}@import.example`,
      identity_proved: name !== 'c',
      password_hash: hash,
      source_subject: `src-rerun-${name}`,
    }));
    const first = await importRecords(records);
    const before = await rowCounts();
    const second = await importRecords(records);

    expect(second.code).toBe(0);
    expect(second.report).toEqual(
      first.report.map((entry) => ({ ...(entry as object), status: 'already_imported' }))
    );
    expect(await rowCounts()).toEqual(before);
    for (const { email } of records) expect(await accountsOf(email)).toHaveLength(1);
  });

  it('reports a rerun that says the opposite of the proof, and leaves the account as it was', async () => {
    const record = {
      email: 'differs@import.example',
      identity_proved: true,
      password_hash: await app().passwordHasher.hashPassword('Old-Password-42!'),
      source_subject: 'src-differs',
    };
    const first = await importRecords([record]);
    const before = await accountsOf(record.email);
    const { code, report } = await importRecords([{ ...record, identity_proved: false }]);

    expect(code).toBe(1);
    expect(report).toEqual([
      {
        line: 1,
        status: 'skipped',
        reason: 'identity_proof_differs',
        source_subject: 'src-differs',
        sub: subOf(first.report[0]),
        email: record.email,
      },
    ]);
    expect(await accountsOf(record.email)).toEqual(before);
  });

  it('brings no account back whose record has a source subject, once it is deleted', async () => {
    const record = {
      email: 'deleted@import.example',
      identity_proved: true,
      password_hash: await app().passwordHasher.hashPassword('Old-Password-42!'),
      source_subject: 'src-deleted',
    };
    const { report } = await importRecords([record]);
    await app().dbPool.query('DELETE FROM users WHERE id = $1', [subOf(report[0])]);
    const again = await importRecords([record]);

    expect(again.report).toEqual([
      {
        line: 1,
        status: 'skipped',
        reason: 'source_subject_exists',
        source_subject: 'src-deleted',
        email: record.email,
      },
    ]);
    expect(await accountsOf(record.email)).toEqual([]);
  });

  it('writes nothing to the database in a dry run', async () => {
    const hash = await app().passwordHasher.hashPassword('Old-Password-42!');
    const before = await rowCounts();
    const { code, report, output } = await importRecords(
      [
        {
          email: 'dry@import.example',
          identity_proved: true,
          password_hash: hash,
          source_subject: 'src-dry',
        },
        { email: 'dry-bcrypt@import.example', identity_proved: true, password_hash: BCRYPT },
      ],
      '--dry-run'
    );

    expect(await rowCounts()).toEqual(before);
    expect(report).toEqual([
      { line: 1, status: 'would_import', source_subject: 'src-dry' },
      {
        line: 2,
        status: 'refused',
        reason: 'unsupported_hash',
        email: 'dry-bcrypt@import.example',
      },
    ]);
    expect(code).toBe(1);
    expect(output).toContain('nothing was written to the database');
  });

  it('leaves an account registered here alone, and maps no source subject to it', async () => {
    const email = 'registered@import.example';
    const userId = await registerPasswordAccount(app(), email);
    const [before] = await accountsOf(email);
    const { code, report } = await importRecords([
      {
        email,
        identity_proved: true,
        password_hash: await app().passwordHasher.hashPassword('Old-Password-42!'),
        source_subject: 'src-registered',
      },
    ]);

    expect(code).toBe(1);
    expect(report).toEqual([
      {
        line: 1,
        status: 'skipped',
        reason: 'address_exists',
        source_subject: 'src-registered',
        email,
      },
    ]);
    expect(await accountsOf(email)).toEqual([before]);
    expect(await importedEvents([userId])).toEqual([]);
  });

  it('skips a record whose address is taken between the look and the write, and keeps the batch', async () => {
    const { createImportStore } = await import('./helpers/import-users-store');
    const hash = await app().passwordHasher.hashPassword('Old-Password-42!');
    const account = (name: string) => ({
      email: `${name}@import.example`,
      identityProved: true,
      passwordHash: hash,
      enabled: true,
    });
    const store = createImportStore(app(), realmId, OPERATOR.name);
    const [taken] = await store.create([account('race-taken')]);
    const created = await store.create([
      account('race-first'),
      account('race-taken'),
      { ...account('race-id'), id: subOf(taken) },
      account('race-last'),
    ]);

    expect(created).toEqual([
      { sub: expect.any(String) },
      { taken: 'address' },
      { taken: 'id' },
      { sub: expect.any(String) },
    ]);
    expect((await accountsOf('race-taken@import.example')).map((row) => row.user_id)).toEqual([
      subOf(taken),
    ]);
    expect(await accountsOf('race-id@import.example')).toEqual([]);
    expect(await importedEvents([subOf(created[0]), subOf(created[3])])).toHaveLength(2);
  });

  describe('the id of an account (#1341)', () => {
    const PASSWORD = 'Old-Password-42!';
    const record = async (name: string, members: Record<string, unknown> = {}) => ({
      email: `${name}@import.example`,
      identity_proved: true,
      password_hash: await app().passwordHasher.hashPassword(PASSWORD),
      ...members,
    });
    const refused = (line: number, email: string) => ({
      line,
      status: 'refused',
      reason: 'id_in_use',
      email,
    });

    it('is the one Keycloak gave, and the sub of the ID token an app gets', async () => {
      const { users } = await convertKeycloakExport('keycloak-26.json');
      const [jane, omar] = users as { id: string; email: string }[];
      if (jane === undefined || omar === undefined) throw new Error('the export has no people');
      const { report } = await importRecords(users);

      const refusedHash = {
        line: 2,
        status: 'refused',
        reason: 'unsupported_hash',
        source_subject: omar.id,
        email: omar.email,
      };
      expect(report).toEqual([
        { line: 1, status: 'imported', source_subject: jane.id, sub: jane.id },
        // PBKDF2, which the import takes with #1342.
        refusedHash,
      ]);
      expect(await accountsOf(jane.email)).toEqual([
        expect.objectContaining({ user_id: jane.id, first_name: 'Jane', last_name: 'Doe' }),
      ]);
      expect((await importedEvents([jane.id])).map(({ data }) => data)).toEqual([
        { sourceSubject: jane.id, identityProved: true },
      ]);
      const jar = await signInWithPassword(app(), jane.email, 'fixture-only-password-jane');
      expect(await idTokenSubjectOf(jar, jane.id)).toBe(jane.id);

      expect((await importRecords(users)).report).toEqual([
        { line: 1, status: 'already_imported', source_subject: jane.id, sub: jane.id },
        refusedHash,
      ]);
    });

    it('is a new UUIDv7 with --new-ids, and the report maps each Keycloak id to it', async () => {
      const { users } = await convertKeycloakExport('keycloak-26.json', {
        newIds: true,
        maxPaddingLength: 0,
      });
      const realm = 'import-new-ids';
      await app().repositories.realms.create({ name: realm, enabled: true });
      // An Argon2id hash for each, so that every one of them is imported.
      const password_hash = await app().passwordHasher.hashPassword(PASSWORD);
      const { report } = await importRecords(
        users.map((user) => ({ ...user, password_hash })),
        `--realm=${realm}`
      );

      expect(users.length).toBeGreaterThanOrEqual(2);
      expect(report).toEqual(
        peopleOf('keycloak-26.json')
          .filter(([, , federated]) => !federated)
          .map(([, person], index) => ({
            line: index + 1,
            status: 'imported',
            source_subject: person.id,
            sub: expect.stringMatching(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab]/),
          }))
      );
      const { rows } = await app().dbPool.query<{ id: string }>(
        'SELECT u.id FROM users u JOIN realms r ON r.id = u.realm_id WHERE r.name = $1',
        [realm]
      );
      expect(rows.map(({ id }) => id).sort()).toEqual(report.map(subOf).sort());
    });

    it('is refused when another user holds it, in this realm or another', async () => {
      const holder = await registerPasswordAccount(app(), 'id-holder@import.example');
      const other = await app().repositories.realms.create({
        name: 'import-other-realm',
        enabled: true,
      });
      const elsewhere = '1b5f0c9e-3d72-4e8a-a6c4-7f2d9e8b0a13';
      await app().repositories.users.create(
        { id: elsewhere, realmId: other.id },
        testPrimaryCredential()
      );
      const records = [
        await record('wants-holder', { id: holder }),
        await record('wants-elsewhere', { id: elsewhere }),
        await record('wants-none'),
      ];
      const { code, report } = await importRecords(records);

      expect(code).toBe(1);
      expect(report).toEqual([
        refused(1, 'wants-holder@import.example'),
        refused(2, 'wants-elsewhere@import.example'),
        { line: 3, status: 'imported', sub: expect.any(String) },
      ]);
      expect(await accountsOf('wants-holder@import.example')).toEqual([]);
      expect(await accountsOf('wants-elsewhere@import.example')).toEqual([]);
      expect((await importRecords(records, '--dry-run')).report.slice(0, 2)).toEqual(
        report.slice(0, 2)
      );
    });

    it('is refused when a deleted account had it, or when it is the client_id of an app', async () => {
      const former = 'a94d2e6b-0c15-4b7f-8e3d-6a1f5c9b7d28';
      await importRecords([await record('former', { id: former })]);
      await app().dbPool.query('DELETE FROM users WHERE id = $1', [former]);
      const clientId = '5c7e1f3a-8d94-4620-b2e6-9a0d4c8f1b37';
      await app().repositories.oauthClients.create({
        realmId,
        clientId,
        clientSecretHash: await app().passwordHasher.hashPassword('import-app-secret'),
        tokenEndpointAuthMethod: 'client_secret_post',
        name: 'An app that registered itself',
        redirectUris: ['https://app.import.example/callback'],
        scopes: ['openid'],
        grantTypes: ['client_credentials'],
        enabled: true,
        requirePkce: true,
      });
      const { report } = await importRecords([
        await record('wants-former', { id: former }),
        await record('wants-client', { id: clientId }),
      ]);
      expect(report).toEqual([
        refused(1, 'wants-former@import.example'),
        refused(2, 'wants-client@import.example'),
      ]);
    });

    it('makes a disabled account disabled, and nobody signs in to it', async () => {
      const disabled = await record('disabled', { enabled: false });
      const { report } = await importRecords([disabled]);
      expect(report).toEqual([{ line: 1, status: 'imported', sub: expect.any(String) }]);
      expect(await accountsOf(disabled.email)).toEqual([
        expect.objectContaining({ enabled: false }),
      ]);
      await expect(signInWithPassword(app(), disabled.email, PASSWORD)).rejects.toThrow();
    });
  });

  it('writes the report for its owner only, and never over a file', async () => {
    const hash = await app().passwordHasher.hashPassword('Old-Password-42!');
    const { reportPath, output } = await importRecords([
      { email: 'report@import.example', identity_proved: true, password_hash: hash },
    ]);
    expect(statSync(reportPath).mode & 0o777).toBe(0o600);
    expect(output).not.toMatch(/argon2|import\.example/);

    const { runImportProcess } = await import('./helpers/import-users-command');
    const err: string[] = [];
    const code = await runImportProcess(
      [`--realm=${E2E_REALM_NAME}`, `--file=${reportPath}`, `--report=${reportPath}`],
      { DATABASE_URL: infra?.postgres.connectionString },
      { out: () => undefined, err: (line) => err.push(line) },
      { operator: () => OPERATOR }
    );
    expect(code).toBe(2);
    expect(err.join('\n')).toContain('never overwritten');
  });

  it('writes nothing while another import runs in the realm, and imports once that ends', async () => {
    const hash = await app().passwordHasher.hashPassword('Old-Password-42!');
    const file = path.join(directory, 'locked.jsonl');
    writeFileSync(
      file,
      JSON.stringify({ email: 'locked@import.example', identity_proved: true, password_hash: hash })
    );
    const { importLockName, runImportProcess } = await import('./helpers/import-users-command');
    const { createAdvisoryJobLock } = await import('./jobs/advisory-lock');
    const reportPath = path.join(directory, 'locked-report.jsonl');
    const run = async (...flags: string[]) => {
      const err: string[] = [];
      const code = await runImportProcess(
        [`--realm=${E2E_REALM_NAME}`, `--file=${file}`, `--report=${reportPath}`, ...flags],
        { DATABASE_URL: infra?.postgres.connectionString },
        { out: () => undefined, err: (line) => err.push(line) },
        { operator: () => OPERATOR }
      );
      return { code, err: err.join('\n') };
    };

    const other = await createAdvisoryJobLock(app().dbPool, app().log).tryAcquire(
      importLockName(realmId)
    );
    try {
      const refused = await run();
      expect(refused.code).toBe(2);
      expect(refused.err).toContain('Another import into realm');
      // No report either, so the same command can be run again.
      expect(existsSync(reportPath)).toBe(false);
      expect(await accountsOf('locked@import.example')).toEqual([]);

      // A dry run writes no account, and waits for nobody.
      expect((await run('--dry-run')).code).toBe(0);
      rmSync(reportPath);
    } finally {
      await other?.release();
    }

    expect(await run()).toEqual({ code: 0, err: '' });
    expect(await accountsOf('locked@import.example')).toHaveLength(1);
  });
});
