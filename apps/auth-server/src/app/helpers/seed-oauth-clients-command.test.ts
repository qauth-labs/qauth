import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { parseRealmFile } from '@qauth-labs/realm-file';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { SeedResult } from '../admin/imports/seed';
import {
  openSecretsFile,
  parseSeedArguments,
  parseSeedFile,
  reportSeed,
  runSeedProcess,
  SEED_EXIT,
  SeedFileError,
  SeedUsageError,
} from './seed-oauth-clients-command';

/**
 * The seed command's arguments, the file it reads and the report it prints
 * (#533), without a database: a run's result is built by hand.
 */

const CLIENT = {
  client_id: 'svc',
  name: 'Service',
  grant_types: ['client_credentials'],
};

/** The issues a file is refused with, or `undefined` when it is taken. */
function issuesOf(raw: unknown, environ: Record<string, string> = {}) {
  try {
    parseSeedFile(raw, environ);
    return undefined;
  } catch (error) {
    if (!(error instanceof SeedFileError)) throw error;
    return { exitCode: error.exitCode, issues: error.issues };
  }
}

describe('parseSeedArguments', () => {
  it('keeps the arguments the seed always took', () => {
    expect(parseSeedArguments(['--manifest=/etc/qauth/clients.json'])).toEqual({
      manifestPath: '/etc/qauth/clients.json',
      mode: 'create',
      dryRun: false,
    });
    expect(parseSeedArguments(['clients.json', '--rotate'])).toEqual({
      manifestPath: 'clients.json',
      mode: 'rotate',
      dryRun: false,
    });
  });

  it('takes --secrets-file, and refuses an empty one', () => {
    expect(
      parseSeedArguments(['--manifest=a.json', '--secrets-file=/run/s'])
    ).toMatchObject({
      secretsPath: '/run/s',
    });
    expect(() =>
      parseSeedArguments(['--manifest=a.json', '--secrets-file='])
    ).toThrow(SeedUsageError);
  });

  it('takes --sync and --dry-run', () => {
    expect(
      parseSeedArguments(['--manifest', 'a.json', '--sync', '--dry-run'])
    ).toEqual({
      manifestPath: 'a.json',
      mode: 'sync',
      dryRun: true,
    });
    expect(parseSeedArguments(['-h'])).toBe('help');
  });

  it.each([
    [[]],
    [['--manifest=']],
    [['a.json', 'b.json']],
    [['a.json', '--rotate', '--sync']],
    [['a.json', '--force']],
  ])('refuses %j', (argv) => {
    expect(() => parseSeedArguments(argv)).toThrow(SeedUsageError);
  });
});

describe('parseSeedFile', () => {
  it('reads a seed manifest written for an earlier release as a realm file', () => {
    const file = parseSeedFile({ realm: 'master', clients: [CLIENT] }, {});
    expect(file.format).toBe('urn:qauth:realm-file:v1-rc.0');
    expect(file.clients?.[0]).toMatchObject(CLIENT);
  });

  it("refuses a file with a realm's roles or groups, which only the admin API imports (#1324)", () => {
    expect(
      issuesOf({
        realm: 'master',
        clients: [CLIENT],
        roles: [{ role: 'viewer' }],
        groups: [{ group: 'Staff' }],
      })
    ).toEqual({
      exitCode: 1,
      issues: [
        {
          pointer: '/roles',
          message:
            'the seed does not apply the roles section: leave it out, and import the realm file through the admin API instead. Nothing was written.',
        },
        {
          pointer: '/groups',
          message:
            'the seed does not apply the groups section: leave it out, and import the realm file through the admin API instead. Nothing was written.',
        },
      ],
    });
  });

  it('refuses a client that lists roles it holds as itself, which the seed gives none of (#1511)', () => {
    const issues = issuesOf({
      realm: 'master',
      clients: [
        CLIENT,
        {
          ...CLIENT,
          client_id: 'job',
          service_account_roles: [{ role: 'reader' }],
        },
      ],
    });
    expect(issues).toEqual({
      exitCode: 1,
      issues: [
        {
          pointer: '/clients/1/service_account_roles',
          message: expect.stringContaining('the seed gives a client no role'),
        },
      ],
    });
    // An empty list asks for nothing.
    const none = {
      realm: 'master',
      clients: [{ ...CLIENT, service_account_roles: [] }],
    };
    expect(parseSeedFile(none, {}).clients).toHaveLength(1);
  });

  it("refuses a file with a realm's scope catalog, which only the admin API imports (#702)", () => {
    expect(
      issuesOf({
        realm: 'master',
        clients: [CLIENT],
        scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' } }],
      })
    ).toEqual({
      exitCode: 1,
      issues: [
        {
          pointer: '/scopes',
          message:
            'the seed does not apply the scopes section: leave it out, and import the realm file through the admin API instead. Nothing was written.',
        },
      ],
    });
    // An export of a realm that never changed its catalog writes it empty.
    expect(
      parseSeedFile({ realm: 'master', clients: [CLIENT], scopes: [] }, {})
    ).toMatchObject({
      scopes: [],
    });
  });

  it("refuses a file with a realm's token mappers, which only the admin API imports (#704)", () => {
    expect(
      issuesOf({
        realm: 'master',
        clients: [CLIENT],
        mappers: [
          {
            client_id: CLIENT.client_id,
            name: 'Roles',
            definition: {
              type: 'role',
              claim: ['roles'],
              tokens: ['access_token'],
            },
          },
        ],
      })
    ).toEqual({
      exitCode: 1,
      issues: [
        {
          pointer: '/mappers',
          message:
            'the seed does not apply the mappers section: leave it out, and import the realm file through the admin API instead. Nothing was written.',
        },
      ],
    });
    // Nor does it apply an identity provider (#714).
    expect(
      issuesOf({
        realm: 'master',
        clients: [CLIENT],
        identityProviders: [
          {
            alias: 'corp',
            display_name: 'Corp',
            issuer: 'https://id.corp.example.com',
            client_id: 'qauth',
            token_endpoint_auth_method: 'client_secret_basic',
          },
        ],
      })
    ).toMatchObject({
      exitCode: 1,
      issues: [{ pointer: '/identityProviders' }],
    });
    // An export of a realm with no mapper writes it empty.
    expect(
      parseSeedFile({ realm: 'master', clients: [CLIENT], mappers: [] }, {})
    ).toMatchObject({
      mappers: [],
    });
  });

  it('takes an empty roles or groups section, as the export of a realm with none writes it', () => {
    const file = parseSeedFile(
      { realm: 'master', clients: [CLIENT], roles: [], groups: [] },
      {}
    );
    expect(file.clients?.[0]).toMatchObject(CLIENT);
  });

  it('takes the realm file beside the manifest: policies and a client environment', () => {
    expect(
      issuesOf({
        realm: 'master',
        clients: [{ ...CLIENT, environment: 'staging' }],
      })
    ).toBeUndefined();
  });

  it('refuses an unknown field', () => {
    expect(
      issuesOf({ realm: 'master', clients: [{ ...CLIENT, scope: 'read' }] })
    ).toEqual({
      exitCode: SEED_EXIT.failed,
      issues: [expect.objectContaining({ pointer: '/clients/0/scope' })],
    });
    expect(
      issuesOf({ realm: 'master', clients: [CLIENT], extra: true })?.issues
    ).toEqual([expect.objectContaining({ pointer: '/extra' })]);
  });

  it('refuses a secret value, and never quotes it', () => {
    const refused = issuesOf({
      realm: 'master',
      clients: [{ ...CLIENT, client_secret: 'hunter2-secret-value' }],
    });
    expect(refused?.issues).toEqual([
      expect.objectContaining({ pointer: '/clients/0/client_secret' }),
    ]);
    expect(JSON.stringify(refused)).not.toContain('hunter2-secret-value');

    const credentials = issuesOf({
      realm: 'master',
      clients: [
        {
          ...CLIENT,
          grant_types: ['authorization_code'],
          redirect_uris: ['https://user:p4ssw0rd@app.example.com/callback'],
        },
      ],
    });
    expect(credentials?.issues.map((issue) => issue.pointer)).toEqual([
      '/clients/0/redirect_uris/0',
    ]);
    expect(JSON.stringify(credentials)).not.toContain('p4ssw0rd');
  });

  it('refuses a file that lists nothing, as the seed always did', () => {
    expect(issuesOf({ realm: 'master' })?.issues).toEqual([
      expect.objectContaining({ pointer: '/clients' }),
    ]);
  });

  it('refuses the system client under clients, with the usage exit code', () => {
    expect(
      issuesOf({
        realm: 'master',
        clients: [{ ...CLIENT, client_id: 'system' }],
      })
    ).toEqual({
      exitCode: SEED_EXIT.usage,
      issues: [expect.objectContaining({ pointer: '/clients/0/client_id' })],
    });
    expect(
      issuesOf(
        { realm: 'master', clients: [{ ...CLIENT, client_id: 'portal' }] },
        { SYSTEM_CLIENT_ID: 'portal' }
      )?.exitCode
    ).toBe(SEED_EXIT.usage);
  });

  it('keeps the system client of the deployment out of clients when system_client names another', () => {
    const file = {
      realm: 'master',
      system_client: {
        client_id: 'portal2',
        redirect_uris: ['https://portal.example.com/callback'],
        jwks_uri: 'https://portal.example.com/jwks.json',
      },
      clients: [{ ...CLIENT, client_id: 'system' }],
    };
    expect(issuesOf(file)).toEqual({
      exitCode: SEED_EXIT.usage,
      issues: [expect.objectContaining({ pointer: '/clients/0/client_id' })],
    });
  });
});

/** The lines a report printed, by stream. */
function captured() {
  const out: string[] = [];
  const err: string[] = [];
  return {
    out,
    err,
    io: {
      out: (line: string) => out.push(line),
      err: (line: string) => err.push(line),
    },
  };
}

const FILE = parseRealmFile({
  realm: 'master',
  clients: [
    CLIENT,
    {
      ...CLIENT,
      client_id: 'jwt',
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://jwt.example.com/jwks.json',
    },
    { ...CLIENT, client_id: 'kept' },
  ],
});

/** A result of a run of FILE: `svc` and `jwt` created, `kept` rotated. */
function resultOf(edit: Partial<SeedResult> = {}): SeedResult {
  return {
    status: 'applied',
    realm: { id: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f', name: 'master' },
    mode: 'rotate',
    plan: {
      realmId: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f',
      source: { type: 'file', realmId: null, select: [] },
      baseVersion: 1,
      prune: false,
      digest: 'd'.repeat(43),
      class: 'write',
      effects: [],
      permissions: [],
      scopes: [],
      approvalRequired: false,
      secretsToSet: [],
      warnings: [],
      changes: [],
      onlyInRealm: [],
      withheld: [],
    },
    selection: {
      planned: [],
      created: ['svc', 'jwt'],
      converged: ['kept'],
      skipped: [],
      refused: [],
    },
    vouched: [],
    createdClientSecrets: [
      { id: 'row-svc', clientId: 'svc', clientSecret: 'svc-secret' },
    ],
    createdWithoutSecret: [
      { clientId: 'jwt', authenticatesWith: 'private_key_jwt' },
    ],
    rotated: [
      { id: 'row-kept', clientId: 'kept', clientSecret: 'kept-secret' },
    ],
    firstPartyChanges: [],
    needSecret: [],
    secretRetired: [],
    cimdGrants: [],
    resources: [],
    ...edit,
  };
}

describe('the secrets file', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'qauth-secrets-test-'));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('takes the secrets in place of standard output, for its owner alone', () => {
    const path = join(dir, 'secrets.txt');
    const { out, err, io } = captured();
    const secrets = openSecretsFile(path);
    expect(reportSeed(resultOf(), FILE, { ...io, secrets })).toBe(
      SEED_EXIT.done
    );
    secrets.close();
    expect([...out, ...err].join('\n')).not.toContain('svc-secret');
    expect(out.join('\n')).toContain(path);
    expect(out).toContain('  svc');
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(readFileSync(path, 'utf8')).toMatch(
      /^ {2}svc\n {4}secret: {6}svc-secret\n/m
    );
  });

  it('is never written over, and not left behind empty', () => {
    const path = join(dir, 'secrets.txt');
    openSecretsFile(path).close();
    expect(existsSync(path)).toBe(false);
    writeFileSync(path, 'mine');
    expect(() => openSecretsFile(path)).toThrow('EEXIST');
    expect(readFileSync(path, 'utf8')).toBe('mine');
  });

  it('is one of its own where standard output is stored, without the flag', () => {
    const secrets = openSecretsFile(undefined);
    const own = dirname(secrets.path);
    try {
      expect(statSync(own).mode & 0o777).toBe(0o700);
    } finally {
      secrets.close();
    }
    expect(existsSync(own)).toBe(false);
  });
});

describe('reportSeed', () => {
  it('keeps the secret block a reader of the report takes a secret from', () => {
    const { out, io } = captured();
    expect(reportSeed(resultOf(), FILE, io)).toBe(SEED_EXIT.done);
    const text = out.join('\n');
    expect(text).toContain(
      '\nSeeded realm "master": 2 created, 1 rotated, 0 skipped.\n'
    );
    const fingerprint = createHash('sha256')
      .update('svc-secret')
      .digest('hex')
      .slice(0, 8);
    expect(out.slice(out.indexOf('  svc'), out.indexOf('  svc') + 4)).toEqual([
      '  svc',
      '    secret:      svc-secret',
      `    fingerprint: ${fingerprint}`,
      '    action:      created',
    ]);
    expect(out).toContain('    action:      rotated');
    // A secretless client is one line, never a block a reader could take the next secret from.
    expect(out).toContain(
      '  jwt: created, no secret (authenticates with private_key_jwt)'
    );
    expect(out).not.toContain('  jwt');
  });

  it('says --sync converged without counting a rotation, and names a retired secret', () => {
    const { out, io } = captured();
    reportSeed(
      resultOf({ mode: 'sync', rotated: [], secretRetired: ['kept'] }),
      FILE,
      io
    );
    const text = out.join('\n');
    expect(text).toContain(
      'Seeded realm "master": 2 created, 1 synced, 0 skipped.'
    );
    expect(text).toMatch(/Secret retired \(.*\):\n {2}kept\n/);
  });

  it('exits 1 when --sync leaves a client needing a secret it does not hold', () => {
    const { err, io } = captured();
    expect(
      reportSeed(
        resultOf({ mode: 'sync', rotated: [], needSecret: ['kept'] }),
        FILE,
        io
      )
    ).toBe(SEED_EXIT.failed);
    expect(err.join('\n')).toContain('--rotate');
  });

  it('names every refused entry on stderr and exits 1', () => {
    const { err, io } = captured();
    const code = reportSeed(
      resultOf({
        selection: {
          planned: [],
          created: [],
          converged: [],
          skipped: [],
          refused: [
            {
              clientId: 'dev-app',
              kind: 'unmanaged',
              reason: 'a client a developer owns',
            },
            {
              clientId: 'limited',
              kind: 'client_credentials_scopes_dropped',
              reason: '',
            },
            {
              clientId: 'worker',
              kind: 'authority_tree',
              reason: '/clients/2/grant_types: remove client_credentials',
            },
          ],
        },
        createdClientSecrets: [],
        createdWithoutSecret: [],
        rotated: [],
      }),
      FILE,
      io
    );
    expect(code).toBe(SEED_EXIT.failed);
    expect(err.join('\n')).toContain('dev-app (a client a developer owns)');
    expect(err.join('\n')).toContain('client_credentials_scopes');
    expect(err.join('\n')).toMatch(
      /AUTHORITY_TREE_ENABLED is on, .*\n {2}worker: \/clients\/2\/grant_types: remove client_credentials/
    );
  });

  // ADR-017 questions 11 and 24: each deviation the file asks for is said, by name.
  it('names the native_backend clients the file switches PKCE or DPoP off for', () => {
    const backend = (
      client_id: string,
      more: Record<string, unknown> = {}
    ) => ({
      client_id,
      name: 'Notes',
      grant_types: ['authorization_code'],
      redirect_uris: ['com.example.notes:/callback'],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://notes.example.com/jwks.json',
      first_party_profile: 'native_backend',
      first_party_policy: { flows: ['login'] },
      first_party_reason: 'The operator ships the app.',
      ...more,
    });
    const file = parseRealmFile({
      realm: 'master',
      clients: [
        backend('default'),
        backend('bearer', { dpop_bound_access_tokens: false }),
        backend('no-pkce', {
          first_party_policy: { flows: ['login'], pkce_required: false },
        }),
        // Not a native_backend client: Bearer tokens are its default.
        { ...CLIENT, dpop_bound_access_tokens: false },
      ],
    });
    const { err, io } = captured();
    reportSeed(resultOf(), file, io);
    expect(err.filter((line) => line.startsWith('WARNING'))).toEqual([
      expect.stringContaining(
        'no-pkce: first_party_policy.pkce_required is false'
      ),
      expect.stringContaining('bearer: dpop_bound_access_tokens is false'),
    ]);
  });

  it('prints the plan of a dry run and says nothing changed', () => {
    const { out, io } = captured();
    expect(
      reportSeed(
        resultOf({ status: 'planned', createdClientSecrets: [], rotated: [] }),
        FILE,
        io
      )
    ).toBe(SEED_EXIT.done);
    const text = out.join('\n');
    expect(text).toContain(
      'Import plan for realm 018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f'
    );
    expect(text).toContain('A new secret for: kept');
    expect(text).toContain('Nothing was changed.');
    expect(text).not.toContain('secret:');
  });
});

describe('runSeedProcess', () => {
  it('stops at a usage error, a missing DATABASE_URL or an invalid file, before it connects', async () => {
    const usage = captured();
    expect(
      await runSeedProcess(['--rotate', '--sync', 'a.json'], {}, usage.io)
    ).toBe(SEED_EXIT.usage);

    const noDatabase = captured();
    expect(await runSeedProcess(['a.json'], {}, noDatabase.io)).toBe(
      SEED_EXIT.usage
    );
    expect(noDatabase.err).toEqual([
      'DATABASE_URL must be set in the environment.',
    ]);

    // The switch as the auth server reads it: nothing is guessed from a typo.
    const badSwitch = captured();
    expect(
      await runSeedProcess(
        ['a.json'],
        { DATABASE_URL: 'postgres://h/db', AUTHORITY_TREE_ENABLED: 'yes' },
        badSwitch.io
      )
    ).toBe(SEED_EXIT.usage);
    expect(badSwitch.err).toEqual([
      'AUTHORITY_TREE_ENABLED must be true or false.',
    ]);

    const missing = captured();
    expect(
      await runSeedProcess(
        ['/nonexistent/qauth-seed.json'],
        { DATABASE_URL: 'postgres://h/db' },
        missing.io
      )
    ).toBe(SEED_EXIT.failed);
    expect(missing.err[0]).toContain('not a valid realm file');
  });
});
