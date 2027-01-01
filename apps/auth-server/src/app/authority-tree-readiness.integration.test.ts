import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { AuthorityTreeRule } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  type E2eInfrastructure,
  generateJwtPem,
  provisionRealmKeys,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  bootServerWithCli,
  operatorServiceAccount,
  type ServerWithCli,
} from '../testing/qauth-cli';
import { logAuthorityTreeProblems } from './helpers/authority-tree-boot-warning';

/**
 * WHAT TURNING THE AUTHORITY TREE ON WOULD STOP, WHILE IT IS OFF (ADR-014,
 * #1660), against a real Postgres and Redis: `qauth realm
 * check-authority-tree` over HTTP, as an operator runs it, and the boot's
 * count of the clients with a problem.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

type NewClient = Parameters<
  FastifyInstance['repositories']['oauthClients']['create']
>[0];

/** What the tree asks of an agent type (#1673, #1691). */
const READY: Partial<NewClient> = {
  tokenEndpointAuthMethod: 'private_key_jwt',
  jwksUri: 'https://agents.example.com/jwks.json',
  grantTypes: ['authorization_code', 'refresh_token'],
  dpopBoundAccessTokens: true,
};

describe('the readiness report, with AUTHORITY_TREE_ENABLED unset (#1660, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let server: ServerWithCli | undefined;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootServerWithCli(infra, await generateJwtPem());
  }, 240_000);

  afterAll(async () => {
    await server?.booted.close();
    await infra?.teardown();
  });

  beforeEach(async (context) => {
    if (server === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(server.booted.app);
  });

  function running(): ServerWithCli {
    if (server === undefined) throw new Error('server not booted');
    return server;
  }
  const app = (): FastifyInstance => running().booted.app;

  /** A realm of the test's own. */
  async function tenant(name: string): Promise<string> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return realm.id;
  }

  async function client(
    realmId: string,
    clientId: string,
    settings: Partial<NewClient> = {}
  ): Promise<void> {
    await app().repositories.oauthClients.create({
      realmId,
      clientId,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: clientId,
      redirectUris: [`https://${clientId}.example.com/callback`],
      enabled: true,
      ...settings,
    });
  }

  /** Every column of the realm's row and of its clients', as text. */
  async function stored(realmId: string): Promise<unknown[]> {
    const { rows } = await app().dbPool.query(
      `SELECT 'realm' AS kind, to_jsonb(r)::text AS row FROM realms r WHERE id = $1
       UNION ALL
       SELECT 'client', to_jsonb(c)::text FROM oauth_clients c WHERE realm_id = $1
       ORDER BY 1, 2`,
      [realmId]
    );
    return rows;
  }

  /** The operations the realm's admin audit log recorded. */
  async function audited(realmId: string): Promise<string[]> {
    const { rows } = await app().dbPool.query<{ operation_id: string }>(
      'SELECT DISTINCT operation_id FROM admin_audit_log WHERE realm_id = $1',
      [realmId]
    );
    return rows.map((row) => row.operation_id);
  }

  it('names two agent types and an agent client without a mode, not the ordinary client, and changes nothing', async () => {
    const realmId = await tenant('forest');
    await client(realmId, 'worker', {
      ...READY,
      isAgent: true,
      maxAgentMode: 'exec',
    });
    await client(realmId, 'lead', {
      ...READY,
      isAgent: true,
      maxAgentMode: 'readonly',
    });
    // An agent that registered itself, as no operator set its mode.
    await client(realmId, 'notes-agent', {
      isAgent: true,
      dynamicRegisteredAt: Date.now(),
    });
    await client(realmId, 'portal');
    const viewer = await operatorServiceAccount(app(), realmId, 'viewer');
    const before = await stored(realmId);

    const report = await running().run(
      ['realm', 'check-authority-tree', '--realm', realmId, '--exit-code'],
      viewer.env
    );

    expect(report.stderr).toBe('');
    expect(report.code).toBe(0);
    expect(report.stdout).toContain(
      [
        'Agent types: the agent clients with a max_agent_mode (2)',
        '  lead, mode readonly',
        '  worker, mode exec',
        '',
        'Agent clients without a max_agent_mode (1)',
        '  notes-agent',
        '',
      ].join('\n')
    );
    expect(report.stdout).not.toContain('portal');
    expect(await stored(realmId)).toEqual(before);
    // The admin API records every call, a read too: this one was a read alone.
    expect(await audited(realmId)).toEqual(['clients.list']);
  });

  it('names each of three agent types that break the rules with its problems, and exits 4 (#1673, #1691)', async () => {
    const realmId = await tenant('forest');
    await client(realmId, 'machine', {
      ...READY,
      isAgent: true,
      maxAgentMode: 'exec',
      grantTypes: ['authorization_code', 'client_credentials'],
    });
    await client(realmId, 'unbound', {
      ...READY,
      isAgent: true,
      maxAgentMode: 'readonly',
      dpopBoundAccessTokens: false,
    });
    await client(realmId, 'with-a-secret', {
      isAgent: true,
      maxAgentMode: 'readonly',
      tokenEndpointAuthMethod: 'client_secret_basic',
      grantTypes: ['authorization_code'],
    });
    await client(realmId, 'worker', {
      ...READY,
      isAgent: true,
      maxAgentMode: 'readonly',
    });
    const viewer = await operatorServiceAccount(app(), realmId, 'viewer');

    const report = await running().run(
      ['realm', 'check-authority-tree', '--realm', realmId, '--exit-code'],
      viewer.env
    );

    expect(report.stderr).toBe('');
    expect(report.code).toBe(4);
    expect(report.stdout).toMatch(
      new RegExp(
        [
          '  machine, mode exec',
          '    ! agent-type-grants: .*remove client_credentials',
          '  unbound, mode readonly',
          '    ! agent-type-dpop: .*DPoP proof.*',
          '  with-a-secret, mode readonly',
          '    ! agent-type-auth-method: .*client_secret_basic.*',
          '    ! agent-type-key-set: .*',
          '    ! agent-type-dpop: .*',
          '  worker, mode readonly',
          '',
          'AUTHORITY_TREE_ENABLED=true would stop 3 of them: mend each line marked ! first.',
        ].join('\n')
      )
    );
  });

  it('marks an agent client that may exchange tokens and is registered for no scope (#753)', async () => {
    const realmId = await tenant('thicket');
    const exchanging = {
      isAgent: true,
      tokenEndpointAuthMethod: 'client_secret_basic',
      grantTypes: ['urn:ietf:params:oauth:grant-type:token-exchange'],
    } satisfies Partial<NewClient>;
    await client(realmId, 'bare', exchanging);
    await client(realmId, 'ready', { ...exchanging, scopes: ['read:docs'] });
    const viewer = await operatorServiceAccount(app(), realmId, 'viewer');

    const report = await running().run(
      ['realm', 'check-authority-tree', '--realm', realmId, '--exit-code'],
      viewer.env
    );

    expect(report.stderr).toBe('');
    expect(report.code).toBe(4);
    expect(report.stdout).toMatch(
      /^ {2}bare\n {4}! exchange-without-scopes: .+\n {2}ready\n\n/m
    );
    expect(report.stdout).toContain(
      'AUTHORITY_TREE_ENABLED=true would stop 1 of them'
    );
  });

  it('gives an empty report for a realm without agent clients', async () => {
    const realmId = await tenant('meadow');
    await client(realmId, 'portal');
    const viewer = await operatorServiceAccount(app(), realmId, 'viewer');

    const report = await running().run(
      ['realm', 'check-authority-tree', '--realm', realmId, '--exit-code'],
      viewer.env
    );

    expect(report).toEqual({
      code: 0,
      stdout: `Realm ${realmId} has no agent client.\n`,
      stderr: '',
    });
  });

  it('counts the clients with a problem of every realm in one line, by the rules it is given', async () => {
    const [forest, meadow] = [await tenant('forest'), await tenant('meadow')];
    const exec = { isAgent: true, maxAgentMode: 'exec' } as const;
    await client(forest, 'worker', exec);
    await client(forest, 'lead', { isAgent: true, maxAgentMode: 'readonly' });
    await client(meadow, 'worker', exec);
    // A mode without the agent flag makes no agent.
    await client(meadow, 'portal', { ...exec, isAgent: false });
    const noExec: AuthorityTreeRule = ({ maxAgentMode }) =>
      maxAgentMode === 'exec'
        ? { name: 'no-exec', field: 'maxAgentMode', message: 'exec' }
        : null;
    const warn = vi.fn();

    await logAuthorityTreeProblems({
      clients: app().repositories.oauthClients,
      log: { warn },
      rules: [noExec],
    });

    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { clients: 2 },
      expect.stringMatching(
        /would stop 2 agent client\(s\).*qauth realm check-authority-tree/
      )
    );
  });
});
