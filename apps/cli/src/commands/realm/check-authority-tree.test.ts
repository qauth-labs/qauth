import type { AuthorityTreeRule } from '@qauth-labs/shared-validation';
import { describe, expect, it } from 'vitest';

import { runCli } from '../../cli';
import { EXIT } from '../../exit-codes';
import {
  CLIENT_ID,
  fakeServer,
  type Handler,
  json,
  problem,
  REALM_ID,
  serviceAccountKeyFile,
  testRuntime,
} from '../../testing/fake-server';
import type { CommandGroup } from '../command';
import { checkAuthorityTreeCommandWith } from './check-authority-tree';

/**
 * `qauth realm check-authority-tree` against a fake admin API (#1660): what
 * it reads, what it prints and how it exits. The integration suite runs it
 * against the real server.
 */

const LIST = `GET /admin/v1-rc.0/realms/${REALM_ID}/clients?limit=200`;
const key = serviceAccountKeyFile();
const credentials = { QAUTH_KEY_FILE: key.path, QAUTH_CLIENT_ID: CLIENT_ID };

/** A client as `clients.list` answers one: ready for the tree, but for `changes`. */
const listed = (
  client_id: string,
  isAgent: boolean,
  maxAgentMode: string | null,
  changes: Record<string, unknown> = {}
) => ({
  client_id,
  name: client_id,
  isAgent,
  maxAgentMode,
  tokenEndpointAuthMethod: 'private_key_jwt',
  jwks: { keys: [{ kty: 'OKP', crv: 'Ed25519', x: 'x' }] },
  jwksUri: null,
  grantTypes: ['authorization_code', 'refresh_token'],
  scopes: [],
  dpopBoundAccessTokens: true,
  ...changes,
});

const page = (items: unknown[], nextCursor: string | null = null): Handler => {
  return () => json(200, { items, nextCursor });
};

const noExec: AuthorityTreeRule = ({ maxAgentMode }) =>
  maxAgentMode === 'exec'
    ? {
        name: 'no-exec',
        field: 'maxAgentMode',
        message: 'it may exec\nlower its mode',
      }
    : null;

/** Run the command, by the server's own rules or by `rules`. */
async function check(
  routes: Record<string, Handler>,
  flags: string[] = [],
  rules?: readonly AuthorityTreeRule[]
) {
  const server = fakeServer(routes);
  const io = testRuntime(server.fetch, credentials);
  const argv = ['realm', 'check-authority-tree', '--realm', REALM_ID, ...flags];
  const groups: CommandGroup[] | undefined =
    rules === undefined
      ? undefined
      : [
          {
            name: 'realm',
            summary: '',
            commands: [checkAuthorityTreeCommandWith(rules)],
          },
        ];
  const code = await runCli(argv, io.runtime, groups);
  const admin = server.received.filter(({ url }) => url.includes('/admin/'));
  return { code, stdout: io.stdout(), stderr: io.stderr(), admin };
}

const realm = [
  listed('worker', true, 'exec'),
  listed('portal', false, null),
  listed('notes', true, null),
  listed('lead', true, 'readonly'),
];

describe('qauth realm check-authority-tree', () => {
  it('names the agent types and the agent clients without a mode, by client id, and no other client', async () => {
    const result = await check({ [LIST]: page(realm) }, ['--exit-code']);
    expect(result.stderr).toBe('');
    expect(result.stdout).toBe(
      [
        `Agent clients of realm ${REALM_ID}`,
        '',
        'Agent types: the agent clients with a max_agent_mode (2)',
        '  lead, mode readonly',
        '  worker, mode exec',
        '',
        'Agent clients without a max_agent_mode (1)',
        '  notes',
        '',
        'AUTHORITY_TREE_ENABLED=true would stop none of them.',
        '',
      ].join('\n')
    );
    // Being listed is no problem.
    expect(result.code).toBe(EXIT.ok);
  });

  // #753: with the tree on, a delegated token holds only scopes its agent is registered for.
  it('marks an agent client that may exchange tokens and is registered for no scope, and not one that is', async () => {
    const grantTypes = ['urn:ietf:params:oauth:grant-type:token-exchange'];
    const result = await check(
      {
        [LIST]: page([
          listed('bare', true, null, { grantTypes }),
          listed('lead', true, 'readonly', {
            grantTypes,
            scopes: ['read:docs'],
          }),
          listed('portal', false, null, { grantTypes }),
        ]),
      },
      ['--exit-code']
    );
    expect(result.code).toBe(EXIT.changesPending);
    expect(result.stdout).toBe(
      [
        `Agent clients of realm ${REALM_ID}`,
        '',
        'Agent types: the agent clients with a max_agent_mode (1)',
        '  lead, mode readonly',
        '',
        'Agent clients without a max_agent_mode (1)',
        '  bare',
        '    ! exchange-without-scopes: it may exchange tokens and is registered for no scope, so an exchange of a token with scopes would be refused: if you know the client, add the scopes it delegates to its scopes, unless registered resources define all of them',
        '',
        'AUTHORITY_TREE_ENABLED=true would stop 1 of them: mend each line marked ! first.',
        '',
      ].join('\n')
    );
  });

  it('only reads: one GET per page, to the last page', async () => {
    const result = await check({
      [LIST]: page(realm.slice(0, 1), 'next/page'),
      [`${LIST}&cursor=next%2Fpage`]: page(realm.slice(1)),
    });
    expect(result.code).toBe(EXIT.ok);
    expect(result.stdout).toContain('  worker, mode exec\n');
    expect(result.stdout).toContain('  notes\n');
    expect(result.admin.map(({ method }) => method)).toEqual(['GET', 'GET']);
  });

  it('gives an empty report for a realm without an agent client', async () => {
    for (const items of [[], [listed('portal', false, null)]]) {
      const result = await check({ [LIST]: page(items) }, ['--exit-code']);
      expect(result.code).toBe(EXIT.ok);
      expect(result.stdout).toBe(`Realm ${REALM_ID} has no agent client.\n`);
    }
  });

  it('names each problem under its client, and exits 4 with --exit-code while there is one', async () => {
    const routes = { [LIST]: page(realm) };
    const result = await check(routes, ['--exit-code'], [noExec]);
    expect(result.code).toBe(EXIT.changesPending);
    expect(result.stdout).toContain(
      [
        '  lead, mode readonly',
        '  worker, mode exec',
        '    ! no-exec: it may exec\\u{000A}lower its mode',
        '',
      ].join('\n')
    );
    expect(result.stdout).toContain(
      'AUTHORITY_TREE_ENABLED=true would stop 1 of them: mend each line marked ! first.\n'
    );

    expect((await check(routes, [], [noExec])).code).toBe(EXIT.ok);
  });

  it("reports by the server's own rules: a secret, no key set, a grant no tree uses, no DPoP (#1673, #1691)", async () => {
    const breaking = {
      tokenEndpointAuthMethod: 'client_secret_basic',
      jwks: null,
      grantTypes: ['authorization_code', 'client_credentials'],
      dpopBoundAccessTokens: false,
    };
    const result = await check(
      {
        [LIST]: page([
          listed('worker', true, 'exec', breaking),
          listed('notes', true, null, breaking),
          listed('portal', false, null, breaking),
        ]),
      },
      ['--exit-code']
    );
    expect(result.code).toBe(EXIT.changesPending);
    expect(result.stdout).toMatch(
      new RegExp(
        [
          '  worker, mode exec',
          '    ! agent-type-auth-method: .*client_secret_basic.*',
          '    ! agent-type-key-set: .*',
          '    ! agent-type-grants: .*remove client_credentials',
          '    ! agent-type-dpop: .*DPoP proof.*',
          '',
          'Agent clients without a max_agent_mode \\(1\\)',
          '  notes',
          '',
          'AUTHORITY_TREE_ENABLED=true would stop 1 of them: mend each line marked ! first.',
        ].join('\n')
      )
    );
  });

  it('says so, and exits 0 with --exit-code, when no client has a problem', async () => {
    const result = await check(
      { [LIST]: page([listed('lead', true, 'readonly')]) },
      ['--exit-code'],
      [noExec]
    );
    expect(result.code).toBe(EXIT.ok);
    expect(result.stdout).toContain(
      'AUTHORITY_TREE_ENABLED=true would stop none of them.\n'
    );
  });

  it('prints a client id with a line break or an escape sequence escaped', async () => {
    const result = await check({
      [LIST]: page([listed('a\nb\u001b[2J', true, null)]),
    });
    expect(result.stdout).toContain('  a\\u{000A}b\\u{001B}[2J\n');
  });

  it('exits 1 with the problem the admin API answered, or for an answer that is no page of clients', async () => {
    const refused = await check({
      [LIST]: () => problem(403, 'forbidden', 'Missing clients.read.'),
    });
    expect(refused.code).toBe(EXIT.error);
    expect(refused.stderr).toContain(
      'The client list was refused: Missing clients.read.'
    );
    expect(refused.stdout).toBe('');

    for (const body of [
      null,
      { items: {}, nextCursor: null },
      { items: [], nextCursor: 7 },
      { items: [{ client_id: 'lead', isAgent: true }], nextCursor: null },
      // A server that answers less than the rules read is not judged by them.
      ...[
        'tokenEndpointAuthMethod',
        'jwks',
        'jwksUri',
        'grantTypes',
        'scopes',
      ].map((missing) => ({
        items: [listed('lead', true, 'exec', { [missing]: undefined })],
        nextCursor: null,
      })),
      {
        items: [listed('lead', true, null, { grantTypes: 'all' })],
        nextCursor: null,
      },
    ]) {
      const odd = await check({ [LIST]: () => json(200, body) });
      expect(odd.code).toBe(EXIT.error);
      expect(odd.stderr).toContain('answered no page of clients');
      expect(odd.stdout).toBe('');
    }
  });
});
