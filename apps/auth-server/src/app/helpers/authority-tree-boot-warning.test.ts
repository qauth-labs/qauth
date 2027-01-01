import type { AuthorityTreeRule } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  AUTHORITY_TREE_CLIENTS_READ,
  authorityTreeWarning,
  logAuthorityTreeProblems,
} from './authority-tree-boot-warning';

/** The boot's line about the clients the Authority Tree would stop (#1660). */

type Agent = Awaited<
  ReturnType<
    FastifyInstance['repositories']['oauthClients']['findAgentClients']
  >
>[number];

const agent = (
  maxAgentMode: Agent['maxAgentMode'],
  settings: Partial<Agent> = {}
): Agent => ({
  isAgent: true,
  maxAgentMode,
  grantTypes: ['client_credentials'],
  scopes: [],
  ...settings,
});

const noExec: AuthorityTreeRule = ({ maxAgentMode }) =>
  maxAgentMode === 'exec' ? { name: 'no-exec', message: 'exec' } : null;

async function run(
  result: Agent[] | Error,
  rules?: readonly AuthorityTreeRule[]
) {
  const warn = vi.fn();
  const findAgentClients = vi.fn(async () => {
    if (result instanceof Error) throw result;
    return result;
  });
  await logAuthorityTreeProblems({
    clients: { findAgentClients },
    log: { warn },
    ...(rules === undefined ? {} : { rules }),
  });
  return { warn, findAgentClients };
}

describe('logAuthorityTreeProblems', () => {
  it('logs one line with the number of clients that have a problem and the command', async () => {
    const { warn, findAgentClients } = await run(
      [agent('exec'), agent('readonly'), agent(null), agent('exec')],
      [noExec, noExec]
    );
    expect(findAgentClients).toHaveBeenCalledExactlyOnceWith(
      AUTHORITY_TREE_CLIENTS_READ + 1
    );
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { clients: 2 },
      'AUTHORITY_TREE_ENABLED is off, and turning it on would stop 2 agent client(s) of this deployment: `qauth realm check-authority-tree --realm <id>` names those of a realm, and what to change'
    );
  });

  it('says nothing while no client has a problem', async () => {
    const { warn } = await run([agent('readonly'), agent(null)], [noExec]);
    expect(warn).not.toHaveBeenCalled();
  });

  it("judges by the server's own rules unless it is given others", async () => {
    const exchanging = {
      grantTypes: ['urn:ietf:params:oauth:grant-type:token-exchange'],
    } satisfies Partial<Agent>;
    const { warn } = await run([
      agent('readonly', exchanging),
      agent('readonly', { ...exchanging, scopes: ['read:docs'] }),
    ]);
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { clients: 1 },
      authorityTreeWarning(1, false)
    );
  });

  it('says "at least" when there are more agent clients than it read', async () => {
    const { warn } = await run(
      Array.from({ length: AUTHORITY_TREE_CLIENTS_READ + 1 }, () =>
        agent('exec')
      ),
      [noExec]
    );
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { clients: AUTHORITY_TREE_CLIENTS_READ },
      authorityTreeWarning(AUTHORITY_TREE_CLIENTS_READ, true)
    );
    expect(authorityTreeWarning(AUTHORITY_TREE_CLIENTS_READ, true)).toContain(
      'would stop at least 1000 agent client(s)'
    );
  });

  it('says it did not check them all when there are more than it read and none it read has a problem', async () => {
    const { warn } = await run(
      [
        ...Array.from({ length: AUTHORITY_TREE_CLIENTS_READ }, () =>
          agent(null)
        ),
        agent('exec'),
      ],
      [noExec]
    );
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { clients: 0 },
      'AUTHORITY_TREE_ENABLED is off, and the boot checked only 1000 agent clients for what turning it on would stop, and found none: `qauth realm check-authority-tree --realm <id>` checks every one of a realm'
    );
  });

  it('logs a client whose settings no rule can read, and lets the boot go on', async () => {
    const { warn } = await run([
      agent('readonly', { grantTypes: null } as never),
    ]);
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'TypeError' },
      'could not check at boot which clients the Authority Tree would stop'
    );
  });

  it('logs a failed read and lets the boot go on', async () => {
    const { warn } = await run(new Error('connection refused'), [noExec]);
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'Error' },
      'could not check at boot which clients the Authority Tree would stop'
    );
  });
});
