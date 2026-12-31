import type { AuthorityTreeRule } from '@qauth-labs/shared-validation';
import { describe, expect, it, vi } from 'vitest';

import {
  AUTHORITY_TREE_CLIENTS_READ,
  authorityTreeWarning,
  logAuthorityTreeProblems,
} from './authority-tree-boot-warning';

/** The boot's line about the clients the Authority Tree would stop (#1660). */

type Agent = { isAgent: boolean; maxAgentMode: 'readonly' | 'exec' | null };

const agent = (maxAgentMode: Agent['maxAgentMode']): Agent => ({
  isAgent: true,
  maxAgentMode,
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

  it('reads nothing while there is no rule, as today', async () => {
    const { warn, findAgentClients } = await run([agent('exec')]);
    expect(findAgentClients).not.toHaveBeenCalled();
    expect(warn).not.toHaveBeenCalled();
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

  it('logs a failed read and lets the boot go on', async () => {
    const { warn } = await run(new Error('connection refused'), [noExec]);
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'Error' },
      'could not check at boot which clients the Authority Tree would stop'
    );
  });
});
