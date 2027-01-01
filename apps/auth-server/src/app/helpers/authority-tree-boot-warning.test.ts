import type { AuthorityTreeRule } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  AUTHORITY_TREE_CLIENTS_READ,
  authorityTreeWarning,
  logAuthorityTreeProblems,
  logRefusedAgentTypes,
} from './authority-tree-boot-warning';
import { NATIVE_BACKEND_CLIENTS_NAMED } from './native-backend-boot-warning';

/**
 * The boot's lines about the agent clients that break the Authority Tree's
 * rules: how many while the switch is off (#1660), and which while it is on
 * (#1673, #1691).
 */

type Agent = Awaited<
  ReturnType<
    FastifyInstance['repositories']['oauthClients']['findAgentClients']
  >
>[number];

/** An agent type that breaks no rule of the server's, with `changes`. */
const agent = (changes: Partial<Agent> = {}): Agent => ({
  realmName: 'forest',
  clientId: 'worker',
  isAgent: true,
  maxAgentMode: 'readonly',
  tokenEndpointAuthMethod: 'private_key_jwt',
  jwks: true,
  jwksUri: null,
  grantTypes: ['authorization_code', 'refresh_token'],
  scopes: [],
  dpopBoundAccessTokens: true,
  ...changes,
});
/** What makes an agent client break the one rule that is not about agent types alone (#753). */
const EXCHANGING = {
  grantTypes: ['urn:ietf:params:oauth:grant-type:token-exchange'],
  scopes: [],
} satisfies Partial<Agent>;
const many = (length: number, changes: Partial<Agent> = {}): Agent[] =>
  Array.from({ length }, () => agent(changes));

const noExec: AuthorityTreeRule = ({ maxAgentMode }) =>
  maxAgentMode === 'exec'
    ? { name: 'no-exec', field: 'maxAgentMode', message: 'exec' }
    : null;

async function run(
  log: typeof logAuthorityTreeProblems,
  result: Agent[] | Error,
  rules?: readonly AuthorityTreeRule[]
) {
  const warn = vi.fn();
  const findAgentClients = vi.fn(async () => {
    if (result instanceof Error) throw result;
    return result;
  });
  await log({
    clients: { findAgentClients },
    log: { warn },
    ...(rules === undefined ? {} : { rules }),
  });
  return { warn, findAgentClients };
}

describe('logAuthorityTreeProblems, while the switch is off', () => {
  it('logs one line with the number of clients that have a problem and the command', async () => {
    const { warn, findAgentClients } = await run(
      logAuthorityTreeProblems,
      [
        agent({ maxAgentMode: 'exec' }),
        agent(),
        agent({ maxAgentMode: null }),
        agent({ maxAgentMode: 'exec' }),
      ],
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

  it("counts by the server's own rules, unless it is given others", async () => {
    const { warn } = await run(logAuthorityTreeProblems, [
      agent({ tokenEndpointAuthMethod: 'client_secret_basic' }),
      agent({ grantTypes: ['client_credentials'] }),
      agent({ grantTypes: ['client_credentials'], maxAgentMode: null }),
      agent(),
      // #753: it may exchange tokens, and is registered for no scope.
      agent(EXCHANGING),
      agent({ ...EXCHANGING, maxAgentMode: null }),
      agent({ ...EXCHANGING, scopes: ['read:docs'] }),
      // #1691: it is registered as a client that may send no DPoP proof.
      agent({ dpopBoundAccessTokens: false }),
      agent({ dpopBoundAccessTokens: false, maxAgentMode: null }),
    ]);
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { clients: 5 },
      authorityTreeWarning(5, false)
    );
  });

  it('says nothing while no client has a problem', async () => {
    const { warn } = await run(logAuthorityTreeProblems, [
      agent(),
      agent({ maxAgentMode: null }),
    ]);
    expect(warn).not.toHaveBeenCalled();
  });

  it('says "at least" when there are more agent clients than it read', async () => {
    const { warn } = await run(
      logAuthorityTreeProblems,
      many(AUTHORITY_TREE_CLIENTS_READ + 1, { maxAgentMode: 'exec' }),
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
      logAuthorityTreeProblems,
      [
        ...many(AUTHORITY_TREE_CLIENTS_READ, { maxAgentMode: null }),
        agent({ maxAgentMode: 'exec' }),
      ],
      [noExec]
    );
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { clients: 0 },
      'AUTHORITY_TREE_ENABLED is off, and the boot checked only 1000 agent clients for what turning it on would stop, and found none: `qauth realm check-authority-tree --realm <id>` checks every one of a realm'
    );
  });

  it('logs a client whose settings no rule can read, and lets the boot go on', async () => {
    const { warn } = await run(logAuthorityTreeProblems, [
      agent({ grantTypes: null } as never),
    ]);
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'TypeError' },
      'could not check at boot which clients the Authority Tree would stop'
    );
  });

  it('logs a failed read and lets the boot go on', async () => {
    const { warn } = await run(
      logAuthorityTreeProblems,
      new Error('connection refused')
    );
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'Error' },
      'could not check at boot which clients the Authority Tree would stop'
    );
  });
});

describe('logRefusedAgentTypes, while the switch is on', () => {
  it('names each agent type that breaks a rule once, by realm and client id, with what to change', async () => {
    const { warn, findAgentClients } = await run(logRefusedAgentTypes, [
      agent({
        clientId: 'with-a-secret',
        tokenEndpointAuthMethod: 'client_secret_basic',
        grantTypes: ['client_credentials'],
      }),
      agent(),
      agent({ realmName: 'meadow', clientId: 'without-keys', jwks: null }),
      agent({ clientId: 'unbound', dpopBoundAccessTokens: false }),
      agent({ grantTypes: ['client_credentials'], maxAgentMode: null }),
    ]);
    expect(findAgentClients).toHaveBeenCalledExactlyOnceWith(
      AUTHORITY_TREE_CLIENTS_READ + 1
    );
    expect(warn.mock.calls).toEqual([
      [
        {
          realm: 'forest',
          clientId: 'with-a-secret',
          problems: ['agent-type-auth-method', 'agent-type-grants'],
        },
        expect.stringMatching(
          /^AUTHORITY_TREE_ENABLED is on, and the agent type with-a-secret of realm forest breaks its rules.*private_key_jwt.*; .*remove client_credentials$/
        ),
      ],
      [
        {
          realm: 'meadow',
          clientId: 'without-keys',
          problems: ['agent-type-key-set'],
        },
        expect.stringContaining('the agent type without-keys of realm meadow'),
      ],
      [
        {
          realm: 'forest',
          clientId: 'unbound',
          problems: ['agent-type-dpop'],
        },
        expect.stringContaining('needs a DPoP proof'),
      ],
    ]);
  });

  it('says nothing while none breaks a rule', async () => {
    const { warn } = await run(logRefusedAgentTypes, [agent()]);
    expect(warn).not.toHaveBeenCalled();
  });

  it('names no agent that may exchange tokens and has no scopes: the server does not refuse the client', async () => {
    const { warn } = await run(logRefusedAgentTypes, [
      agent(EXCHANGING),
      agent({ ...EXCHANGING, maxAgentMode: null }),
    ]);
    expect(warn).not.toHaveBeenCalled();
  });

  it('says nothing of a crowd of agents that registered themselves: no rule for agent types concerns them', async () => {
    const { warn } = await run(logRefusedAgentTypes, [
      agent(),
      ...many(AUTHORITY_TREE_CLIENTS_READ, {
        maxAgentMode: null,
        tokenEndpointAuthMethod: 'none',
        jwks: null,
      }),
    ]);
    expect(warn).not.toHaveBeenCalled();
  });

  it('logs a client whose settings no rule can read, and lets the boot go on', async () => {
    const { warn } = await run(logRefusedAgentTypes, [
      agent({ grantTypes: null } as never),
    ]);
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'TypeError' },
      'could not check at boot which clients the Authority Tree refuses'
    );
  });

  it('names at most so many, and then says that there are more', async () => {
    const { warn } = await run(
      logRefusedAgentTypes,
      many(NATIVE_BACKEND_CLIENTS_NAMED + 1, { jwks: null })
    );
    expect(warn).toHaveBeenCalledTimes(NATIVE_BACKEND_CLIENTS_NAMED + 1);
    expect(warn).toHaveBeenLastCalledWith(
      { named: NATIVE_BACKEND_CLIENTS_NAMED },
      expect.stringContaining('qauth realm check-authority-tree')
    );
  });

  it('says that it did not check them all when there are more than it read', async () => {
    const { warn } = await run(
      logRefusedAgentTypes,
      many(AUTHORITY_TREE_CLIENTS_READ + 1)
    );
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { named: 0 },
      expect.stringContaining('did not name or check every agent type')
    );
  });

  it('logs a failed read and lets the boot go on', async () => {
    const { warn } = await run(
      logRefusedAgentTypes,
      new Error('connection refused')
    );
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'Error' },
      'could not check at boot which clients the Authority Tree refuses'
    );
  });
});
