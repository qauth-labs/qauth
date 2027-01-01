import { describe, expect, it } from 'vitest';

import {
  AGENT_TYPE_RULE_SETTINGS,
  AGENT_TYPE_RULES,
  agentTypeProblems,
  AUTHORITY_TREE_RULES,
  type AuthorityTreeClient,
  authorityTreeReadiness,
  type AuthorityTreeRule,
} from './authority-tree-readiness';

/** What the Authority Tree asks of a client (ADR-014, issues #1660, #1673 and #1691). */

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

/** An agent type that breaks no rule, with `changes`. */
const client = (
  changes: Partial<AuthorityTreeClient> = {}
): AuthorityTreeClient => ({
  isAgent: true,
  maxAgentMode: 'readonly',
  tokenEndpointAuthMethod: 'private_key_jwt',
  jwks: { keys: [{ kty: 'OKP' }] },
  jwksUri: null,
  grantTypes: ['authorization_code', 'refresh_token', EXCHANGE],
  scopes: ['read:docs'],
  dpopBoundAccessTokens: true,
  ...changes,
});

/** What an agent type that breaks every rule for one is registered with. */
const BREAKING = {
  tokenEndpointAuthMethod: 'client_secret_basic',
  jwks: null,
  grantTypes: ['authorization_code', 'client_credentials'],
  dpopBoundAccessTokens: false,
};

const problemsOf = (changes: Partial<AuthorityTreeClient>) =>
  authorityTreeReadiness(client(changes))?.problems;

const noExec: AuthorityTreeRule = ({ maxAgentMode }) =>
  maxAgentMode === 'exec'
    ? { name: 'no-exec', field: 'maxAgentMode', message: 'exec' }
    : null;
const noMode: AuthorityTreeRule = ({ maxAgentMode }) =>
  maxAgentMode === null
    ? { name: 'no-mode', field: 'maxAgentMode', message: 'none' }
    : null;

describe('authorityTreeReadiness', () => {
  it('has nothing to say of a client that is no agent, whatever its mode', () => {
    for (const maxAgentMode of [null, 'exec']) {
      expect(
        authorityTreeReadiness(
          client({ ...BREAKING, isAgent: false, maxAgentMode })
        )
      ).toBeNull();
    }
  });

  it('tells an agent type from an agent client without a mode it knows', () => {
    expect(authorityTreeReadiness(client())).toEqual({
      kind: 'agent-type',
      problems: [],
    });
    for (const maxAgentMode of [null, 'a-mode-of-a-later-release']) {
      expect(authorityTreeReadiness(client({ maxAgentMode }))).toEqual({
        kind: 'agent-without-mode',
        problems: [],
      });
    }
  });

  it('names the problem of each rule the client breaks, in the order of the rules', () => {
    const rules: AuthorityTreeRule[] = [
      noMode,
      noExec,
      () => ({ name: 'always', field: 'isAgent', message: 'yes' }),
    ];
    expect(
      authorityTreeReadiness(client({ maxAgentMode: 'exec' }), rules)?.problems
    ).toEqual([
      { name: 'no-exec', field: 'maxAgentMode', message: 'exec' },
      { name: 'always', field: 'isAgent', message: 'yes' },
    ]);
  });
});

describe('the rules for an agent type (#1673, #1691)', () => {
  it.each(['client_secret_basic', 'client_secret_post', 'none', 'another'])(
    'finds the authentication method %s',
    (tokenEndpointAuthMethod) => {
      expect(problemsOf({ tokenEndpointAuthMethod })).toEqual([
        {
          name: 'agent-type-auth-method',
          field: 'tokenEndpointAuthMethod',
          message: expect.stringContaining(tokenEndpointAuthMethod),
        },
      ]);
    }
  );

  it('finds one with neither a key set nor the URL of one', () => {
    expect(problemsOf({ jwks: null })).toEqual([
      expect.objectContaining({ name: 'agent-type-key-set', field: 'jwks' }),
    ]);
    expect(
      problemsOf({ jwks: null, jwksUri: 'https://a.example/jwks.json' })
    ).toEqual([]);
  });

  it('finds every grant a tree does not use, and names it', () => {
    expect(
      problemsOf({
        grantTypes: [
          'refresh_token',
          'client_credentials',
          'urn:ietf:params:oauth:grant-type:device_code',
        ],
      })
    ).toEqual([
      {
        name: 'agent-type-grants',
        field: 'grantTypes',
        message: expect.stringMatching(
          /remove client_credentials, urn:ietf:params:oauth:grant-type:device_code$/
        ),
      },
    ]);
  });

  it('finds one whose tokens its row leaves unbound, and no agent client without a mode', () => {
    const unbound = { dpopBoundAccessTokens: false };
    expect(problemsOf(unbound)).toEqual([
      {
        name: 'agent-type-dpop',
        field: 'dpopBoundAccessTokens',
        message: expect.stringContaining('DPoP proof'),
      },
    ]);
    expect(problemsOf({ ...unbound, maxAgentMode: null })).toEqual([]);
  });

  it('finds each problem of one that breaks them all, and none in an agent client without a mode', () => {
    expect(problemsOf(BREAKING)?.map(({ name }) => name)).toEqual([
      'agent-type-auth-method',
      'agent-type-key-set',
      'agent-type-grants',
      'agent-type-dpop',
    ]);
    expect(problemsOf({ ...BREAKING, maxAgentMode: null })).toEqual([]);
  });

  it('reads no setting a write check would not be asked about', () => {
    const read = new Set<string>();
    const recording = new Proxy(client(BREAKING), {
      get: (target, name, receiver) => {
        read.add(String(name));
        return Reflect.get(target, name, receiver);
      },
    });
    for (const rule of AGENT_TYPE_RULES) rule(recording);
    expect([...read].sort()).toEqual([...AGENT_TYPE_RULE_SETTINGS].sort());
  });

  it('are among those the report and the boot before the switch judge by', () => {
    expect(AUTHORITY_TREE_RULES).toEqual(
      expect.arrayContaining([...AGENT_TYPE_RULES])
    );
  });
});

// #753, GATE 4d: a delegated token holds only scopes its agent is registered for.
describe('the rule for an agent client that may exchange tokens (#753)', () => {
  const exchanging = { grantTypes: ['refresh_token', EXCHANGE], scopes: [] };

  it.each([null, 'readonly'])(
    'finds one that is registered for no scope, with the mode %s',
    (maxAgentMode) => {
      expect(problemsOf({ ...exchanging, maxAgentMode })).toEqual([
        expect.objectContaining({
          name: 'exchange-without-scopes',
          field: 'scopes',
        }),
      ]);
    }
  );

  it('finds nothing once it is registered for a scope', () => {
    expect(problemsOf({ ...exchanging, scopes: ['read:docs'] })).toEqual([]);
  });

  it('is about no other client', () => {
    expect(problemsOf({ grantTypes: ['refresh_token'], scopes: [] })).toEqual(
      []
    );
    expect(
      authorityTreeReadiness(client({ ...exchanging, isAgent: false }))
    ).toBeNull();
  });
});

describe('agentTypeProblems, for a client that is written (#1673)', () => {
  it('has the problems of an agent type, and none for another client', () => {
    expect(agentTypeProblems(client(BREAKING)).map(({ name }) => name)).toEqual(
      [
        'agent-type-auth-method',
        'agent-type-key-set',
        'agent-type-grants',
        'agent-type-dpop',
      ]
    );
    expect(agentTypeProblems(client({ ...BREAKING, isAgent: false }))).toEqual(
      []
    );
  });

  it('refuses no agent type for its empty scopes: registered resources may define what it delegates', () => {
    expect(agentTypeProblems(client({ scopes: [] }))).toEqual([]);
  });
});
