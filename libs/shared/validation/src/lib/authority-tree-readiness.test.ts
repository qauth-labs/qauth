import { describe, expect, it } from 'vitest';

import {
  AUTHORITY_TREE_RULES,
  AUTHORITY_TREE_SETTINGS,
  type AuthorityTreeClient,
  authorityTreeReadiness,
  type AuthorityTreeRule,
} from './authority-tree-readiness';

/** What the Authority Tree asks of a client (ADR-014, issues #1660 and #1673). */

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
  ...changes,
});

/** What a client that breaks every rule is registered with. */
const BREAKING = {
  tokenEndpointAuthMethod: 'client_secret_basic',
  jwks: null,
  grantTypes: ['authorization_code', 'client_credentials'],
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

describe('the rules for an agent type (#1673)', () => {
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

  it('finds each problem of one that breaks them all, and none in an agent client without a mode', () => {
    expect(problemsOf(BREAKING)?.map(({ name }) => name)).toEqual([
      'agent-type-auth-method',
      'agent-type-key-set',
      'agent-type-grants',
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
    for (const rule of AUTHORITY_TREE_RULES) rule(recording);
    expect([...read].sort()).toEqual([...AUTHORITY_TREE_SETTINGS].sort());
  });
});
