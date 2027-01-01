import { beforeEach, describe, expect, it, vi } from 'vitest';

const { env } = vi.hoisted(() => ({ env: { AUTHORITY_TREE_ENABLED: true } }));
vi.mock('../../config/env', () => ({ env }));

import { readBindingCode } from './binding-code';

/** The code a person compares with their agent's session (ADR-014 §1, #1714). */

const AGENT_TYPE = { isAgent: true, maxAgentMode: 'readonly' };
const read = (
  qauth_binding_code: unknown,
  client: Parameters<typeof readBindingCode>[1] = AGENT_TYPE
) => readBindingCode({ qauth_binding_code }, client);

beforeEach(() => {
  env.AUTHORITY_TREE_ENABLED = true;
});

describe('readBindingCode', () => {
  it.each(['K', 'K7PX29QD', '00000000'])(
    'takes %s of an agent type',
    (sent) => {
      expect(read(sent)).toEqual({ code: sent });
    }
  );

  it.each([undefined, ''])('reads none from %j, whoever sends it', (sent) => {
    for (const client of [AGENT_TYPE, {}])
      expect(read(sent, client)).toEqual({ code: null });
  });

  it.each([
    ['of nine characters', 'K7PX29QDA'],
    ['in small letters', 'k7px29qd'],
    ['with another character', 'K7-PX'],
    ['outside ASCII', 'K7PÉ'],
    ['that ends in a line break', 'K7PX\n'],
    ['given twice', ['K7PX', 'K7PX']],
    ['given once in a list', ['K7PX']],
    ['that is a number', 1234],
  ])('refuses a code %s, and repeats none of it', (_what, sent) => {
    expect(read(sent)).toEqual({
      refused: {
        reason: 'binding_code_malformed',
        problem:
          'qauth_binding_code must be given once, as 1 to 8 characters of A-Z and 0-9',
      },
    });
  });

  it.each([
    ['an ordinary client', {}],
    ['an agent client without a mode', { isAgent: true, maxAgentMode: null }],
    ['a mode on a client that is no agent', { maxAgentMode: 'exec' }],
  ])('refuses %s, whatever it sends', (_what, client) => {
    for (const sent of ['K7PX29QD', 'not a code'])
      expect(read(sent, client)).toEqual({
        refused: {
          reason: 'binding_code_not_agent_type',
          problem:
            'qauth_binding_code is taken only from an agent type of this server',
        },
      });
  });

  it('ignores it while the Authority Tree is off', () => {
    env.AUTHORITY_TREE_ENABLED = false;
    for (const client of [AGENT_TYPE, {}])
      for (const sent of ['K7PX29QD', 'not a code', ['K', 'K']])
        expect(read(sent, client)).toEqual({ code: null });
  });
});
