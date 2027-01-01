import { parseRealmFile } from '@qauth-labs/realm-file';
import { describe, expect, it } from 'vitest';

import { withBoundAgentTypes } from './client-fields';

/** What an import puts in where a `clients` entry is silent, by the deployment (#1691). */

const entry = (client_id: string, fields: Record<string, unknown>) => ({
  client_id,
  name: client_id,
  grant_types: ['authorization_code'],
  redirect_uris: [`https://${client_id}.example.com/callback`],
  ...fields,
});

describe('withBoundAgentTypes (ADR-014 §3, #1691)', () => {
  const agentType = { is_agent: true, max_agent_mode: 'readonly' };

  it('binds the tokens of an agent type that does not say, and leaves every other entry', () => {
    const file = parseRealmFile({
      realm: 'master',
      clients: [
        entry('silent', agentType),
        entry('unbound', { ...agentType, dpop_bound_access_tokens: false }),
        entry('bound', { ...agentType, dpop_bound_access_tokens: true }),
        entry('without-a-mode', { is_agent: true }),
        entry('portal', {}),
      ],
    });

    const bound = withBoundAgentTypes(file);

    expect(
      bound.clients?.map(({ client_id, dpop_bound_access_tokens }) => [
        client_id,
        dpop_bound_access_tokens,
      ])
    ).toEqual([
      ['silent', true],
      ['unbound', false],
      ['bound', true],
      ['without-a-mode', undefined],
      ['portal', undefined],
    ]);
    // The request's own file is what an approval holds: it is not changed.
    expect(file.clients?.[0]).not.toHaveProperty('dpop_bound_access_tokens');
  });

  it('leaves a file without clients as it is', () => {
    const file = parseRealmFile({ realm: 'master' });
    expect(withBoundAgentTypes(file)).toBe(file);
  });
});
