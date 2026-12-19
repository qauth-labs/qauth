import { APP_TYPES, detailsFor, planOf } from '@qauth-labs/ui/client-wizard';
import { describe, expect, it, vi } from 'vitest';

// The server's validation reads no setting, but its module loads the config.
vi.mock('../server/config', () => ({ env: { AUTH_SERVER_URL: 'http://auth.test' } }));

import { normalizeCreateInput } from '../server/actions/clients';
import { createdClientOf, createInputOf, PORTAL_HOST, PORTAL_WIZARD_LINKS } from './add-app';

const REDIRECT = {
  web: 'https://notes.example.com/callback',
  spa: 'https://notes.example.com/callback',
  native: 'com.example.notes:/callback',
  'mcp-server': '',
  agent: 'https://agent.example.com/callback',
  machine: '',
} as const;

describe('the add-app wizard on the developer portal', () => {
  it('offers production alone and sets none of the operator’s settings', () => {
    expect(PORTAL_HOST).toEqual({
      environments: ['production'],
      setsDpop: false,
      setsAgent: false,
      setsKeys: false,
    });
  });

  // Each answer's payload passes the portal's own server validation, which
  // the developer API's call goes through, and keeps what the plan says.
  it.each(APP_TYPES.filter((type) => type !== 'mcp-server'))(
    'sends the %s answer’s client as the developer API takes it',
    (type) => {
      const details = {
        ...detailsFor(type, PORTAL_HOST),
        name: 'Notes',
        redirectUris: REDIRECT[type],
      };
      const plan = planOf(type, details, PORTAL_HOST);
      if (plan === undefined) throw new Error(`${type} makes no client`);
      const input = normalizeCreateInput(createInputOf(plan));
      expect(input).toEqual({
        name: 'Notes',
        redirectUris: [...plan.redirectUris],
        scopes: [...plan.scopes],
        grantTypes: [...plan.grantTypes],
        responseTypes: plan.grantTypes.includes('authorization_code') ? ['code'] : [],
        tokenEndpointAuthMethod: plan.tokenEndpointAuthMethod,
      });
    }
  );

  it('sends an agent private_key_jwt and token exchange, never a secret method', () => {
    const details = {
      ...detailsFor('agent', PORTAL_HOST),
      name: 'Notes agent',
      redirectUris: REDIRECT.agent,
      authMethod: 'client_secret_basic' as const,
    };
    const plan = planOf('agent', details, PORTAL_HOST);
    expect(plan && createInputOf(plan)).toMatchObject({
      tokenEndpointAuthMethod: 'private_key_jwt',
      grantTypes: [
        'authorization_code',
        'refresh_token',
        'urn:ietf:params:oauth:grant-type:token-exchange',
      ],
    });
  });

  it('carries the secret a create answers on to the last step, and nothing it did not', () => {
    const base = {
      id: 'c-1',
      clientId: 'app-1',
      name: 'Notes',
      description: null,
      redirectUris: [],
      scopes: [],
      grantTypes: [],
      responseTypes: [],
      tokenEndpointAuthMethod: 'none' as const,
      enabled: true,
    };
    expect(createdClientOf(base as never)).toEqual({ id: 'c-1', clientId: 'app-1', name: 'Notes' });
    expect(
      createdClientOf({
        ...base,
        tokenEndpointAuthMethod: 'client_secret_basic',
        clientSecret: 's',
      } as never)
    ).toMatchObject({ clientSecret: 's' });
  });

  it('drops a secret answered for a client that never authenticates with one', () => {
    for (const method of ['none', 'private_key_jwt'] as const) {
      expect(
        createdClientOf({
          id: 'c-1',
          clientId: 'app-1',
          name: 'Agent',
          tokenEndpointAuthMethod: method,
          clientSecret: 'never-shown',
        } as never),
        method
      ).toEqual({ id: 'c-1', clientId: 'app-1', name: 'Agent' });
    }
  });

  it('links to the client list, the full form and a client by its id', () => {
    expect(PORTAL_WIZARD_LINKS.advanced).toBe('/clients/new?form=advanced');
    expect(PORTAL_WIZARD_LINKS.client('a/b')).toBe('/clients/a%2Fb');
    // #605: the MCP server's answer leads to the resource server registration.
    expect(PORTAL_WIZARD_LINKS.resourceServer).toBe('/resource-servers/new');
  });
});
