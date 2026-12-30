import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { consentAudienceOf } from './mapped-audiences';

const REALM = '018f0000-0000-7000-8000-000000000001';
const CLIENT = {
  id: '018f0000-0000-7000-8000-000000000003',
  clientId: 'orders-app',
};
const RESOURCE = 'https://api.example.com/orders';

function stub() {
  const listForToken = vi
    .fn()
    .mockResolvedValue([
      { id: 'm0', definition: { type: 'audience', resource: RESOURCE } },
    ]);
  const server = {
    repositories: {
      tokenMappers: { listForToken },
      protectedResources: {
        listForRequest: vi.fn().mockResolvedValue([
          {
            resource: RESOURCE,
            scopes: [],
            anyClient: true,
            clientIds: [],
            accessTokenSigningAlg: null,
            status: 'approved',
          },
        ]),
      },
    },
  } as unknown as Pick<FastifyInstance, 'repositories'>;
  return { server, listForToken };
}

const request = { realmId: REALM, client: CLIENT, scopes: ['openid'] };

describe('the audience the consent step shows (#703, #629)', () => {
  it('adds the resources the audience mappers add, after the client’s own, each once', async () => {
    const { server, listForToken } = stub();
    expect(
      await consentAudienceOf(server, {
        ...request,
        defaultAudience: [],
        resources: [],
      })
    ).toEqual([RESOURCE]);
    expect(
      await consentAudienceOf(server, {
        ...request,
        defaultAudience: ['https://notes.example', RESOURCE],
        resources: [],
      })
    ).toEqual(['https://notes.example', RESOURCE]);
    expect(listForToken).toHaveBeenCalledWith(REALM, {
      oauthClientId: CLIENT.id,
      scopes: ['openid'],
    });
  });

  it('adds none when the request names a resource, or the token is for a QAuth API', async () => {
    const { server, listForToken } = stub();
    expect(
      await consentAudienceOf(server, {
        ...request,
        defaultAudience: [],
        resources: ['https://a.example'],
      })
    ).toEqual([]);
    expect(
      await consentAudienceOf(server, {
        ...request,
        defaultAudience: ['urn:qauth:aud:developer'],
        resources: [],
      })
    ).toEqual(['urn:qauth:aud:developer']);
    expect(listForToken).not.toHaveBeenCalled();
  });
});
