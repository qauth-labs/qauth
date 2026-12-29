import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { mappedAudiencesFor } from './mapped-audiences';
import {
  applyMappersFor,
  NO_MAPPED_CLAIMS,
  resolveClientRoleClaims,
  resolveMappedClaims,
  withMappedAudiences,
} from './token-claims';

const REALM = '018f0000-0000-7000-8000-000000000001';
const USER = '018f0000-0000-7000-8000-000000000002';
const CLIENT = {
  id: '018f0000-0000-7000-8000-000000000003',
  clientId: 'orders-app',
};
const RESOURCE = 'https://api.example.com/orders';

interface StubOptions {
  readonly mappers: readonly unknown[];
  readonly resources?: readonly Record<string, unknown>[];
  readonly fields?: readonly { name: string; editor: 'user' | 'admin' }[];
  readonly attributes?: readonly {
    key: string;
    source: string;
    value: string;
  }[];
  /** The roles the client's service account holds (#1511). */
  readonly clientRoles?: readonly {
    id: string;
    name: string;
    clientId: string | null;
  }[];
}

/** A server whose repositories answer from the options, each a spy. */
function stub(options: StubOptions) {
  const server = {
    repositories: {
      tokenMappers: {
        listForToken: vi.fn().mockResolvedValue(
          options.mappers.map((definition, index) => ({
            id: `m${index}`,
            definition,
          }))
        ),
      },
      protectedResources: {
        listForRequest: vi.fn().mockResolvedValue(options.resources ?? []),
      },
      userAttributes: {
        listForAccount: vi.fn().mockResolvedValue(options.attributes ?? []),
      },
      roles: {
        listOfClient: vi.fn().mockResolvedValue(options.clientRoles ?? []),
        effectiveAccessOf: vi.fn().mockResolvedValue({
          groups: [
            { id: 'g1', name: 'staff', attributes: {} },
            { id: 'g2', name: 'berlin', attributes: {} },
          ],
          roles: [
            { id: 'r1', name: 'admin', clientId: null },
            { id: 'r2', name: 'viewer', clientId: null },
            { id: 'r3', name: 'order-editor', clientId: 'orders-app' },
            { id: 'r4', name: 'billing-admin', clientId: 'billing-app' },
          ],
        }),
      },
    },
    policyStore: {
      get: vi.fn().mockResolvedValue({
        policies: { userProfile: { fields: options.fields ?? [] } },
      }),
    },
    log: { warn: vi.fn() },
  };
  return { server, fastify: server as unknown as FastifyInstance };
}

const request = {
  realmId: REALM,
  userId: USER,
  client: CLIENT,
  scopes: ['openid', 'orders'],
};

describe('resolveMappedClaims (#703)', () => {
  it('reads the mappers of the client and of the granted scopes, and nothing more when none applies', async () => {
    const { server, fastify } = stub({ mappers: [] });
    expect(await resolveMappedClaims(fastify, request)).toBe(NO_MAPPED_CLAIMS);
    expect(server.repositories.tokenMappers.listForToken).toHaveBeenCalledWith(
      REALM,
      {
        oauthClientId: CLIENT.id,
        scopes: ['openid', 'orders'],
      }
    );
    expect(server.repositories.roles.effectiveAccessOf).not.toHaveBeenCalled();
    expect(
      server.repositories.userAttributes.listForAccount
    ).not.toHaveBeenCalled();
    expect(
      server.repositories.protectedResources.listForRequest
    ).not.toHaveBeenCalled();
  });

  it("maps an attribute that is a field of the realm's profile schema, and no other", async () => {
    const { server, fastify } = stub({
      mappers: [
        {
          type: 'attribute',
          claim: ['department'],
          tokens: ['access_token', 'id_token'],
          attribute: 'department',
        },
        {
          type: 'attribute',
          claim: ['nickname'],
          tokens: ['access_token'],
          attribute: 'nickname',
        },
        {
          type: 'attribute',
          claim: ['tier'],
          tokens: ['access_token'],
          attribute: 'tier',
        },
      ],
      fields: [
        { name: 'department', editor: 'admin' },
        { name: 'tier', editor: 'admin' },
      ],
      attributes: [
        { key: 'department', source: 'admin_reported', value: 'Sales' },
        // A row under a name the schema does not hold is never read.
        { key: 'nickname', source: 'self_reported', value: 'ada' },
        // Nor the person's value of a field an admin took over since.
        { key: 'tier', source: 'self_reported', value: 'gold' },
      ],
    });
    const mapped = await resolveMappedClaims(fastify, request);
    expect(mapped.accessToken).toEqual({ department: 'Sales' });
    expect(mapped.idToken).toEqual({ department: 'Sales' });
    expect(mapped.userinfo).toEqual({});
    // No role or group mapper: the roles are not read.
    expect(server.repositories.roles.effectiveAccessOf).not.toHaveBeenCalled();
  });

  it('maps an attribute an import brought, until the field’s editor writes one (#1343)', async () => {
    const mapper = {
      type: 'attribute',
      claim: ['department'],
      tokens: ['access_token'],
      attribute: 'department',
    };
    const imported = { key: 'department', source: 'imported', value: 'Old' };
    const mapped = async (attributes: readonly (typeof imported)[]) => {
      const { fastify } = stub({
        mappers: [mapper],
        fields: [{ name: 'department', editor: 'admin' }],
        attributes: [...attributes],
      });
      return (await resolveMappedClaims(fastify, request)).accessToken;
    };
    expect(await mapped([imported])).toEqual({ department: 'Old' });
    expect(
      await mapped([
        imported,
        { key: 'department', source: 'admin_reported', value: 'Sales' },
      ])
    ).toEqual({ department: 'Sales' });
  });

  it('maps the realm roles, one client’s roles and the groups the account holds', async () => {
    const { server, fastify } = stub({
      mappers: [
        { type: 'role', claim: ['roles'], tokens: ['access_token'] },
        {
          type: 'role',
          claim: ['orders_roles'],
          tokens: ['access_token'],
          client: 'orders-app',
        },
        { type: 'group', claim: ['groups'], tokens: ['userinfo'] },
      ],
    });
    const mapped = await resolveMappedClaims(fastify, request);
    expect(mapped.accessToken).toEqual({
      roles: ['admin', 'viewer'],
      orders_roles: ['order-editor'],
    });
    expect(mapped.userinfo).toEqual({ groups: ['berlin', 'staff'] });
    expect(server.repositories.roles.effectiveAccessOf).toHaveBeenCalledWith(
      REALM,
      USER,
      undefined
    );
    expect(
      server.repositories.userAttributes.listForAccount
    ).not.toHaveBeenCalled();
  });

  it('adds an audience only for a resource in force, open to the client and signed with the realm’s algorithm', async () => {
    const resource = (overrides: Record<string, unknown>) => ({
      resource: RESOURCE,
      scopes: [],
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: null,
      status: 'approved',
      ...overrides,
    });
    const audienceOf = async (resources: Record<string, unknown>[]) =>
      (
        await resolveMappedClaims(
          stub({
            mappers: [{ type: 'audience', resource: RESOURCE }],
            resources,
          }).fastify,
          request
        )
      ).audiences;
    expect(await audienceOf([resource({})])).toEqual([RESOURCE]);
    expect(
      await audienceOf([
        resource({ anyClient: false, clientIds: ['orders-app'] }),
      ])
    ).toEqual([RESOURCE]);
    expect(
      await audienceOf([resource({ anyClient: false, clientIds: ['other'] })])
    ).toEqual([]);
    expect(
      await audienceOf([resource({ accessTokenSigningAlg: 'RS256' })])
    ).toEqual([]);
    expect(await audienceOf([resource({ status: 'pending' })])).toEqual([]);
    // One that defines a scope the token carries: that scope was granted to
    // the client's own list, never to the resource.
    expect(
      await audienceOf([
        resource({ scopes: [{ scope: 'openid', text: {}, sensitive: false }] }),
      ])
    ).toEqual([]);
    expect(await audienceOf([])).toEqual([]);
  });

  it('logs a stored mapper that fails its check now, and applies the rest', async () => {
    const { server, fastify } = stub({
      mappers: [
        {
          type: 'constant',
          claim: ['email'],
          tokens: ['access_token'],
          value: 'forged@example.com',
        },
        {
          type: 'constant',
          claim: ['tier'],
          tokens: ['access_token'],
          value: 'gold',
        },
      ],
    });
    const mapped = await resolveMappedClaims(fastify, request);
    expect(mapped.accessToken).toEqual({ tier: 'gold' });
    expect(server.log.warn).toHaveBeenCalledWith(
      {
        realmId: REALM,
        clientId: 'orders-app',
        mappers: [{ id: 'm0', reason: 'reserved_claim' }],
      },
      expect.any(String)
    );
  });

  it('gives the consent step the audiences alone, reading nothing of the account', async () => {
    const { server, fastify } = stub({
      mappers: [
        { type: 'audience', resource: RESOURCE },
        { type: 'role', claim: ['roles'], tokens: ['access_token'] },
      ],
      resources: [
        {
          resource: RESOURCE,
          scopes: [],
          anyClient: true,
          clientIds: [],
          accessTokenSigningAlg: null,
          status: 'approved',
        },
      ],
    });
    expect(await mappedAudiencesFor(fastify, request)).toEqual([RESOURCE]);
    expect(server.repositories.roles.effectiveAccessOf).not.toHaveBeenCalled();
    expect(
      server.repositories.userAttributes.listForAccount
    ).not.toHaveBeenCalled();
  });

  it('reads the resources its audience mappers name, and no others (#703)', async () => {
    const { server, fastify } = stub({
      mappers: [
        { type: 'audience', resource: RESOURCE },
        { type: 'role', claim: ['roles'], tokens: ['access_token'] },
      ],
      resources: [
        {
          resource: RESOURCE,
          scopes: [],
          anyClient: true,
          clientIds: [],
          accessTokenSigningAlg: null,
          status: 'approved',
        },
      ],
    });
    const mapped = await resolveMappedClaims(fastify, request);
    expect(mapped.audiences).toEqual([RESOURCE]);
    expect(
      server.repositories.protectedResources.listForRequest
    ).toHaveBeenCalledWith(
      REALM,
      { resources: [RESOURCE], scopes: [] },
      undefined
    );
  });
});

describe('applyMappersFor, the engine a dry run shares (#704)', () => {
  it('applies the mappers it is given to the account, reading in the transaction, and lists no token mapper', async () => {
    const { server, fastify } = stub({ mappers: [] });
    const { output } = await applyMappersFor(fastify, {
      realmId: REALM,
      userId: USER,
      mappers: [
        {
          id: 'dry-run',
          definition: {
            type: 'group',
            claim: ['groups'],
            tokens: ['id_token'],
          },
        },
      ],
      tx: 'tx' as never,
    });
    expect(output.claims).toEqual({
      access_token: {},
      id_token: { groups: ['berlin', 'staff'] },
      userinfo: {},
    });
    expect(server.repositories.roles.effectiveAccessOf).toHaveBeenCalledWith(
      REALM,
      USER,
      'tx'
    );
    expect(
      server.repositories.protectedResources.listForRequest
    ).not.toHaveBeenCalled();
    expect(
      server.repositories.tokenMappers.listForToken
    ).not.toHaveBeenCalled();
    expect(
      server.repositories.userAttributes.listForAccount
    ).not.toHaveBeenCalled();
  });
});

describe('withMappedAudiences (#703)', () => {
  const mapped = { audiences: [RESOURCE] };
  /** A grant that named no resource, signed with the realm's own algorithm. */
  const NONE = { signing: undefined, resources: [] };

  it('adds the resources after the token’s own audience, each once', () => {
    expect(
      withMappedAudiences('orders-app', 'orders-app', mapped, NONE)
    ).toEqual(['orders-app', RESOURCE]);
    expect(
      withMappedAudiences(['a', RESOURCE], 'orders-app', mapped, NONE)
    ).toEqual(['a', RESOURCE]);
    expect(withMappedAudiences(undefined, 'orders-app', mapped, NONE)).toEqual([
      'orders-app',
      RESOURCE,
    ]);
  });

  it('leaves the audience alone with nothing to add', () => {
    expect(
      withMappedAudiences('orders-app', 'orders-app', { audiences: [] }, NONE)
    ).toBe('orders-app');
  });

  it('adds nothing to a token whose request, or the grant it continues, named a resource', () => {
    expect(
      withMappedAudiences('https://a.example', 'orders-app', mapped, {
        signing: undefined,
        resources: ['https://a.example'],
      })
    ).toBe('https://a.example');
  });

  it('adds nothing to a token signed with another algorithm, or to one for a QAuth API', () => {
    expect(
      withMappedAudiences('x', 'orders-app', mapped, {
        ...NONE,
        signing: { algorithm: 'RS256' },
      })
    ).toBe('x');
    expect(
      withMappedAudiences('urn:qauth:aud:account', 'orders-app', mapped, NONE)
    ).toBe('urn:qauth:aud:account');
    expect(
      withMappedAudiences(
        ['x', 'urn:qauth:aud:admin'],
        'orders-app',
        mapped,
        NONE
      )
    ).toEqual(['x', 'urn:qauth:aud:admin']);
  });
});

describe('resolveClientRoleClaims (#1511)', () => {
  const asItself = { realmId: REALM, client: CLIENT, scopes: ['orders'] };
  const HELD = [
    { id: 'r1', name: 'reader', clientId: null },
    { id: 'r2', name: 'order-editor', clientId: 'orders-app' },
    { id: 'r3', name: 'billing-admin', clientId: 'billing-app' },
  ];
  const role = (definition: Record<string, unknown>) => ({
    type: 'role',
    tokens: ['access_token'],
    ...definition,
  });

  it('writes the roles the client holds through the role mappers, realm roles and one client’s', async () => {
    const { server, fastify } = stub({
      clientRoles: HELD,
      mappers: [
        role({ claim: ['roles'] }),
        role({
          claim: ['resource_access', 'orders-app', 'roles'],
          client: 'orders-app',
        }),
      ],
    });
    expect(await resolveClientRoleClaims(fastify, asItself)).toEqual({
      accessToken: {
        roles: ['reader'],
        resource_access: { 'orders-app': { roles: ['order-editor'] } },
      },
    });
    expect(server.repositories.roles.listOfClient).toHaveBeenCalledWith(
      REALM,
      CLIENT.id
    );
    expect(server.repositories.tokenMappers.listForToken).toHaveBeenCalledWith(
      REALM,
      {
        oauthClientId: CLIENT.id,
        scopes: ['orders'],
      }
    );
    // No account's data is read.
    expect(server.repositories.roles.effectiveAccessOf).not.toHaveBeenCalled();
    expect(
      server.repositories.userAttributes.listForAccount
    ).not.toHaveBeenCalled();
  });

  it('applies no other mapper: an attribute, a group and a constant are for people’s tokens', async () => {
    const { fastify } = stub({
      clientRoles: HELD,
      mappers: [
        { type: 'group', claim: ['groups'], tokens: ['access_token'] },
        {
          type: 'constant',
          claim: ['tenant'],
          value: 'acme',
          tokens: ['access_token'],
        },
        {
          type: 'attribute',
          claim: ['city'],
          attribute: 'city',
          tokens: ['access_token'],
        },
        { type: 'audience', resource: RESOURCE },
        role({ claim: ['roles'] }),
      ],
    });
    expect(await resolveClientRoleClaims(fastify, asItself)).toEqual({
      accessToken: { roles: ['reader'] },
    });
  });

  it('reads no mapper for a client that holds no role', async () => {
    const { server, fastify } = stub({ mappers: [role({ claim: ['roles'] })] });
    expect(await resolveClientRoleClaims(fastify, asItself)).toBe(
      NO_MAPPED_CLAIMS
    );
    expect(
      server.repositories.tokenMappers.listForToken
    ).not.toHaveBeenCalled();
  });

  it('skips a role mapper that fails its check, and logs it', async () => {
    const { server, fastify } = stub({
      clientRoles: HELD,
      mappers: [role({ claim: ['sub'] }), role({ claim: ['roles'] })],
    });
    expect(await resolveClientRoleClaims(fastify, asItself)).toEqual({
      accessToken: { roles: ['reader'] },
    });
    expect(server.log.warn).toHaveBeenCalledOnce();
  });
});
