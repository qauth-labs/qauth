import { describe, expect, it } from 'vitest';

import type { RealmRow } from './request-realm';
import {
  assertApprovable,
  assertDeveloperResourceIndicator,
  assertIndicatorUnused,
  assertPendingRoom,
  assertScopesUnused,
  MAX_PENDING_RESOURCE_SERVERS_PER_REALM,
  type RegistrationUseSources,
  resourceServerApprovalRequired,
  statusAfterDeveloperChange,
  statusOfNewRegistration,
} from './resource-server-registration';

/** The rules of a developer's resource server (#605). */

const READ = {
  scope: 'notes:read',
  text: { en: 'Read your notes' },
  sensitive: false,
};
const WRITE = {
  scope: 'notes:write',
  text: { en: 'Change your notes' },
  sensitive: true,
};

describe('the status of a developer’s resource server (#605)', () => {
  it('starts pending while the realm asks for approval, and approved otherwise', () => {
    expect(statusOfNewRegistration(true)).toBe('pending');
    expect(statusOfNewRegistration(false)).toBe('approved');
  });

  it('returns an approved one to pending for a change that grants more, while the realm asks', () => {
    const grantsMore = [
      { before: [READ], after: [READ, WRITE] },
      { before: [READ], after: [{ ...READ, text: { en: 'Read every note' } }] },
      { before: [WRITE], after: [{ ...WRITE, sensitive: false }] },
    ];
    for (const scopes of grantsMore) {
      expect(statusAfterDeveloperChange('approved', scopes, true)).toBe(
        'pending'
      );
      expect(statusAfterDeveloperChange('approved', scopes, false)).toBe(
        'approved'
      );
    }
  });

  it('keeps an approved one approved for a change that only takes away or renames', () => {
    for (const scopes of [
      { before: [READ, WRITE], after: [READ] },
      { before: [READ], after: [{ ...READ, sensitive: true }] },
      { before: [READ], after: [READ] },
    ]) {
      expect(statusAfterDeveloperChange('approved', scopes, true)).toBe(
        'approved'
      );
    }
  });

  it('submits a pending or rejected one again, as the policy says', () => {
    for (const current of ['pending', 'rejected'] as const) {
      const scopes = { before: [READ], after: [READ] };
      expect(statusAfterDeveloperChange(current, scopes, true)).toBe('pending');
      expect(statusAfterDeveloperChange(current, scopes, false)).toBe(
        'approved'
      );
    }
  });

  it('leaves one an admin disabled to the admin: 403', () => {
    expect(() =>
      statusAfterDeveloperChange(
        'disabled',
        { before: [READ], after: [READ] },
        false
      )
    ).toThrow(expect.objectContaining({ statusCode: 403 }));
  });
});

describe('the indicator a developer registers (#605)', () => {
  const production: Pick<RealmRow, 'maxEnvironmentLaxity' | 'issuer'> = {
    maxEnvironmentLaxity: 'production',
    issuer: 'https://auth.example.com',
  };
  const development = {
    ...production,
    maxEnvironmentLaxity: 'development' as const,
  };

  it('is https, or loopback http in a development realm only', () => {
    expect(() =>
      assertDeveloperResourceIndicator(
        production,
        'https://mcp.example.com/mcp'
      )
    ).not.toThrow();
    expect(() =>
      assertDeveloperResourceIndicator(development, 'http://localhost:8088/mcp')
    ).not.toThrow();
    for (const [realm, resource] of [
      [production, 'http://localhost:8088/mcp'],
      [production, 'http://mcp.example.com/mcp'],
      [development, 'http://mcp.example.com/mcp'],
      [production, 'https://mcp.example.com/mcp#tools'],
    ] as const) {
      expect(
        () => assertDeveloperResourceIndicator(realm, resource),
        resource
      ).toThrow(
        expect.objectContaining({
          statusCode: 422,
          fields: [expect.objectContaining({ pointer: '/resource' })],
        })
      );
    }
  });

  it('reads a realm with no ceiling as a production realm', () => {
    expect(() =>
      assertDeveloperResourceIndicator(
        { maxEnvironmentLaxity: null } as never,
        'http://localhost/'
      )
    ).toThrow(expect.objectContaining({ statusCode: 422 }));
  });
});

describe('an indicator of the realm itself (#605)', () => {
  const refused = (issuer: string, resource: string) => () =>
    assertDeveloperResourceIndicator(
      { maxEnvironmentLaxity: 'production', issuer },
      resource
    );

  it('is refused: the issuer, in any spelling, and what the auth server answers under it', () => {
    for (const [issuer, resource] of [
      ['https://auth.example.com', 'https://auth.example.com'],
      ['https://auth.example.com', 'https://AUTH.example.com:443'],
      ['https://auth.example.com', 'https://auth.example.com/oauth/userinfo'],
      [
        'https://auth.example.com',
        'https://auth.example.com/developer/v1-rc.1',
      ],
      ['https://auth.example.com', 'https://auth.example.com/x/../oauth/token'],
      [
        'https://auth.example.com/realms/a',
        'https://auth.example.com/realms/a',
      ],
      [
        'https://auth.example.com/realms/a',
        'https://auth.example.com/realms/a/oauth/token',
      ],
    ] as const) {
      expect(refused(issuer, resource), resource).toThrow(
        expect.objectContaining({
          statusCode: 422,
          fields: [expect.objectContaining({ pointer: '/resource' })],
        })
      );
    }
  });

  it('is not another path of its host, nor another host', () => {
    for (const [issuer, resource] of [
      ['https://auth.example.com', 'https://auth.example.com/mcp'],
      ['https://auth.example.com', 'https://api.example.com/oauth'],
      [
        'https://auth.example.com/realms/a',
        'https://auth.example.com/realms/ab',
      ],
    ] as const) {
      expect(refused(issuer, resource), resource).not.toThrow();
    }
  });
});

describe('the pending resource servers of a realm (#605)', () => {
  const holding = (pending: number) => ({
    protectedResources: { countPending: async () => pending },
  });

  it('are bounded: one more is refused with 403 once the realm holds the most', async () => {
    await expect(
      assertPendingRoom(
        holding(MAX_PENDING_RESOURCE_SERVERS_PER_REALM - 1),
        'realm-1',
        {} as never
      )
    ).resolves.toBeUndefined();
    await expect(
      assertPendingRoom(
        holding(MAX_PENDING_RESOURCE_SERVERS_PER_REALM),
        'realm-1',
        {} as never
      )
    ).rejects.toMatchObject({ statusCode: 403 });
  });
});

describe('a resource server an admin can approve (#605)', () => {
  it('fits what an approver is shown in full', () => {
    expect(() =>
      assertApprovable({
        resource: 'https://mcp.example.com/mcp',
        name: 'Notes',
        scopes: [READ],
      })
    ).not.toThrow();
    const many = Array.from({ length: 30 }, (_, index) => ({
      scope: `notes:${index}`,
      text: { en: `Scope ${index}` },
      sensitive: false,
    }));
    expect(() =>
      assertApprovable({
        resource: 'https://mcp.example.com/mcp',
        name: 'Notes',
        scopes: many,
      })
    ).toThrow(expect.objectContaining({ statusCode: 422 }));
  });
});

describe('resourceServerApprovalRequired (#605)', () => {
  it('reads the realm’s resourceServers.approvalRequired', () => {
    const store = (approvalRequired: boolean) => ({
      policyStore: {
        ofRealm: () =>
          ({ policies: { resourceServers: { approvalRequired } } }) as never,
      },
    });
    expect(resourceServerApprovalRequired(store(true), {} as RealmRow)).toBe(
      true
    );
    expect(resourceServerApprovalRequired(store(false), {} as RealmRow)).toBe(
      false
    );
  });
});

describe('what a developer may not take from the realm (#605)', () => {
  const REALM = 'realm-1';
  const OWNER = '018f2d6e-8a8b-7c3d-9e0f-0000000000aa';
  const OTHER = '018f2d6e-8a8b-7c3d-9e0f-0000000000bb';
  const TX = { transaction: true } as never;

  function sources(options: {
    audiences?: string[];
    registered?: string[];
    listed?: string[];
    catalog?: string[];
    registrations?: { ownerUserId: string | null; scopes: string[] }[];
  }): RegistrationUseSources {
    return {
      oauthClients: {
        namesAudienceOfOthers: async (realmId, developerId, value, tx) => {
          expect([realmId, developerId, tx]).toEqual([REALM, OWNER, TX]);
          return (options.audiences ?? []).includes(value);
        },
        scopesListedByOthers: async (realmId, developerId, scopes, tx) => {
          expect([realmId, developerId, tx]).toEqual([REALM, OWNER, TX]);
          return scopes.filter((scope) =>
            (options.listed ?? []).includes(scope)
          );
        },
      },
      protectedResources: {
        findByResource: async (realmId, resource, tx) => {
          expect([realmId, tx]).toEqual([REALM, TX]);
          return (options.registered ?? []).includes(resource)
            ? ({ resource, ownerUserId: OTHER } as never)
            : undefined;
        },
        scopesDefinedByOthers: async (realmId, developerId, scopes, tx) => {
          expect([realmId, developerId, tx]).toEqual([REALM, OWNER, TX]);
          return (options.registrations ?? [])
            .filter((row) => row.ownerUserId !== developerId)
            .flatMap((row) =>
              row.scopes.filter((scope) => scopes.includes(scope))
            );
        },
      },
      realmScopes: {
        listByRealm: async () =>
          (options.catalog ?? []).map((scope) => ({ scope })) as never,
      },
    };
  }

  it('refuses an indicator the realm registers, and one a client it does not own names: 409 for both', async () => {
    const used = sources({
      audiences: ['https://api.example.com'],
      registered: ['https://notes.example.com/mcp'],
    });
    for (const resource of [
      'https://api.example.com',
      'https://notes.example.com/mcp',
    ]) {
      await expect(
        assertIndicatorUnused(used, REALM, OWNER, resource, TX)
      ).rejects.toMatchObject({
        statusCode: 409,
        constraint: 'protected_resources_realm_resource',
      });
    }
    await expect(
      assertIndicatorUnused(used, REALM, OWNER, 'https://mcp.example.com', TX)
    ).resolves.toBeUndefined();
  });

  it("refuses each added scope the catalog, another's registration or another's client holds", async () => {
    const used = sources({
      catalog: ['calendar'],
      listed: ['payments:write'],
      registrations: [
        { ownerUserId: OTHER, scopes: ['files:read'] },
        { ownerUserId: null, scopes: ['mail:read'] },
        { ownerUserId: OWNER, scopes: ['notes:read'] },
      ],
    });
    const scopes = [
      'notes:read',
      'calendar',
      'payments:write',
      'files:read',
      'mail:read',
      'own',
    ].map((scope) => ({ scope }));
    await expect(
      assertScopesUnused(
        used,
        REALM,
        OWNER,
        scopes,
        new Set(scopes.map(({ scope }) => scope)),
        TX
      )
    ).rejects.toMatchObject({
      statusCode: 422,
      fields: [1, 2, 3, 4].map((index) =>
        expect.objectContaining({ pointer: `/scopes/${index}/scope` })
      ),
    });
    // Only what a change adds is checked: one it keeps stays.
    await expect(
      assertScopesUnused(
        used,
        REALM,
        OWNER,
        scopes,
        new Set(['notes:read', 'own']),
        TX
      )
    ).resolves.toBeUndefined();
    await expect(
      assertScopesUnused(used, REALM, OWNER, scopes, new Set(), TX)
    ).resolves.toBeUndefined();
  });
});
