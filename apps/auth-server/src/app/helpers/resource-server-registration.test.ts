import { describe, expect, it } from 'vitest';

import type { RealmRow } from './request-realm';
import {
  assertApprovable,
  assertDeveloperResourceIndicator,
  resourceServerApprovalRequired,
  statusAfterDeveloperChange,
  statusOfNewRegistration,
} from './resource-server-registration';

/** The rules of a developer's resource server (#605). */

const READ = { scope: 'notes:read', text: { en: 'Read your notes' }, sensitive: false };
const WRITE = { scope: 'notes:write', text: { en: 'Change your notes' }, sensitive: true };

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
      expect(statusAfterDeveloperChange('approved', scopes, true)).toBe('pending');
      expect(statusAfterDeveloperChange('approved', scopes, false)).toBe('approved');
    }
  });

  it('keeps an approved one approved for a change that only takes away or renames', () => {
    for (const scopes of [
      { before: [READ, WRITE], after: [READ] },
      { before: [READ], after: [{ ...READ, sensitive: true }] },
      { before: [READ], after: [READ] },
    ]) {
      expect(statusAfterDeveloperChange('approved', scopes, true)).toBe('approved');
    }
  });

  it('submits a pending or rejected one again, as the policy says', () => {
    for (const current of ['pending', 'rejected'] as const) {
      const scopes = { before: [READ], after: [READ] };
      expect(statusAfterDeveloperChange(current, scopes, true)).toBe('pending');
      expect(statusAfterDeveloperChange(current, scopes, false)).toBe('approved');
    }
  });

  it('leaves one an admin disabled to the admin: 403', () => {
    expect(() =>
      statusAfterDeveloperChange('disabled', { before: [READ], after: [READ] }, false)
    ).toThrow(expect.objectContaining({ statusCode: 403 }));
  });
});

describe('the indicator a developer registers (#605)', () => {
  const production = { maxEnvironmentLaxity: 'production' } as Pick<
    RealmRow,
    'maxEnvironmentLaxity'
  >;
  const development = { maxEnvironmentLaxity: 'development' } as Pick<
    RealmRow,
    'maxEnvironmentLaxity'
  >;

  it('is https, or loopback http in a development realm only', () => {
    expect(() =>
      assertDeveloperResourceIndicator(production, 'https://mcp.example.com/mcp')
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
      expect(() => assertDeveloperResourceIndicator(realm, resource), resource).toThrow(
        expect.objectContaining({
          statusCode: 422,
          fields: [expect.objectContaining({ pointer: '/resource' })],
        })
      );
    }
  });

  it('reads a realm with no ceiling as a production realm', () => {
    expect(() =>
      assertDeveloperResourceIndicator({ maxEnvironmentLaxity: null } as never, 'http://localhost/')
    ).toThrow(expect.objectContaining({ statusCode: 422 }));
  });
});

describe('a resource server an admin can approve (#605)', () => {
  it('fits what an approver is shown in full', () => {
    expect(() =>
      assertApprovable({ resource: 'https://mcp.example.com/mcp', name: 'Notes', scopes: [READ] })
    ).not.toThrow();
    const many = Array.from({ length: 30 }, (_, index) => ({
      scope: `notes:${index}`,
      text: { en: `Scope ${index}` },
      sensitive: false,
    }));
    expect(() =>
      assertApprovable({ resource: 'https://mcp.example.com/mcp', name: 'Notes', scopes: many })
    ).toThrow(expect.objectContaining({ statusCode: 422 }));
  });
});

describe('resourceServerApprovalRequired (#605)', () => {
  it('reads the realm’s resourceServers.approvalRequired', () => {
    const store = (approvalRequired: boolean) => ({
      policyStore: {
        ofRealm: () => ({ policies: { resourceServers: { approvalRequired } } }) as never,
      },
    });
    expect(resourceServerApprovalRequired(store(true), {} as RealmRow)).toBe(true);
    expect(resourceServerApprovalRequired(store(false), {} as RealmRow)).toBe(false);
  });
});
