import { describe, expect, it } from 'vitest';

import type { SearchAnswer } from '../server/actions/search';
import { searchGroupsOf } from './search-groups';

const ANSWER: SearchAnswer = {
  clients: [
    {
      id: 'row-1',
      client_id: 'reports-3f9a1c',
      name: 'Reports dashboard',
      enabled: true,
    },
    { id: 'row-2', client_id: 'old-77aa', name: 'Old app', enabled: false },
  ],
  sessions: [
    {
      sid: '0190c1b0-0000-7000-8000-000000000001',
      state: 'live',
      expiresAt: '2026-12-15T07:30:00.000Z',
      clientIds: ['reports-3f9a1c', 'old-77aa'],
    },
  ],
  tokens: [{ jti: 'jti-1', client_id: 'old-77aa', revoked: true }],
  clientPages: { 'reports-3f9a1c': 'row-1', 'old-77aa': 'row-2' },
};

describe('the groups of a search (#607)', () => {
  it('lists the clients, then the sessions, then the revoked tokens, each leading to a client page', () => {
    expect(searchGroupsOf(ANSWER)).toEqual([
      {
        id: 'clients',
        label: 'Clients',
        rows: [
          {
            id: 'row-1',
            label: 'Reports dashboard',
            description: 'reports-3f9a1c',
            href: '/clients/row-1',
          },
          {
            id: 'row-2',
            label: 'Old app (disabled)',
            description: 'old-77aa',
            href: '/clients/row-2',
          },
        ],
      },
      {
        id: 'sessions',
        label: 'Sessions',
        rows: [
          {
            id: '0190c1b0-0000-7000-8000-000000000001',
            label: '0190c1b0-0000-7000-8000-000000000001',
            description: 'Signed in to reports-3f9a1c, old-77aa',
            href: '/clients/row-1',
          },
        ],
      },
      {
        id: 'tokens',
        label: 'Revoked tokens',
        rows: [
          {
            id: 'jti-1',
            label: 'jti-1',
            description: 'Revoked access token issued to old-77aa',
            href: '/clients/row-2',
          },
        ],
      },
    ]);
  });

  it('leaves out an empty group', () => {
    expect(
      searchGroupsOf({ ...ANSWER, clients: [], sessions: [] }).map(
        (group) => group.id
      )
    ).toEqual(['tokens']);
    expect(
      searchGroupsOf({ clients: [], sessions: [], tokens: [], clientPages: {} })
    ).toEqual([]);
  });

  it('sends a row whose client has no known page to the client list', () => {
    const [group] = searchGroupsOf({
      ...ANSWER,
      clients: [],
      sessions: [],
      clientPages: {},
    });
    expect(group?.rows[0]?.href).toBe('/clients');
  });

  it('does not take a client_id for a path it is not', () => {
    const [group] = searchGroupsOf({
      ...ANSWER,
      clients: [],
      sessions: [],
      tokens: [{ jti: 'jti-1', client_id: 'constructor', revoked: true }],
      clientPages: {},
    });
    expect(group?.rows[0]?.href).toBe('/clients');
  });
});
