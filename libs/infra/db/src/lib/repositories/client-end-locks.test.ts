import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import type { DbClient } from '../db';
import { createOAuthClientsRepository } from './oauth-clients.repository';
import { createUsersRepository } from './users.repository';

/**
 * The locks a write takes that ends nodes of Authority Trees (#1725), by the
 * statements the repositories send, without Docker: the client's row and its codes,
 * then the token locks, and only then the write whose trigger ends the nodes. That
 * no rotation and no such write wait for each other is run in the auth server's
 * `authority-tree-client-end.integration.test.ts`.
 */

const REALM_ID = '0192f1c4-4444-7000-8000-000000000004';
const CLIENT_ID = '0192f1c4-2222-7000-8000-000000000002';
const OTHER_CLIENT_ID = '0192f1c4-2222-7000-8000-000000000003';
const USER_ID = '0192f1c4-1111-7000-8000-000000000001';

/** A database that runs nothing, and holds `clientIds`: what it was sent, each statement by what it does. */
function recordingDb(clientIds: readonly string[]) {
  const sent: string[] = [];
  const stepOf = (text: string): string | undefined => {
    if (/^select .*"oauth_clients".* for no key update$/.test(text))
      return 'lock client rows';
    if (/^select .*"authorization_codes".* for update$/.test(text))
      return 'lock codes';
    if (text.includes('qauth:client-tokens:'))
      return text.includes('_shared') ? undefined : 'client token lock';
    if (/^select pg_advisory_xact_lock\(/.test(text)) return 'user token lock';
    if (text.includes('users_lock_for_change')) return 'lock account row';
    if (text.includes('users_lock_for_deletion')) return 'lock account';
    if (text.includes('users_lock_unclaimed')) return 'lock unclaimed account';
    return /^(update|delete from) "(\w+)"/.exec(text)?.slice(1).join(' ');
  };
  const query = (config: { text: string; rowMode?: string }) => {
    const text = config.text.toLowerCase();
    const step = stepOf(text);
    if (step !== undefined) sent.push(step);
    const rows = step === 'lock client rows' ? clientIds.map((id) => [id]) : [];
    return Promise.resolve({ rows, rowCount: rows.length, fields: [] });
  };
  return {
    db: drizzle({ query } as unknown as Pool) as unknown as DbClient,
    sent,
  };
}

const LOCKS = ['lock client rows', 'lock codes', 'client token lock'];

describe('the locks before an end of agent nodes (#1725)', () => {
  it('are taken before a client is deleted', async () => {
    const { db, sent } = recordingDb([CLIENT_ID]);
    await createOAuthClientsRepository(db).delete(REALM_ID, CLIENT_ID, db);
    expect(sent).toEqual([...LOCKS, 'delete from oauth_clients']);
  });

  it.each([
    ['updateByAdmin', { isAgent: false }],
    ['updateByAdmin', { maxAgentMode: null }],
    ['updateByAdmin', { suspended: true, suspendedAt: 1 }],
    ['updateByImport', { isAgent: false }],
    ['updateByImport', { maxAgentMode: 'readonly' }],
    ['update', { isAgent: false }],
  ] as const)('are taken before %s writes %j', async (method, data) => {
    const { db, sent } = recordingDb([CLIENT_ID]);
    // The database that runs nothing answers no row: no such client.
    await expect(
      createOAuthClientsRepository(db)[method](REALM_ID, CLIENT_ID, data, db)
    ).rejects.toThrow('OAuthClient');
    expect(sent).toEqual([...LOCKS, 'update oauth_clients']);
  });

  it.each(['updateByAdmin', 'updateByImport', 'update'] as const)(
    'are not taken where %s writes none of these columns',
    async (method) => {
      const { db, sent } = recordingDb([CLIENT_ID]);
      await expect(
        createOAuthClientsRepository(db)[method](
          REALM_ID,
          CLIENT_ID,
          { name: 'x' },
          db
        )
      ).rejects.toThrow('OAuthClient');
      expect(sent).toEqual(['update oauth_clients']);
    }
  );

  it('are taken for several clients at once, and for none not at all', async () => {
    const { db, sent } = recordingDb([CLIENT_ID, OTHER_CLIENT_ID]);
    const clients = createOAuthClientsRepository(db);
    await clients.lockForNodesEnd(REALM_ID, ['a', 'b'], db);
    expect(sent).toEqual([...LOCKS, 'client token lock']);
    await clients.lockForNodesEnd(REALM_ID, [], db);
    expect(sent).toHaveLength(4);
  });

  it('of a person and the clients they own are taken after the account’s row, and before it is locked for good', async () => {
    const { db, sent } = recordingDb([CLIENT_ID]);
    const users = createUsersRepository(db);
    const locks = [
      'lock account row',
      'lock client rows',
      'lock codes',
      'user token lock',
      'client token lock',
    ];

    await users.lockForDeletion(REALM_ID, USER_ID, db);
    expect(sent.splice(0)).toEqual([...locks, 'lock account']);

    await users.lockUnclaimed(REALM_ID, USER_ID, 'ada@example.com', db);
    expect(sent).toEqual([...locks, 'lock unclaimed account']);
  });

  it('of a person who owns no client are their own alone', async () => {
    const { db, sent } = recordingDb([]);
    await createUsersRepository(db).lockForDeletion(REALM_ID, USER_ID, db);
    expect(sent).toEqual([
      'lock account row',
      'lock client rows',
      'user token lock',
      'lock account',
    ]);
  });
});
