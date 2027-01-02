import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import type { DbClient } from '../db';
import { createAgentAvatarsRepository } from './agent-avatars.repository';
import { createAgentBindingsRepository } from './agent-bindings.repository';
import { type AgentChanges, createAgentsRepository } from './agents.repository';

/**
 * The statements of the agent repositories (#1654), against a client that
 * records them. What the database makes of them is in
 * `agents.integration.test.ts`.
 */

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

/** A `pg` client that records its queries, and answers each with no row or with `error`. */
function createRecordingDb(error?: Error): {
  db: DbClient;
  queries: CapturedQuery[];
} {
  const queries: CapturedQuery[] = [];
  const client = {
    query: (config: { text: string }, values: unknown[] = []) => {
      queries.push({ text: config.text, values });
      return error === undefined
        ? Promise.resolve({ rows: [], rowCount: 0, fields: [] })
        : Promise.reject(error);
    },
  };
  return {
    db: drizzle(client as unknown as Pool) as unknown as DbClient,
    queries,
  };
}

/** A violation as Postgres reports it. */
const violation = (code: string, constraint: string) =>
  Object.assign(new Error(constraint), { code, constraint });

const REALM_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b';
const AGENT_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f0001';
const OWNER_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f0002';
const SHA256 = 'a'.repeat(64);
const NEW_AGENT = {
  handle: 'release-bot',
  displayName: 'Release bot',
  ownerUserId: OWNER_ID,
};
const AVATAR = {
  width: 10,
  height: 20,
  image: Buffer.from('png'),
  sha256: 'b'.repeat(64),
};
const BINDING = {
  platform: 'github',
  externalId: '1',
  upstreamId: null,
  externalLogin: null,
  externalEmail: null,
  adapterRef: 'main',
  proof: {},
};

describe('agents (#1654)', () => {
  it('changes an agent at the version that was read, and raises it', async () => {
    const { db, queries } = createRecordingDb();

    await expect(
      createAgentsRepository(db).update(
        REALM_ID,
        AGENT_ID,
        { active: false },
        7
      )
    ).resolves.toBeUndefined();

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toMatch(
      /^update "agents" set "active" = \$1, "version" = "agents"\."version" \+ 1, "updated_at" = .* where \(.*"realm_id" = \$2 and .*"id" = \$3 and .*"version" = \$4\)/
    );
    expect(queries[0]?.values).toEqual([false, REALM_ID, AGENT_ID, 7]);
  });

  it('never changes an agent’s owner or its realm', async () => {
    const { db, queries } = createRecordingDb();
    const changes = {
      displayName: 'Bot',
      ownerUserId: OWNER_ID,
      realmId: OWNER_ID,
      version: 1,
    } as AgentChanges;

    await createAgentsRepository(db).update(REALM_ID, AGENT_ID, changes, 7);

    expect(queries[0]?.text).not.toContain('"owner_user_id" =');
    expect(queries[0]?.values).not.toContain(OWNER_ID);
  });

  it('finds and locks an agent by its owner, so nobody else’s is answered or held (#1664)', async () => {
    const { db, queries } = createRecordingDb();
    const agents = createAgentsRepository(db);

    await agents.findOwned(REALM_ID, OWNER_ID, AGENT_ID);
    await agents.lockOwned(REALM_ID, OWNER_ID, AGENT_ID, db);

    const owned =
      /from "agents" where \(\(.*"realm_id" = \$1 and .*"owner_user_id" = \$2\) and .*"id" = \$3\) limit \$4/;
    expect(queries[0]?.text).toMatch(new RegExp(`${owned.source}$`));
    expect(queries[1]?.text).toMatch(new RegExp(`${owned.source} for update$`));
    for (const query of queries)
      expect(query.values).toEqual([REALM_ID, OWNER_ID, AGENT_ID, 1]);
  });

  it('locks an agent through the database’s function, and reads it once it has the lock (#1704)', async () => {
    const { db, queries } = createRecordingDb();

    await createAgentsRepository(db).lock(REALM_ID, AGENT_ID, db);

    expect(queries.map(({ text }) => text)).toEqual([
      'select "agents_lock"($1::uuid, $2::uuid)',
      expect.stringMatching(/from "agents" where .* limit \$3$/),
    ]);
    for (const { values } of queries)
      expect(values.slice(0, 2)).toEqual([REALM_ID, AGENT_ID]);
  });

  it('asks whether an id is an agent of another realm than the one named, and reads nothing of it (#1696)', async () => {
    const { db, queries } = createRecordingDb();

    expect(
      await createAgentsRepository(db).isOfAnotherRealm(REALM_ID, AGENT_ID)
    ).toBe(false);

    expect(queries.map(({ text, values }) => ({ text, values }))).toEqual([
      {
        text: expect.stringMatching(
          /^select "id" from "agents" where \(.*"realm_id" <> \$1 and .*"id" = \$2\) limit \$3$/
        ),
        values: [REALM_ID, AGENT_ID, 1],
      },
    ]);
  });

  it('reads a page of an owner’s agents after the last one of the page before (#1664)', async () => {
    const { db, queries } = createRecordingDb();
    const agents = createAgentsRepository(db);

    await agents.pageByOwner(REALM_ID, OWNER_ID, { limit: 3 });
    await agents.pageByOwner(REALM_ID, OWNER_ID, {
      limit: 3,
      after: { at: 1_000, id: AGENT_ID },
    });

    expect(queries[0]?.values).toEqual([REALM_ID, OWNER_ID, 3]);
    expect(queries[1]?.values).toEqual([
      REALM_ID,
      OWNER_ID,
      1_000,
      1_000,
      AGENT_ID,
      3,
    ]);
    for (const query of queries)
      expect(query.text).toMatch(
        /order by "agents"\."created_at" desc, "agents"\."id" desc limit \$\d+$/
      );
  });

  it.each([
    [
      'handle_taken',
      '23505',
      'agents_realm_handle_unique',
      'a handle an agent has',
    ],
    [
      'handle_taken',
      '23505',
      'agents_handle_not_retired',
      'a handle an agent had',
    ],
    [
      'handle_fixed',
      '23514',
      'agents_handle_fixed',
      'a change after the first binding',
    ],
  ])('answers %s for %s %s: %s', async (answer, code, constraint) => {
    const agents = createAgentsRepository(
      createRecordingDb(violation(code, constraint)).db
    );

    await expect(
      agents.update(REALM_ID, AGENT_ID, { handle: 'builder' }, 1)
    ).resolves.toBe(answer);
    if (answer === 'handle_taken') {
      await expect(agents.create(REALM_ID, NEW_AGENT)).resolves.toBe(answer);
    }
  });

  it('throws what is no answer about a handle', async () => {
    for (const error of [
      violation('23505', 'agents_pkey'),
      violation('23514', 'agents_handle_format'),
      violation('23503', 'agents_owner_realm_fk'),
    ]) {
      const agents = createAgentsRepository(createRecordingDb(error).db);
      await expect(
        agents.create(REALM_ID, NEW_AGENT),
        error.message
      ).rejects.toThrow();
      await expect(
        agents.update(REALM_ID, AGENT_ID, { handle: 'x1' }, 1),
        error.message
      ).rejects.toThrow();
    }
  });

  it('asks nothing of the database for a ceiling in another shape', async () => {
    const { db, queries } = createRecordingDb();
    const agents = createAgentsRepository(db);
    const rootCeiling = { scopes: ['read', 'read'], rights: {} };

    await expect(
      agents.create(REALM_ID, { ...NEW_AGENT, rootCeiling })
    ).rejects.toThrow();
    await expect(
      agents.update(REALM_ID, AGENT_ID, { rootCeiling }, 1)
    ).rejects.toThrow();

    expect(queries).toEqual([]);
  });
});

describe('agentAvatars (#1654)', () => {
  it('reads what an avatar is with the image’s length and never its bytes', async () => {
    const { db, queries } = createRecordingDb();

    await createAgentAvatarsRepository(db).find(REALM_ID, AGENT_ID);

    const text = queries[0]?.text ?? '';
    expect(text).toContain('octet_length("image")');
    expect(text.replace('octet_length("image")', '')).not.toContain('"image"');
  });

  it('reads what the avatars of several agents are in one query, without their bytes (#1730)', async () => {
    const { db, queries } = createRecordingDb();
    const avatars = createAgentAvatarsRepository(db);

    await avatars.findForAgents(REALM_ID, [AGENT_ID, OWNER_ID, 'release-bot']);

    expect(queries).toHaveLength(1);
    expect(queries[0]?.values).toEqual([REALM_ID, AGENT_ID, OWNER_ID]);
    expect(queries[0]?.text.replace('octet_length("image")', '')).not.toContain(
      '"image"'
    );
    expect(await avatars.findForAgents(REALM_ID, [])).toEqual(new Map());
    expect(queries).toHaveLength(1);
  });

  it('stores only into an empty place when it expects none', async () => {
    const { db, queries } = createRecordingDb();

    await expect(
      createAgentAvatarsRepository(db).put(REALM_ID, AGENT_ID, AVATAR, null)
    ).resolves.toBeUndefined();

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toMatch(
      /^insert into "agent_avatars" .* on conflict \("agent_id"\) do nothing/
    );
  });

  it('replaces only the avatar of the digest it expects, in one update', async () => {
    const { db, queries } = createRecordingDb();

    await createAgentAvatarsRepository(db).put(
      REALM_ID,
      AGENT_ID,
      AVATAR,
      SHA256
    );

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toMatch(/^update "agent_avatars" set /);
    expect(queries[0]?.values).toEqual(
      expect.arrayContaining([REALM_ID, AGENT_ID, SHA256])
    );
  });
});

describe('agentBindings (#1730)', () => {
  it('reads an agent’s public names without what a binding mints from', async () => {
    const { db, queries } = createRecordingDb();

    await createAgentBindingsRepository(db).listPublicNames(REALM_ID, AGENT_ID);

    // The columns the role `admin` may read, and no other.
    const columns = [...(queries[0]?.text.matchAll(/"(\w+)"/g) ?? [])].map(
      ([, name]) => name
    );
    expect(new Set(columns)).toEqual(
      new Set([
        'platform',
        'external_login',
        'agent_bindings',
        'realm_id',
        'agent_id',
      ])
    );
  });
});

describe('what is no id (#1654)', () => {
  it.each([
    ['a realm id', 'default', AGENT_ID],
    ['an agent id', REALM_ID, 'release-bot'],
  ])('asks nothing for %s that is no UUID', async (_name, realmId, agentId) => {
    const { db, queries } = createRecordingDb();
    const agents = createAgentsRepository(db);
    const avatars = createAgentAvatarsRepository(db);
    const bindings = createAgentBindingsRepository(db);

    expect(await agents.findById(realmId, agentId)).toBeUndefined();
    expect(await agents.isOfAnotherRealm(realmId, agentId)).toBe(false);
    expect(await agents.listByOwner(realmId, agentId)).toEqual([]);
    expect(await agents.pageByOwner(realmId, agentId, { limit: 1 })).toEqual(
      []
    );
    expect(await agents.findOwned(realmId, OWNER_ID, agentId)).toBeUndefined();
    expect(
      await agents.lockOwned(realmId, OWNER_ID, agentId, db)
    ).toBeUndefined();
    expect(await agents.countByOwner(realmId, agentId)).toBe(0);
    expect(await agents.countActiveByOwner(realmId, agentId)).toBe(0);
    expect(await agents.update(realmId, agentId, {}, 1)).toBeUndefined();
    expect(await avatars.find(realmId, agentId)).toBeUndefined();
    expect(await avatars.findForAgents(realmId, [agentId])).toEqual(new Map());
    expect(await avatars.findImage(realmId, agentId)).toBeUndefined();
    expect(await avatars.put(realmId, agentId, AVATAR, null)).toBeUndefined();
    expect(await avatars.delete(realmId, agentId)).toBeUndefined();
    expect(await bindings.listByAgent(realmId, agentId)).toEqual([]);
    expect(await bindings.listPublicNames(realmId, agentId)).toEqual([]);
    expect(await bindings.find(realmId, agentId, 'github')).toBeUndefined();
    expect(await bindings.delete(realmId, agentId, OWNER_ID)).toBe(false);

    expect(queries).toEqual([]);
  });

  it('changes nothing for a version that is none', async () => {
    const { db, queries } = createRecordingDb();
    const agents = createAgentsRepository(db);

    for (const version of [0, 1.5, Number.NaN]) {
      expect(
        await agents.update(REALM_ID, AGENT_ID, {}, version)
      ).toBeUndefined();
    }

    expect(queries).toEqual([]);
  });
});

describe('agentBindings (#1654)', () => {
  it('leaves a binding that is there as it is', async () => {
    const { db, queries } = createRecordingDb();

    await expect(
      createAgentBindingsRepository(db).create(REALM_ID, AGENT_ID, BINDING)
    ).resolves.toBeUndefined();

    expect(queries[0]?.text).toMatch(
      /^insert into "agent_bindings" .* on conflict do nothing/
    );
  });
});
