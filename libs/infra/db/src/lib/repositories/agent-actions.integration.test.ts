/**
 * Real-Postgres integration tests for what agents did, as others report it
 * (`agent_actions`, ADR-014 §7, #1678).
 *
 * What only a database can prove: an event is stored once for each transmitter and
 * signer, and its repeat is no error; the tree, the agent and the person come from
 * the ledger, whatever the caller adds; a page is complete while reports come in; a
 * row outlives the account and goes with its tree, or past the retention. The grants
 * of the roles are held by `../database-users/database-users.integration.test.ts`.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  type AgentActionRow,
  type AgentActionsRepository,
  createAgentActionsRepository,
  type NewAgentAction,
} from './agent-actions.repository';
import {
  type AgentTokenLedgerRepository,
  createAgentTokenLedgerRepository,
  type NewAgentTokenLedgerRow,
} from './agent-token-ledger.repository';
import { createRealmsRepository, createUsersRepository } from './index';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

const NOW = 1_800_000_000_000;
const HOUR = 60 * 60_000;
const EXPIRED_BEFORE = NOW - 90 * 24 * HOUR;
/** A time past the retention. */
const OLD = EXPIRED_BEFORE - HOUR;
const PURGE = { expiredBefore: EXPIRED_BEFORE, now: NOW, limit: 100 };
const OLD_ACTIONS = { receivedBefore: EXPIRED_BEFORE, limit: 100 };
const ONE_KEY = 'k'.repeat(43);
const OTHER_KEY = 'o'.repeat(43);

describe('what agents did, as others report it (real Postgres, #1678)', () => {
  let ctx: IntegrationDb | undefined;
  let actions: AgentActionsRepository;
  let ledger: AgentTokenLedgerRepository;
  let realmId: string;
  let userId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
    actions = createAgentActionsRepository(ctx.database.db);
    ledger = createAgentTokenLedgerRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
    realmId = (await createRealmsRepository(db()).create({ name: 'r' })).id;
    userId = (
      await createUsersRepository(db()).create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
  });

  const db = () => defined(ctx).database.db;
  const pool = () => defined(ctx).database.pool;

  /** A token of a tree in the ledger. */
  async function mint(row: Partial<NewAgentTokenLedgerRow> = {}) {
    return ledger.insert({
      jti: randomUUID(),
      treeId: randomUUID(),
      nodeId: randomUUID(),
      realmId,
      userId,
      agentId: randomUUID(),
      kind: 'root',
      clientId: 'agent',
      scope: ['read'],
      aud: ['https://api.example.com'],
      depth: 0,
      issuedAt: NOW - HOUR,
      expiresAt: NOW + HOUR,
      ...row,
    });
  }

  /** A report of a resource on a token, an event of its own unless `over` says which. */
  const report = (
    subjectJti: string,
    over: Partial<NewAgentAction> = {}
  ): NewAgentAction => ({
    realmId,
    transmitterClientId: 'notes-api',
    signerJkt: null,
    setJti: randomUUID(),
    source: 'resource',
    subjectJti,
    action: 'tool.call',
    resource: 'https://api.example.com/notes',
    decision: 'allow',
    occurredAt: NOW,
    ...over,
  });

  const fromNode = (
    subjectJti: string,
    signerJkt: string,
    over: Partial<NewAgentAction> = {}
  ) =>
    report(subjectJti, {
      transmitterClientId: 'agent',
      signerJkt,
      source: 'broker',
      ...over,
    });

  async function rows(): Promise<AgentActionRow[]> {
    return actions.pageByRealm(realmId, { limit: 1000 });
  }

  /** Make the stored event `setJti` one that was received at `at`. */
  async function receivedAt(setJti: string, at: number): Promise<void> {
    const { rowCount } = await pool().query(
      'UPDATE agent_actions SET received_at = $2 WHERE set_jti = $1',
      [setJti, at]
    );
    expect(rowCount).toBe(1);
  }

  /** The constraint that refuses a write. */
  async function refusal(write: Promise<unknown>): Promise<string> {
    const error = await write.then(
      () => {
        throw new Error('expected the database to refuse the row');
      },
      (reason: { cause?: { constraint?: string } }) => reason
    );
    return defined(error.cause?.constraint);
  }

  it('stores an event once: the same transmitter, signer and jti again is a duplicate and no error', async () => {
    const { jti } = await mint();
    for (const event of [
      report(jti, { setJti: 'of-a-resource' }),
      fromNode(jti, ONE_KEY, { setJti: 'of-a-node' }),
    ]) {
      expect(await actions.insert(event), event.setJti).toBe('stored');
      const before = await rows();
      // What the repeat says besides changes nothing.
      expect(
        await actions.insert({ ...event, decision: 'deny', occurredAt: 1 }),
        event.setJti
      ).toBe('duplicate');
      expect(await rows(), event.setJti).toEqual(before);
    }
    expect(await rows()).toHaveLength(2);
  });

  it('stores it once also when it comes twice at the same time', async () => {
    const { jti } = await mint();
    const event = report(jti);
    const answers = await Promise.all(
      Array.from({ length: 5 }, () => actions.insert(event))
    );
    expect(answers.sort()).toEqual([
      'duplicate',
      'duplicate',
      'duplicate',
      'duplicate',
      'stored',
    ]);
    expect(await rows()).toHaveLength(1);
  });

  it('keeps the events of two nodes of one type, of two transmitters and of two realms apart, though they chose one jti', async () => {
    const one = await mint();
    const other = await mint();
    const elsewhere = (
      await createRealmsRepository(db()).create({ name: 'other' })
    ).id;
    const there = await mint({ realmId: elsewhere });
    const setJti = '1';
    for (const event of [
      fromNode(one.jti, ONE_KEY, { setJti }),
      fromNode(other.jti, OTHER_KEY, { setJti }),
      report(one.jti, { setJti }),
      report(one.jti, { setJti, transmitterClientId: 'files-api' }),
      report(there.jti, { setJti, realmId: elsewhere }),
    ])
      expect(await actions.insert(event)).toBe('stored');

    const { rows: count } = await pool().query(
      'SELECT count(*)::int AS n FROM agent_actions WHERE set_jti = $1',
      [setJti]
    );
    expect(count).toEqual([{ n: 5 }]);
  });

  it('takes the tree, the agent and the person from the token’s row, and the time from the database, whatever the caller adds', async () => {
    const rooted = await mint();
    // Without an agent, expired and revoked: what it did is still to be known.
    const without = await mint({
      agentId: null,
      expiresAt: NOW - HOUR,
      revokedAt: NOW,
    });
    const forged = {
      treeId: randomUUID(),
      agentId: randomUUID(),
      userId: randomUUID(),
      receivedAt: 1,
    };
    const full = report(rooted.jti, {
      tool: 'push',
      argumentsDigest: `sha-256:${'A'.repeat(43)}`,
      outcome: 'ok',
      commits: ['a'.repeat(40), 'b'.repeat(64)],
      model: 'model-1',
      reason: 'The person asked for it',
      txn: 'call-1',
    });
    const before = Date.now() - HOUR;
    expect(await actions.insert({ ...full, ...forged })).toBe('stored');
    expect(await actions.insert({ ...report(without.jti), ...forged })).toBe(
      'stored'
    );

    const stored = new Map((await rows()).map((row) => [row.subjectJti, row]));
    const first = stored.get(rooted.jti);
    expect(first).toEqual({
      ...full,
      id: expect.any(String),
      treeId: rooted.treeId,
      agentId: rooted.agentId,
      userId,
      receivedAt: expect.any(Number),
    });
    expect(first?.receivedAt).toBeGreaterThan(before);
    expect(stored.get(without.jti)).toMatchObject({
      treeId: without.treeId,
      agentId: null,
      userId,
      tool: null,
      argumentsDigest: null,
      outcome: null,
      commits: null,
      model: null,
      reason: null,
      txn: null,
    });
  });

  it('stores nothing about a token the realm’s ledger does not have', async () => {
    const elsewhere = (
      await createRealmsRepository(db()).create({ name: 'other' })
    ).id;
    const { jti } = await mint({ realmId: elsewhere });
    for (const subject of [randomUUID(), jti])
      expect(await actions.insert(report(subject))).toBe('unknown_subject');

    const { rows: count } = await pool().query(
      'SELECT count(*)::int AS n FROM agent_actions'
    );
    expect(count).toEqual([{ n: 0 }]);
  });

  it('refuses a node’s event without its key, a resource’s with one, a jti no index takes and commits that are no list', async () => {
    const { jti } = await mint();
    for (const [event, constraint] of [
      [
        fromNode(jti, ONE_KEY, { signerJkt: null }),
        'agent_actions_signer_of_source',
      ],
      [report(jti, { signerJkt: ONE_KEY }), 'agent_actions_signer_of_source'],
      [fromNode(jti, 'short'), 'agent_actions_signer_jkt_format'],
      [report(jti, { setJti: '' }), 'agent_actions_set_jti_length'],
      [
        report(jti, { setJti: 'j'.repeat(256) }),
        'agent_actions_set_jti_length',
      ],
      [
        report(jti, { commits: [1] as unknown as string[] }),
        'agent_actions_commits_is_list',
      ],
    ] as const)
      expect(await refusal(actions.insert(event)), constraint).toBe(constraint);
    expect(await actions.insert(report(jti, { setJti: 'ü'.repeat(255) }))).toBe(
      'stored'
    );
  });

  it('reads a tree and a realm page by page, received last first, and no other’s', async () => {
    const tree = await mint();
    const sibling = await mint();
    const elsewhere = (
      await createRealmsRepository(db()).create({ name: 'other' })
    ).id;
    const there = await mint({ realmId: elsewhere });
    await actions.insert(report(there.jti, { realmId: elsewhere }));
    // Before every report that comes while the pages are read.
    const at = Date.now() - HOUR;
    // Two were received in one millisecond, and when they happened is no order.
    for (const [setJti, subject, received, occurredAt] of [
      ['a', tree, at - 3, NOW + HOUR],
      ['b', tree, at - 2, NOW],
      ['c', tree, at - 2, NOW - HOUR],
      ['d', sibling, at - 1, NOW],
      ['e', tree, at, 1],
    ] as const) {
      await actions.insert(report(subject.jti, { setJti, occurredAt }));
      await receivedAt(setJti, received);
    }

    type Page = Parameters<AgentActionsRepository['pageByRealm']>[1];
    const readAll = async (
      read: (page: Page) => Promise<AgentActionRow[]>
    ): Promise<string[]> => {
      const seen: string[] = [];
      let after: AgentActionRow | undefined;
      for (;;) {
        const page = await read({ limit: 2, after });
        if (page.length === 0) return seen;
        seen.push(...page.map(({ setJti }) => setJti));
        after = page.at(-1);
        // One that comes meanwhile is above the page, and moves nothing below it.
        await actions.insert(
          report(tree.jti, { setJti: `late-${seen.length}` })
        );
      }
    };
    const inTree = await readAll((page) =>
      actions.pageByTree(realmId, tree.treeId, page)
    );
    expect([inTree[0], ...inTree.slice(1, 3).sort(), inTree[3]]).toEqual([
      'e',
      'b',
      'c',
      'a',
    ]);
    expect(inTree).toHaveLength(4);

    await pool().query(`DELETE FROM agent_actions WHERE set_jti LIKE 'late-%'`);
    const inRealm = await readAll((page) => actions.pageByRealm(realmId, page));
    expect([...inRealm].sort()).toEqual(['a', 'b', 'c', 'd', 'e']);
    expect(inRealm.filter((jti) => jti !== 'd')).toEqual(inTree);

    expect(
      await actions.pageByTree(elsewhere, tree.treeId, { limit: 10 })
    ).toEqual([]);
  });

  it('deletes the actions of a tree with the tree, old and new, and no other’s', async () => {
    const ended = await mint({ expiresAt: OLD });
    const goesOn = await mint();
    for (const [setJti, subject, at] of [
      ['ended-old', ended, OLD],
      ['ended-new', ended, NOW],
      ['goes-on', goesOn, NOW],
    ] as const) {
      await actions.insert(report(subject.jti, { setJti }));
      await receivedAt(setJti, at);
    }

    // It counts the rows of the ledger alone.
    expect(await ledger.deleteEndedTrees(PURGE)).toBe(1);

    expect((await rows()).map(({ setJti }) => setJti)).toEqual(['goes-on']);
  });

  it('deletes in a tree that goes on what was received past the retention, in batches, and keeps the newer', async () => {
    const root = await mint();
    for (const [setJti, at] of [
      ['oldest', OLD - 1],
      ['old', OLD],
      ['at-the-limit', EXPIRED_BEFORE],
      ['new', NOW],
    ] as const) {
      // When it happened, by its sender, keeps none and deletes none.
      await actions.insert(
        report(root.jti, { setJti, occurredAt: NOW - (at - OLD) })
      );
      await receivedAt(setJti, at);
    }

    expect(await ledger.deleteEndedTrees(PURGE)).toBe(0);
    expect(await actions.deleteOld({ ...OLD_ACTIONS, limit: 1 })).toBe(1);
    expect((await rows()).map(({ setJti }) => setJti)).not.toContain('oldest');
    expect(await actions.deleteOld(OLD_ACTIONS)).toBe(1);
    expect(await actions.deleteOld(OLD_ACTIONS)).toBe(0);

    expect((await rows()).map(({ setJti }) => setJti)).toEqual([
      'new',
      'at-the-limit',
    ]);
  });

  it('leaves no action behind when a report comes while its tree is deleted', async () => {
    const ended = await mint({ expiresAt: OLD });
    let purge: Promise<number> | undefined;
    await db().transaction(async (tx) => {
      expect(await actions.insert(report(ended.jti), tx)).toBe('stored');
      purge = ledger.deleteEndedTrees(PURGE);
      // The report holds the row of its token, which is the root here: the purge
      // passes the tree over and does not wait.
      expect(await purge).toBe(0);
    });
    const child = await mint({
      treeId: ended.treeId,
      kind: 'spawn',
      parentJti: ended.jti,
      parentNodeId: ended.nodeId,
      depth: 1,
      expiresAt: OLD,
    });
    await db().transaction(async (tx) => {
      expect(await actions.insert(report(child.jti), tx)).toBe('stored');
      purge = ledger.deleteEndedTrees(PURGE);
      // Until it waits for this transaction.
      await expect
        .poll(
          async () =>
            (
              await pool().query(
                `SELECT 1 FROM pg_stat_activity
                  WHERE datname = current_database() AND wait_event_type = 'Lock'`
              )
            ).rowCount
        )
        .toBe(1);
    });

    expect(await purge).toBe(2);
    expect(await rows()).toEqual([]);
    expect(await actions.insert(report(child.jti))).toBe('unknown_subject');
  });

  it('keeps its rows when the account is deleted, as the ledger does, and loses them with the realm', async () => {
    const { jti } = await mint();
    await actions.insert(report(jti));
    const before = await rows();
    expect(before).toHaveLength(1);

    expect(
      (await pool().query('DELETE FROM users WHERE id = $1', [userId])).rowCount
    ).toBe(1);
    expect(await rows()).toEqual(before);
    expect(await ledger.findByJti(realmId, jti)).toBeDefined();

    await pool().query('DELETE FROM realms WHERE id = $1', [realmId]);
    expect(await rows()).toEqual([]);
  });
});
