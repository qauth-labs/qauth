/**
 * Real-Postgres integration tests for who was told of an end in an Authority Tree
 * (ADR-014 §6, #1736): the rows of `agent_tree_ends` without `announced_at`.
 *
 * What only a database can prove: which ends are left and in which order; which
 * tokens of an ended node are named; that two who tell of one end at the same moment
 * do it once; and that one who fails leaves it for the next. What is told, and to
 * whom, is in the auth server's `authority-tree-ssf.integration.test.ts`.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { AgentTokenKind } from '../schema/enums';
import {
  type AgentTokenLedgerRepository,
  type AgentTreeEnding,
  createAgentTokenLedgerRepository,
  type NewAgentTokenLedgerRow,
} from './agent-token-ledger.repository';
import { ANNOUNCED_NODE_TOKENS } from './agent-tree-announcements';
import { createRealmsRepository } from './index';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

const NOW = 1_800_000_000_000;
const MINUTE = 60_000;

describe('who was told of an end in an Authority Tree (real Postgres, #1736)', () => {
  let ctx: IntegrationDb | undefined;
  let ledger: AgentTokenLedgerRepository;
  let realmId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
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
  });

  const db = () => defined(ctx).database.db;

  /** Write a row of a tree; its `jti`. */
  async function mint(
    treeId: string,
    nodeId: string,
    kind: AgentTokenKind,
    row: Partial<NewAgentTokenLedgerRow> = {}
  ): Promise<string> {
    const { jti } = await ledger.insert({
      jti: randomUUID(),
      treeId,
      nodeId,
      realmId,
      userId: randomUUID(),
      kind,
      clientId: 'agent',
      scope: ['read'],
      aud: ['https://api.example.com'],
      depth: kind === 'root' ? 0 : 1,
      issuedAt: NOW - MINUTE,
      expiresAt: NOW + 5 * MINUTE,
      ...row,
    });
    return jti;
  }

  /** A tree of a root alone; its id, and whose it is. */
  async function plant(userId = randomUUID()) {
    const treeId = randomUUID();
    const nodeId = randomUUID();
    const jti = await mint(treeId, nodeId, 'root', { userId });
    return { treeId, userId, root: { parentJti: jti, parentNodeId: nodeId } };
  }

  const end = (
    ending: Pick<AgentTreeEnding, 'treeId'> & Partial<AgentTreeEnding>
  ) =>
    db().transaction((tx) =>
      ledger.endTree(
        {
          realmId,
          endedBy: 'client:agent',
          reason: 'client_revocation',
          at: NOW,
          ...ending,
        },
        tx
      )
    );

  const mark = (id: string, at = NOW + 1) =>
    db().transaction((tx) => ledger.markAnnounced(id, at, tx));

  /** The one end left to tell of. */
  async function onlyEnd(): Promise<string> {
    const ends = await ledger.listUnannounced({ limit: 10 });
    expect(ends).toHaveLength(1);
    return defined(ends[0]).id;
  }

  it('lists the ends nobody was told of, the oldest first, a page at a time', async () => {
    const trees = [await plant(), await plant(), await plant(), await plant()];
    // Two at the same moment, as of one client that is deleted.
    for (const [index, at] of [3, 1, 2, 2].entries())
      await end({ treeId: defined(trees[index]).treeId, at: NOW + at });
    const all = await ledger.listUnannounced({ limit: 10 });
    expect(all.map(({ endedAt }) => endedAt - NOW)).toEqual([1, 2, 2, 3]);

    const [first] = await ledger.listUnannounced({ limit: 1 });
    expect(first).toEqual(all[0]);
    expect(
      await ledger.listUnannounced({ limit: 2, after: defined(all[1]) })
    ).toEqual(all.slice(2));

    await mark(defined(all[1]).id);
    expect(await ledger.listUnannounced({ limit: 10 })).toEqual(
      all.filter((_, index) => index !== 1)
    );
  });

  it('lists those of one tree, or of one person, alone', async () => {
    const person = randomUUID();
    const [one, two, other] = [
      await plant(person),
      await plant(person),
      await plant(),
    ];
    for (const { treeId } of [one, two, other]) await end({ treeId });
    const elsewhere = (
      await createRealmsRepository(db()).create({ name: 'other' })
    ).id;
    const count = async (
      whose: Omit<Parameters<typeof ledger.listUnannounced>[0], 'limit'>
    ) => (await ledger.listUnannounced({ ...whose, limit: 10 })).length;

    expect(await count({ tree: { realmId, treeId: one.treeId } })).toBe(1);
    expect(await count({ person: { realmId, userId: person } })).toBe(2);
    expect(
      await count({ tree: { realmId: elsewhere, treeId: one.treeId } })
    ).toBe(0);
    expect(
      await count({ person: { realmId: elsewhere, userId: person } })
    ).toBe(0);
  });

  it('says what a tree was, and names none of its tokens', async () => {
    const { treeId, userId } = await plant();
    await end({ treeId, endedBy: 'system', reason: 'consent_revoked' });
    expect(await mark(await onlyEnd())).toEqual({
      realmId,
      treeId,
      userId,
      wholeTree: true,
      endedBy: 'system',
      reason: 'consent_revoked',
      endedAt: NOW,
      nodeTokens: [],
    });
  });

  it('names each token a node was started or renewed with that had not expired, and no narrowed one and none below', async () => {
    const { treeId, root } = await plant();
    const [node, child] = [randomUUID(), randomUUID()];
    await mint(treeId, node, 'spawn', {
      ...root,
      issuedAt: NOW - 3 * MINUTE,
      expiresAt: NOW,
    });
    const first = await mint(treeId, node, 'spawn', {
      ...root,
      issuedAt: NOW - 2 * MINUTE,
      expiresAt: NOW + 1,
    });
    const renewed = await mint(treeId, node, 'spawn', root);
    await mint(treeId, node, 'narrow', {
      parentJti: renewed,
      parentNodeId: node,
    });
    await mint(treeId, child, 'spawn', {
      parentJti: renewed,
      parentNodeId: node,
      depth: 2,
    });

    await end({ treeId, nodeId: node });

    expect(await mark(await onlyEnd())).toMatchObject({
      treeId,
      wholeTree: false,
      nodeTokens: [renewed, first],
    });
  });

  it('names the newest tokens alone of a node that was renewed over and over', async () => {
    const { treeId, root } = await plant();
    const node = randomUUID();
    const tokens: string[] = [];
    for (let n = 0; n < ANNOUNCED_NODE_TOKENS + 5; n++)
      tokens.push(
        await mint(treeId, node, 'spawn', { ...root, issuedAt: NOW - n })
      );
    await end({ treeId, nodeId: node });
    expect(await mark(await onlyEnd())).toMatchObject({
      nodeTokens: tokens.slice(0, ANNOUNCED_NODE_TOKENS),
    });
  });

  it('names an ID-JAG that ends by itself, which has a node of its own', async () => {
    const { treeId, root } = await plant();
    const nodeId = randomUUID();
    const assertion = await mint(treeId, nodeId, 'id-jag', root);
    await end({ treeId, nodeId });
    expect(await mark(await onlyEnd())).toMatchObject({
      nodeTokens: [assertion],
    });
  });

  it('gives an end to one of two who tell of it at the same moment, and to neither again', async () => {
    const { treeId } = await plant();
    await end({ treeId });
    const id = await onlyEnd();

    const told = await Promise.all([mark(id), mark(id), mark(id)]);

    expect(told.filter((end) => end !== undefined)).toHaveLength(1);
    expect(await mark(id)).toBeUndefined();
    expect(await mark(randomUUID())).toBeUndefined();
  });

  it('leaves an end for the next one when the events cannot be stored', async () => {
    const { treeId } = await plant();
    await end({ treeId });
    const id = await onlyEnd();

    await expect(
      db().transaction(async (tx) => {
        expect(await ledger.markAnnounced(id, NOW + 1, tx)).toBeDefined();
        throw new Error('no event');
      })
    ).rejects.toThrow('no event');

    expect(await onlyEnd()).toBe(id);
    expect(await mark(id)).toMatchObject({ treeId });
  });
});
