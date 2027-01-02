import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { UnsecuredJWT } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { ENV } = vi.hoisted(() => ({
  ENV: { AGENT_TREE_MAX_LIVE_NODES: 200 },
}));
vi.mock('../../config/env', () => ({ env: ENV }));

import {
  type LedgerRow as Row,
  memoryLedger,
} from '../../testing/memory-ledger';
import {
  assertTreeTakes,
  isNarrow,
  recordTreeToken,
  RefreshUsedError,
  SpawnRefusedError,
  TreeEndedError,
  type TreeMint,
} from './agent-token-ledger';
import type { EventTransaction } from './user-events';

/**
 * The row of each token of an Authority Tree (ADR-014 §2, #1686), on a ledger in
 * memory. What the database adds, the locks and the rollback, is held by
 * `authority-tree-ledger.integration.test.ts`.
 */

const REALM = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a41';
const USER = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42';
const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
const AGENT_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a43';
const KEY = 'k'.repeat(43);
const OTHER_KEY = 'o'.repeat(43);
const TX = {} as EventTransaction;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/** The verified claims of a spawn assertion. */
const RECEIPT = {
  iss: 'lead',
  sub: 'reviewer',
  aud: 'https://auth.example.com',
  iat: 1_800_000_000,
  exp: 1_800_000_060,
  jti: 'assertion-1',
  ath: 'h'.repeat(43),
  cnf: { jkt: KEY },
  scope: 'read:notes',
};

/** An agent type that may hold any mode. */
const AGENT_TYPE = { isAgent: true, maxAgentMode: 'exec', suspended: false };

/** When the tokens of this file are issued, in epoch seconds. They live 300 seconds. */
const ISSUED_AT = 1_800_000_000;

beforeEach(() => {
  vi.useFakeTimers({ now: (ISSUED_AT + 1) * 1000, toFake: ['Date'] });
  ENV.AGENT_TREE_MAX_LIVE_NODES = 200;
});

afterEach(() => {
  vi.useRealTimers();
});

/** A ledger that keeps its rows in order, and says what was asked of it. */
function setup() {
  const asked: string[] = [];
  const { rows, ledger } = memoryLedger((what, tx) => {
    // `find node` and `count nodes` are asked with no transaction by a check alone.
    if (!checking) expect(tx).toBe(TX);
    asked.push(what);
  });
  let checking = false;
  /** What each mint finds of its client; `undefined` once it is deleted. */
  const client: { now: object | undefined } = { now: AGENT_TYPE };
  const lockForTreeToken = vi.fn(async (..._of: unknown[]) => {
    asked.push('lock client');
    return client.now;
  });
  const fastify = {
    repositories: {
      agentTokenLedger: ledger,
      oauthClients: { lockForTreeToken },
    },
  } as unknown as FastifyInstance;

  let minted = 0;
  /** Sign a token of `clientId` and record it; its row. */
  async function mint(
    how: TreeMint,
    {
      clientId = 'lead',
      proofKey,
      claims = {},
    }: {
      clientId?: string;
      proofKey?: string;
      claims?: Record<string, unknown>;
    } = {}
  ): Promise<Row> {
    minted += 1;
    const jti = `00000000-0000-4000-8000-${String(minted).padStart(12, '0')}`;
    const token = new UnsecuredJWT({
      jti,
      client_id: clientId,
      aud: 'https://api.example.com',
      iat: ISSUED_AT,
      exp: ISSUED_AT + 300,
      ...claims,
    }).encode();
    await recordTreeToken(
      fastify,
      {
        token,
        realmId: REALM,
        userId: USER,
        treeId: TREE,
        proofKey,
        mint: how,
      },
      TX
    );
    return rows.at(-1) as Row;
  }
  /** Ask whether the tree would take that token, without recording one. */
  async function check(
    how: TreeMint,
    { clientId = 'lead', proofKey }: { clientId?: string; proofKey?: string }
  ): Promise<void> {
    checking = true;
    try {
      await assertTreeTakes(fastify, {
        realmId: REALM,
        treeId: TREE,
        proofKey,
        clientId,
        mint: how,
      });
    } finally {
      checking = false;
    }
  }
  const from = (parent: Row, kind: 'exchange' | 'id-jag' = 'exchange') => ({
    kind,
    parentJti: parent.jti,
  });
  /** A spawn from `parent` with an assertion. */
  const spawn = (parent: Row) => ({
    kind: 'exchange' as const,
    parentJti: parent.jti,
    spawnReceipt: RECEIPT,
  });
  return { rows, asked, client, lockForTreeToken, mint, check, from, spawn };
}

describe('recordTreeToken (ADR-014 §2, #1686)', () => {
  it('writes the authorization_details of the token, and the session_ref of a root beside them (#1695)', async () => {
    const { mint, from } = setup();
    const authorization_details = [
      { type: AGENT_TASK_TYPE, purpose: 'Release' },
    ];
    const claims = { authorization_details };

    const root = await mint(
      { kind: 'root', sessionRef: 'session 7' },
      { claims }
    );
    const refresh = await mint({ kind: 'refresh' }, { claims });
    const child = await mint(from(root));

    expect(
      [root, refresh, child].map((row) => [
        row.sessionRef,
        row.authorizationDetails,
      ])
    ).toEqual([
      ['session 7', authorization_details],
      [undefined, authorization_details],
      [undefined, undefined],
    ]);
  });

  it('writes what the token itself says', async () => {
    const { mint } = setup();

    expect(
      await mint(
        { kind: 'root' },
        {
          proofKey: KEY,
          claims: {
            scope: 'openid read:notes',
            aud: ['lead', 'https://api.example.com'],
          },
        }
      )
    ).toMatchObject({
      jti: '00000000-0000-4000-8000-000000000001',
      treeId: TREE,
      realmId: REALM,
      userId: USER,
      clientId: 'lead',
      instanceJkt: KEY,
      scope: ['openid', 'read:notes'],
      aud: ['lead', 'https://api.example.com'],
      issuedAt: 1_800_000_000_000,
      expiresAt: 1_800_000_300_000,
    });
  });

  it('writes a token without a scope, for one audience and under no key', async () => {
    const { mint } = setup();

    const row = await mint({ kind: 'root' });

    expect(row).toMatchObject({ scope: [], aud: ['https://api.example.com'] });
    expect(row.instanceJkt).toBeUndefined();
  });

  it('starts a tree with a root in a node of its own, and locks nothing', async () => {
    const { asked, mint } = setup();

    const root = await mint({ kind: 'root' });

    expect(root).toMatchObject({
      kind: 'root',
      depth: 0,
      nodeId: expect.stringMatching(UUID),
    });
    expect(root.parentJti ?? root.parentNodeId ?? root.originJti).toBe(
      undefined
    );
    expect(asked).toEqual(['lock client', 'insert root']);
  });

  it('names the subject token, in no tree, that a tree was started from', async () => {
    const { mint } = setup();
    const jti = '0b7c1d2e-3f40-4a51-8b62-9c73ad84be95';

    expect(
      await mint({ kind: 'root', origin: { jti, clientId: 'app' } })
    ).toMatchObject({ kind: 'root', originJti: jti, originClientId: 'app' });
  });

  it.each([KEY, OTHER_KEY, undefined])(
    "puts a refresh in the root's node, its proof under %s",
    async (proofKey) => {
      const { asked, mint } = setup();
      const root = await mint({ kind: 'root' }, { proofKey: KEY });

      const refreshed = await mint({ kind: 'refresh' }, { proofKey });

      expect(refreshed).toMatchObject({
        kind: 'refresh',
        nodeId: root.nodeId,
        depth: 0,
        instanceJkt: proofKey,
      });
      expect(refreshed.parentJti ?? refreshed.parentNodeId).toBeNull();
      expect(asked.slice(2)).toEqual(['lock root', 'insert refresh']);
    }
  );

  describe('for a repeated refresh (ADR-015 Decision 2, #1729)', () => {
    it('revokes the one token it replaces under the lock of the root, and the node and its tree go on', async () => {
      const { mint, asked, rows, from } = setup();
      const root = await mint({ kind: 'root' }, { proofKey: KEY });
      const older = await mint({ kind: 'refresh' }, { proofKey: KEY });
      const lost = await mint({ kind: 'refresh' }, { proofKey: KEY });
      asked.length = 0;

      const again = await mint(
        { kind: 'refresh', replaces: lost.jti },
        { proofKey: KEY }
      );

      expect(asked).toEqual([
        'lock root',
        'revoke unused refresh',
        'insert refresh',
      ]);
      expect(again).toMatchObject({ nodeId: root.nodeId, revokedAt: null });
      expect(lost).toMatchObject({
        revokedAt: Date.now(),
        revokedBy: 'system',
        revokeReason: 'refresh_repeated',
      });
      expect(rows.filter((row) => row.revokedAt !== null)).toEqual([lost]);
      // What the other tokens of the node make is as before, and it makes nothing.
      for (const parent of [root, older, again])
        await mint(from(parent), { proofKey: KEY });
      await expect(mint(from(lost), { proofKey: KEY })).rejects.toThrow(
        TreeEndedError
      );
    });

    it('writes nothing when a token was made from the one it would replace, or it is replaced already', async () => {
      const { mint, rows, from } = setup();
      await mint({ kind: 'root' }, { proofKey: KEY });
      const used = await mint({ kind: 'refresh' }, { proofKey: KEY });
      await mint(from(used), { proofKey: OTHER_KEY });
      const lost = await mint({ kind: 'refresh' }, { proofKey: KEY });
      await mint({ kind: 'refresh', replaces: lost.jti }, { proofKey: KEY });
      const before = rows.map((row) => ({ ...row }));

      for (const { jti } of [used, lost])
        await expect(
          mint({ kind: 'refresh', replaces: jti }, { proofKey: KEY })
        ).rejects.toThrow(RefreshUsedError);

      expect(rows).toEqual(before);
    });
  });

  it("locks the root, then the parent, and copies the root's agent", async () => {
    const { asked, mint, from } = setup();
    // The agent the grant names (#1696).
    const root = await mint({ kind: 'root', agentId: AGENT_ID });
    expect(root.agentId).toBe(AGENT_ID);

    const child = await mint(from(root), { proofKey: KEY });
    const refreshed = await mint({ kind: 'refresh' });

    expect([child.agentId, refreshed.agentId]).toEqual([AGENT_ID, AGENT_ID]);
    expect(asked.slice(2, 7)).toEqual([
      'lock client',
      'lock root',
      'lock parent',
      'find node',
      'count nodes',
    ]);
  });

  it('keeps a token of the same client under the same key in the node', async () => {
    const { mint, from } = setup();
    const root = await mint({ kind: 'root' });
    const child = await mint(from(root), { proofKey: KEY });

    const narrowed = await mint(from(child), { proofKey: KEY });

    expect(narrowed).toMatchObject({
      kind: 'narrow',
      nodeId: child.nodeId,
      depth: 1,
      parentJti: child.jti,
      parentNodeId: child.nodeId,
    });
  });

  it.each([
    ['another key', { proofKey: OTHER_KEY }],
    ['no key', {}],
  ])(
    'gives a token under %s a node of its own, one deeper',
    async (_case, request) => {
      const { mint, from } = setup();
      const root = await mint({ kind: 'root' });
      const child = await mint(from(root), { proofKey: KEY });

      const spawned = await mint(from(child), request);

      expect(spawned).toMatchObject({
        kind: 'spawn',
        depth: 2,
        parentJti: child.jti,
        parentNodeId: child.nodeId,
      });
      expect([root.nodeId, child.nodeId]).not.toContain(spawned.nodeId);
    }
  );

  it('makes each token under no key a node by itself', async () => {
    const { mint, from } = setup();
    const root = await mint({ kind: 'root' });

    const first = await mint(from(root));
    const second = await mint(from(root));

    expect([first.kind, second.kind]).toEqual(['spawn', 'spawn']);
    expect(new Set([root, first, second].map((row) => row.nodeId)).size).toBe(
      3
    );
  });

  it('brings a key back to the node it has in the tree', async () => {
    const { mint, from } = setup();
    const root = await mint({ kind: 'root' });
    const child = await mint(from(root), { proofKey: KEY });

    expect(await mint(from(root), { proofKey: KEY })).toMatchObject({
      kind: 'spawn',
      nodeId: child.nodeId,
      depth: child.depth,
      parentJti: root.jti,
    });
  });

  it('makes an ID-JAG a leaf under the node of its subject token, which no key comes back to', async () => {
    const { mint, from } = setup();
    const root = await mint({ kind: 'root' });

    const assertion = await mint(from(root, 'id-jag'), { proofKey: KEY });
    const child = await mint(from(root), { proofKey: KEY });

    expect(assertion).toMatchObject({
      kind: 'id-jag',
      depth: 1,
      parentJti: root.jti,
      parentNodeId: root.nodeId,
      instanceJkt: KEY,
    });
    expect([root.nodeId, assertion.nodeId]).not.toContain(child.nodeId);
  });

  it('takes a token within the mode that its client still has (#1725)', async () => {
    const { client, mint, from } = setup();
    const root = await mint({ kind: 'root' });
    client.now = { ...AGENT_TYPE, maxAgentMode: 'readonly' };

    for (const scope of ['agent:readonly', 'read:notes', undefined])
      expect((await mint(from(root), { claims: { scope } })).kind).toBe(
        'spawn'
      );
  });

  describe('refuses, and writes nothing,', () => {
    const revoke = (row: Row | undefined) => {
      (row as Row).revokedAt = 1;
    };

    it('every mint in a tree the ledger does not know', async () => {
      const { rows, mint } = setup();

      for (const how of [
        { kind: 'refresh' },
        { kind: 'exchange', parentJti: TREE },
        { kind: 'id-jag', parentJti: TREE },
      ] as const)
        await expect(mint(how), how.kind).rejects.toThrow(TreeEndedError);
      expect(rows).toEqual([]);
    });

    it('every mint in a tree whose root is revoked', async () => {
      const { rows, mint, from } = setup();
      const root = await mint({ kind: 'root' });
      const child = await mint(from(root), { proofKey: KEY });
      revoke(rows[0]);

      for (const how of [
        { kind: 'refresh' } as const,
        from(child),
        from(child, 'id-jag'),
      ])
        await expect(mint(how, { proofKey: KEY }), how.kind).rejects.toThrow(
          TreeEndedError
        );
      expect(rows).toHaveLength(2);
    });

    it('an exchange of a token that is revoked, that the ledger does not know, or that has no jti', async () => {
      const { rows, mint, from } = setup();
      const root = await mint({ kind: 'root' });
      const child = await mint(from(root), { proofKey: KEY });
      revoke(rows[1]);

      for (const parentJti of [child.jti, TREE, undefined])
        for (const kind of ['exchange', 'id-jag'] as const)
          await expect(
            mint({ kind, parentJti }),
            `${kind} ${parentJti}`
          ).rejects.toThrow(TreeEndedError);
      expect(rows).toHaveLength(2);
    });

    it.each([
      ['is deleted', undefined],
      ['is suspended', { ...AGENT_TYPE, suspended: true }],
      ['has a lower mode', { ...AGENT_TYPE, maxAgentMode: 'readonly' }],
      ['has no mode', { ...AGENT_TYPE, maxAgentMode: null }],
      ['is no agent', { ...AGENT_TYPE, isAgent: false }],
    ])(
      'a token that starts a node or a tree, once its client %s (#1725)',
      async (_, now) => {
        const { rows, client, lockForTreeToken, mint, from } = setup();
        const root = await mint({ kind: 'root' });
        client.now = now;
        const claims = { scope: 'read:notes agent:admin' };

        for (const how of [
          { kind: 'root' } as const,
          from(root),
          from(root, 'id-jag'),
        ])
          await expect(
            mint(how, { clientId: 'reviewer', proofKey: KEY, claims }),
            how.kind
          ).rejects.toThrow(TreeEndedError);

        expect(lockForTreeToken).toHaveBeenLastCalledWith(
          REALM,
          'reviewer',
          TX
        );
        expect(rows).toHaveLength(1);
        // What ends the tree revokes the root's row, which a refresh reads.
        await mint({ kind: 'refresh' }, { claims });
      }
    );

    it('a token for a key whose node is revoked', async () => {
      const { rows, mint, from } = setup();
      const root = await mint({ kind: 'root' });
      await mint(from(root), { proofKey: KEY });
      revoke(rows[1]);

      await expect(mint(from(root), { proofKey: KEY })).rejects.toMatchObject({
        reason: 'spawn_node_revoked',
      });
      expect((await mint(from(root), { proofKey: OTHER_KEY })).kind).toBe(
        'spawn'
      );
    });
  });
});

describe('the nodes a tree takes (ADR-014 §4, GATE 3d, #1694)', () => {
  /** A root, and a child of it under {@link KEY} that an assertion started. */
  async function withChild() {
    const tree = setup();
    const root = await tree.mint({ kind: 'root' }, { proofKey: OTHER_KEY });
    const child = await tree.mint(tree.spawn(root), {
      clientId: 'reviewer',
      proofKey: KEY,
    });
    return { ...tree, root, child };
  }

  /** Every refusal is told by the check before the mint, and by the mint itself. */
  async function expectRefused(
    { rows, mint, check }: ReturnType<typeof setup>,
    how: TreeMint,
    request: { clientId?: string; proofKey?: string },
    reason: SpawnRefusedError['reason']
  ): Promise<void> {
    const before = rows.length;
    for (const ask of [check, mint]) {
      const refusal = await ask(how, request).then(
        () => undefined,
        (error: unknown) => error
      );
      expect(refusal).toBeInstanceOf(SpawnRefusedError);
      expect(refusal).toMatchObject({ reason });
    }
    expect(rows).toHaveLength(before);
  }

  it('keeps the verified claims of the assertion on the row, of a root too, and nothing on any other', async () => {
    const { mint, from, root, child } = await withChild();

    expect(child).toMatchObject({
      kind: 'spawn',
      depth: 1,
      parentJti: root.jti,
      spawnReceipt: RECEIPT,
    });
    expect(
      (await mint({ kind: 'root', spawnReceipt: RECEIPT })).spawnReceipt
    ).toEqual(RECEIPT);
    for (const how of [
      { kind: 'root' } as const,
      { kind: 'refresh' } as const,
      from(child),
      from(child, 'id-jag'),
    ])
      expect((await mint(how)).spawnReceipt, how.kind).toBeUndefined();
  });

  it('joins a renewed child to its node, under the newest token of its parent too', async () => {
    const { mint, spawn, root, child } = await withChild();
    const refreshed = await mint({ kind: 'refresh' }, { proofKey: OTHER_KEY });

    for (const parent of [root, refreshed])
      expect(
        await mint(spawn(parent), { clientId: 'reviewer', proofKey: KEY })
      ).toMatchObject({
        kind: 'spawn',
        nodeId: child.nodeId,
        depth: 1,
        parentJti: parent.jti,
        parentNodeId: root.nodeId,
      });
  });

  it('finds the parent of a node that narrowed its token since, whose newest row names the node itself', async () => {
    const { mint, from, spawn, root, child } = await withChild();
    const narrowed = await mint(from(child), {
      clientId: 'reviewer',
      proofKey: KEY,
    });
    expect(narrowed).toMatchObject({
      kind: 'narrow',
      parentNodeId: child.nodeId,
    });

    expect(
      await mint(spawn(root), { clientId: 'reviewer', proofKey: KEY })
    ).toMatchObject({ nodeId: child.nodeId });
  });

  it.each([true, false])(
    'gives the key of a node to no other client, and to no child of another parent (with an assertion: %s)',
    async (asserted) => {
      const tree = await withChild();
      const how = asserted ? tree.spawn : tree.from;
      const sibling = await tree.mint(tree.spawn(tree.root), {
        proofKey: 's'.repeat(43),
      });

      await expectRefused(
        tree,
        how(tree.root),
        { clientId: 'tester', proofKey: KEY },
        'spawn_node_of_another_client'
      );
      await expectRefused(
        tree,
        how(sibling),
        { clientId: 'reviewer', proofKey: KEY },
        'spawn_node_of_another_parent'
      );
      // Nor the key of the root, whose node has no parent.
      await expectRefused(
        tree,
        how(sibling),
        { proofKey: OTHER_KEY },
        'spawn_node_of_another_parent'
      );
    }
  );

  it.each([true, false])(
    'renews no node that has a revoked token, though a newer one is not (with an assertion: %s)',
    async (asserted) => {
      const tree = await withChild();
      const request = { clientId: 'reviewer', proofKey: KEY };
      await tree.mint(tree.spawn(tree.root), request);
      tree.child.revokedAt = 1;

      await expectRefused(
        tree,
        (asserted ? tree.spawn : tree.from)(tree.root),
        request,
        'spawn_node_revoked'
      );
    }
  );

  it('renews no expired node by an assertion, and lets an agent without one come back with its key', async () => {
    const tree = await withChild();
    const { mint, spawn, from, root, child } = tree;
    const request = { clientId: 'reviewer', proofKey: KEY };
    vi.setSystemTime((ISSUED_AT + 300) * 1000);

    await expectRefused(tree, spawn(root), request, 'spawn_node_expired');
    expect(await mint(from(root), request)).toMatchObject({
      nodeId: child.nodeId,
    });
  });

  it('takes a node four below the root and none below that, by an assertion or under no key', async () => {
    const tree = setup();
    let parent = await tree.mint({ kind: 'root' }, { proofKey: OTHER_KEY });
    for (const [depth, proofKey] of ['a', 'b', 'c', 'd'].entries()) {
      parent = await tree.mint(tree.spawn(parent), {
        proofKey: proofKey.repeat(43),
      });
      expect(parent.depth).toBe(depth + 1);
    }

    await expectRefused(
      tree,
      tree.spawn(parent),
      { proofKey: KEY },
      'spawn_too_deep'
    );
    await expectRefused(tree, tree.from(parent), {}, 'spawn_too_deep');
    // A narrow goes no deeper, and a renewal stays where its node is.
    expect(
      (await tree.mint(tree.from(parent), { proofKey: 'd'.repeat(43) })).depth
    ).toBe(4);
  });

  it('narrows a token eight times in a row and no ninth, and starts again once the node is renewed (#1700)', async () => {
    const tree = await withChild();
    const { asked, mint, from, spawn, root } = tree;
    const request = { clientId: 'reviewer', proofKey: KEY };
    /** The last of eight narrows, each of the one before. */
    const narrowedFrom = async (token: Row): Promise<Row> => {
      let last = token;
      for (let times = 1; times <= 8; times++) {
        last = await mint(from(last), request);
        expect(last).toMatchObject({ kind: 'narrow', nodeId: token.nodeId });
        expect(last.depth).toBe(token.depth);
      }
      return last;
    };

    asked.length = 0;
    const eighth = await narrowedFrom(tree.child);
    // The path is read for a narrow of a narrow alone, after the locks.
    expect(asked.slice(0, 9)).toEqual([
      'lock client',
      'lock root',
      'lock parent',
      'insert narrow',
      'lock client',
      'lock root',
      'lock parent',
      'find path',
      'insert narrow',
    ]);
    await expectRefused(tree, from(eighth), request, 'narrowed_too_often');
    // One narrowed seven times goes on, and so does the token all came from.
    await mint(from(tree.child), request);

    await narrowedFrom(await mint(spawn(root), request));
    // The root's own, and again after its refresh.
    const own = { proofKey: OTHER_KEY };
    for (const token of [root, await mint({ kind: 'refresh' }, own)]) {
      let last = token;
      for (let times = 1; times <= 8; times++)
        last = await mint(from(last), own);
      await expectRefused(tree, from(last), own, 'narrowed_too_often');
    }
  });

  it('starts a child of a token that was narrowed eight times', async () => {
    const { mint, from, spawn, child } = await withChild();
    const request = { clientId: 'reviewer', proofKey: KEY };
    let last = child;
    for (let times = 1; times <= 8; times++)
      last = await mint(from(last), request);

    expect(await mint(spawn(last), { proofKey: 'n'.repeat(43) })).toMatchObject(
      { kind: 'spawn', depth: 2 }
    );
  });

  describe('with AGENT_TREE_MAX_LIVE_NODES=3', () => {
    /** The root, a child under {@link KEY} and a token under no key. */
    async function fullTree() {
      ENV.AGENT_TREE_MAX_LIVE_NODES = 3;
      const tree = await withChild();
      const bare = await tree.mint(tree.from(tree.root));
      return { ...tree, bare };
    }
    const NEW_KEY = 'n'.repeat(43);

    it('starts no fourth node, and renews and narrows those it has', async () => {
      const tree = await fullTree();
      const { mint, spawn, from, root, child } = tree;

      await expectRefused(
        tree,
        spawn(root),
        { proofKey: NEW_KEY },
        'spawn_too_many_nodes'
      );
      await expectRefused(tree, from(root), {}, 'spawn_too_many_nodes');
      const request = { clientId: 'reviewer', proofKey: KEY };
      for (const how of [spawn(root), from(child)])
        expect((await mint(how, request)).nodeId).toBe(child.nodeId);
      await mint({ kind: 'refresh' }, { proofKey: OTHER_KEY });
    });

    it('starts one once another is revoked, or its last token has expired', async () => {
      const { rows, mint, spawn, root, bare } = await fullTree();
      bare.revokedAt = 1;
      const child = await mint(spawn(root), { proofKey: NEW_KEY });
      expect(child.kind).toBe('spawn');

      (rows.at(-1) as Row).expiresAt = ISSUED_AT * 1000;
      expect((await mint(spawn(root), { proofKey: 'm'.repeat(43) })).kind).toBe(
        'spawn'
      );
    });

    it('counts a node that comes back after its last token expired as a new one', async () => {
      const tree = await fullTree();
      const { mint, from, root, child } = tree;
      child.expiresAt = ISSUED_AT * 1000;
      const other = await mint(from(root), { proofKey: NEW_KEY });
      const request = { clientId: 'reviewer', proofKey: KEY };

      await expectRefused(tree, from(root), request, 'spawn_too_many_nodes');
      other.revokedAt = 1;
      expect((await mint(from(root), request)).nodeId).toBe(child.nodeId);
    });

    it('does not count an ID-JAG, and holds none to the limit', async () => {
      ENV.AGENT_TREE_MAX_LIVE_NODES = 2;
      const { mint, from, spawn } = setup();
      const root = await mint({ kind: 'root' }, { proofKey: OTHER_KEY });
      await mint(from(root, 'id-jag'));
      await mint(spawn(root), { proofKey: KEY });
      await mint(from(root, 'id-jag'));
    });
  });

  it('asks without a lock before the mint, and again under the locks in it', async () => {
    const { asked, mint, check, spawn, root } = await withChild();
    asked.length = 0;

    await check(spawn(root), { proofKey: 'n'.repeat(43) });
    await mint(spawn(root), { proofKey: 'n'.repeat(43) });

    expect(asked).toEqual([
      'find root',
      'find parent',
      'find node',
      'count nodes',
      'lock client',
      'lock root',
      'lock parent',
      'find node',
      'count nodes',
      'insert spawn',
    ]);
  });
});

describe('isNarrow, which the ledger and the token endpoint both ask (#1691)', () => {
  const subject = { clientId: 'worker', instanceJkt: KEY };

  it('takes the same client under the same key alone', () => {
    expect(isNarrow(subject, 'worker', KEY)).toBe(true);
    expect(isNarrow(subject, 'another', KEY)).toBe(false);
    expect(isNarrow(subject, 'worker', OTHER_KEY)).toBe(false);
    expect(isNarrow(subject, 'worker', undefined)).toBe(false);
  });

  it.each([undefined, null])(
    'takes no token whose key is %s, whatever the request proves',
    (instanceJkt) => {
      for (const proofKey of [KEY, undefined])
        expect(isNarrow({ ...subject, instanceJkt }, 'worker', proofKey)).toBe(
          false
        );
    }
  );
});
