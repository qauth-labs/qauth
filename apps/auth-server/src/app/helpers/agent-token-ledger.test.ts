import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { UnsecuredJWT } from 'jose';
import { describe, expect, it } from 'vitest';

import {
  isNarrow,
  recordTreeToken,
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

type Ledger = FastifyInstance['repositories']['agentTokenLedger'];
type Row = NonNullable<Awaited<ReturnType<Ledger['findByJti']>>>;

/** A ledger that keeps its rows in order, and says what was asked of it. */
function setup() {
  const rows: Row[] = [];
  const asked: string[] = [];
  const ask = <T>(what: string, tx: unknown, answer: T): Promise<T> => {
    expect(tx).toBe(TX);
    asked.push(what);
    return Promise.resolve(answer);
  };
  const ledger: Partial<Ledger> = {
    insert: (row, tx) => {
      const stored = { agentId: null, revokedAt: null, ...row } as Row;
      rows.push(stored);
      return ask(`insert ${row.kind}`, tx, stored);
    },
    lockRoot: (realmId, treeId, tx) =>
      ask(
        'lock root',
        tx,
        rows.find(
          (row) =>
            row.kind === 'root' &&
            row.realmId === realmId &&
            row.treeId === treeId
        )
      ),
    lockByJti: (realmId, jti, tx) =>
      ask(
        'lock parent',
        tx,
        rows.find((row) => row.realmId === realmId && row.jti === jti)
      ),
    findNode: (_realmId, { treeId, instanceJkt, clientId }, tx) =>
      ask(
        'find node',
        tx,
        rows
          .filter(
            (row) =>
              row.treeId === treeId &&
              row.instanceJkt === instanceJkt &&
              row.clientId === clientId &&
              row.kind !== 'id-jag'
          )
          .at(-1)
      ),
  };
  const fastify = {
    repositories: { agentTokenLedger: ledger },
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
      iat: 1_800_000_000,
      exp: 1_800_000_300,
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
  const from = (parent: Row, kind: 'exchange' | 'id-jag' = 'exchange') => ({
    kind,
    parentJti: parent.jti,
  });
  return { rows, asked, mint, from };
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
    expect(asked).toEqual(['insert root']);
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
      expect(refreshed.parentJti ?? refreshed.parentNodeId).toBe(undefined);
      expect(asked.slice(1)).toEqual(['lock root', 'insert refresh']);
    }
  );

  it("locks the root, then the parent, and copies the root's agent", async () => {
    const { rows, asked, mint, from } = setup();
    const root = await mint({ kind: 'root' });
    (rows[0] as Row).agentId = AGENT_ID;

    const child = await mint(from(root), { proofKey: KEY });
    const refreshed = await mint({ kind: 'refresh' });

    expect([child.agentId, refreshed.agentId]).toEqual([AGENT_ID, AGENT_ID]);
    expect(asked.slice(1, 5)).toEqual([
      'lock root',
      'lock parent',
      'find node',
      'insert spawn',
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
    ['the same key, of another client', { clientId: 'aide', proofKey: KEY }],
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

    it('a token for a key whose node is revoked', async () => {
      const { rows, mint, from } = setup();
      const root = await mint({ kind: 'root' });
      await mint(from(root), { proofKey: KEY });
      revoke(rows[1]);

      await expect(mint(from(root), { proofKey: KEY })).rejects.toThrow(
        TreeEndedError
      );
      expect((await mint(from(root), { proofKey: OTHER_KEY })).kind).toBe(
        'spawn'
      );
    });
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
