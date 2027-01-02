import type { FastifyInstance } from 'fastify';

/**
 * TEST SUPPORT — the ledger of an Authority Tree's tokens in memory (ADR-014 §2),
 * for the suites that need its answers and not its locks. It reads as
 * `createAgentTokenLedgerRepository` does; that one's own suite holds the SQL.
 */

export type Ledger = FastifyInstance['repositories']['agentTokenLedger'];
export type LedgerRow = NonNullable<Awaited<ReturnType<Ledger['findByJti']>>>;

type Tree = Awaited<ReturnType<Ledger['pageTrees']>>[number];
type Node = Awaited<ReturnType<Ledger['pageNodes']>>['nodes'][number];

/** `REPLACED_TOKEN_REASON` of the database: one token was replaced, and its node goes on. */
const REPLACED_TOKEN_REASON = 'refresh_repeated' satisfies NonNullable<
  LedgerRow['revokeReason']
>;

export interface MemoryLedger {
  /** Every row, in the order they were written. */
  readonly rows: LedgerRow[];
  /** What a live refresh token of a tree says of its family, by tree. An end of the tree takes it away. */
  readonly families: Map<string, NonNullable<Tree['refreshFamily']>>;
  readonly ledger: Pick<
    Ledger,
    | 'insert'
    | 'findByJti'
    | 'findPath'
    | 'findRoot'
    | 'findNode'
    | 'countLiveNodes'
    | 'lockByJti'
    | 'lockRoot'
    | 'endTree'
    | 'endTreesOf'
    | 'endTreesOfAgent'
    | 'countLiveTreesOfAgents'
    | 'countLiveOfAgent'
    | 'pageLiveTreesOfAgent'
    | 'findUnusedRefresh'
    | 'revokeUnusedRefresh'
    | 'describeEnd'
    | 'listRevoked'
    | 'listRevokedOfAgent'
    | 'listUnannounced'
    | 'pageTrees'
    | 'findTree'
    | 'pageNodes'
    | 'pageNodeTokens'
  >;
}

/** A ledger that holds no row yet. `onCall` hears each call: what it is, and the transaction it is in. */
export function memoryLedger(
  onCall: (what: string, tx: unknown) => void = () => undefined
): MemoryLedger {
  const rows: LedgerRow[] = [];
  const families: MemoryLedger['families'] = new Map();
  const byJti = (realmId: string, jti: string) =>
    rows.find((row) => row.realmId === realmId && row.jti === jti);
  const ofTree = (realmId: string, treeId: string) =>
    rows.filter((row) => row.realmId === realmId && row.treeId === treeId);
  const rootOf = (realmId: string, treeId: string) =>
    ofTree(realmId, treeId).find((row) => row.kind === 'root');
  const answer = <T>(what: string, tx: unknown, value: T): Promise<T> => {
    onCall(what, tx);
    return Promise.resolve(value);
  };
  /** Newest first; of two with one time the greater id, as the database has it. */
  const newestFirst = (a: LedgerRow, b: LedgerRow) =>
    b.issuedAt - a.issuedAt || (a.jti < b.jti ? 1 : -1);
  const isLive = (now: number) => (row: LedgerRow) =>
    row.revokedAt === null && row.expiresAt > now;
  /** A row that says whether its node has ended: not that of a token a repeated refresh replaced. */
  const saysOfNode = (row: LedgerRow) =>
    row.revokeReason !== REPLACED_TOKEN_REASON;
  const unusedRefresh = (realmId: string, jti: string) => {
    const row = byJti(realmId, jti);
    return row?.kind === 'refresh' &&
      row.revokedAt === null &&
      !rows.some(({ parentJti }) => parentJti === jti)
      ? row
      : undefined;
  };
  const lastExpiry = (of: readonly LedgerRow[]) =>
    Math.max(...of.map((row) => row.expiresAt));

  const treesOf = ({
    realmId,
    userId,
    now,
  }: Parameters<Ledger['findTree']>[0]): Tree[] =>
    rows
      .filter(
        (row) =>
          row.kind === 'root' &&
          row.realmId === realmId &&
          row.userId === userId
      )
      .map((root): Tree => {
        const tokens = ofTree(realmId, root.treeId);
        const live = tokens.filter(isLive(now));
        const refreshFamily = families.get(root.treeId) ?? null;
        const goesOn = live.length > 0 || refreshFamily !== null;
        return {
          treeId: root.treeId,
          clientId: root.clientId,
          sessionRef: root.sessionRef ?? null,
          agent:
            typeof root.agentId === 'string'
              ? {
                  id: root.agentId,
                  handle: 'release-bot',
                  displayName: 'Release bot',
                }
              : null,
          state:
            root.revokedAt !== null ? 'ended' : goesOn ? 'live' : 'expired',
          liveNodes: new Set(
            live.filter((row) => row.kind !== 'id-jag').map((row) => row.nodeId)
          ).size,
          startedAt: root.issuedAt,
          endedAt: root.revokedAt ?? (goesOn ? null : lastExpiry(tokens)),
          refreshFamily,
        };
      });

  const nodesOf = (
    realmId: string,
    treeId: string,
    now: number,
    newest: number
  ): Node[] => {
    const inTree = ofTree(realmId, treeId);
    return [...new Set(inTree.map((row) => row.nodeId))].map((nodeId): Node => {
      const tokens = inTree.filter((row) => row.nodeId === nodeId);
      const sorted = [...tokens].sort(newestFirst);
      const saying = sorted.filter(saysOfNode);
      const named = saying.find((row) => row.kind !== 'narrow') ?? saying[0];
      if (named === undefined) throw new Error('a node has a token');
      const live = tokens.some(isLive(now));
      return {
        nodeId,
        parentNodeId: named.parentNodeId === nodeId ? null : named.parentNodeId,
        clientId: named.clientId,
        instanceJkt: named.instanceJkt ?? null,
        depth: named.depth,
        scope: named.scope,
        authorizationDetails: named.authorizationDetails ?? null,
        state: named.revokedAt !== null ? 'ended' : live ? 'live' : 'expired',
        startedAt: Math.min(...tokens.map((row) => row.issuedAt)),
        endedAt: named.revokedAt ?? (live ? null : lastExpiry(tokens)),
        endedBy: named.revokedBy ?? null,
        endReason: (named.revokeReason ?? null) as Node['endReason'],
        tokens: sorted.slice(0, newest),
        tokenCount: tokens.length,
      };
    });
  };

  const describe = ({
    realmId,
    treeIds,
    endedBy,
    at,
  }: Parameters<Ledger['describeEnd']>[0]) => {
    const ended = treeIds
      .flatMap((treeId) => ofTree(realmId, treeId))
      .filter((row) => row.revokedAt === at && row.revokedBy === endedBy);
    return {
      nodes: new Set(ended.map((row) => row.nodeId)).size,
      lastExpiresAt: ended.length === 0 ? null : lastExpiry(ended),
    };
  };

  /** Mark what `ending` ends; how many rows it marked. */
  const end = (ending: Parameters<Ledger['endTree']>[0]): number => {
    const { realmId, treeId, nodeId, endedBy, reason } = ending;
    const { at = Date.now() } = ending;
    const rows = ofTree(realmId, treeId);
    const root = rootOf(realmId, treeId);
    const ended = new Set([nodeId]);
    for (let size = 0; size !== ended.size;) {
      size = ended.size;
      for (const row of rows)
        if (ended.has(row.parentNodeId ?? undefined)) ended.add(row.nodeId);
    }
    const whole = nodeId === undefined || nodeId === root?.nodeId;
    const marked = rows.filter(
      (row) =>
        root !== undefined &&
        row.revokedAt === null &&
        (whole || ended.has(row.nodeId))
    );
    for (const row of marked)
      Object.assign(row, {
        revokedAt: at,
        revokedBy: endedBy,
        revokeReason: reason,
      });
    if (whole && root !== undefined) families.delete(treeId);
    return marked.length;
  };

  /** The live trees that root in the agent, by their id. */
  const liveTreesOfAgent = (realmId: string, agentId: string, now: number) =>
    rows
      .filter(
        (row) =>
          row.kind === 'root' &&
          row.realmId === realmId &&
          row.agentId === agentId &&
          row.revokedAt === null &&
          (ofTree(realmId, row.treeId).some(isLive(now)) ||
            families.has(row.treeId))
      )
      .map(({ treeId }) => treeId)
      .sort();

  /** The same trees as an admin sees them, newest first. */
  const shownTreesOfAgent = ({
    realmId,
    agentId,
    now,
    ssoMaxLifespan,
  }: Parameters<Ledger['pageLiveTreesOfAgent']>[0]) =>
    liveTreesOfAgent(realmId, agentId, now)
      .flatMap((treeId) =>
        treesOf({
          realmId,
          userId: rootOf(realmId, treeId)?.userId ?? '',
          now,
          ssoMaxLifespan,
        }).filter((tree) => tree.treeId === treeId)
      )
      .map(({ treeId, clientId, startedAt, liveNodes, refreshFamily }) => ({
        treeId,
        clientId,
        startedAt,
        liveNodes,
        refreshFamily,
      }))
      .sort(
        (a, b) => b.startedAt - a.startedAt || (a.treeId < b.treeId ? 1 : -1)
      );

  /** The rows of `sorted` after the one `is` finds, or all of them when there is no such. */
  const following = <T>(sorted: readonly T[], is?: (row: T) => boolean): T[] =>
    sorted.slice(is === undefined ? 0 : sorted.findIndex(is) + 1);

  /** A page of the revoked tokens that have not expired, of those `is` takes. */
  const revokedPage = (
    {
      now,
      after,
      limit,
    }: Pick<Parameters<Ledger['listRevoked']>[0], 'now' | 'after' | 'limit'>,
    is: (row: LedgerRow) => boolean
  ) =>
    following(
      rows
        .filter(
          (row) => row.revokedAt !== null && row.expiresAt > now && is(row)
        )
        .sort((a, b) => a.expiresAt - b.expiresAt || (a.jti < b.jti ? -1 : 1)),
      after && ((row) => row.jti === after.jti)
    )
      .slice(0, limit)
      .map(({ jti, realmId, clientId, expiresAt }) => ({
        jti,
        realmId,
        clientId,
        expiresAt,
      }));

  return {
    rows,
    families,
    ledger: {
      findTree: (of, treeId, tx) =>
        answer(
          'find tree',
          tx,
          treesOf(of).find((tree) => tree.treeId === treeId)
        ),
      pageTrees: (of, { limit, after }, tx) =>
        answer(
          'page trees',
          tx,
          following(
            treesOf(of).sort(
              (a, b) =>
                Number(b.state === 'live') - Number(a.state === 'live') ||
                b.startedAt - a.startedAt ||
                (a.treeId < b.treeId ? 1 : -1)
            ),
            after && ((tree) => tree.treeId === after.treeId)
          ).slice(0, limit)
        ),
      pageNodes: (realmId, treeId, { now, limit, tokens, after }, tx) => {
        const nodes = nodesOf(realmId, treeId, now, tokens).sort(
          (a, b) =>
            a.depth - b.depth ||
            a.startedAt - b.startedAt ||
            (a.nodeId < b.nodeId ? -1 : 1)
        );
        return answer('page nodes', tx, {
          nodes: following(
            nodes,
            after && ((node) => node.nodeId === after.nodeId)
          ).slice(0, limit),
          total: nodes.length,
        });
      },
      pageNodeTokens: (realmId, { treeId, nodeId }, { limit, after }, tx) =>
        answer(
          'page tokens',
          tx,
          following(
            ofTree(realmId, treeId)
              .filter((row) => row.nodeId === nodeId)
              .sort(newestFirst),
            after && ((row) => row.jti === after.jti)
          ).slice(0, limit)
        ),
      describeEnd: (ended, tx) => answer('describe end', tx, describe(ended)),
      insert: (row, tx) => {
        const stored = {
          agentId: null,
          parentNodeId: null,
          revokedAt: null,
          ...row,
        } as LedgerRow;
        rows.push(stored);
        return answer(`insert ${row.kind}`, tx, stored);
      },
      findByJti: (realmId, jti, tx) =>
        answer('find parent', tx, byJti(realmId, jti)),
      lockByJti: (realmId, jti, tx) =>
        answer('lock parent', tx, byJti(realmId, jti)),
      findPath: (realmId, jti, tx) => {
        const token = byJti(realmId, jti);
        const above: LedgerRow[] = [];
        for (let row = token; typeof row?.parentJti === 'string';) {
          row = byJti(realmId, row.parentJti);
          if (row !== undefined) above.unshift(row);
        }
        const path = token === undefined ? [] : [...above, token];
        const started = path
          .map(({ kind }) => kind === 'narrow')
          .lastIndexOf(false);
        return answer(
          'find path',
          tx,
          token && {
            nodeId: token.nodeId,
            parentJti: token.parentJti ?? null,
            depth: token.depth,
            revokedAt: token.revokedAt,
            agentId: token.agentId ?? null,
            ancestors: above.map(
              ({ jti, clientId, instanceJkt, scope, issuedAt }) => ({
                jti,
                clientId,
                instanceJkt: instanceJkt ?? null,
                scope,
                issuedAt,
              })
            ),
            nodeIds: [...new Set(path.map(({ nodeId }) => nodeId))],
            narrows: path.length - 1 - started,
          }
        );
      },
      findRoot: (realmId, treeId, tx) =>
        answer('find root', tx, rootOf(realmId, treeId)),
      lockRoot: (realmId, treeId, tx) =>
        answer('lock root', tx, rootOf(realmId, treeId)),
      findNode: (realmId, { treeId, instanceJkt }, tx) => {
        const tokens = ofTree(realmId, treeId).filter(
          (row) => row.instanceJkt === instanceJkt && row.kind !== 'id-jag'
        );
        const named =
          tokens.filter((row) => row.kind !== 'narrow').at(-1) ?? tokens.at(-1);
        return answer(
          'find node',
          tx,
          named && {
            nodeId: named.nodeId,
            clientId: named.clientId,
            parentNodeId: named.parentNodeId,
            depth: named.depth,
            revoked: tokens.some(
              (row) => row.revokedAt !== null && saysOfNode(row)
            ),
            expiresAt: Math.max(...tokens.map((row) => row.expiresAt)),
          }
        );
      },
      countLiveNodes: (realmId, treeId, now, tx) =>
        answer(
          'count nodes',
          tx,
          new Set(
            ofTree(realmId, treeId)
              .filter(
                (row) =>
                  row.kind !== 'id-jag' &&
                  row.revokedAt === null &&
                  row.expiresAt > now
              )
              .map((row) => row.nodeId)
          ).size
        ),
      // It keeps no record of an end, so there is never one to tell of.
      listUnannounced: () => Promise.resolve([]),
      endTree: (ending, tx) => answer('end tree', tx, end(ending)),
      endTreesOf: ({ userId, at, ...ending }, tx) => {
        const { realmId, endedBy } = ending;
        const treeIds = treesOf({
          realmId,
          userId,
          now: at,
          ssoMaxLifespan: null,
        })
          .filter(({ state }) => state === 'live')
          .map(({ treeId }) => treeId);
        for (const treeId of treeIds) end({ ...ending, treeId, at });
        return answer('end trees', tx, {
          trees: treeIds.length,
          ...describe({ realmId, treeIds, endedBy, at }),
        });
      },
      endTreesOfAgent: ({ agentId, at, ...ending }, tx) => {
        const { realmId, endedBy } = ending;
        const treeIds = liveTreesOfAgent(realmId, agentId, at);
        for (const treeId of treeIds) end({ ...ending, treeId, at });
        return answer('end trees of agent', tx, {
          trees: treeIds.length,
          ...describe({ realmId, treeIds, endedBy, at }),
        });
      },
      countLiveTreesOfAgents: ({ realmId, now }, agentIds, tx) =>
        answer(
          'count trees of agents',
          tx,
          new Map(
            agentIds.map((id) => [
              id,
              liveTreesOfAgent(realmId, id, now).length,
            ])
          )
        ),
      countLiveOfAgent: (of, tx) => {
        const trees = shownTreesOfAgent(of);
        return answer('count live of agent', tx, {
          trees: trees.length,
          nodes: trees.reduce((sum, { liveNodes }) => sum + liveNodes, 0),
        });
      },
      pageLiveTreesOfAgent: (of, { limit, after }, tx) =>
        answer(
          'page live trees of agent',
          tx,
          following(
            shownTreesOfAgent(of),
            after && (({ treeId }) => treeId === after.id)
          ).slice(0, limit)
        ),
      findUnusedRefresh: (realmId, jti, tx) =>
        answer('find unused refresh', tx, unusedRefresh(realmId, jti)),
      revokeUnusedRefresh: (realmId, jti, tx) => {
        const row = unusedRefresh(realmId, jti);
        if (row !== undefined)
          Object.assign(row, {
            revokedAt: Date.now(),
            revokedBy: 'system',
            revokeReason: REPLACED_TOKEN_REASON,
          });
        return answer('revoke unused refresh', tx, row !== undefined);
      },
      listRevoked: ({ tree, person, ...page }, tx) =>
        answer(
          'list revoked',
          tx,
          revokedPage(
            page,
            (row) =>
              (tree === undefined ||
                (row.realmId === tree.realmId && row.treeId === tree.treeId)) &&
              (person === undefined ||
                (row.realmId === person.realmId &&
                  row.userId === person.userId))
          )
        ),
      listRevokedOfAgent: ({ agent, ...page }, tx) =>
        answer(
          'list revoked of agent',
          tx,
          revokedPage(
            page,
            (row) =>
              row.realmId === agent.realmId && row.agentId === agent.agentId
          )
        ),
    },
  };
}
