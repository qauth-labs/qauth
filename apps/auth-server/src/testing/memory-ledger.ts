import type { FastifyInstance } from 'fastify';

/**
 * TEST SUPPORT — the ledger of an Authority Tree's tokens in memory (ADR-014 §2),
 * for the suites that need its answers and not its locks. It reads as
 * `createAgentTokenLedgerRepository` does; that one's own suite holds the SQL.
 */

export type Ledger = FastifyInstance['repositories']['agentTokenLedger'];
export type LedgerRow = NonNullable<Awaited<ReturnType<Ledger['findByJti']>>>;

export interface MemoryLedger {
  /** Every row, in the order they were written. */
  readonly rows: LedgerRow[];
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
    | 'listRevoked'
  >;
}

/** A ledger that holds no row yet. `onCall` hears each call: what it is, and the transaction it is in. */
export function memoryLedger(
  onCall: (what: string, tx: unknown) => void = () => undefined
): MemoryLedger {
  const rows: LedgerRow[] = [];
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
  return {
    rows,
    ledger: {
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
            ancestors: above.map(({ jti, clientId, issuedAt }) => ({
              jti,
              clientId,
              issuedAt,
            })),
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
            revoked: tokens.some((row) => row.revokedAt !== null),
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
      endTree: (ending, tx) => {
        const { realmId, treeId, nodeId, endedBy, reason } = ending;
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
            revokedAt: Date.now(),
            revokedBy: endedBy,
            revokeReason: reason,
          });
        return answer('end tree', tx, marked.length);
      },
      listRevoked: ({ now, tree, after, limit }, tx) => {
        const revoked = rows
          .filter(
            (row) =>
              row.revokedAt !== null &&
              row.expiresAt > now &&
              (tree === undefined ||
                (row.realmId === tree.realmId && row.treeId === tree.treeId))
          )
          .sort(
            (a, b) => a.expiresAt - b.expiresAt || (a.jti < b.jti ? -1 : 1)
          );
        const from =
          after === undefined
            ? 0
            : revoked.findIndex((row) => row.jti === after.jti) + 1;
        return answer(
          'list revoked',
          tx,
          revoked
            .slice(from, from + limit)
            .map(({ jti, realmId, clientId, expiresAt }) => ({
              jti,
              realmId,
              clientId,
              expiresAt,
            }))
        );
      },
    },
  };
}
