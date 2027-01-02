import type { FastifyInstance } from 'fastify';

import { revokeJtis } from './token-revocation';

/**
 * The denylist of the ended tokens of the Authority Trees, written from the ledger
 * (ADR-014 §6, #1702): by the request that ended something (`agent-tree-end.ts`),
 * and again by the `agent-denylist-repair` job.
 */

type Ledger = FastifyInstance['repositories']['agentTokenLedger'];

/** The most tokens one pipeline puts on the denylist. */
export const DENYLIST_PAGE_SIZE = 1000;

/** What {@link denylistRevoked} reads and writes, and for when. */
interface DenylistRun {
  /** The time to judge by what has expired, in epoch ms. */
  readonly now: number;
  /** One tree; every tree without it. */
  readonly tree?: { readonly realmId: string; readonly treeId: string };
  /** The trees of one person; everyone's without it. */
  readonly person?: { readonly realmId: string; readonly userId: string };
  /** The trees of one agent, in place of `tree`. The admin role may read these alone (#1704). */
  readonly agent?: { readonly realmId: string; readonly agentId: string };
  /** Stops it between two pages. */
  readonly signal?: AbortSignal;
}

/**
 * Put every token the ledger has revoked and that has not expired on the denylist
 * for the rest of its life, also one that is there already.
 *
 * @returns how many it wrote
 * @throws Error when the ledger cannot be read or the denylist not be written
 */
export async function denylistRevoked(
  fastify: Pick<FastifyInstance, 'redis' | 'repositories'>,
  { now, tree, person, agent, signal }: DenylistRun
): Promise<number> {
  const ledger = fastify.repositories.agentTokenLedger;
  let written = 0;
  let after: Awaited<ReturnType<Ledger['listRevoked']>>[number] | undefined;
  for (;;) {
    signal?.throwIfAborted();
    const page = { now, after, limit: DENYLIST_PAGE_SIZE };
    const tokens =
      agent === undefined
        ? await ledger.listRevoked({ ...page, tree, person })
        : await ledger.listRevokedOfAgent({ ...page, agent });
    await revokeJtis(
      fastify,
      tokens.map(({ jti, expiresAt, realmId, clientId }) => ({
        jti,
        ttlSeconds: (expiresAt - now) / 1000,
        owner: { realmId, clientId },
      }))
    );
    written += tokens.length;
    if (tokens.length < DENYLIST_PAGE_SIZE) return written;
    after = tokens.at(-1);
  }
}
