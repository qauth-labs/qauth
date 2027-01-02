import {
  AGENT_END_REASONS,
  type EventDataOf,
  type EventEnvelope,
  UNKNOWN_AGENT_END_REASON,
} from '@qauth-labs/shared-events';
import type { FastifyInstance } from 'fastify';

import type { UserEvent } from './user-events';

/**
 * WHO IS TOLD THAT AUTHORITY IN AN AUTHORITY TREE ENDED (ADR-014 §6, #1736): each
 * row of `agent_tree_ends` becomes security events once, which the event store
 * delivers, as CAEP `session-revoked` to the receivers of shared signals among others.
 *
 * The function `agent_tree_end` writes the row in the transaction of the end, whoever
 * ended it: a request, a trigger of the database, another role. So the row is what
 * says that someone has to be told. Its events and its mark commit together: a
 * process that stops in between leaves the row, and the next look finds it.
 *
 * It only shortens the time until a receiver stops trusting a token. Nothing waits
 * for it, and no request fails by it.
 */

type Repositories = FastifyInstance['repositories'];

/** An end, as the ledger says what it was. */
export type AnnouncedEnd = NonNullable<
  Awaited<ReturnType<Repositories['agentTokenLedger']['markAnnounced']>>
>;

/** What {@link announceEnds} reads and writes. */
type Announcer = Pick<FastifyInstance, 'db' | 'log' | 'repositories'>;

/** Whose ends: those in one tree, or in the trees of one person; every one without either. */
type Whose = Pick<
  Parameters<Repositories['agentTokenLedger']['listUnannounced']>[0],
  'tree' | 'person'
>;

/** How many ends one look finds, and the most that a request tells of itself. */
export const ANNOUNCEMENT_PAGE_SIZE = 100;

/** How long a request waits while it tells of its ends, in ms. */
const REQUEST_ANNOUNCES_MS = 1000;

type EndData = EventDataOf<'urn:qauth:event:agent.tree_revoked:v1-rc.0'>;
type EndEvent = UserEvent<
  | 'urn:qauth:event:agent.tree_revoked:v1-rc.0'
  | 'urn:qauth:event:agent.node_revoked:v1-rc.0'
>;

/**
 * By whose hand it ended. The row names a hand where someone named the tree or the
 * node. Where the database ended it with what the tree lives on, the row has
 * `system`, and the reason says whether that was the person's own doing: where
 * somebody else withdraws a consent, the row names them (`consent-management.ts`).
 */
function handOf({ endedBy, reason, userId }: AnnouncedEnd): {
  readonly endedBy: EndData['endedBy'];
  readonly actor?: NonNullable<EventEnvelope['actor']>;
} {
  const [kind = '', ...rest] = endedBy.split(':');
  const id = rest.join(':');
  switch (kind) {
    case 'user':
    case 'client':
      return { endedBy: kind, actor: { type: kind, id } };
    case 'admin':
      // Who it was is in the event of the admin operation: an admin may be a service
      // account, which is no person, and the row does not say so.
      return { endedBy: kind };
    case 'node':
      // A node is known by its id in the tree, which is none of a client or a person.
      return { endedBy: kind };
    default:
      return reason === 'consent_revoked'
        ? { endedBy: 'user', actor: { type: 'user', id: userId } }
        : { endedBy: 'system', actor: { type: 'system' } };
  }
}

/** An `UPDATE` by hand may have left any text, which no event repeats. */
const reasonOf = (reason: string): EndData['reason'] =>
  AGENT_END_REASONS.find((known) => known === reason) ??
  UNKNOWN_AGENT_END_REASON;

/**
 * The events of one end: one for a tree. For a node, one for each of its tokens that
 * another token may name as the one it was made from, and none when all of them had
 * expired, since nothing under it was live then.
 */
export function eventsOfEnd(end: AnnouncedEnd): EndEvent[] {
  const { realmId, treeId, userId, wholeTree, nodeTokens } = end;
  const { endedBy, actor } = handOf(end);
  const about = {
    realm: realmId,
    subject: { type: 'user', id: userId },
    ...(actor === undefined ? {} : { actor }),
  } as const;
  const data = { treeId, endedBy, reason: reasonOf(end.reason) };
  return wholeTree
    ? [{ ...about, type: 'urn:qauth:event:agent.tree_revoked:v1-rc.0', data }]
    : nodeTokens.map((jti) => ({
        ...about,
        type: 'urn:qauth:event:agent.node_revoked:v1-rc.0',
        data: { ...data, jti },
      }));
}

/** Store the events of one end and mark it, in one transaction. `false` when it is marked already. */
function announceEnd(
  { db, repositories }: Pick<Announcer, 'db' | 'repositories'>,
  id: string
): Promise<boolean> {
  return db.transaction(async (tx) => {
    const end = await repositories.agentTokenLedger.markAnnounced(
      id,
      Date.now(),
      tx
    );
    if (end === undefined) return false;
    for (const event of eventsOfEnd(end))
      await repositories.events.emit(tx, event, { at: end.endedAt });
    return true;
  });
}

/**
 * Tell of every end nobody was told of yet, the oldest first, each in a transaction
 * of its own: one that fails keeps no other from being told of.
 *
 * @param goesOn - asked before each end; it stops at the first `false`
 * @returns how many it told of
 * @throws Error once it is through, when it could not tell of some; the first
 *   failure is its `cause`
 */
export async function announceEnds(
  fastify: Pick<Announcer, 'db' | 'repositories'>,
  whose: Whose,
  goesOn: () => boolean
): Promise<number> {
  const agentTokenLedger = fastify.repositories.agentTokenLedger;
  const failures: unknown[] = [];
  let announced = 0;
  let after: Parameters<typeof agentTokenLedger.listUnannounced>[0]['after'];
  for (;;) {
    const ends = await agentTokenLedger.listUnannounced({
      ...whose,
      after,
      limit: ANNOUNCEMENT_PAGE_SIZE,
    });
    let stopped = false;
    for (const { id } of ends) {
      stopped = !goesOn();
      if (stopped) break;
      try {
        if (await announceEnd(fastify, id)) announced += 1;
      } catch (error) {
        failures.push(error);
      }
    }
    if (stopped || ends.length < ANNOUNCEMENT_PAGE_SIZE) break;
    after = ends.at(-1);
  }
  if (failures.length > 0) {
    throw new Error(
      `${String(failures.length)} end(s) in Authority Trees could not be told of`,
      { cause: failures[0] }
    );
  }
  return announced;
}

/** Whose ends a request tells of: those in one tree, or in the trees of one person. */
type Own = Required<Pick<Whose, 'tree'>> | Required<Pick<Whose, 'person'>>;

/**
 * {@link announceEnds} for the request that ended something, after its commit. It
 * never throws, and the request waits for it a second at most, however many trees it
 * ended: an end has an event for each live token of its node, and no agent may hold up
 * the person who ends it. It begins with {@link ANNOUNCEMENT_PAGE_SIZE} ends at most.
 * One that it is at when the second is over goes on behind the answer, and what it
 * leaves, the `agent-end-announcement` job does.
 */
export async function announceOwnEnds(
  fastify: Announcer,
  own: readonly Own[]
): Promise<void> {
  const until = Date.now() + REQUEST_ANNOUNCES_MS;
  let left = ANNOUNCEMENT_PAGE_SIZE;
  const mayGoOn = () => left > 0 && Date.now() < until;
  const telling = async () => {
    for (const whose of own) {
      if (!mayGoOn()) return;
      try {
        await announceEnds(fastify, whose, () => mayGoOn() && left-- > 0);
      } catch (err) {
        fastify.log.warn(
          { err },
          'Could not tell the receivers of an end in an Authority Tree; the agent-end-announcement job does it.'
        );
      }
    }
  };
  let timer: NodeJS.Timeout | undefined;
  const waited = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, REQUEST_ANNOUNCES_MS);
  });
  await Promise.race([telling(), waited]).finally(() => clearTimeout(timer));
}
