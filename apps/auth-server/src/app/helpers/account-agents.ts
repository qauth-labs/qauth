import {
  ForbiddenError,
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import {
  type AgentRootCeiling,
  isWithinRootCeiling,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { AgentHandleConflictError } from './account-operation-errors';
import {
  type AgentAuthorityEndReason,
  endAgentAuthority,
  type EndedAgentAuthority,
} from './agent-authority-end';
import { settleAgent, TREE_END_TRANSACTION } from './agent-tree-end';
import { UnprocessableContentError } from './api-request-errors';
import { inactiveSubjectError } from './token-subject';
import { emitUserEvent, type EventTransaction } from './user-events';
import { assertVerifiedOwner } from './verified-owner';

/**
 * THE AGENTS A PERSON OWNS, as the account API keeps them (#1664; ADR-014 §13,
 * ADR-015 Decisions 3 and 8). Each function acts on an agent of the person the
 * token names and on no other: another person's agent is `NotFoundError`, as one
 * that does not exist.
 *
 * - Only a verified account creates one (`assertVerifiedOwner`).
 * - The handle changes until the agent is bound for the first time, and no two
 *   agents of a realm have one, those that are gone included. The database holds
 *   both rules (migration 0152).
 * - The root ceiling only shrinks here. Raising it takes a passkey (#1723). The
 *   one an agent is created with widens nothing: until it exists, no root can
 *   name it, and a root that names no agent is bounded by its type and the
 *   consent screen alone.
 * - An agent is never deleted by itself. An inactive one roots no new tree, the live ones
 *   end as it is deactivated (`agent-authority-end.ts`, #1704), and its id and its handle
 *   stay taken. It goes with its owner's account alone, once it is inactive or by an
 *   admin's hand (#1715), and its handle stays taken then too. So a person owns a number of them at most
 *   ({@link MAX_AGENTS_PER_PERSON}).
 *
 * A change locks the agent's row first, so the version a caller names is still
 * the stored one at the write, and its event commits with it.
 */

/**
 * The most agents one person owns in a realm, the inactive ones included. A
 * person's list stays short enough to read and to answer, and nobody fills the
 * table or takes the realm's handles one by one.
 */
export const MAX_AGENTS_PER_PERSON = 100;

/** One agent, as the realm stores it. */
export type AgentRecord = NonNullable<
  Awaited<ReturnType<FastifyInstance['repositories']['agents']['findOwned']>>
>;

/** The person the token names, and the client it came through. */
export interface AgentOwner {
  readonly realmId: string;
  readonly userId: string;
  readonly clientId: string | null;
}

/** What a person says of a new agent. */
export interface AgentCreation {
  readonly handle: string;
  readonly displayName: string;
  readonly description?: string | null | undefined;
  readonly profileVisibility?: AgentRecord['profileVisibility'] | undefined;
  readonly rootCeiling?: AgentRootCeiling | undefined;
}

/** A JSON Merge Patch of a root ceiling: `null` takes an adapter away. */
export interface RootCeilingPatch {
  readonly scopes?: string[] | undefined;
  readonly rights?:
    | Record<
        string,
        {
          locations?: string[] | undefined;
          actions?: string[] | undefined;
        } | null
      >
    | undefined;
}

/** A JSON Merge Patch of an agent. What it leaves out stays. */
export interface AgentPatch {
  readonly handle?: string | undefined;
  readonly displayName?: string | undefined;
  readonly description?: string | null | undefined;
  readonly profileVisibility?: AgentRecord['profileVisibility'] | undefined;
  readonly rootCeiling?: RootCeilingPatch | undefined;
}

/** The members a change may set, as the API and the event name them. */
type AgentField = keyof AgentPatch;

/** The ceiling a patch makes of `stored` (RFC 7396). */
function patchedCeiling(
  stored: AgentRootCeiling,
  patch: RootCeilingPatch
): AgentRootCeiling {
  const rights = new Map(Object.entries(stored.rights));
  for (const [adapter, change] of Object.entries(patch.rights ?? {})) {
    if (change === null) {
      rights.delete(adapter);
      continue;
    }
    const held = rights.get(adapter);
    rights.set(adapter, {
      locations: change.locations ?? held?.locations ?? [],
      actions: change.actions ?? held?.actions ?? [],
    });
  }
  return {
    scopes: patch.scopes ?? stored.scopes,
    rights: Object.fromEntries(rights),
  };
}

/**
 * The members of `patch` that change `agent`, with the values to store.
 *
 * @throws UnprocessableContentError for a ceiling that allows what the stored
 *   one does not
 */
function changesOf(
  agent: AgentRecord,
  patch: AgentPatch
): Pick<
  Partial<AgentRecord>,
  'handle' | 'displayName' | 'description' | 'profileVisibility' | 'rootCeiling'
> {
  const { handle, displayName, description, profileVisibility } = patch;
  const rootCeiling =
    patch.rootCeiling === undefined
      ? undefined
      : patchedCeiling(agent.rootCeiling, patch.rootCeiling);
  if (
    rootCeiling !== undefined &&
    !isWithinRootCeiling(rootCeiling, agent.rootCeiling)
  ) {
    throw new UnprocessableContentError(
      [
        {
          pointer: '/rootCeiling',
          message: 'rootCeiling holds more than the agent may ask for now',
          reason: 'not_allowed',
        },
      ],
      'A change of an agent only lowers its root ceiling.'
    );
  }
  return {
    ...(handle === undefined || handle === agent.handle ? {} : { handle }),
    ...(displayName === undefined || displayName === agent.displayName
      ? {}
      : { displayName }),
    ...(description === undefined || description === agent.description
      ? {}
      : { description }),
    ...(profileVisibility === undefined ||
    profileVisibility === agent.profileVisibility
      ? {}
      : { profileVisibility }),
    // Within the stored one, so it is the same while it holds as much.
    ...(rootCeiling === undefined ||
    isWithinRootCeiling(agent.rootCeiling, rootCeiling)
      ? {}
      : { rootCeiling }),
  };
}

/** What the events of `owner`'s agents carry beside their data. */
const eventOptions = (owner: AgentOwner, tx: EventTransaction) =>
  ({
    tx,
    realmId: owner.realmId,
    userId: owner.userId,
    clientId: owner.clientId,
    actor: 'user',
  }) as const;

/** Lock the owner's agent and write `changesFor` it, when there is anything to write. */
async function changeLocked(
  request: FastifyRequest,
  owner: AgentOwner,
  agentId: string,
  tx: EventTransaction,
  changesFor: (agent: AgentRecord) => Partial<AgentRecord>
): Promise<{ readonly agent: AgentRecord; readonly changed: string[] }> {
  const { repositories } = request.server;
  const held = await repositories.agents.lockOwned(
    owner.realmId,
    owner.userId,
    agentId,
    tx
  );
  if (held === undefined) throw new NotFoundError('Agent', agentId);
  const changes = changesFor(held);
  const changed = Object.keys(changes);
  if (changed.length === 0) return { agent: held, changed };
  const agent = await repositories.agents.update(
    owner.realmId,
    agentId,
    changes,
    held.version,
    tx
  );
  // Thrown, so the transaction rolls its failed statement back.
  if (typeof agent === 'string') throw new AgentHandleConflictError(agent);
  if (agent === undefined)
    throw new Error('a locked agent was changed by something else');
  return { agent, changed };
}

/**
 * Create an agent the person owns. It starts active.
 *
 * @throws ForbiddenError when the account is not verified, which is recorded as
 *   `user.agent_ownership_refused`, or owns {@link MAX_AGENTS_PER_PERSON} agents
 * @throws AgentHandleConflictError when another agent of the realm has the
 *   handle, or one that is gone had it last
 */
export async function createOwnAgent(
  request: FastifyRequest,
  owner: AgentOwner,
  creation: AgentCreation
): Promise<AgentRecord> {
  const { realmId, userId } = owner;
  const { server } = request;
  await assertVerifiedOwner(request, { realmId, userId }, 'agent_creation');
  return server.db.transaction(async (tx) => {
    // The account may be on its way out: its deletion holds this lock.
    if (
      !(await server.repositories.userCredentials.lockUser(realmId, userId, tx))
    )
      throw inactiveSubjectError();
    // Under that lock, so creations at the same time count each other.
    const owned = await server.repositories.agents.countByOwner(
      realmId,
      userId,
      tx
    );
    if (owned >= MAX_AGENTS_PER_PERSON)
      throw new ForbiddenError(
        `Agent limit reached: a person owns at most ${MAX_AGENTS_PER_PERSON} agents, the deactivated ones included`
      );
    const agent = await server.repositories.agents.create(
      realmId,
      {
        handle: creation.handle,
        displayName: creation.displayName,
        description: creation.description ?? null,
        ...(creation.profileVisibility === undefined
          ? {}
          : { profileVisibility: creation.profileVisibility }),
        ...(creation.rootCeiling === undefined
          ? {}
          : { rootCeiling: creation.rootCeiling }),
        ownerUserId: userId,
      },
      tx
    );
    if (agent === 'handle_taken') throw new AgentHandleConflictError(agent);
    await emitUserEvent(
      request,
      'urn:qauth:event:user.agent_created:v1-rc.0',
      { agentId: agent.id, handle: agent.handle },
      eventOptions(owner, tx)
    );
    return agent;
  });
}

/**
 * Change an agent of the person by a JSON Merge Patch. One that changes nothing
 * writes nothing and records no event.
 *
 * @param precondition - whether the caller's `If-Match` names this version
 * @throws NotFoundError when the person owns no such agent
 * @throws PreconditionFailedError when `precondition` refuses the stored agent
 * @throws UnprocessableContentError for a ceiling that holds more than it did
 * @throws AgentHandleConflictError for a handle that is taken, or a change of
 *   one that is fixed
 */
export async function changeOwnAgent(
  request: FastifyRequest,
  owner: AgentOwner,
  agentId: string,
  patch: AgentPatch,
  precondition: (agent: AgentRecord) => boolean
): Promise<AgentRecord> {
  return request.server.db.transaction(async (tx) => {
    const { agent, changed } = await changeLocked(
      request,
      owner,
      agentId,
      tx,
      (held) => {
        if (!precondition(held)) throw new PreconditionFailedError();
        return changesOf(held, patch);
      }
    );
    if (changed.length > 0) {
      await emitUserEvent(
        request,
        'urn:qauth:event:user.agent_changed:v1-rc.0',
        {
          agentId: agent.id,
          handle: agent.handle,
          fields: changed as AgentField[],
        },
        eventOptions(owner, tx)
      );
    }
    return agent;
  });
}

/** End what `agent` may do now, by its owner's hand. */
const endByOwner = (
  request: FastifyRequest,
  { userId, clientId }: AgentOwner,
  agent: AgentRecord,
  reason: AgentAuthorityEndReason,
  tx: EventTransaction
): Promise<EndedAgentAuthority> =>
  endAgentAuthority(
    request,
    agent,
    reason,
    { endedBy: `user:${userId}`, actor: 'user', clientId },
    tx
  );

/**
 * End every live tree of an agent of the person (#1704), then put the ended tokens on
 * the denylist and tell the receivers of the ends (`settleAgent`). The agent stays
 * active or inactive as it was.
 *
 * It does the second step also where nothing was left to end: the call before may have
 * failed there, and was answered 503.
 *
 * @throws NotFoundError when the person owns no such agent
 * @throws TemporarilyUnavailableError when the trees have ended and the denylist could
 *   not be written
 */
export async function endOwnAgentAuthority(
  request: FastifyRequest,
  owner: AgentOwner,
  agentId: string
): Promise<EndedAgentAuthority> {
  const { server } = request;
  const { realmId, userId } = owner;
  const ended = await server.db.transaction(async (tx) => {
    const agent = await server.repositories.agents.lockOwned(
      realmId,
      userId,
      agentId,
      tx
    );
    if (agent === undefined) throw new NotFoundError('Agent', agentId);
    return endByOwner(request, owner, agent, 'owner_revocation', tx);
  }, TREE_END_TRANSACTION);
  await settleAgent(server, { realmId, agentId, ownerUserId: userId });
  return ended;
}

/**
 * Make an agent of the person inactive, or active again. One that is already so
 * stays as it is, and no event is recorded.
 *
 * Its live trees end as it is made inactive, in the same transaction, also where it was
 * inactive already: one from before #1704 may have some. Making it active again brings
 * none back.
 *
 * @throws NotFoundError when the person owns no such agent
 * @throws TemporarilyUnavailableError as {@link endOwnAgentAuthority}, once it is
 *   inactive
 */
export async function setOwnAgentActive(
  request: FastifyRequest,
  owner: AgentOwner,
  agentId: string,
  active: boolean
): Promise<AgentRecord> {
  const { server } = request;
  const switched = await server.db.transaction(async (tx) => {
    const { agent, changed } = await changeLocked(
      request,
      owner,
      agentId,
      tx,
      (held) => (held.active === active ? {} : { active })
    );
    if (changed.length > 0) {
      await emitUserEvent(
        request,
        active
          ? 'urn:qauth:event:user.agent_reactivated:v1-rc.0'
          : 'urn:qauth:event:user.agent_deactivated:v1-rc.0',
        { agentId: agent.id, handle: agent.handle },
        eventOptions(owner, tx)
      );
    }
    if (!active)
      await endByOwner(request, owner, agent, 'agent_deactivated', tx);
    return agent;
  }, TREE_END_TRANSACTION);
  if (!active)
    await settleAgent(server, {
      realmId: owner.realmId,
      agentId,
      ownerUserId: owner.userId,
    });
  return switched;
}
