import {
  SPAWN_ASSERTION_REPLAY_SECONDS,
  type SpawnAssertionCheck,
  SpawnAssertionError,
  type VerifiedSpawnAssertion,
  verifySpawnAssertion,
} from '@qauth-labs/fastify-plugin-dpop';
import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import { REDIS_KEYS } from '../constants/redis-keys';
import { isTreeAgentType } from './agent-type';
import { REPLAY_STORE_RETRY_AFTER_SECONDS } from './client-assertion';
import type { OAuthClientLike } from './client-auth';

/**
 * GATE 3d of a token exchange, as far as the spawn assertion goes (ADR-014 §4,
 * #1694): the statement by which an agent starts another under a key of that
 * one's own. What the tree itself has to say, the node and its limits, is in
 * `agent-token-ledger.ts`, and the format in `@qauth-labs/server-dpop`.
 */

/** The `error_description` of an assertion that fails a check: which one is for the event alone. */
const ASSERTION_REFUSED = 'spawn_assertion is not accepted';

/** Why an exchange may not use its spawn assertion. Answered `invalid_request`. */
export class SpawnAssertionRefusedError extends Error {
  /** The `reason` of the event. */
  readonly reason: string;

  constructor(reason: string, description = ASSERTION_REFUSED) {
    super(description);
    this.name = 'SpawnAssertionRefusedError';
    this.reason = reason;
  }
}

/** The exchange a spawn assertion came with. */
export interface SpawnExchange {
  /** The parameter as the request has it. */
  readonly assertion: unknown;
  readonly hasActorToken: boolean;
  /** Whether the request has `authorization_details` of its own. */
  readonly hasAuthorizationDetails: boolean;
  /** The issuer identifier of the realm. */
  readonly issuer: string;
  readonly subject: {
    readonly token: string;
    readonly clientId?: string | undefined;
    readonly cnf?: { readonly jkt: string } | undefined;
  };
  readonly clientId: string;
  /** The thumbprint of the key the request proved. */
  readonly proofKey: string | undefined;
}

/**
 * Hold a spawn assertion to its exchange. It is taken for a move from the key the
 * subject token is bound to, to another key, and for nothing else: it says nothing
 * of a token that is bound to no key, and narrowing under the token's own key
 * needs none.
 *
 * @throws {SpawnAssertionRefusedError} for the first check that fails
 */
export async function checkSpawnAssertion(
  fastify: FastifyInstance,
  {
    assertion,
    hasActorToken,
    hasAuthorizationDetails,
    issuer,
    subject,
    clientId,
    proofKey,
  }: SpawnExchange
): Promise<VerifiedSpawnAssertion> {
  if (hasActorToken)
    throw new SpawnAssertionRefusedError(
      'spawn_assertion_with_actor_token',
      'spawn_assertion is not taken beside an actor_token'
    );
  // The parent says what its child is to do, in the assertion alone (#1710).
  if (hasAuthorizationDetails)
    throw new SpawnAssertionRefusedError(
      'spawn_assertion_with_authorization_details',
      'authorization_details is not taken beside a spawn_assertion, which has its own'
    );
  if (subject.cnf === undefined || proofKey === undefined)
    throw new SpawnAssertionRefusedError(
      'spawn_assertion_subject_token_unbound',
      'spawn_assertion is not taken with a subject_token that is bound to no key'
    );
  if (subject.cnf.jkt === proofKey)
    throw new SpawnAssertionRefusedError(
      'spawn_assertion_under_own_key',
      'spawn_assertion is not taken under the key of the subject_token'
    );
  // A parameter given twice arrives as a list.
  if (typeof assertion !== 'string')
    throw new SpawnAssertionRefusedError('spawn_assertion_malformed');
  const check: SpawnAssertionCheck = {
    assertion,
    issuer,
    parent: {
      clientId: subject.clientId,
      thumbprint: subject.cnf.jkt,
      accessToken: subject.token,
    },
    child: { clientId, thumbprint: proofKey },
  };
  try {
    return await verifySpawnAssertion(check, {
      algorithms: fastify.dpop?.algorithms,
    });
  } catch (error) {
    if (!(error instanceof SpawnAssertionError)) throw error;
    throw new SpawnAssertionRefusedError(
      `spawn_assertion_${error.reason.replaceAll('-', '_')}`
    );
  }
}

/**
 * Whether the operator lets agents of the parent's type start `child`: an agent
 * type that the `spawn_allowlist` of the parent's names, now and not at the
 * consent. A type starts its own only when its list names itself. A list counts
 * for agent types alone, as it does for the `aud` of a root (`spawningOf`).
 */
export async function mayStart(
  fastify: FastifyInstance,
  realmId: string,
  parentClientId: string | undefined,
  child: OAuthClientLike
): Promise<boolean> {
  if (parentClientId === undefined || !isTreeAgentType(child)) return false;
  const parent =
    parentClientId === child.clientId
      ? child
      : await fastify.repositories.oauthClients.findByClientId(
          realmId,
          parentClientId
        );
  return (
    parent !== undefined &&
    isTreeAgentType(parent) &&
    (parent.spawnAllowlist ?? []).includes(child.clientId)
  );
}

/**
 * The agent types in `audience` that a token of `child`, made from one of
 * `parentClientId`, may not name when it is one the child got to start with and not one
 * it narrowed (ADR-014 §4, #1700): a type that its own `spawn_allowlist` leaves out. So
 * an agent never holds a token that says it may start what {@link mayStart} would refuse
 * it. And a type that the parent's list leaves out (#1787), whose `aud` may name one all
 * the same, from the `audience` an operator gave it: what an agent may not start, no
 * agent below it starts.
 *
 * Its own type is none of them: with it in the `aud`, the child narrows its token.
 * Nor is a value that names no agent type of the realm, which is a resource. None
 * for a client that is no agent type, which has no list, and a parent that is none
 * leaves it to the list of the child.
 */
export async function typesOutsideTheLists(
  fastify: FastifyInstance,
  realmId: string,
  parentClientId: string | undefined,
  child: OAuthClientLike,
  audience: readonly string[]
): Promise<readonly string[]> {
  if (!isTreeAgentType(child)) return [];
  const types = await fastify.repositories.oauthClients.agentTypesAmong(
    realmId,
    audience.filter((value) => value !== child.clientId)
  );
  if (types.length === 0) return [];
  const parent =
    parentClientId === undefined || parentClientId === child.clientId
      ? undefined
      : await fastify.repositories.oauthClients.findByClientId(
          realmId,
          parentClientId
        );
  const lists = [child, parent]
    .filter((client) => isTreeAgentType(client))
    .map((client) => client?.spawnAllowlist ?? []);
  return types
    .map(({ clientId }) => clientId)
    .filter((type) => !lists.every((list) => list.includes(type)));
}

/**
 * Use the assertion up, so that it starts one agent and no second. Called last of
 * all, in the transaction that records the token: a request that is refused, or
 * whose row cannot be written, has spent nothing, and one that finds the assertion
 * used writes no row.
 *
 * @throws {SpawnAssertionRefusedError} when it was used before
 * @throws {TemporarilyUnavailableError} when the store does not answer, so whether
 *   it was used cannot be told: no refusal, and the same assertion works later
 */
export async function spendSpawnAssertion(
  fastify: FastifyInstance,
  { thumbprint, claims }: VerifiedSpawnAssertion
): Promise<void> {
  let stored: string | null;
  try {
    stored = await fastify.redis.set(
      REDIS_KEYS.SPAWN_ASSERTION_JTI(thumbprint, claims.jti),
      '1',
      'EX',
      SPAWN_ASSERTION_REPLAY_SECONDS,
      'NX'
    );
  } catch {
    throw new TemporarilyUnavailableError(REPLAY_STORE_RETRY_AFTER_SECONDS, {
      reason: 'spawn_assertion_replay_store_unavailable',
      clientId: claims.sub,
    });
  }
  if (stored !== 'OK')
    throw new SpawnAssertionRefusedError('spawn_assertion_replayed');
}
