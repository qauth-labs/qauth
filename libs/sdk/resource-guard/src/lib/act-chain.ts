/**
 * The RFC 8693 `act` (actor) chain of a delegated access token (#667,
 * ADR-007 §2, ADR-014 §3).
 *
 * A token exchanged on someone's behalf names its current actor in `act`,
 * and each earlier actor in a nested `act`, the least recent deepest
 * (RFC 8693 §4.1). QAuth puts an agent's `client_id` in `sub`. While its
 * Authority Tree is on it also names the realm's issuer in `iss`, and says in
 * `sub_profile` that the actor is an AI agent; an actor from before, and every
 * agent of a server with the tree off, has its `sub` alone. So an `iss` does not
 * tell an admin's act-chain token from an agent's: the `client_id` beside the
 * admin's `sub` does, and only QAuth's own account API gets such a token. QAuth
 * mints no chain deeper than four actors.
 *
 * {@link readActChain} reads a chain by the rule QAuth's server uses for its
 * audit log, the one the shared `agent/act-chain` vectors fix. The guard
 * itself is stricter ({@link checkedActors}): it refuses a token whose chain it
 * cannot read whole, so a validated token's `actors` never skips a link.
 */

import type { TokenActor } from '../types.js';
import { InvalidTokenError } from './errors.js';

/**
 * The deepest delegation chain the guard accepts by default: four actors, the
 * most QAuth's server mints (`MAX_DELEGATION_DEPTH`).
 */
export const DEFAULT_MAX_ACT_DEPTH = 4;

/** A chain as {@link readActChain} reads it. */
export interface ActChain {
  /**
   * The actors that name themselves, the current actor first: each link's
   * `sub`, and its `iss` when it is a string. At most `maxActors` of them.
   */
  readonly actors: TokenActor[];
  /** The number of nested `act` objects, every link counted: 0 without `act`. */
  readonly depth: number;
}

/** What the guard accepts of a token's delegation chain. */
export interface DelegationPolicy {
  /** The deepest chain accepted, in actors. */
  readonly maxActDepth: number;
  /** Whether a token with `act` is accepted at all. */
  readonly allowDelegation: boolean;
}

/** What a guard accepts unless told otherwise, and what the validators used alone accept. */
export const DEFAULT_DELEGATION_POLICY: DelegationPolicy = Object.freeze({
  maxActDepth: DEFAULT_MAX_ACT_DEPTH,
  allowDelegation: true,
});

/** The reason given when a resource that allows no delegation gets a token with `act`. */
export const DELEGATION_REFUSED_REASON =
  'delegated token (act) not accepted by this resource';

/** The reason given for a chain deeper than the resource allows. */
export const ACT_TOO_DEEP_REASON =
  'delegation chain is deeper than this resource allows';

/** The reason given for a chain the guard cannot read whole. */
export const MALFORMED_ACT_REASON = 'delegation chain (act) is malformed';

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function actorOf(link: Record<string, unknown>): TokenActor | undefined {
  const { sub, iss } = link;
  if (typeof sub !== 'string' || sub.length === 0) {
    return undefined;
  }
  return typeof iss === 'string' ? { sub, iss } : { sub };
}

/**
 * Read a token's `act` claim the way QAuth's server reads it for its audit
 * log, the rule of the shared `agent/act-chain` vectors: walk the nested `act`
 * objects from the outermost, count every one in `depth`, and list the
 * actors, the current one first. A link whose `sub` is not a non-empty string
 * adds no actor but still counts; reading stops at the first value that is not
 * a JSON object; at most `maxActors` actors are listed, so a hostile chain
 * costs no more than that to list.
 *
 * It refuses nothing. A guard checks the chain of every token it validates
 * itself, more strictly: see `maxActDepth` and `allowDelegation`.
 *
 * @param act the token's `act` claim, or `undefined`.
 * @param maxActors the most actors to list. Default 4.
 */
export function readActChain(
  act: unknown,
  maxActors: number = DEFAULT_MAX_ACT_DEPTH
): ActChain {
  const actors: TokenActor[] = [];
  let depth = 0;
  let link: unknown = act;
  while (isJsonObject(link)) {
    depth += 1;
    const actor = actors.length < maxActors ? actorOf(link) : undefined;
    if (actor !== undefined) {
      actors.push(actor);
    }
    link = link['act'];
  }
  return { actors, depth };
}

/**
 * The actors of a verified token's `act` claim, the current actor first, as
 * the guard accepts them: none without `act`; with it, every link must be a
 * JSON object that names its actor in a non-empty string `sub`, and there may
 * be no more links than `policy.maxActDepth`. A resource that does not allow
 * delegation refuses any `act`.
 *
 * A link that names no actor is refused rather than skipped: skipped, the
 * actor before it would be listed as the current one, and RFC 8693 §4.1 has
 * a resource decide on the current actor alone.
 *
 * @throws {InvalidTokenError} when the policy refuses the chain. The reason
 *   names no actor.
 */
export function checkedActors(
  act: unknown,
  policy: DelegationPolicy
): TokenActor[] {
  if (act === undefined) {
    return [];
  }
  if (!policy.allowDelegation) {
    throw new InvalidTokenError(DELEGATION_REFUSED_REASON);
  }
  const actors: TokenActor[] = [];
  let link: unknown = act;
  while (link !== undefined) {
    // One link past the cap is enough to refuse: the rest is never read.
    if (actors.length >= policy.maxActDepth) {
      throw new InvalidTokenError(ACT_TOO_DEEP_REASON);
    }
    const actor = isJsonObject(link) ? actorOf(link) : undefined;
    if (actor === undefined) {
      throw new InvalidTokenError(MALFORMED_ACT_REASON);
    }
    actors.push(actor);
    link = (link as Record<string, unknown>)['act'];
  }
  return actors;
}
