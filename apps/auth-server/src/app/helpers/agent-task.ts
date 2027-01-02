import {
  ADMIN_DIFF_SECRET_MARKER,
  isSecretShaped,
} from '@qauth-labs/shared-events';
import {
  type AgentRights,
  type AgentRightsBounds,
  agentRightsSchema,
  type AgentRootCeiling,
  agentRootCeilingSchema,
  type AgentTaskDetail,
  agentTaskDetailsSchema,
  agentTaskHolding,
  type AgentTaskRequest,
  type AgentTypeSettings,
  fitsAgentRights,
  isAgentType,
  parseAgentTaskPart,
  parseAgentTaskRequest,
} from '@qauth-labs/shared-validation';

import { env } from '../../config/env';
import type { AuthorizeQuery } from '../schemas/oauth';
import type { InteractionRequest } from './interaction-record';

/**
 * WHAT AN AGENT ASKS TO DO, FROM THE REQUEST TO ITS TOKENS (ADR-014 §5 and §11,
 * #1695). `@qauth-labs/shared-validation` says what the one type of
 * `authorization_details` may hold; this module says who may ask for it and how
 * much (#1701, #1705), and what of it a token exchange passes on (#1710). What the
 * person is shown of it is in `tree-ceiling.ts`.
 */

/** What an authorization request says of it, as the endpoint or an interaction has it. */
type AgentTaskParameters = Pick<AuthorizeQuery, 'authorization_details'> &
  Pick<InteractionRequest, 'agent_task'>;

/** The client that asks, as far as the rights of its type go. */
export interface RegisteredClient {
  /** The most its type may ever hold (`registered_rights`). Absent is none. */
  readonly registeredRights?: AgentRights;
}

/** The client that asks, as far as what it may ask for goes. */
type AskingClient = AgentTypeSettings & RegisteredClient;

/** The rights of one object of a request, as an event records them. */
export interface RecordedRights {
  readonly actions: string[];
  readonly locations: string[];
}

/** Why what was asked for is refused. */
interface Refused {
  readonly refused: {
    readonly reason: string;
    /** For the client's developer. It names no right an operator left out. */
    readonly problem: string;
    /** For the event alone: what was asked for beyond the registered rights. */
    readonly outsideRights?: RecordedRights[];
  };
}

/** What {@link readAgentTask} found: what the request asks for, or why it is refused. */
export type AgentTaskReading =
  | { readonly task: AgentTaskRequest | null }
  | Refused;

/**
 * What an event records of a list the agent wrote: an event that held a value
 * shaped like a token would be refused, and the request would fail unrecorded.
 */
const recorded = (entries: readonly string[] = []): string[] =>
  entries.map((entry) =>
    isSecretShaped(entry) ? ADMIN_DIFF_SECRET_MARKER : entry
  );

const NOT_AGENT_TYPE: Refused = {
  refused: {
    reason: 'authorization_details_not_agent_type',
    problem:
      'authorization_details is taken only from an agent type of this server',
  },
};

const invalid = (problem: string): Refused => ({
  refused: { reason: 'authorization_details_invalid', problem },
});

/**
 * What bounds the rights of a root of `client` (ADR-014 §5): what an operator
 * registered its type for and, when the root names an agent, the `rootCeiling` its
 * owner gave that one (#1705). Both hold at once.
 *
 * Each is read by its schema, so that a stored value nobody could have written
 * fails the request. A ceiling's entry without `locations`, for one, would allow
 * every place.
 */
export const rightsBounds = (
  { registeredRights }: RegisteredClient,
  rootCeiling?: AgentRootCeiling
): AgentRightsBounds => {
  const registered = agentRightsSchema.parse(registeredRights ?? {});
  return rootCeiling === undefined
    ? [registered]
    : [registered, agentRootCeilingSchema.parse(rootCeiling).rights];
};

/** The objects of `details` that are not within `bounds`, as an event records them. */
export const rightsOutside = (
  details: readonly AgentTaskDetail[],
  bounds: AgentRightsBounds
): RecordedRights[] =>
  details
    .filter((detail) => !fitsAgentRights(detail, ...bounds))
    .map(({ actions, locations }) => ({
      actions: recorded(actions),
      locations: recorded(locations),
    }));

/** The refusal of what is beyond the registered rights, with what it was. */
interface OutsideRegistered {
  readonly refused: {
    readonly reason: 'outside_registered_rights';
    readonly problem: string;
    readonly outsideRights: RecordedRights[];
  };
}

/** Why `details` are refused to `client`: an object is not within what it is registered for. */
export function outsideRegistered(
  details: readonly AgentTaskDetail[],
  client: RegisteredClient
): OutsideRegistered | undefined {
  const outsideRights = rightsOutside(details, rightsBounds(client));
  return outsideRights.length === 0
    ? undefined
    : {
        refused: {
          reason: 'outside_registered_rights',
          problem:
            'authorization_details asks for more than this agent type is registered for',
          outsideRights,
        },
      };
}

/**
 * What an authorization request of `client` asks for. An interaction holds it as
 * the endpoint read it, and never the text the client sent.
 *
 * Only an agent type may ask: a person sees what it asks for on the screen that
 * names the client as an agent, and its rights belong to a tree. And it may ask
 * only for what an operator registered its type for (ADR-014 §5): the person
 * never sees a request for more. Read again when an interaction finishes, so a
 * client that is no agent type by then, or has lost a right, gets nothing. Whether
 * it is within the root ceiling of the agent the request names is asked once the
 * person signed in (`root-agent.ts`). While `AUTHORITY_TREE_ENABLED` is off the
 * parameter is ignored, whoever sends it.
 */
export function readAgentTask(
  { authorization_details: sent, agent_task: held }: AgentTaskParameters,
  client: AskingClient
): AgentTaskReading {
  // rfc6749@rfc6749 §3.1: a parameter sent without a value was not sent.
  const asks = held !== undefined || (sent !== undefined && sent !== '');
  if (!env.AUTHORITY_TREE_ENABLED || !asks) return { task: null };
  if (!isAgentType(client)) return NOT_AGENT_TYPE;
  const read =
    held === undefined ? parseAgentTaskRequest(sent) : { asked: held };
  if ('problem' in read) return invalid(read.problem);
  return (
    outsideRegistered(read.asked.details ?? [], client) ?? { task: read.asked }
  );
}

/** What a token an exchange gives is made from. */
interface PartOf {
  /** The subject token, as its row in the ledger has it; `undefined` for one in no tree, which holds nothing. */
  readonly parent:
    | {
        readonly jti: string;
        readonly authorizationDetails: AgentTaskDetail[] | null;
      }
    | undefined;
  /** Whether the agent narrows its own token (`isNarrow`). */
  readonly narrow: boolean;
  /** Whether the parent said it, in a spawn assertion it signed for the agent. */
  readonly asserted: boolean;
}

/**
 * The `authorization_details` of the token a token exchange gives, from what was
 * `asked` for it: by the parent of a child in its spawn assertion, or by an agent
 * that narrows its own token (ADR-014 §4(d) and §5, #1710).
 *
 * Each object is a part of one object of the token it is made from, and, for GATE
 * 4d, within what the type of `client`, which gets the token, is registered for now.
 * What an object says in `purpose` and `task` is its own.
 *
 * Nobody else names any. A token that is bound to no key goes to another agent
 * without an assertion, and what that one would name of it, its parent never said.
 *
 * QAuth writes `caused_by`, the token that caused a child, and nobody else may. A
 * narrower token is its agent's own still, so it keeps what the object it came
 * from has.
 */
export function readAgentTaskPart(
  asked: unknown,
  client: AskingClient,
  { parent, narrow, asserted }: PartOf
): { readonly details: AgentTaskDetail[] } | Refused {
  if (!isAgentType(client)) return NOT_AGENT_TYPE;
  const read = parseAgentTaskPart(asked);
  if ('problem' in read) return invalid(read.problem);

  const held = (parent && grantedAgentTask(parent)) ?? [];
  const details: AgentTaskDetail[] = [];
  for (const detail of read.details) {
    const from = agentTaskHolding(held, detail);
    if (from === undefined)
      return {
        refused: {
          reason: 'authorization_details_exceed_subject_token',
          problem:
            'authorization_details asks for more than one object of the subject_token holds',
        },
      };
    const causedBy = narrow ? from.caused_by : parent?.jti;
    details.push({
      ...detail,
      ...(causedBy === undefined ? {} : { caused_by: causedBy }),
    });
  }
  if (!narrow && !asserted)
    return {
      refused: {
        reason: 'authorization_details_not_narrow',
        problem:
          'authorization_details is taken only for a narrower token of the agent itself, or in a spawn_assertion',
      },
    };
  return (
    outsideRegistered(details, client) ?? {
      // Its members in the one order they have everywhere.
      details: agentTaskDetailsSchema.parse(details),
    }
  );
}

/**
 * The `authorization_details` of a stored grant, for its next token: `undefined`
 * when it has none.
 */
export function grantedAgentTask(stored: {
  readonly authorizationDetails?: AgentTaskDetail[] | null;
}): AgentTaskDetail[] | undefined {
  return stored.authorizationDetails == null
    ? undefined
    : agentTaskDetailsSchema.parse(stored.authorizationDetails);
}
