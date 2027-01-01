import { isDeepStrictEqual } from 'node:util';

import {
  type AgentTaskDetail,
  agentTaskDetailsSchema,
  type AgentTaskRequest,
  type AgentTypeSettings,
  isAgentType,
  parseAgentTaskRequest,
} from '@qauth-labs/shared-validation';

import { env } from '../../config/env';
import type { AuthorizeQuery } from '../schemas/oauth';
import type { InteractionRequest, InteractionStep } from './interaction-record';

/**
 * WHAT AN AGENT ASKS TO DO, FROM THE REQUEST TO ITS TOKENS (ADR-014 §5 and §11,
 * #1695). `@qauth-labs/shared-validation` says what the one type of
 * `authorization_details` may hold; this module says who may ask for it and
 * what the person is shown of it.
 */

/** What an authorization request says of it, as the endpoint or an interaction has it. */
type AgentTaskParameters = Pick<AuthorizeQuery, 'authorization_details'> &
  Pick<InteractionRequest, 'agent_task'>;

/** What {@link readAgentTask} found: what the request asks for, or why it is refused. */
export type AgentTaskReading =
  | { readonly task: AgentTaskRequest | null }
  | { readonly refused: { readonly reason: string; readonly problem: string } };

/**
 * What an authorization request of `client` asks for. An interaction holds it as
 * the endpoint read it, and never the text the client sent.
 *
 * Only an agent type may ask: a person sees what it asks for on the screen that
 * names the client as an agent, and its rights belong to a tree. Read again when
 * an interaction finishes, so a client that is no agent type by then gets
 * nothing. While `AUTHORITY_TREE_ENABLED` is off the parameter is ignored,
 * whoever sends it.
 */
export function readAgentTask(
  { authorization_details: sent, agent_task: held }: AgentTaskParameters,
  client: AgentTypeSettings
): AgentTaskReading {
  // rfc6749@rfc6749 §3.1: a parameter sent without a value was not sent.
  const asks = held !== undefined || (sent !== undefined && sent !== '');
  if (!env.AUTHORITY_TREE_ENABLED || !asks) return { task: null };
  if (!isAgentType(client))
    return {
      refused: {
        reason: 'authorization_details_not_agent_type',
        problem:
          'authorization_details is taken only from an agent type of this server',
      },
    };
  if (held !== undefined) return { task: held };
  const read = parseAgentTaskRequest(sent);
  return 'asked' in read
    ? { task: read.asked }
    : {
        refused: {
          reason: 'authorization_details_invalid',
          problem: read.problem,
        },
      };
}

/**
 * What the consent step shows of `task`, the `tree` member of its `agent`: every
 * right, object by object, and what the agent says of itself. `undefined` when
 * the request asked for nothing.
 */
export function agentTaskTree(
  task: AgentTaskRequest | null
): Record<string, unknown> | undefined {
  if (task === null) return undefined;
  const { details = [], sessionRef } = task;
  // The objects that have a purpose or a label all have the same one.
  const { purpose, task: label } = details[0] ?? {};
  return {
    ...(purpose === undefined ? {} : { purpose }),
    ...(label === undefined ? {} : { task: label }),
    ...(sessionRef === undefined ? {} : { session_ref: sessionRef }),
    rights: details.flatMap(({ locations, actions }) =>
      locations === undefined || actions === undefined
        ? []
        : [{ locations, actions }]
    ),
  };
}

/** Whether the consent step `step` showed the person `task`, and no more. */
export function showedAgentTask(
  step: InteractionStep,
  task: AgentTaskRequest | null
): boolean {
  const agent = step.params['agent'] as { readonly tree?: unknown } | undefined;
  return isDeepStrictEqual(agent?.tree, agentTaskTree(task));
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
