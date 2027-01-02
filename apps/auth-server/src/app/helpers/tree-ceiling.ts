import { isDeepStrictEqual } from 'node:util';

import {
  adaptersHolding,
  type AgentRootCeiling,
  type AgentTaskRequest,
} from '@qauth-labs/shared-validation';

import { env } from '../../config/env';
import { MAX_DELEGATION_DEPTH } from './agent-audit';
import { type RegisteredClient, rightsBounds } from './agent-task';
import { codeStartsTree } from './authority-tree';
import type { SpawnableAgent } from './client-auth';
import { DECLARED_NAME_MAX_LENGTH, declaredText } from './client-display';
import { isAgentClient } from './client-kind';
import type { InteractionStep } from './interaction-record';
import type { ShownRootAgent } from './root-agent-display';

/**
 * THE CEILING OF AN AUTHORITY TREE ON THE CONSENT STEP (ADR-014 §11, #1714). The
 * person allows a tree and not one token, so the step has all of what the tree
 * may ever do, beside its scopes and its audience: the agents it may start, how
 * deep, its rights and when it ends. What the step cannot carry whole is
 * refused, and what changed while the person read is asked again.
 */

/** The approval a consent step asks for, as far as its tree's ceiling goes. */
export interface TreeApproval {
  readonly client: RegisteredClient;
  /** The agent of the person's own that the tree roots in (#1696). Absent when the request names none. */
  readonly principal?: ShownRootAgent;
  /** What that agent may ask for at most, beside what the client's type may (#1705). */
  readonly rootCeiling?: AgentRootCeiling;
  /** The agent types it may start. */
  readonly agents: readonly SpawnableAgent[];
  readonly agentTask: AgentTaskRequest | null;
  readonly bindingCode: string | null;
  /** When the grant's refresh family ends, in epoch milliseconds; `null` when it need not. */
  readonly endsAt: number | null;
}

/** The `tree` member of the consent step's `agent`, as the step grammar has it. */
export type TreeCeiling = Readonly<Record<string, unknown>>;

/**
 * Whether the person's approval of `client` at the consent step of an
 * authorization request starts a tree, by the rule `/oauth/token` starts it by.
 */
export const approvalStartsTree = (
  client: Parameters<typeof isAgentClient>[0]
): boolean =>
  env.AUTHORITY_TREE_ENABLED &&
  codeStartsTree({ agentClient: isAgentClient(client), consentBasis: 'user' });

/** What the step shows of the tree `approval` starts. */
export function treeCeiling({
  client,
  principal,
  rootCeiling,
  agents,
  agentTask,
  bindingCode,
  endsAt,
}: TreeApproval): TreeCeiling {
  const { details = [], sessionRef } = agentTask ?? {};
  // The objects that have a purpose or a label all have the same one.
  const { purpose, task } = details[0] ?? {};
  const bounds = rightsBounds(client, rootCeiling);
  return {
    ...(principal === undefined ? {} : { principal }),
    agents: agents.map((agent) => {
      const name = declaredText(agent.name, DECLARED_NAME_MAX_LENGTH);
      return {
        client_id: agent.clientId,
        ...(name === undefined ? {} : { name }),
      };
    }),
    max_depth: MAX_DELEGATION_DEPTH,
    ...(endsAt === null ? {} : { ends_at: new Date(endsAt).toISOString() }),
    // A resumed session's grant goes on with its tree once #1759 sends one.
    continues: false,
    ...(bindingCode === null ? {} : { binding_code: bindingCode }),
    ...(purpose === undefined ? {} : { purpose }),
    ...(task === undefined ? {} : { task }),
    ...(sessionRef === undefined ? {} : { session_ref: sessionRef }),
    rights: details.flatMap(({ locations, actions }) =>
      locations === undefined || actions === undefined
        ? []
        : [
            {
              adapters: adaptersHolding({ locations, actions }, ...bounds),
              locations,
              actions,
            },
          ]
    ),
  };
}

/** The tree the consent step `step` showed, or `undefined` when it showed none. */
export const shownTree = (step: InteractionStep): TreeCeiling | undefined =>
  (step.params['agent'] as { readonly tree?: TreeCeiling } | undefined)?.tree;

/** A ceiling without its end, which a session the person just started moves. */
const apartFromItsEnd = (ceiling: TreeCeiling | undefined) =>
  ceiling && { ...ceiling, ends_at: undefined };

/**
 * Whether the consent step `step` showed the person `ceiling`, and nothing else.
 * Its end is not compared: {@link shownEnd} holds the grant to the one shown.
 */
export const showedCeiling = (
  step: InteractionStep,
  ceiling: TreeCeiling | undefined
): boolean =>
  isDeepStrictEqual(apartFromItsEnd(shownTree(step)), apartFromItsEnd(ceiling));

/** The end the step showed, in epoch milliseconds; `null` when it showed none. */
export function shownEnd(step: InteractionStep): number | null {
  const shown = shownTree(step)?.['ends_at'];
  return typeof shown === 'string' ? Date.parse(shown) : null;
}
