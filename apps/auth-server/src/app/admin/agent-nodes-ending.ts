import type { AgentTypeSettings } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import {
  type AgentMode,
  isModeWithinCap,
  parseAgentMode,
} from '../helpers/scope-modes';
import { changesByKey } from './imports/apply-changes';
import type { ImportPlan } from './imports/plan';

/**
 * WHICH LIVE NODES OF AUTHORITY TREES A CHANGE OF CLIENTS WOULD END (ADR-014 §6,
 * ADR-015 Decision 2, #1725), for the preview of a client's change and the plan of
 * an import. The database ends them as the change is written, whoever writes it
 * (migration 0157), and answers their number here: the admin role may read no more
 * of the ledger.
 */

type Ledger = FastifyInstance['repositories']['agentTokenLedger'];

/** A client whose change would end nodes of its own, and which of them. */
export type AgentClientEnding = Parameters<
  Ledger['countNodesEnding']
>[1][number];

/** The mode that caps what the client's nodes hold: none for one that is no agent. */
const capOf = (client: AgentTypeSettings): AgentMode | null =>
  client.isAgent === true ? parseAgentMode(client.maxAgentMode) : null;

/**
 * The mode a client keeps where the change from `before` to `after` lowers it,
 * `'none'` where it keeps none; `undefined` where the change lowers nothing, and so
 * ends no node.
 */
export function loweredMode(
  before: AgentTypeSettings,
  after: AgentTypeSettings
): AgentMode | 'none' | undefined {
  const was = capOf(before);
  const keeps = capOf(after);
  if (was === null || isModeWithinCap(was, keeps)) return undefined;
  return keeps ?? 'none';
}

/** The stored members of a realm file's client that {@link loweredMode} reads. */
interface PlannedClient {
  readonly client_id: string;
  readonly is_agent?: boolean | undefined;
  readonly max_agent_mode?: string | null | undefined;
}

/**
 * The clients `plan` deletes or lowers, of those the realm holds, `clients`: each
 * ends nodes once the plan is applied.
 */
export function endingsOfPlan(
  plan: ImportPlan,
  clients: readonly PlannedClient[]
): AgentClientEnding[] {
  const stored = new Map(
    clients.map((client) => [client.client_id, client] as const)
  );
  const endings: AgentClientEnding[] = [];
  for (const [clientId, changes] of changesByKey(plan, 'clients')) {
    if (changes.some((change) => change.op === 'delete')) {
      endings.push({ clientId, keeps: null });
      continue;
    }
    const held = stored.get(clientId);
    if (held === undefined) continue;
    const before = {
      isAgent: held.is_agent === true,
      maxAgentMode: held.max_agent_mode ?? null,
    };
    const after = { ...before };
    for (const change of changes) {
      if (change.path === 'is_agent') after.isAgent = change.after === true;
      if (change.path === 'max_agent_mode')
        after.maxAgentMode = change.after as string | null;
    }
    const keeps = loweredMode(before, after);
    if (keeps !== undefined) endings.push({ clientId, keeps });
  }
  return endings;
}

/** `plan`, with a warning that says how many live nodes it ends; as it is when it ends none. */
export async function withNodesEnding(
  ledger: Pick<Ledger, 'countNodesEnding'>,
  plan: ImportPlan,
  clients: readonly PlannedClient[],
  tx: Parameters<Ledger['countNodesEnding']>[2]
): Promise<ImportPlan> {
  const endings = endingsOfPlan(plan, clients);
  if (endings.length === 0) return plan;
  const nodes = await ledger.countNodesEnding(plan.realmId, endings, tx);
  if (nodes === 0) return plan;
  return {
    ...plan,
    warnings: [
      ...plan.warnings,
      `the import ends ${nodes} live agent ${nodes === 1 ? 'node' : 'nodes'} at once: those of the clients it deletes or gives a lower agent mode, each with what it started`,
    ],
  };
}
