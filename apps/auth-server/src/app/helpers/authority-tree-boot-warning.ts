import {
  AGENT_TYPE_RULES,
  AUTHORITY_TREE_RULES,
  type AuthorityTreeProblem,
  authorityTreeReadiness,
  type AuthorityTreeRule,
  isAgentType,
} from '@qauth-labs/shared-validation';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

import {
  NATIVE_BACKEND_CLIENTS_NAMED,
  readAtBoot,
} from './native-backend-boot-warning';

/**
 * The boot's warnings about the agent clients that break the Authority Tree's
 * rules (ADR-014), by the rules `qauth realm check-authority-tree` reports by:
 *
 * - While `AUTHORITY_TREE_ENABLED` is off, how many clients turning it on
 *   would stop (#1660), by every rule. One line with a number, not one per
 *   client: the clients work today, and the command names them.
 * - While it is on, each agent type that breaks a rule for agent types, by
 *   realm and client id (#1673): the server refuses it now, and its operator
 *   may not know why.
 *
 * The read and its bounds are `native-backend-boot-warning.ts`'s: one query,
 * bounded in time and in number, which never stops the boot.
 */

/** How many agent clients the boot reads at most, every realm's. */
export const AUTHORITY_TREE_CLIENTS_READ = 1_000;

/** What the boot's warnings read through. */
export interface AuthorityTreeWarningDependencies {
  readonly clients: Pick<
    FastifyInstance['repositories']['oauthClients'],
    'findAgentClients'
  >;
  readonly log: Pick<FastifyBaseLogger, 'warn'>;
  /** The rules to judge by: the server's own, unless a test gives others. */
  readonly rules?: readonly AuthorityTreeRule[];
}

/** An agent client, and what is wrong with it. */
interface JudgedClient {
  readonly realmName: string;
  readonly clientId: string;
  readonly agentType: boolean;
  readonly problems: readonly AuthorityTreeProblem[];
}

/**
 * The agent clients that break one of `rules`, among the first
 * {@link AUTHORITY_TREE_CLIENTS_READ}, and the first one left out, if there are
 * more than those; undefined when they could not be checked, which is logged.
 */
async function breakingClients(
  { clients, log }: AuthorityTreeWarningDependencies,
  rules: readonly AuthorityTreeRule[],
  which: string
): Promise<
  { breaking: JudgedClient[]; leftOut: JudgedClient | undefined } | undefined
> {
  // One more than is counted, to know whether there are more. The clients are
  // judged inside the guarded read: a row no rule can read, written by hand,
  // must not stop the boot either.
  const judged = await readAtBoot(
    async () =>
      (await clients.findAgentClients(AUTHORITY_TREE_CLIENTS_READ + 1)).map(
        (client): JudgedClient => ({
          realmName: client.realmName,
          clientId: client.clientId,
          agentType: isAgentType(client),
          problems: authorityTreeReadiness(client, rules)?.problems ?? [],
        })
      ),
    which,
    log
  );
  return judged === undefined
    ? undefined
    : {
        breaking: judged
          .slice(0, AUTHORITY_TREE_CLIENTS_READ)
          .filter(({ problems }) => problems.length > 0),
        leftOut: judged[AUTHORITY_TREE_CLIENTS_READ],
      };
}

/**
 * The line: `atLeast` when there are more agent clients than the boot read.
 * With none found among those it read, it says only that it read no more:
 * anyone may register an agent client where registration is open, and a crowd
 * of them must not make the boot say nothing of the others.
 */
export function authorityTreeWarning(count: number, atLeast: boolean): string {
  if (count === 0) {
    return (
      `AUTHORITY_TREE_ENABLED is off, and the boot checked only ${AUTHORITY_TREE_CLIENTS_READ} agent clients for what turning it on would stop, and found none: ` +
      '`qauth realm check-authority-tree --realm <id>` checks every one of a realm'
    );
  }
  return (
    `AUTHORITY_TREE_ENABLED is off, and turning it on would stop ${atLeast ? 'at least ' : ''}${count} agent client(s) of this deployment: ` +
    '`qauth realm check-authority-tree --realm <id>` names those of a realm, and what to change'
  );
}

/**
 * While the switch is off: warn once when turning the Authority Tree on would
 * stop a client, or when there are more agent clients than the boot reads.
 */
export async function logAuthorityTreeProblems(
  dependencies: AuthorityTreeWarningDependencies
): Promise<void> {
  const read = await breakingClients(
    dependencies,
    dependencies.rules ?? AUTHORITY_TREE_RULES,
    'the Authority Tree would stop'
  );
  if (read === undefined) return;
  const count = read.breaking.length;
  const more = read.leftOut !== undefined;
  if (count === 0 && !more) return;
  dependencies.log.warn({ clients: count }, authorityTreeWarning(count, more));
}

/** The line that names one agent type the server refuses, and what to change. */
export function refusedAgentTypeWarning({
  realmName,
  clientId,
  problems,
}: Pick<JudgedClient, 'realmName' | 'clientId' | 'problems'>): string {
  return (
    `AUTHORITY_TREE_ENABLED is on, and the agent type ${clientId} of realm ${realmName} breaks its rules, so the server refuses what breaks them: ` +
    problems.map(({ message }) => message).join('; ')
  );
}

/**
 * While the switch is on: warn once for each stored agent type the Authority
 * Tree refuses, by realm and client id, at most
 * {@link NATIVE_BACKEND_CLIENTS_NAMED} of them, and once more when there are
 * others the boot did not name or did not read.
 *
 * The agent types are read first, and these rules concern no other client, so
 * when the first one left out is none, no client left out breaks a rule. A
 * crowd of agents that registered themselves therefore never makes a boot say
 * that it did not check the others.
 */
export async function logRefusedAgentTypes(
  dependencies: AuthorityTreeWarningDependencies
): Promise<void> {
  const { log } = dependencies;
  const read = await breakingClients(
    dependencies,
    dependencies.rules ?? AGENT_TYPE_RULES,
    'the Authority Tree refuses'
  );
  if (read === undefined) return;
  const named = read.breaking.slice(0, NATIVE_BACKEND_CLIENTS_NAMED);
  for (const client of named) {
    log.warn(
      {
        realm: client.realmName,
        clientId: client.clientId,
        problems: client.problems.map(({ name }) => name),
      },
      refusedAgentTypeWarning(client)
    );
  }
  if (read.breaking.length > named.length || read.leftOut?.agentType === true) {
    log.warn(
      { named: named.length },
      'AUTHORITY_TREE_ENABLED is on, and the boot did not name or check every agent type of this deployment: ' +
        '`qauth realm check-authority-tree --realm <id>` names those of a realm that it refuses'
    );
  }
}
