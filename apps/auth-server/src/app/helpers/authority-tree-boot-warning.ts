import {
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
 *   would stop (#1660). One line with a number, not one per client: the
 *   clients work today, and the command names them.
 * - While it is on, each of them by realm and client id (#1673): the server
 *   refuses them now, and their operator may not know why.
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

/** An agent client that breaks a rule. */
interface BreakingClient {
  readonly realmName: string;
  readonly clientId: string;
  readonly problems: readonly AuthorityTreeProblem[];
}

/**
 * The agent clients that break a rule, among the first
 * {@link AUTHORITY_TREE_CLIENTS_READ}, and whether there are more agent types
 * than those; undefined when they could not be read, which is logged.
 *
 * The agent types are read first and no rule concerns another client, so when
 * the first one left out is none, no client left out breaks a rule. A crowd of
 * agents that registered themselves therefore never makes a boot say that it
 * did not check the others.
 */
async function breakingClients(
  {
    clients,
    log,
    rules = AUTHORITY_TREE_RULES,
  }: AuthorityTreeWarningDependencies,
  which: string
): Promise<{ breaking: BreakingClient[]; more: boolean } | undefined> {
  // One more than is judged, to know whether there are more.
  const found = await readAtBoot(
    () => clients.findAgentClients(AUTHORITY_TREE_CLIENTS_READ + 1),
    which,
    log
  );
  if (found === undefined) return undefined;
  const breaking = found
    .slice(0, AUTHORITY_TREE_CLIENTS_READ)
    .map((client) => ({
      realmName: client.realmName,
      clientId: client.clientId,
      problems: authorityTreeReadiness(client, rules)?.problems ?? [],
    }))
    .filter(({ problems }) => problems.length > 0);
  return { breaking, more: isAgentType(found[AUTHORITY_TREE_CLIENTS_READ]) };
}

/**
 * The line: `atLeast` when there are more agent types than the boot read.
 * With none found among those it read, it says only that it read no more.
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
 * stop a client, or when there are more agent types than the boot reads.
 */
export async function logAuthorityTreeProblems(
  dependencies: AuthorityTreeWarningDependencies
): Promise<void> {
  const read = await breakingClients(
    dependencies,
    'the Authority Tree would stop'
  );
  if (read === undefined) return;
  const count = read.breaking.length;
  if (count === 0 && !read.more) return;
  dependencies.log.warn(
    { clients: count },
    authorityTreeWarning(count, read.more)
  );
}

/** The line that names one agent type the server refuses, and what to change. */
export function refusedAgentTypeWarning({
  realmName,
  clientId,
  problems,
}: BreakingClient): string {
  return (
    `AUTHORITY_TREE_ENABLED is on, and the agent type ${clientId} of realm ${realmName} breaks its rules, so the server refuses what breaks them: ` +
    problems.map(({ message }) => message).join('; ')
  );
}

/**
 * While the switch is on: warn once for each stored client the Authority Tree
 * refuses, by realm and client id, at most
 * {@link NATIVE_BACKEND_CLIENTS_NAMED} of them, and once more when there are
 * others the boot did not name or did not read.
 */
export async function logRefusedAgentTypes(
  dependencies: AuthorityTreeWarningDependencies
): Promise<void> {
  const { log } = dependencies;
  const read = await breakingClients(
    dependencies,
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
  if (read.breaking.length > named.length || read.more) {
    log.warn(
      { named: named.length },
      'AUTHORITY_TREE_ENABLED is on, and the boot did not name or check every agent client of this deployment: ' +
        '`qauth realm check-authority-tree --realm <id>` names those of a realm that it refuses'
    );
  }
}
