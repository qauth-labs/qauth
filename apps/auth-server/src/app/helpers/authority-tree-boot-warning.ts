import {
  AUTHORITY_TREE_RULES,
  authorityTreeReadiness,
  type AuthorityTreeRule,
} from '@qauth-labs/shared-validation';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

import { readAtBoot } from './native-backend-boot-warning';

/**
 * The boot's warning while `AUTHORITY_TREE_ENABLED` is off (ADR-014, #1660):
 * how many clients turning it on would stop, by the rules
 * `qauth realm check-authority-tree` reports by. One line with a number, not
 * one per client: the clients work today, and the command names them. The
 * read and its bounds are `native-backend-boot-warning.ts`'s.
 */

/** How many agent clients the boot reads at most, every realm's. */
export const AUTHORITY_TREE_CLIENTS_READ = 1_000;

/** What {@link logAuthorityTreeProblems} reads through. */
export interface AuthorityTreeWarningDependencies {
  readonly clients: Pick<
    FastifyInstance['repositories']['oauthClients'],
    'findAgentClients'
  >;
  readonly log: Pick<FastifyBaseLogger, 'warn'>;
  /** The rules to judge by: the server's own, unless a test gives others. */
  readonly rules?: readonly AuthorityTreeRule[];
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
 * Warn once when turning the Authority Tree on would stop a client, or when
 * there are more agent clients than the boot reads.
 */
export async function logAuthorityTreeProblems({
  clients,
  log,
  rules = AUTHORITY_TREE_RULES,
}: AuthorityTreeWarningDependencies): Promise<void> {
  // Whether each client has a problem, for one more than is counted, to know
  // whether there are more. The clients are judged inside the guarded read: a
  // row no rule can read, written by hand, must not stop the boot either.
  const judged = await readAtBoot(
    async () =>
      (await clients.findAgentClients(AUTHORITY_TREE_CLIENTS_READ + 1)).map(
        (client) =>
          (authorityTreeReadiness(client, rules)?.problems.length ?? 0) > 0
      ),
    'the Authority Tree would stop',
    log
  );
  if (judged === undefined) return;
  const count = judged
    .slice(0, AUTHORITY_TREE_CLIENTS_READ)
    .filter(Boolean).length;
  const more = judged.length > AUTHORITY_TREE_CLIENTS_READ;
  if (count === 0 && !more) return;
  log.warn({ clients: count }, authorityTreeWarning(count, more));
}
