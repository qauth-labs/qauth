import {
  AUTHORITY_TREE_RULES,
  type AuthorityTreeClient,
  type AuthorityTreeClientKind,
  type AuthorityTreeReadiness,
  authorityTreeReadiness,
  type AuthorityTreeRule,
} from '@qauth-labs/shared-validation';

import { parseFlags, switchFlag, uuidFlag } from '../../args';
import { CliError } from '../../errors';
import { EXIT } from '../../exit-codes';
import type { AdminClient } from '../../remote/admin-client';
import { REMOTE_USAGE } from '../../remote/options';
import { printable } from '../../text';
import type { Command } from '../command';
import { adminClientOf, READ_SCOPE, REALM_FLAGS, realmPath } from './shared';

/**
 * `qauth realm check-authority-tree` (#1660, ADR-014): the operator's report
 * before AUTHORITY_TREE_ENABLED is turned on. It reads the realm's clients
 * through the admin API (`clients.list`), registered ones too, and names its
 * agent types, its agent clients without a mode, and what the switch would
 * stop, by the rules the server applies (`authorityTreeReadiness`, #1673).
 * It only reads, whatever the switch says.
 */

const FLAGS = Object.freeze({
  ...REALM_FLAGS,
  'exit-code': { type: 'boolean' },
} as const);

/** The clients one page of the list holds: the most the admin API gives. */
const PAGE_LIMIT = 200;

/** A client of the list, as far as the report reads it (`AdminClient`). */
interface ListedClient extends AuthorityTreeClient {
  readonly client_id: string;
}

/** An agent client of the realm and what the tree means for it. */
interface AgentClient extends AuthorityTreeReadiness {
  readonly clientId: string;
  readonly mode: string | null;
}

const isStringOrNull = (value: unknown): boolean =>
  value === null || typeof value === 'string';

const isStringList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((item) => typeof item === 'string');

/** Whether `value` is a client as the admin API lists one. */
function isListedClient(value: unknown): value is ListedClient {
  if (typeof value !== 'object' || value === null) return false;
  const client = value as Record<string, unknown>;
  return (
    typeof client['client_id'] === 'string' &&
    typeof client['isAgent'] === 'boolean' &&
    isStringOrNull(client['maxAgentMode']) &&
    typeof client['tokenEndpointAuthMethod'] === 'string' &&
    typeof client['jwks'] === 'object' &&
    isStringOrNull(client['jwksUri']) &&
    isStringList(client['grantTypes']) &&
    isStringList(client['scopes'])
  );
}

/**
 * Every client of the realm, a page at a time.
 *
 * @throws AdminApiError when the admin API refused a page
 * @throws CliError when an answer is no page of clients
 */
async function* clientsOf(
  client: AdminClient,
  realmId: string
): AsyncGenerator<ListedClient> {
  let cursor: string | null = null;
  do {
    const query = new URLSearchParams({ limit: String(PAGE_LIMIT) });
    if (cursor !== null) query.set('cursor', cursor);
    const page: { items?: unknown; nextCursor?: unknown } | null =
      await client.json(
        {
          method: 'GET',
          path: `${realmPath(realmId)}/clients?${query.toString()}`,
        },
        'The client list'
      );
    const next = page?.nextCursor;
    if (
      !Array.isArray(page?.items) ||
      !page.items.every(isListedClient) ||
      (next !== null && typeof next !== 'string')
    ) {
      throw new CliError('The client list answered no page of clients.');
    }
    yield* page.items;
    cursor = next;
  } while (cursor !== null);
}

const HEADINGS: Readonly<Record<AuthorityTreeClientKind, string>> = {
  'agent-type': 'Agent types: the agent clients with a max_agent_mode',
  'agent-without-mode': 'Agent clients without a max_agent_mode',
};

/** The clients of one kind, by client id, each with its problems below it. */
function section(
  kind: AuthorityTreeClientKind,
  agents: readonly AgentClient[]
): string[] {
  const listed = agents.filter((agent) => agent.kind === kind);
  if (listed.length === 0) return [];
  return [
    `${HEADINGS[kind]} (${listed.length})`,
    ...listed.flatMap(({ clientId, mode, problems }) => [
      `  ${printable(clientId)}${mode === null ? '' : `, mode ${printable(mode)}`}`,
      ...problems.map(
        ({ name, message }) => `    ! ${name}: ${printable(message)}`
      ),
    ]),
    '',
  ];
}

/** What the report ends with: how many clients the switch would stop. */
function conclusion(stopped: number): string {
  return stopped === 0
    ? 'AUTHORITY_TREE_ENABLED=true would stop none of them.'
    : `AUTHORITY_TREE_ENABLED=true would stop ${stopped} of them: mend each line marked ! first.`;
}

/** The report's text. */
function renderReport(realmId: string, agents: readonly AgentClient[]): string {
  if (agents.length === 0) return `Realm ${realmId} has no agent client.\n`;
  return [
    `Agent clients of realm ${realmId}`,
    '',
    ...section('agent-type', agents),
    ...section('agent-without-mode', agents),
    conclusion(agents.filter(hasProblem).length),
    '',
  ].join('\n');
}

const hasProblem = ({ problems }: AuthorityTreeReadiness): boolean =>
  problems.length > 0;

/** The command, with the rules it reports by: the server's own, unless a test gives others. */
export function checkAuthorityTreeCommandWith(
  rules: readonly AuthorityTreeRule[]
): Command {
  return {
    name: 'check-authority-tree',
    summary:
      'List the agent clients that turning the Authority Tree on is about, and what it would stop.',
    usage: [
      'Usage: qauth realm check-authority-tree --realm <id> [--exit-code]',
      '',
      "Reads the realm's clients from the admin API (clients.list, qauth:admin:read), and",
      'changes nothing. It names, by client id, the agent types (the agent clients with a',
      'max_agent_mode), the agent clients without one, and under each client what',
      'AUTHORITY_TREE_ENABLED=true would stop, on a line marked !. Run it before you turn the',
      'switch on.',
      '',
      '  --realm <id>    the realm, by its id',
      '  --exit-code     exit 4 while a client has a line marked !',
      '',
      REMOTE_USAGE,
    ].join('\n'),

    async run(args, runtime) {
      const values = parseFlags(args, FLAGS);
      const realmId = uuidFlag(values, 'realm', "the realm's id");
      const client = adminClientOf(values, runtime, READ_SCOPE);

      const agents: AgentClient[] = [];
      for await (const listed of clientsOf(client, realmId)) {
        const readiness = authorityTreeReadiness(listed, rules);
        if (readiness === null) continue;
        agents.push({
          ...readiness,
          clientId: listed.client_id,
          mode: listed.maxAgentMode,
        });
      }
      agents.sort((a, b) =>
        a.clientId < b.clientId ? -1 : a.clientId > b.clientId ? 1 : 0
      );
      runtime.stdout(renderReport(realmId, agents));
      return switchFlag(values, 'exit-code') && agents.some(hasProblem)
        ? EXIT.changesPending
        : EXIT.ok;
    },
  };
}

export const checkAuthorityTreeCommand: Command =
  checkAuthorityTreeCommandWith(AUTHORITY_TREE_RULES);
