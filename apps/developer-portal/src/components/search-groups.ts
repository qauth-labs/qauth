import type { SearchAnswer } from '../server/actions/search';

/** One result of the search: a row that leads to the page of its client. */
export interface SearchRow {
  /** Unique in its group. */
  id: string;
  /** What the row says: a client's name, a sid, a jti. */
  label: string;
  /** A second line: a `client_id`, or what the row is of. */
  description: string;
  /** The page the row opens: its client's, or the client list when the client's page is not known. */
  href: string;
}

/** A group of results under a heading. */
export interface SearchGroup {
  id: 'clients' | 'sessions' | 'tokens';
  label: string;
  rows: SearchRow[];
}

/** The page of a client, by its record id. */
const clientPage = (recordId: string) =>
  `/clients/${encodeURIComponent(recordId)}`;

/**
 * The groups of an answer, in the order the developer API gives them and with
 * no empty one: the developer's clients, the live session whose sid was
 * searched for, and the revoked token whose jti was. The search page and the
 * command palette show the same groups, so a result reads alike in both.
 */
export function searchGroupsOf(answer: SearchAnswer): SearchGroup[] {
  const pageOf = (clientId: string) => {
    const id = Object.hasOwn(answer.clientPages, clientId)
      ? answer.clientPages[clientId]
      : undefined;
    return id === undefined ? '/clients' : clientPage(id);
  };
  const groups: SearchGroup[] = [
    {
      id: 'clients',
      label: 'Clients',
      rows: answer.clients.map((client) => ({
        id: client.id,
        label: client.enabled ? client.name : `${client.name} (disabled)`,
        description: client.client_id,
        href: clientPage(client.id),
      })),
    },
    {
      id: 'sessions',
      label: 'Sessions',
      rows: answer.sessions.map((session) => ({
        id: session.sid,
        label: session.sid,
        description: `Signed in to ${session.clientIds.join(', ')}`,
        href: pageOf(session.clientIds[0] ?? ''),
      })),
    },
    {
      id: 'tokens',
      label: 'Revoked tokens',
      rows: answer.tokens.map((token) => ({
        id: token.jti,
        label: token.jti,
        description: `Revoked access token issued to ${token.client_id}`,
        href: pageOf(token.client_id),
      })),
    },
  ];
  return groups.filter((group) => group.rows.length > 0);
}
