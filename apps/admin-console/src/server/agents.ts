import {
  AdminApiError,
  type AdminClient,
  type AdminSchemas,
} from '@qauth-labs/admin';

import { accountLabel } from '../components/users';
import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  readable,
  type SecurityMap,
  securityOf,
} from './administration';
import {
  loadConsoleView,
  logged,
  type RealmSummary,
  requireSignedIn,
  throwIfSignedOut,
} from './console-data';
import { currentRequest } from './request-context';
import type { TabList } from './users';

/**
 * A USER'S AGENTS (#1730; ADR-014 §13, ADR-020 Appendix "The user's agents"), on the server only:
 * the Agents tab of an account's page (`users.agents.list`), and an agent's page, with the agent
 * (`agents.get`) and its live sessions (`agents.sessions.list`).
 *
 * An agent is shown whether or not its profile is public. Of its sessions the admin API answers
 * which agent type runs each, since when, until when and with how many live nodes, and nothing of
 * what a node holds: not its key, its scopes or its purpose, nor the id the agent gave its own
 * session. So no page can show one.
 *
 * The admin API serves the operations only while the Authority Tree is on
 * (`AUTHORITY_TREE_ENABLED`): a 404 for the agents of an account it holds says that it is off, and
 * the account's page then shows no Agents tab.
 *
 * An agent's picture is answered from the console's own origin (`agent-avatar.ts`).
 */

/** A UUID, as the admin API names an agent and a client. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The operation of the agent's page. */
export const AGENT_OPERATIONS = ['agents.revoke'] as const;

/**
 * How many agents one page of the tab holds. Each may have a picture, which the browser asks the
 * console for, and the console the admin API, which answers one admin only so often.
 */
export const AGENTS_PAGE = 20;

/**
 * The agents the account owns, newest first, a page at a time, or `null` while the Authority Tree
 * is off. `users.get` answered the account just before, so the 404 is the operation's, not its.
 */
export async function loadUserAgents(
  admin: AdminClient,
  path: { readonly realmId: string; readonly userId: string },
  query: { readonly limit: number; readonly cursor?: string }
): Promise<TabList<AdminSchemas.AdminUserAgent> | null> {
  try {
    const { items, nextCursor } = (
      await admin.users.agents.list({ path, query })
    ).data;
    return {
      kind: 'shown',
      items,
      nextCursor,
      firstPage: query.cursor === undefined,
    };
  } catch (error) {
    if (error instanceof AdminApiError && error.status === 404) return null;
    return failureOf(error, 'the console could not read the account’s agents');
  }
}

/** What an end of an agent's sessions did, as the page loaded after it says (`?done=`). */
export type AgentDone =
  /** Every live session of the agent ended. */
  | 'revoked'
  /** None was live. */
  | 'nothing-live';

/** An agent type, as a page links it: the client, and its public `client_id`. */
export interface AgentTypeLink {
  readonly id: string;
  readonly client_id: string;
}

/** The admin's view of one agent. */
export type AgentView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly agent: AdminSchemas.AdminAgent;
      /** What the screens call its owner; `null` when the admin may not read the account. */
      readonly ownerLabel: string | null;
      readonly sessions: TabList<AdminSchemas.AdminAgentSession>;
      /** What the change before this page load did. */
      readonly done: AgentDone | null;
      /** The agent types whose sessions it ended, which their operator may disable too. */
      readonly endedTypes: readonly AgentTypeLink[];
      readonly security: SecurityMap;
    }
  /** The realm has no agent with this id: unknown, or another realm's; or the Authority Tree is off. */
  | { readonly kind: 'not-found' }
  | ListFailure;

/** The most agent types the page after an end links: each is a read of the admin API. */
export const MAX_ENDED_TYPES = 5;

/** What `?done=` says the change before this page load did, or `null`. */
function doneOf(url: URL | undefined): AgentDone | null {
  const done = url?.searchParams.get('done');
  return done === 'revoked' || done === 'nothing-live' ? done : null;
}

/**
 * The agent types `?types=` names, as the admin API answers them now: an address says which, and
 * never what a page calls one. One the admin may not read, or that is gone, is left out, and so is a
 * client that is no agent: anyone can write the address, and the page asks to disable what it links.
 */
async function endedTypesOf(
  admin: AdminClient,
  realmId: string,
  url: URL | undefined
): Promise<readonly AgentTypeLink[]> {
  const ids = (url?.searchParams.get('types') ?? '')
    .toLowerCase()
    .split(',')
    .filter((id) => UUID_PATTERN.test(id));
  const types: AgentTypeLink[] = [];
  for (const clientId of [...new Set(ids)].slice(0, MAX_ENDED_TYPES)) {
    try {
      const client = await readable(
        async () =>
          (await admin.clients.get({ path: { realmId, clientId } })).data
      );
      if (client?.isAgent === true)
        types.push({ id: client.id, client_id: client.client_id });
    } catch (error) {
      // The sessions have ended, and the page says so without the link.
      throwIfSignedOut(error);
      logged(error, 'the console could not read an agent type');
    }
  }
  return types;
}

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(url: URL | undefined): string | undefined {
  const cursor = url?.searchParams.get('cursor');
  return cursor != null && /^[\x21-\x7e]{1,512}$/.test(cursor)
    ? cursor
    : undefined;
}

/** A page of the agent's live sessions. A refusal or a failure is this list's alone. */
async function agentSessions(
  admin: AdminClient,
  path: { readonly realmId: string; readonly agentId: string },
  cursor: string | undefined
): Promise<TabList<AdminSchemas.AdminAgentSession>> {
  try {
    const { items, nextCursor } = (
      await admin.agents.sessions.list({
        path,
        query: {
          limit: LIST_LIMIT,
          ...(cursor === undefined ? {} : { cursor }),
        },
      })
    ).data;
    return {
      kind: 'shown',
      items,
      nextCursor,
      firstPage: cursor === undefined,
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the agent’s sessions');
  }
}

/** One agent of the realm the pages act on, with its live sessions. */
export async function loadAgent(agentId: string): Promise<AgentView> {
  const view = await loadConsoleView();
  if (!UUID_PATTERN.test(agentId)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  const path = { realmId, agentId: agentId.toLowerCase() };
  try {
    const agent = (await admin.agents.get({ path })).data;
    const owner = await readable(
      async () =>
        (
          await admin.users.get({
            path: { realmId, userId: agent.ownerUserId },
          })
        ).data
    );
    const done = doneOf(url);
    // Beside what the address says was done stand the agent's newest live sessions, whatever page of
    // them it asks for: an address that says they ended while they run is then seen to be wrong.
    const cursor = done === null ? cursorOf(url) : undefined;
    return {
      kind: 'shown',
      realm: view.selected,
      agent,
      ownerLabel: owner === null ? null : accountLabel(owner),
      sessions: await agentSessions(admin, path, cursor),
      done,
      endedTypes: done === null ? [] : await endedTypesOf(admin, realmId, url),
      security: securityOf(AGENT_OPERATIONS),
    };
  } catch (error) {
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the agent');
  }
}
