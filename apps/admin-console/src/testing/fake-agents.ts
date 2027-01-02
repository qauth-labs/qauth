/**
 * TEST SUPPORT: the agents of the fake operator realm's users (#1730), as the admin API serves them
 * while its Authority Tree is on: `users.agents.list`, `agents.get`, `agents.sessions.list`,
 * `agents.avatar.get`, and the security operation `agents.revoke`, which ends every live session of
 * an agent. Grace owns two: one with two live sessions, and a private one with none. Annie, of the
 * tenant realm, owns one with a session. Everyone else owns none.
 *
 * No answer holds what the admin API keeps to an agent's owner: a node's key, scopes and purpose, and
 * the agent's own id of its session.
 */
import type { AdministrationRoute } from './fake-administration.ts';
import { CIMD_CLIENT_UUID, REPORT_AGENT_ID } from './fake-clients.ts';
import { ANNIE_USER_ID, GRACE_USER_ID } from './fake-users.ts';
import { ONE_PIXEL_PNG } from './png.ts';

/** Grace's agent with two live sessions, a picture and a name on another platform. */
export const RELEASE_BOT_ID = 'a9000000-0000-4000-8000-000000000001';
/** Grace's private agent, which has neither, and no live session. */
export const NIGHT_WATCH_ID = 'a9000000-0000-4000-8000-000000000002';
/** Annie's, in the tenant realm. */
export const ACME_BOT_ID = 'a9000000-0000-4000-8000-000000000011';
/** The live sessions of Grace's agent. */
export const RELEASE_BOT_TREE_ID = 'ab000000-0000-4000-8000-000000000001';
export const RELEASE_BOT_OTHER_TREE_ID = 'ab000000-0000-4000-8000-000000000002';

/** The picture's SHA-256, as the admin API names it. */
export const RELEASE_BOT_AVATAR_SHA256 =
  '6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b';

interface FakeAgentSession {
  readonly treeId: string;
  readonly agentType: Readonly<Record<string, unknown>>;
  readonly startedAt: string;
  readonly liveNodes: number;
  readonly refreshFamily: { readonly endsAt: string | null } | null;
}

interface FakeAgent {
  readonly id: string;
  readonly realmId: string;
  readonly ownerUserId: string;
  readonly handle: string;
  readonly displayName: string;
  readonly description: string | null;
  readonly avatar: boolean;
  readonly profileVisibility: 'public' | 'private';
  readonly active: boolean;
  readonly platformNames: readonly {
    readonly platform: string;
    readonly name: string;
  }[];
  readonly createdAt: string;
  sessions: readonly FakeAgentSession[];
}

export interface FakeAgents {
  /** The request on agents `method` `rest` is, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
  /** The approval page's lines of the end of an agent's sessions. */
  fieldsOf(
    agentId: string
  ): { readonly label: string; readonly value: string }[];
}

export interface FakeAgentsOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** Whether the realm holds the account. */
  readonly hasUser: (realmId: string, userId: string) => boolean;
  /** Whether the caller may end an agent's sessions. */
  readonly mayRevoke: boolean;
}

/** What an approval page calls `operation`, or `undefined` for one on no agent. */
export const agentsTitleOf = (operation: string): string | undefined =>
  operation === 'agents.revoke' ? 'End every session of an agent' : undefined;

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...headers,
    },
  });
const problem = (status: number, code: string, title: string) =>
  new Response(JSON.stringify({ type: 'about:blank', title, status, code }), {
    status,
    headers: { 'content-type': 'application/problem+json' },
  });
const missing = () => problem(404, 'not_found', 'Not Found');

/** A page of `items`, by the cursor the fake's other lists use. */
function pageOf(items: readonly unknown[], query: URLSearchParams): Response {
  const limit = Number(query.get('limit') ?? '50');
  const from = Number(/^o:(\d+)$/.exec(query.get('cursor') ?? '')?.[1] ?? '0');
  return json(200, {
    items: items.slice(from, from + limit),
    nextCursor: from + limit < items.length ? `o:${from + limit}` : null,
  });
}

/** The agent types, as the admin API's display rules name them. */
const REPORT_AGENT = {
  id: REPORT_AGENT_ID,
  client_id: 'report-agent',
  kind: 'admin_registered',
  verifiedDomain: {
    host: 'reports.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  declaredName: 'Report agent',
  newClient: false,
};
const DOCUMENT_AGENT = {
  id: CIMD_CLIENT_UUID,
  client_id: 'https://agent.example.com/client.json',
  kind: 'cimd',
  verifiedDomain: {
    host: 'agent.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  declaredName: 'Example Agent',
  newClient: false,
};

/** The agents, seeded with fixed dates. */
export function createFakeAgents(options: FakeAgentsOptions): FakeAgents {
  const agents: FakeAgent[] = [
    {
      id: NIGHT_WATCH_ID,
      realmId: options.operatorRealmId,
      ownerUserId: GRACE_USER_ID,
      handle: 'night-watch',
      displayName: 'Night watch',
      description: null,
      avatar: false,
      profileVisibility: 'private',
      active: true,
      platformNames: [],
      createdAt: '2026-12-20T08:00:00.000Z',
      sessions: [],
    },
    {
      id: RELEASE_BOT_ID,
      realmId: options.operatorRealmId,
      ownerUserId: GRACE_USER_ID,
      handle: 'release-bot',
      displayName: 'Release bot',
      description: 'Writes the release notes and opens the release.',
      avatar: true,
      profileVisibility: 'public',
      active: true,
      platformNames: [{ platform: 'github', name: 'release-bot[bot]' }],
      createdAt: '2026-12-12T08:00:00.000Z',
      sessions: [
        {
          treeId: RELEASE_BOT_TREE_ID,
          agentType: REPORT_AGENT,
          startedAt: '2026-12-28T09:30:00.000Z',
          liveNodes: 2,
          refreshFamily: { endsAt: '2027-01-27T09:30:00.000Z' },
        },
        {
          treeId: RELEASE_BOT_OTHER_TREE_ID,
          agentType: DOCUMENT_AGENT,
          startedAt: '2026-12-27T16:00:00.000Z',
          liveNodes: 1,
          refreshFamily: null,
        },
      ],
    },
    {
      id: ACME_BOT_ID,
      realmId: options.tenantRealmId,
      ownerUserId: ANNIE_USER_ID,
      handle: 'orbit-helper',
      displayName: 'Orbit helper',
      description: null,
      avatar: false,
      profileVisibility: 'public',
      active: false,
      platformNames: [],
      createdAt: '2026-12-15T08:00:00.000Z',
      sessions: [
        {
          treeId: 'ab000000-0000-4000-8000-000000000011',
          agentType: {
            id: null,
            client_id: 'retired-agent',
            kind: 'unverified',
            newClient: false,
          },
          startedAt: '2026-12-16T08:00:00.000Z',
          liveNodes: 0,
          refreshFamily: { endsAt: null },
        },
      ],
    },
  ];
  const nodesOf = (agent: FakeAgent) =>
    agent.sessions.reduce((sum, { liveNodes }) => sum + liveNodes, 0);
  const listed = (agent: FakeAgent) => ({
    id: agent.id,
    handle: agent.handle,
    displayName: agent.displayName,
    description: agent.description,
    avatar: agent.avatar
      ? { width: 1, height: 1, sha256: RELEASE_BOT_AVATAR_SHA256 }
      : null,
    profileVisibility: agent.profileVisibility,
    active: agent.active,
    rootCeiling: { scopes: ['openid'], rights: {} },
    liveSessions: agent.sessions.length,
    createdAt: agent.createdAt,
    updatedAt: agent.createdAt,
  });

  return {
    fieldsOf(agentId) {
      const agent = agents.find(({ id }) => id === agentId);
      if (agent === undefined) return [];
      return [
        { label: 'agent', value: agent.id },
        { label: 'handle', value: agent.handle },
        { label: 'owner', value: agent.ownerUserId },
        {
          label: 'live sessions when this was filed',
          value: String(agent.sessions.length),
        },
        {
          label: 'live nodes when this was filed',
          value: String(nodesOf(agent)),
        },
      ];
    },
    route(method, rest, realmId, headers, query) {
      const [resource, id = '', sub] = rest;
      const read = (
        operation: string,
        run: () => Response
      ): AdministrationRoute => ({
        operation,
        security: false,
        params: {},
        title: operation,
        run,
      });
      if (
        resource === 'users' &&
        sub === 'agents' &&
        rest.length === 3 &&
        method === 'GET'
      )
        return read('users.agents.list', () =>
          options.hasUser(realmId, id)
            ? pageOf(
                agents
                  .filter(
                    (agent) =>
                      agent.realmId === realmId && agent.ownerUserId === id
                  )
                  .map(listed),
                query
              )
            : missing()
        );
      if (resource !== 'agents') return undefined;
      const agent = agents.find(
        (candidate) => candidate.id === id && candidate.realmId === realmId
      );
      if (method === 'GET' && sub === undefined)
        return read('agents.get', () =>
          agent === undefined
            ? missing()
            : json(200, {
                ...listed(agent),
                ownerUserId: agent.ownerUserId,
                platformNames: agent.platformNames,
                liveNodes: nodesOf(agent),
                caller: { mayRevoke: options.mayRevoke },
              })
        );
      if (method === 'GET' && sub === 'sessions')
        return read('agents.sessions.list', () =>
          agent === undefined ? missing() : pageOf(agent.sessions, query)
        );
      if (method === 'GET' && sub === 'avatar')
        return read('agents.avatar.get', () =>
          agent?.avatar === true
            ? json(200, {
                mediaType: 'image/png',
                width: 1,
                height: 1,
                sha256: RELEASE_BOT_AVATAR_SHA256,
                image: ONE_PIXEL_PNG,
              })
            : missing()
        );
      if (method !== 'POST' || sub !== 'revoke') return undefined;
      return {
        operation: 'agents.revoke',
        security: true,
        params: { agentId: id },
        title: agentsTitleOf('agents.revoke') ?? '',
        check: () => {
          if (!options.mayRevoke) return problem(403, 'forbidden', 'Forbidden');
          if (headers.get('if-match') === null)
            return problem(
              428,
              'precondition_required',
              'Precondition Required'
            );
          return agent === undefined ? missing() : undefined;
        },
        run: () => {
          if (agent === undefined) return missing();
          const answer = {
            endedSessions: agent.sessions.length,
            endedNodes: nodesOf(agent),
            lastTokenExpiresAt: null,
          };
          agent.sessions = [];
          return json(200, answer);
        },
      };
    },
  };
}
