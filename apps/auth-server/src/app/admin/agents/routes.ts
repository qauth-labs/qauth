import { PreconditionFailedError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../../config/env';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import {
  agentRevocationOf,
  endAgentAuthority,
} from '../../helpers/agent-authority-end';
import { denylistRevoked } from '../../helpers/agent-denylist';
import { createBackgroundTasks } from '../../helpers/background-tasks';
import { requestClassification } from '../../plugins/admin-operations';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  adminEventActor,
  adminTransaction,
  afterAdminCommit,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
} from '../pipeline';
import {
  adminAgentAvatarImageSchema,
  adminAgentRevocationSchema,
  adminAgentSchema,
  adminAgentSessionSchema,
  adminUserAgentSchema,
  pageAgentSessionsForAdmin,
  pageAgentsForAdmin,
  readAgentAvatarForAdmin,
  readAgentForAdmin,
} from './agents';
import { AGENT_OPERATION_IDS, agentRevocationVersion } from './operations';

/**
 * THE ROUTES OF THE ADMIN API'S OPERATIONS ON AGENTS (ADR-014 §13, ADR-015 question 10,
 * #1704, #1730), under `/admin/v1-rc.0/realms/{realmId}`:
 *
 *   GET  …/users/{userId}/agents      — users.agents.list
 *   GET  …/agents/{agentId}           — agents.get
 *   GET  …/agents/{agentId}/sessions  — agents.sessions.list, the live ones
 *   GET  …/agents/{agentId}/avatar    — agents.avatar.get, the PNG as base64
 *   POST …/agents/{agentId}/revoke    — agents.revoke, If-Match, an approval
 *
 * Registered only while `AUTHORITY_TREE_ENABLED` is on: with the switch off each is a
 * path that does not exist, as on the account API.
 *
 * A revocation is the same end as the owner's (`helpers/agent-authority-end.ts`), in the
 * call's audited transaction. Its answer says what committed. The denylist is written
 * right after, and a write that fails is left to the job `agent-denylist-repair`: the
 * approval is used by then, so the admin could not send the call again (ADR-015
 * Decision 1). The security event of each ended tree (#1736) is the job
 * `agent-end-announcement`'s to write, since the role `admin` may not.
 */

const REALM_PATH = '/admin/v1-rc.0/realms/:realmId';
const AGENT_PATH = `${REALM_PATH}/agents/:agentId`;

const realmParams = z.object({ realmId: pathIdSchema });
const agentParams = realmParams.extend({ agentId: pathIdSchema });

const revocationHeaders = z.looseObject({
  'if-match': z.string().meta({
    description:
      'Send *. The call and its approval are about the agent the path names while it has the owner it had when the approval was filed, whatever else about it changed.',
  }),
});

const revocationBody = z.strictObject({}).nullable().optional().meta({
  id: 'AdminAgentRevocationRequest',
  description: 'No body, or an empty object.',
});

/** The operations the routes serve, each one the registry holds. */
type AgentOperations = Record<keyof typeof AGENT_OPERATION_IDS, AdminOperation>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds none: a test
 * registry built from fixture operations alone serves none of these routes, and the
 * server's own registry holds them all.
 */
function agentOperations({
  adminApi: { registry },
}: FastifyInstance): AgentOperations | undefined {
  const entries = Object.entries(AGENT_OPERATION_IDS).map(
    ([key, id]) => [key, registry.get(id)] as const
  );
  const held = entries.filter(([, operation]) => operation !== undefined);
  if (held.length === 0) return undefined;
  if (held.length < entries.length)
    throw new Error(
      'The admin operation registry holds only some operations on agents'
    );
  return Object.fromEntries(held) as AgentOperations;
}

/** Register the routes behind the admin pipeline. */
export async function agentRoutes(fastify: FastifyInstance): Promise<void> {
  const operations = agentOperations(fastify);
  if (operations === undefined || !env.AUTHORITY_TREE_ENABLED) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const tasks = createBackgroundTasks(fastify);
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    `${REALM_PATH}/users/:userId/agents`,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: "List a user's agents",
        description:
          "The agents the user owns (#1704), active or not, newest first, one page at a time: each one's handle, display name and description, what its picture is, whether its profile is public, the root ceiling its owner set, and how many live agent sessions it has. An agent with a private profile is shown too. What a session did or holds is its user's alone to read. Served while AUTHORITY_TREE_ENABLED is on. 404 for an account the realm does not hold.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams.extend({ userId: pathIdSchema }),
        querystring: pageQuerySchema,
        response: { 200: pageSchema(adminUserAgentSchema) },
      },
    },
    async (request, reply) => {
      const { limit, cursor } = request.query;
      const page = await pageAgentsForAdmin(
        request.server,
        requestAdminCaller(request).targetRealm,
        request.params.userId,
        { limit, cursor },
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.get(
    AGENT_PATH,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read an agent',
        description:
          'One agent of the realm (#1730): what users.agents.list shows of it, the account that owns it, its public name on each other platform that gave it one, and how many nodes of its live agent sessions hold a token that works. caller says whether the caller may end those sessions. An agent with a private profile is shown too. Of the identity it acts as on a platform it says the public name alone. Served while AUTHORITY_TREE_ENABLED is on. 404 for an agent the realm does not have.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: agentParams,
        response: { 200: adminAgentSchema },
      },
    },
    async (request, reply) => {
      const agent = await readAgentForAdmin(
        request.server,
        requestAdminCaller(request),
        request.params.agentId,
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return agent;
    }
  );

  typed.get(
    `${AGENT_PATH}/sessions`,
    {
      config: { operation: operations.listSessions.id },
      schema: {
        ...operationSchemaExtensions(operations.listSessions),
        ...common,
        summary: 'List the live sessions of an agent',
        description:
          'The live agent sessions that root in the agent (#1730), newest first, one page at a time: each is an Authority Tree, with the agent type that started it, when it started, when what its owner approved ends, and how many of its nodes hold a token that works. They are the sessions liveSessions counts and agents.revoke ends. What a node holds is for the person it acts for alone: no key, no scope, no purpose and no id the agent gave its own session is in the answer. Served while AUTHORITY_TREE_ENABLED is on. 404 for an agent the realm does not have.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: agentParams,
        querystring: pageQuerySchema,
        response: { 200: pageSchema(adminAgentSessionSchema) },
      },
    },
    async (request, reply) => {
      const { limit, cursor } = request.query;
      const page = await pageAgentSessionsForAdmin(
        request.server,
        requestAdminCaller(request).targetRealm,
        request.params.agentId,
        { limit, cursor },
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.get(
    `${AGENT_PATH}/avatar`,
    {
      config: { operation: operations.getAvatar.id },
      schema: {
        ...operationSchemaExtensions(operations.getAvatar),
        ...common,
        summary: "Read an agent's picture",
        description:
          "The agent's picture (#1730): what it is and the stored PNG, as base64. One whose agent has a private profile is answered too. Served while AUTHORITY_TREE_ENABLED is on. 404 when the agent has none, and for an agent the realm does not have.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: agentParams,
        response: { 200: adminAgentAvatarImageSchema },
      },
    },
    async (request, reply) => {
      const avatar = await readAgentAvatarForAdmin(
        request.server,
        requestAdminCaller(request).targetRealm.id,
        request.params.agentId,
        adminTransaction(request)
      );
      reply
        .header('etag', `"${avatar.sha256}"`)
        .header('cache-control', 'no-store');
      return avatar;
    }
  );

  typed.post(
    `${AGENT_PATH}/revoke`,
    {
      config: { operation: operations.revoke.id },
      schema: {
        ...operationSchemaExtensions(operations.revoke),
        ...common,
        summary: 'End every session of an agent',
        description:
          "Ends every live Authority Tree that roots in the agent (#1704), as its owner can: every token of each is revoked, its refresh token with it, and an unredeemed authorization code for the agent is spent, in one transaction. From then on introspection has each of the tokens inactive, and no refresh and no exchange goes on from one. The agent and its owner stay as they are, and the owner may approve it again. The owner's list of agent sessions says that an admin ended them, and not which. Recorded as user.agent_authority_ended with the reason admin_revocation. An agent with no live session answers counts of 0, and where no code was spent either, nothing is recorded as changed. A security operation with the effect authority-tree-power (ADR-019 Decision 7): it needs agents.security and an approval, filed with approvals.create for this realm and this agent; where the realm's mandatory set lists the operation, two admins approve. If-Match is * (428 without it; 412 when the agent changes hands during the call). An approval filed before it changed hands is good for nothing: 403 approval_required. The list of revoked tokens is written after the answer's commit; while it cannot be, a job writes it once it can. Served while AUTHORITY_TREE_ENABLED is on. 404 for an agent the realm does not have. It takes no body, or an empty object.",
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: agentParams,
        headers: revocationHeaders,
        body: revocationBody,
        response: { 200: adminAgentRevocationSchema },
      },
    },
    async (request, reply) => {
      const { server } = request;
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const { agentId } = request.params;
      const tx = adminTransaction(request);
      const agent = await server.repositories.agents.lock(realmId, agentId, tx);
      // The agent the call was approved for, and its owner then.
      if (
        agent === undefined ||
        agentRevocationVersion(agent) !==
          requestClassification(request).stateVersion
      )
        throw new PreconditionFailedError({ operation: operations.revoke.id });
      const ended = await endAgentAuthority(
        request,
        agent,
        'admin_revocation',
        { endedBy: `admin:${caller.userId}`, actor: adminEventActor(caller) },
        tx
      );
      afterAdminCommit(request, () => {
        tasks.run(
          () =>
            denylistRevoked(server, {
              now: Date.now(),
              agent: { realmId, agentId },
            }),
          'Could not put the ended tokens of an agent on the denylist; the agent-denylist-repair job does it.'
        );
      });
      if (ended.trees === 0 && ended.codes === 0) {
        recordUnchanged(request);
      } else {
        const { handle, ownerUserId } = agent;
        recordAdminChange(request, agentId, {
          change: {
            before: {
              handle,
              ownerUserId,
              liveSessions: ended.trees,
              unredeemedCodes: ended.codes,
            },
            after: { handle, ownerUserId, liveSessions: 0, unredeemedCodes: 0 },
          },
          annotations: {},
        });
      }
      reply.header('cache-control', 'no-store');
      return agentRevocationOf(ended);
    }
  );
}
