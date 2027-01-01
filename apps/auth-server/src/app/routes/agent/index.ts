import {
  InvalidClientError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyReply,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../../config/env';
import {
  MIN_RESPONSE_TIME_MS,
  OAUTH_FORM_BODY_LIMIT_BYTES,
} from '../../constants';
import {
  denylistTree,
  endTree,
  TREE_END_TRANSACTION,
} from '../../helpers/agent-tree-end';
import { withoutClientAuthenticationReason } from '../../helpers/client-auth';
import {
  authenticateNode,
  type NodeToken,
} from '../../helpers/node-authentication';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { type RealmRow, requestRealm } from '../../helpers/request-realm';
import { ensureMinimumResponseTime } from '../../helpers/timing';
import {
  emitUserEvent,
  type EventTransaction,
  failureData,
} from '../../helpers/user-events';
import { clientAuthenticationFields } from '../../schemas/oauth';

/**
 * THE API OF THE NODES OF AN AUTHORITY TREE (ADR-014 §6, ADR-015 Decision 3,
 * #1712): what an agent does to its own tree. Its callers are nodes alone; the
 * person the tree belongs to has the account API. Registered only while
 * `AUTHORITY_TREE_ENABLED` is on.
 *
 * - `POST /agent/v1-rc.0/tokens/{jti}/revoke` ends the node of the named token with
 *   everything below it, when that node is the caller's or below it.
 * - `POST /agent/v1-rc.0/sessions/{tree_id}/revoke` ends the whole tree, when the
 *   caller is its root.
 *
 * A program that started an agent holds no token of it, so it names one by its
 * `jti`, which introspection and the ledger tell anybody of the tree. Names are
 * public and confer nothing: who asks is for `authenticateNode`, and what it may
 * end for the ledger.
 *
 * Every authenticated request is answered 200 with an empty body, also one that
 * named something else: an id that is unknown or malformed, of another tree, above
 * or beside the caller, or that has ended. Only the event says whether it ended
 * something: `token.revoked` then names the person.
 */
export const autoPrefix = '/agent/v1-rc.0';

const MINUTE_MS = 60_000;
/** The calls of one route an address of one realm may make in a minute, whoever makes them. */
const ADDRESS_LIMIT = 60;
/** The calls of one route the nodes of one client in one tree may make in a minute. */
const CLIENT_AND_TREE_LIMIT = 30;

/** What a request may end: a node, by a token of it, or with neither the whole tree. */
interface Target {
  readonly nodeId?: string;
  /** The token the caller named, for the record. */
  readonly jti?: string;
}

/** One of the two routes: what its path names, and what of that the caller may end. */
interface RevocationRoute {
  readonly url: string;
  /** The name of the id in the path. */
  readonly param: string;
  readonly description: string;
  readonly paramDescription: string;
  /** What `id` names for `node`; `undefined` when that is nothing it may end. */
  readonly targetOf: (
    fastify: FastifyInstance,
    node: NodeToken,
    id: string
  ) => Promise<Target | undefined>;
}

/** What the answer says of itself, in both descriptions. */
const SAME_ANSWER =
  'The caller is a node of the tree. It authenticates with a client assertion of its agent type in an application/x-www-form-urlencoded body, one of its own DPoP-bound access tokens under `Authorization: DPoP`, and a DPoP proof for this request. Any other id is answered the same 200 with an empty body, and nothing ends: the answer never says whether something did. Answered 503 when the tokens have ended and the denylist could not be written; QAuth then writes it itself.';

const ROUTES: readonly RevocationRoute[] = [
  {
    url: '/tokens/:jti/revoke',
    param: 'jti',
    description: `End a node of an Authority Tree with every node below it: the node of the access token with this \`jti\`, when it is the caller's own node or one below it. Under the root's node that is the whole tree, with its refresh token. ${SAME_ANSWER}`,
    paramDescription:
      'The `jti` of an access token of the node to end, the first one it had or any later one.',
    async targetOf(fastify, node, jti) {
      if (!z.uuid().safeParse(jti).success) return undefined;
      const path = await fastify.repositories.agentTokenLedger.findPath(
        node.realmId,
        jti
      );
      return path?.nodeIds.includes(node.nodeId) === true
        ? { nodeId: path.nodeId, jti }
        : undefined;
    },
  },
  {
    url: '/sessions/:tree_id/revoke',
    param: 'tree_id',
    description: `End a whole Authority Tree with its refresh token, when the caller is a node of its root, whatever key that one proves. ${SAME_ANSWER}`,
    paramDescription: 'The `tree_id` of the tree.',
    async targetOf(fastify, node, treeId) {
      // A UUID is the same in either case.
      if (treeId.toLowerCase() !== node.treeId) return undefined;
      const root = await fastify.repositories.agentTokenLedger.findRoot(
        node.realmId,
        node.treeId
      );
      return root?.nodeId === node.nodeId ? {} : undefined;
    },
  },
];

const agentRoutes: FastifyPluginAsync = async (fastify) => {
  // Off, the paths answer as ones that do not exist.
  if (!env.AUTHORITY_TREE_ENABLED) return;
  for (const route of ROUTES) registerRevocation(fastify, route);
};
export default agentRoutes;

function registerRevocation(
  fastify: FastifyInstance,
  { url, param, description, paramDescription, targetOf }: RevocationRoute
): void {
  const limitOfTree = createClientAndTreeLimit(fastify, url);

  fastify.withTypeProvider<ZodTypeProvider>().post(
    url,
    {
      bodyLimit: OAUTH_FORM_BODY_LIMIT_BYTES,
      schema: {
        description,
        tags: ['Agent', 'Revocation'],
        security: [{ dpopAuth: [] }],
        'x-qauth-stability': 'experimental',
        'x-qauth-errors': [400, 401, 503],
        params: z.object({
          [param]: z.string().meta({ description: paramDescription }),
        }),
        // A `client_secret` is read only to be refused.
        body: z.object(clientAuthenticationFields),
      },
      config: {
        surface: 'api',
        dpopOnly: true,
        rateLimit: {
          max: ADDRESS_LIMIT,
          timeWindow: MINUTE_MS,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      const startTime = Date.now();
      const padded = () =>
        ensureMinimumResponseTime(startTime, MIN_RESPONSE_TIME_MS.INTROSPECT);
      const realm = requestRealm(request);

      let node: NodeToken;
      try {
        node = await authenticateNode(fastify, realm, request, request.body);
      } catch (err) {
        // The client a refused caller claims to be is not recorded as the event's.
        await emitUserEvent(
          request,
          'urn:qauth:event:token.revocation_failed:v1-rc.0',
          failureData(
            err,
            err instanceof InvalidClientError
              ? 'client_authentication_failed'
              : undefined
          ),
          { realmId: realm.id, actor: 'client' }
        );
        await padded();
        throw withoutClientAuthenticationReason(
          fastify.log,
          request,
          `${autoPrefix}${url}`,
          err
        );
      }
      await limitOfTree(request, reply, node);

      const target = await targetOf(
        fastify,
        node,
        (request.params as Record<string, string>)[param] ?? ''
      );
      await end(fastify, request, realm, node, target);
      await padded();
      return reply.code(200).send();
    }
  );
}

/**
 * End `target` as `node`, and record it: the marks in the ledger and the event
 * commit in one transaction (ADR-019 Decision 8), and the denylist follows. Without
 * a target, or with one that had ended, the event names no person. One that had
 * ended is put on the denylist again all the same, as for RFC 7009: the request
 * before may have failed there.
 *
 * @throws {TemporarilyUnavailableError} when everything ended in the ledger and the
 *   denylist could not be written
 */
async function end(
  fastify: FastifyInstance,
  request: FastifyRequest,
  realm: RealmRow,
  node: NodeToken,
  target: Target | undefined
): Promise<void> {
  const { treeId, nodeId, userId, clientId } = node;
  const record = (subject: string | null, tx?: EventTransaction) =>
    emitUserEvent(
      request,
      'urn:qauth:event:token.revoked:v1-rc.0',
      {},
      {
        ...(tx === undefined ? {} : { tx }),
        realmId: realm.id,
        userId: subject,
        clientId,
        actor: 'client',
      }
    );
  if (target === undefined) {
    await record(null);
    return;
  }
  await fastify.db.transaction(async (tx) => {
    const marked = await endTree(
      fastify,
      {
        realmId: realm.id,
        userId,
        treeId,
        ...target,
        endedBy: `node:${nodeId}`,
        reason: 'node_revocation',
      },
      tx
    );
    await record(marked > 0 ? userId : null, tx);
  }, TREE_END_TRANSACTION);
  await denylistTree(fastify, { realmId: realm.id, treeId });
}

/**
 * Count the calls of the route at `url` that the nodes of one client in one tree
 * make (ADR-015 Decision 6); past {@link CLIENT_AND_TREE_LIMIT} each is a 429 that
 * ends nothing. Run once the node is authenticated.
 */
function createClientAndTreeLimit(
  fastify: FastifyInstance,
  url: string
): (
  request: FastifyRequest,
  reply: FastifyReply,
  node: NodeToken
) => Promise<void> {
  // None where no rate limiter is registered (RATE_LIMIT_ENABLED=false).
  if (typeof fastify.createRateLimit !== 'function')
    return async () => undefined;
  const nodes = new WeakMap<FastifyRequest, NodeToken>();
  /** The route, the realm, the tree and the client of the authenticated node. */
  function clientAndTreeRateLimitKey(request: FastifyRequest): string {
    const node = nodes.get(request);
    if (node === undefined)
      throw new Error('a tree is counted once its node is authenticated');
    return `${autoPrefix}${url}:${node.realmId}:${node.treeId}:${node.clientId}`;
  }
  const calls = fastify.createRateLimit({
    max: CLIENT_AND_TREE_LIMIT,
    timeWindow: MINUTE_MS,
    keyGenerator: clientAndTreeRateLimitKey,
  });
  return async (request, reply, node) => {
    nodes.set(request, node);
    const count = await calls(request);
    if (count.isAllowed || !count.isExceeded) return;
    reply.header('Retry-After', String(count.ttlInSeconds));
    throw new TooManyRequestsError();
  };
}
