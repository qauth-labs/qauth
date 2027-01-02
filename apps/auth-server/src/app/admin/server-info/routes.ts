import { CONFIG_KEY_REGISTRY } from '@qauth-labs/server-config';
import type { FastifyInstance, FastifyPluginAsync } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../../config/env';
import { listEnabledExperimental } from '../../../config/experimental-features';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { releaseVersion } from '../../helpers/release-version';
import { pathIdSchema } from '../path-id';
import { ADMIN_SECURITY_SCHEME } from '../pipeline';
import { SERVER_INFO_OPERATION_IDS } from './operations';
import { buildServerInfo } from './server-info';

/**
 * THE SERVER-INFO ROUTE OF THE ADMIN API (ADR-020 §3, ADR-019 Decision 7,
 * issue #677).
 *
 * `GET /admin/v1-rc.0/realms/{realmId}/server-info` answers the release this
 * deployment runs, its deployment switches, the resources that take an agent's
 * token only as Bearer (#1741) and its experimental features, as the admin
 * console's server-info screen shows them.
 *
 * - The admin pipeline decides who may read it: `serverInfo.read` is
 *   operator-realm only, so a realm-local admin is refused (403) on its own
 *   realm and answered as not found on any other. The answer is the same
 *   whichever realm the path names: it describes the deployment.
 * - It reads this process's configuration: a deployment whose nodes run with
 *   different switches answers what the node that served the call runs. The
 *   deployment-wide settings compare equal on every node of one release
 *   (#499), and a switch is one of those.
 * - No secret is answered: the switches are on/off keys, never a value, and the
 *   resources are the names tokens carry in `aud`.
 */

/** The path of the server info, as the admin listener routes it. */
const SERVER_INFO_PATH = '/admin/v1-rc.0/realms/:realmId/server-info';

const realmParams = z.object({ realmId: pathIdSchema });

const switchSchema = z
  .object({
    name: z
      .string()
      .describe('The configuration key, such as `WEBAUTHN_ENABLED`.'),
    enabled: z
      .boolean()
      .describe('Whether the node that served the call runs with it on.'),
    enabledByDefault: z
      .boolean()
      .describe('Whether it is on when the deployment does not set it.'),
    description: z
      .string()
      .describe("The configuration page's sentence for it."),
  })
  .meta({
    id: 'AdminDeploymentSwitch',
    description: 'One deployment switch, read-only.',
  });

const experimentalSchema = z
  .object({
    feature: z
      .string()
      .describe('The experimental item, such as `plugin-api`.'),
    title: z.string(),
    description: z.string(),
    docs: z.url().describe('Its section of the experimental-features page.'),
  })
  .meta({
    id: 'AdminExperimentalFeature',
    description:
      'One experimental feature the deployment turns on (ADR-018 §4).',
  });

const serverInfoSchema = z
  .object({
    version: z
      .string()
      .describe(
        'The QAuth release the server was built from; `0.0.0-dev` for a build that is none.'
      ),
    switches: z
      .array(switchSchema)
      .describe(
        'Every deployment switch, in the configuration registry’s order.'
      ),
    agentBearerLeafResources: z
      .array(z.string())
      .describe(
        'The resources of AGENT_BEARER_LEAF_RESOURCES, each as the aud of a token names it: a token an agent type narrows to one of them alone is bound to no DPoP key. Empty when every token of an agent type is bound to its key. Read-only.'
      ),
    experimental: z
      .array(experimentalSchema)
      .describe(
        'The experimental features the deployment turns on, in the registry’s order.'
      ),
  })
  .meta({
    id: 'AdminServerInfo',
    description:
      'What describes the whole deployment: its release, its deployment switches, the resources that take an agent’s token only as Bearer and its experimental features.',
  });

/**
 * The server-info operation, from the registry the admin pipeline classifies
 * against. A registry without it, such as a test's, registers no route.
 */
function serverInfoOperation(
  fastify: FastifyInstance
): AdminOperation | undefined {
  return fastify.adminApi.registry.get(SERVER_INFO_OPERATION_IDS.get);
}

/** Register the server-info route behind the admin pipeline. */
export const serverInfoRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operation = serverInfoOperation(fastify);
  if (operation === undefined) return;

  typed.get(
    SERVER_INFO_PATH,
    {
      config: { operation: operation.id },
      schema: {
        ...operationSchemaExtensions(operation),
        'x-qauth-stability': 'experimental',
        // A DPoP-bound admin token (#520).
        security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
        summary: 'Read what describes the deployment',
        description:
          'Answers the QAuth release the deployment runs, its deployment switches (each on or off, read-only), the resources that take an agent’s token only as Bearer (AGENT_BEARER_LEAF_RESOURCES, read-only) and the experimental features it turns on, as the node that served the call runs them. The answer describes the whole deployment, so only an admin of the operator realm may read it: a realm-local admin is refused. It needs serverInfo.read.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        response: { 200: serverInfoSchema },
      },
    },
    async (_request, reply) => {
      reply.header('cache-control', 'no-store');
      return buildServerInfo({
        version: releaseVersion(),
        registry: CONFIG_KEY_REGISTRY,
        config: env,
        experimental: listEnabledExperimental(),
        agentBearerLeafResources: env.AGENT_BEARER_LEAF_RESOURCES,
      });
    }
  );
};
