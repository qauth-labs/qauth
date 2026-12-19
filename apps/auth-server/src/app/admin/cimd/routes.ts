import type { FastifyInstance, FastifyPluginAsync } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { type AdminOperation, operationSchemaExtensions } from '../../helpers/admin-operations';
import { validateCimdUrl } from '../../helpers/cimd-validation';
import {
  cimdValidationSchema,
  validateCimdRequestSchema,
} from '../../helpers/cimd-validation-schemas';
import { ADMIN_SECURITY_SCHEME, adminTransaction, requestAdminCaller } from '../pipeline';
import { CIMD_OPERATION_IDS } from './operations';

/**
 * THE CIMD VALIDATOR'S ROUTE OF THE ADMIN API (#604, ADR-020 §3).
 *
 * `POST /admin/v1-rc.0/realms/{realmId}/cimd/validate` runs the developer
 * API's validator (`helpers/cimd-validation.ts`) against the realm the path
 * names: the URL's form, the realm's switch, its reserved identifiers and
 * trust policy, then the fetch through the egress client, as a client's URL,
 * and the document's rules. It answers findings only: never the document,
 * its answer's headers or a value it holds.
 *
 * - The admin pipeline decides who may call it (`clients.read`) and counts
 *   each caller's calls, as every admin call's (`DEFAULT_ADMIN_RATE_LIMIT`).
 * - The fetch runs in the handler, inside the transaction the call's audit
 *   row commits in, as a webhook destination's check does: it holds one
 *   connection for at most the fetch's timeout (`CIMD_FETCH_TIMEOUT_MS`).
 * - Nothing is stored: neither the document nor authorization's document
 *   cache is read or written. The audit row records the URL, as it records
 *   every admin call's body.
 */

/** The path of the validator, as the admin listener routes it. */
const CIMD_VALIDATE_PATH = '/admin/v1-rc.0/realms/:realmId/cimd/validate';

const realmParams = z.object({ realmId: z.uuid() });

/**
 * The validator's operation, from the registry the admin pipeline classifies
 * against. A registry without it, such as a test's, registers no route.
 */
function validateOperation(fastify: FastifyInstance): AdminOperation | undefined {
  return fastify.adminApi.registry.get(CIMD_OPERATION_IDS.validate);
}

/** Register the CIMD validator's route behind the admin pipeline. */
export const cimdRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operation = validateOperation(fastify);
  if (operation === undefined) return;

  typed.post(
    CIMD_VALIDATE_PATH,
    {
      config: { operation: operation.id },
      schema: {
        ...operationSchemaExtensions(operation),
        'x-qauth-stability': 'experimental',
        // A DPoP-bound admin token (#520).
        security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
        summary: 'Validate a client metadata document',
        description:
          'Answers what the realm would make of the Client ID Metadata Document (CIMD) at a URL, as authorization would make of a client whose client_id is that URL: the verdict (accepted, refused, or unavailable while the document cannot be read) and every finding, each with its code, severity, member and fix. The URL is checked first against its form and the realm’s CIMD policy, and fetched only if they take it: through the egress client, never from an address that is not public. The answer never holds the document, its headers or a value it holds, and nothing is stored. It needs clients.read.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        body: validateCimdRequestSchema,
        response: { 200: cimdValidationSchema },
      },
    },
    async (request, reply) => {
      reply.header('cache-control', 'no-store');
      const caller = requestAdminCaller(request);
      return validateCimdUrl(
        request.server,
        caller.targetRealm,
        request.body.url,
        adminTransaction(request)
      );
    }
  );
};
