import { TooManyRequestsError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { env } from '../../../config/env';
import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { validateCimdUrl } from '../../helpers/cimd-validation';
import {
  cimdValidationSchema,
  validateCimdRequestSchema,
} from '../../helpers/cimd-validation-schemas';
import { requireDeveloperId } from '../../helpers/developer-clients';
import { familyOperation } from '../../helpers/family-token';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { requestRealm } from '../../helpers/request-realm';

/**
 * The developer API's CIMD validator (#604, ADR-020 §3):
 *
 *   POST /cimd/validate — the findings of the Client ID Metadata Document at a URL
 *
 * A developer who publishes a metadata document asks what the realm would
 * make of it before an MCP client presents its URL as a `client_id`. The
 * operation runs every rule the authorization path applies
 * (`helpers/cimd-validation.ts`) and answers with findings: never the
 * document, its answer's headers or a value it holds, so it fetches nothing a
 * caller could read through it.
 *
 * Each call fetches a URL its caller names, so it is for a signed-in
 * developer only and counted twice: per address before the token is checked
 * (`CIMD_VALIDATE_RATE_LIMIT`), and per developer after
 * (`CIMD_VALIDATE_USER_RATE_LIMIT`), over one window
 * (`CIMD_VALIDATE_RATE_WINDOW`).
 */

const TAGS = ['Developer API'];

/** The bucket key of each developer's validations, set once the token is checked. */
const developerBuckets = new WeakMap<object, string>();

/**
 * The bucket key of the CIMD validations of one developer: the realm and the
 * developer's user id, whatever address they call from. Read once the token
 * is checked.
 *
 * @throws {Error} before the handler read the token's subject
 */
function cimdValidateDeveloperRateLimitKey(request: object): string {
  const key = developerBuckets.get(request);
  if (key === undefined)
    throw new Error('the developer of the CIMD validation is not known');
  return key;
}

export function registerDeveloperCimdRoutes(fastify: FastifyInstance): void {
  // A validation reads; it changes nothing (#933).
  const validateCimd = familyOperation(
    'developer',
    { operationClass: 'read', permission: 'cimd.read' },
    { subjects: ['user'] }
  );
  // Per realm and developer. None where no rate limiter is registered
  // (RATE_LIMIT_ENABLED=false).
  const callsByDeveloper =
    typeof fastify.createRateLimit === 'function'
      ? fastify.createRateLimit({
          max: env.CIMD_VALIDATE_USER_RATE_LIMIT,
          timeWindow: env.CIMD_VALIDATE_RATE_WINDOW * 1000,
          keyGenerator: cimdValidateDeveloperRateLimitKey,
        })
      : undefined;

  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/cimd/validate',
    {
      preValidation: validateCimd.guard,
      schema: {
        operationId: 'developer.cimd.validate',
        description:
          "Validate the Client ID Metadata Document (CIMD) at a URL against this realm: every rule authorization applies to a client whose `client_id` is the URL, from the URL's form, the realm's CIMD policy and the fetch to the document's members. The answer is the verdict authorization would reach now and every finding, each with a code, a severity, the member it is about and a hint at the fix. The document is fetched as authorization fetches it, never from an address that is not public, and neither it nor its answer's headers are stored or returned. Not served from authorization's cache, and not written to it.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...validateCimd.schema,
        'x-qauth-errors': [400, 401, 403, 429],
        body: validateCimdRequestSchema,
        response: { 200: cimdValidationSchema },
      },
      config: {
        surface: 'api',
        // Each call fetches a URL: capped per address before the token is
        // checked, then per developer below.
        rateLimit: {
          max: env.CIMD_VALIDATE_RATE_LIMIT,
          timeWindow: env.CIMD_VALIDATE_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      const developerId = requireDeveloperId(request);
      const realm = requestRealm(request);
      // The answer depends on the document now: never cached.
      reply.header('Cache-Control', 'no-store');
      if (callsByDeveloper !== undefined) {
        developerBuckets.set(
          request,
          `cimd-validate:developer:${realm.id}:${developerId}`
        );
        const count = await callsByDeveloper(request);
        if (!count.isAllowed && count.isExceeded) {
          reply.header('retry-after', String(count.ttlInSeconds));
          throw new TooManyRequestsError();
        }
      }
      return reply.send(
        await validateCimdUrl(fastify, realm, request.body.url)
      );
    }
  );
}
