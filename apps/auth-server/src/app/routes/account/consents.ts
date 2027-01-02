import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { familyTokenSecurity } from '../../api-conventions/family-documents';
import {
  type PageQuery,
  pageQuerySchema,
  pageSchema,
} from '../../api-conventions/paging';
import { accountOperation } from '../../helpers/account-operation-guard';
import { ACCOUNT_ROUTE_CONFIG } from '../../helpers/account-request-counts';
import {
  pageConsents,
  revokeConsentForUser,
} from '../../helpers/consent-management';
import { toFamilyConsent } from '../../helpers/family-consents';
import { requestRealm } from '../../helpers/request-realm';
import {
  consentParamsSchema,
  familyConsentSchema,
} from '../../schemas/family-consents';
import { tokenUserIdOf } from './token-subject';

/**
 * The account API's consents (#524): the active consents of the token's user,
 * and their revocation. They are the account console's connected apps (#691);
 * no other API lists a person's own consents (#1512). The rules are the
 * contract's, behind the account API's operation guard (#663): the list needs
 * `qauth:account:read` and the revocation `qauth:account:write` (#933),
 * neither asks for fresh authentication, and both take an act-chain token.
 *
 *   GET    /consents              — list, a page at a time
 *   DELETE /consents/{consentId}  — revoke one
 *
 * Ownership and the revocation's event are `helpers/consent-management.ts`',
 * shared with the admin API's: a consent of another user, or of another
 * realm, is 404, as one that does not exist.
 */
export function registerAccountConsentRoutes(fastify: FastifyInstance): void {
  const list = accountOperation({
    operationId: 'account.consents.list',
    operationClass: 'read',
    permission: 'consents.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });
  const revoke = accountOperation({
    operationId: 'account.consents.delete',
    operationClass: 'write',
    permission: 'consents.write',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });
  const tags = ['Account API'];

  fastify.get<{ Querystring: PageQuery }>('/consents', {
    preValidation: list.guard,
    schema: {
      description:
        "List the active OAuth consents of the token's user, one page at a time, by when each was first given, newest first. A new grant to the same client keeps its consent where it is in the list.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...list.schema,
      'x-qauth-errors': [400, 401, 403],
      querystring: pageQuerySchema,
      response: { 200: pageSchema(familyConsentSchema) },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const page = await pageConsents(
        {
          list: 'account.consents',
          limit: request.query.limit,
          cursor: request.query.cursor,
          item: toFamilyConsent,
        },
        (keyset) =>
          fastify.repositories.oauthConsents.pageActiveSummariesForUser(
            requestRealm(request).id,
            tokenUserIdOf(request),
            keyset
          )
      );
      // Per-user data: keep it out of any shared or proxy cache.
      reply.header('Cache-Control', 'no-store');
      return reply.send(page);
    },
  });

  fastify.delete<{ Params: { consentId: string } }>('/consents/:consentId', {
    preValidation: revoke.guard,
    schema: {
      description:
        "Revoke one of the token's user's OAuth consents, with every refresh token and unredeemed authorization code issued under it. The Authority Tree of an agent ends with its refresh token; that of an agent that was given none goes on until its access tokens expire. A consent of another user is 404, as one that does not exist. A 503 may come after the consent was revoked, while the tokens of its tree are not on the revocation denylist yet: the server puts them there by itself, and the same request again is then 404.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...revoke.schema,
      'x-qauth-errors': [400, 401, 403, 404, 503],
      params: consentParamsSchema,
      response: { 204: z.null() },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      // An act-chain token: the event then names the acting agent.
      const act = request.jwtPayload?.act;
      await revokeConsentForUser(
        fastify,
        request,
        requestRealm(request).id,
        tokenUserIdOf(request),
        request.params.consentId,
        act === undefined || act === null ? {} : { act }
      );
      reply.code(204);
      return reply.send(null);
    },
  });
}
