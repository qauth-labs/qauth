import { JWTInvalidError } from '@qauth-labs/shared-errors';
import type {
  FastifyRequest,
  RawReplyDefaultExpression,
  RawRequestDefaultExpression,
  RawServerDefault,
  RouteShorthandOptionsWithHandler,
} from 'fastify';
import { z } from 'zod';

import { familyTokenSecurity } from '../api-conventions/family-documents';
import { type PageQuery, pageQuerySchema, pageSchema } from '../api-conventions/paging';
import { rfc3339 } from '../api-conventions/time';
import {
  consentParamsSchema,
  type DeveloperConsent,
  developerConsentSchema,
  type FamilyConsent,
  familyConsentSchema,
} from '../schemas/family-consents';
import { clientDisplay } from './client-display';
import {
  type ConsentWithClient,
  pageConsentsForUser,
  revokeConsentForUser,
} from './consent-management';
import { familyOperation } from './family-token';
import { requestRealm } from './request-realm';

/**
 * The consent routes of the account and developer APIs (#524): list the
 * active consents of the token's user, and revoke one. The two families serve
 * the same operations under their own prefix, each behind its own guard, so
 * a token for one family never reaches the other's.
 *
 * - The account API, `/account/v1-rc.1/consents`, is the account console's
 *   (v0.4), which calls it from its backend with a Bearer or DPoP token for
 *   the account audience.
 * - The developer API, `/developer/v1-rc.0/consents`, is the developer
 *   portal's until the consents page moves to the account console. Its
 *   representation adds `client`, who the client is by the client display
 *   rules (#915), which the portal's page names each client by.
 *
 * Each family's route module registers the two routes with its own path
 * literals (`routes/account/consents.ts`, `routes/developer/consents.ts`), so
 * the docs site's endpoint check sees them; this module gives both the same
 * options and handlers.
 *
 * Ownership and the revocation's event are `helpers/consent-management.ts`',
 * shared with the deprecated `/api/consents` and `/consents`: a consent of
 * another user, or of another realm, is 404, as one that does not exist.
 *
 * The guard (`requireFamilyToken`) resolves the token's subject in the
 * request's realm (#869), and the routes look the consents up in
 * `requestRealm(request)` as well.
 */

/** A family that serves the consent routes. */
export type ConsentFamily = 'account' | 'developer';

/** The request of `GET /consents`. */
export interface ConsentListRoute {
  Querystring: PageQuery;
}

/** The request of `DELETE /consents/{consentId}`. */
export interface ConsentRevokeRoute {
  Params: { consentId: string };
}

/** Route options with their handler, for a route of the default server types. */
type RouteWithHandler<Route extends ConsentListRoute | ConsentRevokeRoute> =
  RouteShorthandOptionsWithHandler<
    RawServerDefault,
    RawRequestDefaultExpression,
    RawReplyDefaultExpression,
    Route
  >;

/**
 * The token's `sub`: a user of the request's realm once the guard passed. A
 * missing one is an invariant broken, refused as a bad token rather than
 * trusted.
 */
function requireTokenUserId(request: FastifyRequest): string {
  const sub = request.jwtPayload?.sub;
  if (!sub) {
    throw new JWTInvalidError('Missing JWT payload');
  }
  return sub;
}

/** The representation of one consent. */
function toFamilyConsent(row: ConsentWithClient): FamilyConsent {
  return {
    id: row.id,
    client_id: row.clientClientId,
    client_name: row.clientName,
    scopes: row.scopes,
    grantedAt: rfc3339(row.grantedAt),
  };
}

/**
 * The developer API's representation of one consent (#915): the family's,
 * and its client as the client display rules say who it is, from the auth
 * server's own records (`clientDisplay`, ADR-019 Decision 6). The same rules
 * describe the client on the consent screen, so the developer portal's
 * consents page names a client the way the screen did when the grant was
 * given: what the server verified first, the declared name only as declared.
 * No code goes anywhere from a list, so no redirect URI is passed.
 */
export function toDeveloperConsent(row: ConsentWithClient): DeveloperConsent {
  const { kind, verifiedDomain, declaredName, newClient } = clientDisplay({
    clientId: row.clientClientId,
    name: row.clientName,
    metadata: row.clientMetadata,
    dynamicRegisteredAt: row.clientDynamicRegisteredAt,
    provisionedByOperator: row.clientProvisionedByOperator,
    verifiedDomain: row.clientVerifiedDomain,
  });
  return {
    ...toFamilyConsent(row),
    client: {
      kind,
      ...(verifiedDomain === undefined ? {} : { verifiedDomain }),
      ...(declaredName === undefined ? {} : { declaredName }),
      newClient,
    },
  };
}

/**
 * The options and handlers of `GET /consents` and `DELETE /consents/{consentId}`
 * for `family`, which its route module mounts under the family's prefix.
 */
export function familyConsentRoutes(family: ConsentFamily): {
  list: RouteWithHandler<ConsentListRoute>;
  revoke: RouteWithHandler<ConsentRevokeRoute>;
} {
  // Each operation needs the family's scope of its class (#933). The account
  // API's route module replaces these with its operation guards, which check
  // the same scopes and the contract's rules.
  const read = familyOperation(
    family,
    { operationClass: 'read', permission: 'consents.read' },
    { subjects: ['user'] }
  );
  const write = familyOperation(
    family,
    { operationClass: 'write', permission: 'consents.write' },
    { subjects: ['user'] }
  );
  const tags = [family === 'account' ? 'Account API' : 'Developer API'];
  // The developer API names each client by the display rules (#915). The
  // account API keeps the representation its contract states; the contract
  // leaves the display data to a later version.
  const item: (row: ConsentWithClient) => FamilyConsent | DeveloperConsent =
    family === 'developer' ? toDeveloperConsent : toFamilyConsent;
  const itemSchema = family === 'developer' ? developerConsentSchema : familyConsentSchema;

  return {
    list: {
      // Before validation, so a caller without a token for this family learns
      // nothing about what the route accepts.
      preValidation: read.guard,
      schema: {
        operationId: `${family}.consents.list`,
        description:
          "List the active OAuth consents of the token's user, one page at a time, by when each was first given, newest first. A new grant to the same client keeps its consent where it is in the list.",
        tags,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...read.schema,
        'x-qauth-errors': [400, 401, 403],
        querystring: pageQuerySchema,
        response: { 200: pageSchema(itemSchema) },
      },
      config: { surface: 'api' },
      handler: async (request, reply) => {
        const userId = requireTokenUserId(request);
        const page = await pageConsentsForUser(request.server, requestRealm(request).id, userId, {
          list: `${family}.consents`,
          limit: request.query.limit,
          cursor: request.query.cursor,
          item,
        });
        // Per-user data: keep it out of any shared or proxy cache.
        reply.header('Cache-Control', 'no-store');
        return reply.send(page);
      },
    },
    revoke: {
      preValidation: write.guard,
      schema: {
        operationId: `${family}.consents.delete`,
        description:
          "Revoke one of the token's user's OAuth consents, with every refresh token and unredeemed authorization code issued under it. A consent of another user is 404, as one that does not exist.",
        tags,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...write.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: consentParamsSchema,
        response: { 204: z.null() },
      },
      config: { surface: 'api' },
      handler: async (request, reply) => {
        const userId = requireTokenUserId(request);
        // The account family accepts a delegated token: the event then names
        // the acting agent. The developer family refuses one at its guard.
        const act = request.jwtPayload?.act;
        await revokeConsentForUser(
          request.server,
          request,
          requestRealm(request).id,
          userId,
          request.params.consentId,
          act === undefined || act === null ? {} : { act }
        );
        reply.code(204);
        return reply.send(null);
      },
    },
  };
}
