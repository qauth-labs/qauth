import {
  applyTokenMappers,
  isQauthAudience,
  type MapperSubject,
  type StoredTokenMapper,
} from '@qauth-labs/shared-claim-mappers';
import type { FastifyInstance } from 'fastify';

import {
  isInForce,
  type RegisteredResources,
  registeredResourcesOf,
} from './protected-resources';

/**
 * THE AUDIENCES THE TOKEN MAPPERS ADD (ADR-020 fork E, issue #703), apart
 * from the claim step (`token-claims.ts`) so the consent step reads the
 * mappers and the registry without reaching the account's data: an audience
 * mapper reads nothing of the account.
 */

/** What the consent step asks about: one client and the scopes it asks for. */
export interface MappedAudienceRequest {
  readonly realmId: string;
  /** The client: its row id and its `client_id`. */
  readonly client: { readonly id: string; readonly clientId: string };
  /** The scopes the token would carry. */
  readonly scopes: Iterable<string>;
}

/**
 * The tokens' audience the consent step shows when the request names no
 * resource (#629): the client's own (`defaultAudience`, from
 * `userGrantDefaultAudience`), then each resource its audience mappers and
 * those of the scopes asked for would add, so the screen still names every
 * place the token may be used. A request that names a resource gets no
 * mapped audience (`withMappedAudiences`), and neither does a token for a
 * QAuth API.
 */
export async function consentAudienceOf(
  server: Pick<FastifyInstance, 'repositories'>,
  request: MappedAudienceRequest & {
    readonly defaultAudience: readonly string[];
    readonly resources: readonly string[];
    /**
     * Name the client too where it has no audience of its own and a mapper adds
     * one: its token is for both (`withMappedAudiences`), and the step of an
     * agent's tree leaves no place out (ADR-014 §11, #1887).
     */
    readonly namesClient?: boolean;
  }
): Promise<readonly string[]> {
  const { defaultAudience } = request;
  if (request.resources.length > 0 || defaultAudience.some(isQauthAudience)) {
    return defaultAudience;
  }
  const added = await mappedAudiencesFor(server, request);
  const own =
    request.namesClient === true &&
    defaultAudience.length === 0 &&
    added.length > 0
      ? [request.client.clientId]
      : defaultAudience;
  return [...own, ...added.filter((indicator) => !own.includes(indicator))];
}

/**
 * The registered resources the audience mappers of the client and of the
 * given scopes would add to a user grant's access token that names no
 * resource: what the consent step shows beside the client's own audience
 * (#629), so the screen still names every place the token may be used. It
 * reads only the mappers and the registry, never the account.
 */
export async function mappedAudiencesFor(
  server: Pick<FastifyInstance, 'repositories'>,
  request: MappedAudienceRequest
): Promise<readonly string[]> {
  const { realmId, client } = request;
  const rows = await server.repositories.tokenMappers.listForToken(realmId, {
    oauthClientId: client.id,
    scopes: [...request.scopes],
  });
  const mappers: StoredTokenMapper[] = rows
    .filter(
      (row) =>
        typeof row.definition === 'object' &&
        row.definition !== null &&
        (row.definition as { type?: unknown }).type === 'audience'
    )
    .map((row) => ({ id: row.id, definition: row.definition }));
  if (mappers.length === 0) return [];
  const resources = await audienceResourcesOf(server, realmId, mappers);
  // An audience mapper reads nothing of the account.
  const output = applyTokenMappers(mappers, NO_SUBJECT, {
    registeredResources: new Set(
      resources.map((resource) => resource.resource)
    ),
  });
  return fittingAudiences(
    output.audiences,
    resources,
    client.clientId,
    request.scopes
  );
}

/**
 * The registered resources in force that `mappers` name as audiences, read in
 * `tx` when given: nothing when no audience mapper is among them.
 */
export async function audienceResourcesOf(
  server: Pick<FastifyInstance, 'repositories'>,
  realmId: string,
  mappers: readonly StoredTokenMapper[],
  tx?: Parameters<typeof registeredResourcesOf>[3]
): Promise<RegisteredResources> {
  const resources = mappers.flatMap(({ definition }) => {
    if (typeof definition !== 'object' || definition === null) return [];
    const { type, resource } = definition as {
      type?: unknown;
      resource?: unknown;
    };
    return type === 'audience' && typeof resource === 'string'
      ? [resource]
      : [];
  });
  return (
    await registeredResourcesOf(server, realmId, { resources, scopes: [] }, tx)
  ).filter(isInForce);
}

/** The subject of a claim step that runs audience mappers alone. */
const NO_SUBJECT: MapperSubject = Object.freeze({
  attribute: () => undefined,
  realmRoles: () => [],
  clientRoles: () => [],
  groups: () => [],
});

/**
 * The mapped audiences the resource itself would accept, and that would
 * learn nothing the user did not grant it:
 *
 * - open to the client, the rule its scopes follow (#1087);
 * - asking for the realm's own algorithm (#1177);
 * - defining none of the token's scopes. Such a scope was granted to the
 *   client's own list, not to the resource, whose consent is recorded
 *   apart (`oauth_consents.resource_scopes`): a token is one credential for
 *   every audience it names, so the resource would read it as its own.
 */
export function fittingAudiences(
  indicators: readonly string[],
  resources: RegisteredResources,
  clientId: string,
  scopes: Iterable<string>
): string[] {
  const granted = new Set(scopes);
  return indicators.filter((indicator) => {
    const resource = resources.find(
      (candidate) => candidate.resource === indicator
    );
    return (
      resource !== undefined &&
      (resource.anyClient || resource.clientIds.includes(clientId)) &&
      (resource.accessTokenSigningAlg ?? null) === null &&
      !resource.scopes.some((defined) => granted.has(defined.scope))
    );
  });
}
