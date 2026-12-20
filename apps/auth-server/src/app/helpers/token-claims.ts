import {
  applyTokenMappers,
  isQauthAudience,
  type MapperSubject,
  readsAccess,
  type StoredTokenMapper,
} from '@qauth-labs/shared-claim-mappers';
import { profileValueOf } from '@qauth-labs/shared-user-profile';
import type { FastifyInstance } from 'fastify';

import { isInForce, type RegisteredResources, registeredResourcesOf } from './protected-resources';
import { profileFieldsOf } from './user-profile';

/**
 * THE CLAIM STEP OF THE TOKEN MAPPERS (ADR-020 fork E, issue #703): the
 * claims and audiences a realm's token mappers give one issuance, resolved
 * once and shared by the access token, the ID token and the userinfo
 * response, so the three can never disagree about what a mapper said.
 *
 * Every grant that issues a token naming an account calls it after the
 * server's own claims are decided (authorization code, device code, refresh,
 * token exchange and JWT bearer), and the userinfo endpoint calls it for the
 * token it serves. The mappers are the client's and those of each granted
 * scope of the realm's catalog (`token_mappers`), read again each time, so a
 * changed role, group or attribute reaches the next token.
 *
 * A grant that names no account (client credentials, the workload exchange)
 * and the admin and legacy tokens get no mappers: a mapper turns an
 * account's data into claims.
 *
 * What the mappers read:
 *
 * - an attribute mapper: the account's value of a field of the realm's user
 *   profile schema (#697), as the account and admin consoles show it; a name
 *   the schema does not hold reads nothing, whatever rows the account has;
 * - a role mapper: the names of the account's roles, held directly or
 *   through a group (`effectiveAccessOf`), realm roles or one client's;
 * - a group mapper: the names of its groups.
 *
 * Each stored mapper is checked again first (`applyTokenMappers`): one that
 * writes a reserved claim, or names a resource no longer registered and
 * approved, adds nothing, and the server logs it. The token builders then add
 * the claims last, only where the server set nothing. No mapper output is
 * read as an account identifier: the claims QAuth reads back from its own
 * tokens are all reserved.
 */

type ClaimServer = Pick<FastifyInstance, 'repositories' | 'policyStore' | 'log'>;

/** The claims and audiences the mappers give one issuance. */
export interface MappedClaims {
  /** The access token's claims. */
  readonly accessToken: Readonly<Record<string, unknown>>;
  /** The ID token's claims. */
  readonly idToken: Readonly<Record<string, unknown>>;
  /** The userinfo response's claims. */
  readonly userinfo: Readonly<Record<string, unknown>>;
  /**
   * The registered resources to add to the access token's `aud`: each in
   * force, open to the client and signed with the realm's own algorithm.
   * {@link withMappedAudiences} adds them.
   */
  readonly audiences: readonly string[];
}

/** No mapper applies. */
export const NO_MAPPED_CLAIMS: MappedClaims = Object.freeze({
  accessToken: Object.freeze({}),
  idToken: Object.freeze({}),
  userinfo: Object.freeze({}),
  audiences: Object.freeze([]),
});

/** What the claim step is asked about: one account, one client, the granted scopes. */
export interface MappedClaimsRequest {
  readonly realmId: string;
  readonly userId: string;
  /** The client the token is issued to: its row id and its `client_id`. */
  readonly client: { readonly id: string; readonly clientId: string };
  /** The scopes granted to the token. */
  readonly scopes: Iterable<string>;
  /** The realm's registered resources, when the caller has read them already. */
  readonly registered?: RegisteredResources;
}

/**
 * The claims and audiences the mappers of the client and of the granted
 * scopes give the account. Reads nothing more when no mapper applies.
 */
export async function resolveMappedClaims(
  server: ClaimServer,
  request: MappedClaimsRequest
): Promise<MappedClaims> {
  const { realmId, userId, client } = request;
  const rows = await server.repositories.tokenMappers.listForToken(realmId, {
    oauthClientId: client.id,
    scopes: [...request.scopes],
  });
  if (rows.length === 0) return NO_MAPPED_CLAIMS;
  const mappers: StoredTokenMapper[] = rows.map((row) => ({
    id: row.id,
    definition: row.definition,
  }));

  const resources = (request.registered ?? (await registeredResourcesOf(server, realmId))).filter(
    isInForce
  );
  const readsAttributes = mappers.some(
    (mapper) =>
      typeof mapper.definition === 'object' &&
      mapper.definition !== null &&
      (mapper.definition as { type?: unknown }).type === 'attribute'
  );
  const [fields, attributeRows, access] = await Promise.all([
    readsAttributes ? profileFieldsOf(server, realmId) : [],
    readsAttributes ? server.repositories.userAttributes.listForAccount(realmId, userId) : [],
    readsAccess(mappers)
      ? server.repositories.roles.effectiveAccessOf(realmId, userId)
      : { groups: [], roles: [] },
  ]);

  const subject: MapperSubject = {
    attribute: (name) => {
      const field = fields.find((candidate) => candidate.name === name);
      if (field === undefined) return undefined;
      return profileValueOf(field, attributeRows).value ?? undefined;
    },
    realmRoles: () =>
      access.roles.filter((role) => role.clientId === null).map((role) => role.name),
    clientRoles: (clientId) =>
      access.roles.filter((role) => role.clientId === clientId).map((role) => role.name),
    groups: () => access.groups.map((group) => group.name),
  };

  const output = applyTokenMappers(mappers, subject, {
    registeredResources: new Set(resources.map((resource) => resource.resource)),
  });
  const faults = output.skipped.filter((skipped) => skipped.reason !== 'claim_taken');
  if (faults.length > 0) {
    server.log.warn(
      { realmId, clientId: client.clientId, mappers: faults },
      'token mappers skipped: each fails the mapper check it passed when saved'
    );
  }

  // An audience the resource itself would refuse is not added: one not open
  // to the client (the rule its scopes follow, #1087), or one whose tokens
  // are signed with another algorithm than the realm's (#1177).
  const audiences = output.audiences.filter((indicator) => {
    const resource = resources.find((candidate) => candidate.resource === indicator);
    return (
      resource !== undefined &&
      (resource.anyClient || resource.clientIds.includes(client.clientId)) &&
      (resource.accessTokenSigningAlg ?? null) === null
    );
  });

  return {
    accessToken: output.claims.access_token,
    idToken: output.claims.id_token,
    userinfo: output.claims.userinfo,
    audiences,
  };
}

/**
 * The access token's `aud` with the mappers' audiences added after it: the
 * token's own audience (or the client's `client_id`, which a token with
 * none carries) first, each added resource once. Every decision taken on
 * the audience (its lifespan, the reserved audiences, the signing algorithm,
 * the admin scopes) was taken on the token's own, so `aud` stays as it is:
 *
 * - for a token signed with another algorithm than the realm's (`signing`
 *   names one): a resource that asked for the realm's would not verify it;
 * - for a token to one of QAuth's own APIs (`urn:qauth:…`): a credential for
 *   the admin, account or developer API is never one for a resource server.
 */
export function withMappedAudiences<A extends string | string[] | undefined>(
  aud: A,
  clientId: string,
  mapped: Pick<MappedClaims, 'audiences'>,
  signing: object | undefined
): A | string[] {
  if (mapped.audiences.length === 0 || signing !== undefined) return aud;
  const base = aud === undefined ? [clientId] : [aud].flat();
  if (base.some(isQauthAudience)) return aud;
  const added = mapped.audiences.filter((indicator) => !base.includes(indicator));
  return added.length === 0 ? aud : [...base, ...added];
}
