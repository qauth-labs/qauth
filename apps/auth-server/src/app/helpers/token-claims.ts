import {
  applyTokenMappers,
  isQauthAudience,
  type MapperOutput,
  type MapperSubject,
  readsAccess,
  type StoredTokenMapper,
} from '@qauth-labs/shared-claim-mappers';
import { IMPORTED_PROFILE_SOURCE, profileSourceOf } from '@qauth-labs/shared-user-profile';
import type { FastifyInstance } from 'fastify';

import { fittingAudiences } from './mapped-audiences';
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
 * The client credentials grant names no account but the client itself, so its
 * token gets the role mappers alone, for the roles the client holds as itself
 * ({@link resolveClientRoleClaims}, #1511). The workload exchange and the
 * admin and legacy tokens get no mappers.
 *
 * What the mappers read:
 *
 * - an attribute mapper: the account's value of a field of the realm's user
 *   profile schema (#697), as its editor last wrote it. A value the server
 *   verified under the field's name, such as a wallet's, is never read, though
 *   the account API's profile shows that one in its place (#698); a name the
 *   schema does not hold reads nothing, whatever rows the account has;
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
  const { output, resources } = await applyMappersFor(server, {
    realmId,
    userId,
    mappers: rows.map((row) => ({ id: row.id, definition: row.definition })),
    ...(request.registered === undefined ? {} : { registered: request.registered }),
  });
  logFaults(server, realmId, client.clientId, output.skipped);

  return {
    accessToken: output.claims.access_token,
    idToken: output.claims.id_token,
    userinfo: output.claims.userinfo,
    audiences: fittingAudiences(output.audiences, resources, client.clientId, request.scopes),
  };
}

/** What the role mappers are asked about for a client that acts as itself. */
export interface ClientRoleClaimsRequest {
  readonly realmId: string;
  /** The client the token is issued to, and names: its row id and its `client_id`. */
  readonly client: { readonly id: string; readonly clientId: string };
  /** The scopes granted to the token. */
  readonly scopes: Iterable<string>;
}

/** Whether a stored mapper writes role names. */
const isRoleMapper = (row: { readonly definition: unknown }): boolean =>
  typeof row.definition === 'object' &&
  row.definition !== null &&
  (row.definition as { type?: unknown }).type === 'role';

/**
 * The access token's claims for a client that acts as itself (the client
 * credentials grant, #1511): what the role mappers of the client and of the
 * granted scopes write of the roles its service account holds.
 *
 * Only those. An attribute or a group is an account's, and the client has
 * none; a constant or an audience mapper describes the tokens of the people
 * who sign in to the client, and a machine token without a role stays as it
 * was before the client could hold one. So a client that holds no role reads
 * nothing more and gets no mapped claim.
 */
export async function resolveClientRoleClaims(
  server: Pick<FastifyInstance, 'repositories' | 'log'>,
  request: ClientRoleClaimsRequest
): Promise<Pick<MappedClaims, 'accessToken'>> {
  const { realmId, client } = request;
  const roles = await server.repositories.roles.listOfClient(realmId, client.id);
  if (roles.length === 0) return NO_MAPPED_CLAIMS;
  const rows = await server.repositories.tokenMappers.listForToken(realmId, {
    oauthClientId: client.id,
    scopes: [...request.scopes],
  });
  const output = applyTokenMappers(
    rows.filter(isRoleMapper).map((row) => ({ id: row.id, definition: row.definition })),
    {
      attribute: () => undefined,
      realmRoles: () => roles.filter((role) => role.clientId === null).map((role) => role.name),
      clientRoles: (clientId) =>
        roles.filter((role) => role.clientId === clientId).map((role) => role.name),
      groups: () => [],
    },
    // Read by the audience mappers alone, which are not applied here.
    { registeredResources: new Set() }
  );
  logFaults(server, realmId, client.clientId, output.skipped);
  return { accessToken: output.claims.access_token };
}

/** The transaction a read of the claim step takes, when it runs in one. */
type ClaimTransaction = Parameters<FastifyInstance['repositories']['tokenMappers']['findById']>[2];

/** What {@link applyMappersFor} applies, and to whom. */
export interface MapperApplicationRequest {
  readonly realmId: string;
  readonly userId: string;
  /** The mappers, in the order they apply. */
  readonly mappers: readonly StoredTokenMapper[];
  /** The realm's registered resources, when the caller has read them already. */
  readonly registered?: RegisteredResources;
  /** The transaction every read takes: an admin handler's (#704). */
  readonly tx?: ClaimTransaction;
}

/** What {@link applyMappersFor} gives: the mappers' output, and the resources in force. */
export interface MapperApplication {
  readonly output: MapperOutput;
  /** The realm's registered resources in force, which an audience mapper may add. */
  readonly resources: RegisteredResources;
}

/**
 * The mappers applied to one account of the realm: the claim step's engine,
 * which the claim step above and the admin API's dry run of a mapper (#704)
 * both run, so a dry run says what a token would get. It reads what the
 * mappers read, and nothing more:
 *
 * - an attribute mapper: the account's value of a field of the realm's user
 *   profile schema, from the row of the field's editor, or the one an import
 *   brought (#1343), and no other;
 * - a role or group mapper: the account's roles, held directly or through a
 *   group, and its groups.
 *
 * Each mapper is checked again before it applies, against the registered
 * resources in force.
 */
export async function applyMappersFor(
  server: Pick<FastifyInstance, 'repositories' | 'policyStore'>,
  request: MapperApplicationRequest
): Promise<MapperApplication> {
  const { realmId, userId, mappers, tx } = request;
  const resources = (
    request.registered ?? (await registeredResourcesOf(server, realmId, tx))
  ).filter(isInForce);
  const readsAttributes = mappers.some(
    (mapper) =>
      typeof mapper.definition === 'object' &&
      mapper.definition !== null &&
      (mapper.definition as { type?: unknown }).type === 'attribute'
  );
  const [fields, attributeRows, access] = await Promise.all([
    readsAttributes ? profileFieldsOf(server, realmId, tx) : [],
    readsAttributes ? server.repositories.userAttributes.listForAccount(realmId, userId, tx) : [],
    readsAccess(mappers)
      ? server.repositories.roles.effectiveAccessOf(realmId, userId, tx)
      : { groups: [], roles: [] },
  ]);

  const subject: MapperSubject = {
    attribute: (name) => {
      const field = fields.find((candidate) => candidate.name === name);
      if (field === undefined) return undefined;
      // Only the row of the field's editor now. A value the person wrote
      // before an admin took the field over is not the admin's, and a token
      // never says it is: the profile screens still show it until an admin
      // writes one (`profileValueOf`), the mapper does not. A value an
      // operator imported (#1343) is the provider's the realm moved from,
      // whose tokens said it: it counts until the field is edited here, which
      // deletes its row.
      const rowOf = (source: string) =>
        attributeRows.find(
          (candidate) => candidate.key === field.name && candidate.source === source
        );
      return (rowOf(profileSourceOf(field.editor)) ?? rowOf(IMPORTED_PROFILE_SOURCE))?.value;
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
  return { output, resources };
}

/** Logs the mappers a claim step skipped because they fail their check now. */
function logFaults(
  server: Pick<ClaimServer, 'log'>,
  realmId: string,
  clientId: string,
  skipped: readonly { readonly id: string; readonly reason: string }[]
): void {
  const faults = skipped.filter((entry) => entry.reason !== 'claim_taken');
  if (faults.length > 0) {
    server.log.warn(
      { realmId, clientId, mappers: faults },
      'token mappers skipped: each fails the mapper check it passed when saved'
    );
  }
}

/** What {@link withMappedAudiences} reads of the grant beside its `aud`. */
export interface MappedAudienceGrant {
  /** The access token's signing algorithm, when it is not the realm's own. */
  readonly signing: object | undefined;
  /** The RFC 8707 resources the request, or the grant it continues, named. */
  readonly resources: readonly string[];
}

/**
 * The access token's `aud` with the mappers' audiences added after it: the
 * token's own audience (or the client's `client_id`, which a token with
 * none carries) first, each added resource once. Every decision taken on
 * the audience (its lifespan, the reserved audiences, the signing algorithm,
 * the admin scopes) was taken on the token's own, so `aud` stays as it is:
 *
 * - for a token whose request, or the grant it continues, named a resource
 *   (RFC 8707): it is for those resources alone, and the consent the user
 *   gave named them, so no other resource may replay it;
 * - for a token signed with another algorithm than the realm's (`signing`
 *   names one): a resource that asked for the realm's would not verify it;
 * - for a token to one of QAuth's own APIs (`urn:qauth:…`): a credential for
 *   the admin, account or developer API is never one for a resource server.
 *
 * The consent step shows the audiences it adds (`consentAudienceOf`).
 */
export function withMappedAudiences<A extends string | string[] | undefined>(
  aud: A,
  clientId: string,
  mapped: Pick<MappedClaims, 'audiences'>,
  grant: MappedAudienceGrant
): A | string[] {
  if (mapped.audiences.length === 0 || grant.signing !== undefined) return aud;
  if (grant.resources.length > 0) return aud;
  const base = aud === undefined ? [clientId] : [aud].flat();
  if (base.some(isQauthAudience)) return aud;
  const added = mapped.audiences.filter((indicator) => !base.includes(indicator));
  return added.length === 0 ? aud : [...base, ...added];
}
