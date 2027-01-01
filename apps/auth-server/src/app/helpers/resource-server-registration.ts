import type { RealmPolicyStoreOfRealms } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  ForbiddenError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import {
  ANY_CLIENT,
  developerResourceIndicatorProblem,
  type ProtectedResourceStatus,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import {
  resourceServerChangeLines,
  UPDATE_HEADER_LINES,
} from '../admin/resource-servers/approval-lines';
import { scopesDirection } from '../admin/resource-servers/directions';
import type { AdminResourceServer } from '../admin/resource-servers/representation';
import { API_FAMILY_PREFIXES } from '../api-conventions/families';
import { UnprocessableContentError } from './api-request-errors';
import { resolveEnvironmentPolicy } from './environment-policy';
import type { RealmRow } from './request-realm';

/**
 * THE REGISTRATION OF A DEVELOPER'S RESOURCE SERVER (#605; ADR-020 §3,
 * ADR-012): what the developer API decides about a resource server (an MCP
 * server, say) a developer registers, changes or deletes.
 *
 * - A new one starts `pending` while the realm's
 *   `resourceServers.approvalRequired` policy is on (the default), and
 *   `approved` while it is off. Only an approved one is in force
 *   (`helpers/protected-resources.ts`).
 * - A change of an approved one that widens what it grants (a scope added, a
 *   consent text changed, a sensitive flag cleared: the preview's
 *   `loosening`) returns it to `pending` while the policy is on; one that
 *   only takes away or renames keeps it approved. A change of a pending one
 *   or a rejected one submits it again: `pending` while the policy is on,
 *   `approved` while it is off.
 * - One an admin disabled is the admin's: the developer can read it, and
 *   neither change nor delete it (403), so deleting it and registering the
 *   indicator again does not undo the admin's decision.
 * - Its indicator is an `https` URL, or in a development realm an `http` URL
 *   of a loopback host; it has no fragment and no trailing slash, and is
 *   unique in the realm. It is no audience the realm issues tokens for
 *   already: not the realm's issuer or an endpoint under it, none of a
 *   client's `audience` or ID-JAG targets and no client's `client_id` (a CIMD
 *   client's), unless the developer owns that client. A URL clients name only
 *   in a request's `resource` is stored nowhere, so it can be registered; until
 *   an admin approves the registration it changes nothing for that URL
 *   (`helpers/protected-resources.ts`).
 * - None of its scopes is already the realm's: in its scope catalog, defined
 *   by a resource server the developer does not own, or listed by a client
 *   the developer does not own. Once approved, a resource server's scopes
 *   are granted only for it, so one in use would be taken from the clients
 *   that hold it, or granted for the resource under another's name.
 * - Its scopes are open to every client of the realm (`any_client`), the
 *   MCP model: any MCP client may connect. An admin narrows them with the
 *   admin API.
 * - Every registration fits what an approver is shown in full, so an admin
 *   can approve each one (`admin/resource-servers/approval-lines.ts`).
 */

/** The most resource servers one developer registers in a realm. */
export const MAX_RESOURCE_SERVERS_PER_DEVELOPER = 20;

/**
 * The most resource servers of a realm that wait for an admin at once, those
 * whose developer's account is gone included: an account that is deleted and
 * made again starts its own count over, and this one does not.
 */
export const MAX_PENDING_RESOURCE_SERVERS_PER_REALM = 1_000;

/**
 * Refuse a registration that would wait for an admin while
 * {@link MAX_PENDING_RESOURCE_SERVERS_PER_REALM} wait already.
 *
 * @throws ForbiddenError
 */
export async function assertPendingRoom(
  repositories: {
    readonly protectedResources: Pick<
      FastifyInstance['repositories']['protectedResources'],
      'countPending'
    >;
  },
  realmId: string,
  tx: ReadTransaction
): Promise<void> {
  const pending = await repositories.protectedResources.countPending(
    realmId,
    tx
  );
  if (pending >= MAX_PENDING_RESOURCE_SERVERS_PER_REALM) {
    throw new ForbiddenError(
      'Too many resource servers wait for an administrator in this realm: try again once they are reviewed'
    );
  }
}

/**
 * Whether a resource server a developer registers in `realm` waits for an
 * admin (`resourceServers.approvalRequired`, #605), from the realm row the
 * caller passes: the developer API reads it again in its transaction, so a
 * policy an admin just turned on holds the next registration at once.
 *
 * @throws PolicyValidationError when the realm's stored policies are not a
 *   valid policy document
 */
export function resourceServerApprovalRequired(
  sources: { readonly policyStore: Pick<RealmPolicyStoreOfRealms, 'ofRealm'> },
  realm: RealmRow
): boolean {
  return sources.policyStore.ofRealm(realm).policies.resourceServers
    .approvalRequired;
}

/** The status a new registration takes under the realm's policy. */
export function statusOfNewRegistration(
  approvalRequired: boolean
): ProtectedResourceStatus {
  return approvalRequired ? 'pending' : 'approved';
}

/**
 * The status a developer's change leaves a resource server in: see the
 * module's rules. `scopes` are the scopes before and after the change.
 *
 * @throws ForbiddenError for a resource server an admin disabled
 */
export function statusAfterDeveloperChange(
  current: ProtectedResourceStatus,
  scopes: {
    readonly before: AdminResourceServer['scopes'];
    readonly after: AdminResourceServer['scopes'];
  },
  approvalRequired: boolean
): ProtectedResourceStatus {
  switch (current) {
    case 'disabled':
      throw disabledByAdmin();
    case 'pending':
    case 'rejected':
      return statusOfNewRegistration(approvalRequired);
    case 'approved':
      return approvalRequired &&
        scopesDirection(scopes.before, scopes.after) === 'loosening'
        ? 'pending'
        : 'approved';
  }
}

/** The refusal of a developer's change or deletion of a resource server an admin disabled. */
export function disabledByAdmin(): ForbiddenError {
  return new ForbiddenError(
    'An administrator disabled this resource server: only an administrator can change or delete it'
  );
}

/**
 * Refuse an indicator a developer may not register in `realm`: one that is
 * not an `https` URL (an `http` URL of a loopback host in a development
 * realm), has a fragment, is no absolute URI, or is one of the realm's own:
 * its issuer or an endpoint under it, which its tokens name as an audience.
 *
 * @throws UnprocessableContentError naming `/resource`
 */
export function assertDeveloperResourceIndicator(
  realm: Pick<RealmRow, 'maxEnvironmentLaxity' | 'issuer'>,
  resource: string
): void {
  const loopbackAllowed =
    resolveEnvironmentPolicy({ environment: 'development' }, realm)
      .environment === 'development';
  const problem =
    developerResourceIndicatorProblem(resource, { loopbackAllowed }) ??
    (isRealmUrl(realm.issuer, resource)
      ? 'must not be the issuer of the realm or one of its endpoints'
      : undefined);
  if (problem !== undefined) {
    throw new UnprocessableContentError(
      [{ pointer: '/resource', message: `resource ${problem}` }],
      'The resource server was refused.'
    );
  }
}

/** The first path segments the auth server answers under an issuer. */
const REALM_PATHS: ReadonlySet<string> = new Set([
  ...Object.values(API_FAMILY_PREFIXES).flatMap((prefix) =>
    prefix.split('/').slice(1, 2)
  ),
  '.well-known',
  'auth',
  'interaction',
  'oauth',
  'oid4vp',
  'pqc',
  'ssf',
]);

/**
 * Whether `resource` is the realm's issuer or a URL of the auth server under
 * it, compared as URLs, so another spelling of one is one too. Another path of
 * the same host is not: a realm's API may share the issuer's host.
 */
export function isRealmUrl(issuer: string | null, resource: string): boolean {
  if (issuer === null || !URL.canParse(issuer) || !URL.canParse(resource))
    return false;
  const own = new URL(issuer);
  const named = new URL(resource);
  if (named.origin !== own.origin) return false;
  const base = own.pathname.replace(/\/+$/, '');
  if (named.pathname !== base && !named.pathname.startsWith(`${base}/`))
    return false;
  const [first] = named.pathname.slice(base.length + 1).split('/');
  return first === undefined || first === '' || REALM_PATHS.has(first);
}

/** What the developer API reads to tell whether an indicator or a scope is already the realm's. */
export interface RegistrationUseSources {
  readonly oauthClients: Pick<
    FastifyInstance['repositories']['oauthClients'],
    'namesAudienceOfOthers' | 'scopesListedByOthers'
  >;
  readonly protectedResources: Pick<
    FastifyInstance['repositories']['protectedResources'],
    'findByResource' | 'scopesDefinedByOthers'
  >;
  readonly realmScopes: Pick<
    FastifyInstance['repositories']['realmScopes'],
    'listByRealm'
  >;
}

/** The transaction the developer API reads in. */
type ReadTransaction = Parameters<
  FastifyInstance['repositories']['realmScopes']['listByRealm']
>[1];

/** The 409 of an indicator the realm already registers or uses: one answer for both. */
export function indicatorTaken(): UniqueConstraintError {
  return new UniqueConstraintError('protected_resources_realm_resource');
}

/**
 * Refuse an indicator the realm already registers, whoever registered it, and
 * one a client of the realm the developer does not own already names as an
 * audience or as its `client_id` (#605): its tokens name it today, and a
 * pending registration would stop them. A registered indicator is refused
 * before any scope is looked at, so a second registration of one URL answers
 * 409 whatever its scopes; the realm's unique index still refuses one a
 * concurrent request registered first.
 *
 * @throws UniqueConstraintError (409), one answer for both
 */
export async function assertIndicatorUnused(
  repositories: RegistrationUseSources,
  realmId: string,
  developerId: string,
  resource: string,
  tx: ReadTransaction
): Promise<void> {
  if (
    (await repositories.protectedResources.findByResource(
      realmId,
      resource,
      tx
    )) !== undefined
  ) {
    throw indicatorTaken();
  }
  if (
    await repositories.oauthClients.namesAudienceOfOthers(
      realmId,
      developerId,
      resource,
      tx
    )
  ) {
    throw indicatorTaken();
  }
}

/**
 * Refuse each of `added`, the scopes a registration or a change adds, that
 * the realm already holds for someone else (#605): in its scope catalog,
 * defined by a resource server `developerId` does not own, or listed by a
 * client `developerId` does not own. `scopes` is the whole list, which the
 * pointers index.
 *
 * @throws UnprocessableContentError naming each such scope
 */
export async function assertScopesUnused(
  repositories: RegistrationUseSources,
  realmId: string,
  developerId: string,
  scopes: readonly { readonly scope: string }[],
  added: ReadonlySet<string>,
  tx: ReadTransaction
): Promise<void> {
  if (added.size === 0) return;
  const wanted = [...added];
  const [catalog, defined, listed] = await Promise.all([
    repositories.realmScopes.listByRealm(realmId, tx),
    repositories.protectedResources.scopesDefinedByOthers(
      realmId,
      developerId,
      wanted,
      tx
    ),
    repositories.oauthClients.scopesListedByOthers(
      realmId,
      developerId,
      wanted,
      tx
    ),
  ]);
  const taken = new Set<string>([...defined, ...listed]);
  for (const entry of catalog)
    if (added.has(entry.scope)) taken.add(entry.scope);
  const problems = scopes.flatMap((entry, index) =>
    taken.has(entry.scope)
      ? [
          {
            pointer: `/scopes/${index}/scope`,
            message: `scope ${entry.scope} is already in use in the realm: give your server's scopes names of their own, such as ones that start with its name`,
          },
        ]
      : []
  );
  if (problems.length > 0) {
    throw new UnprocessableContentError(
      problems,
      'The resource server was refused.'
    );
  }
}

/**
 * Refuse a resource server an admin could not be shown in full when asked to
 * approve it: an approval shows every scope and consent text whole, in at
 * most the lines one approval holds.
 *
 * @throws UnprocessableContentError naming each member that does not fit
 */
export function assertApprovable(server: {
  readonly resource: string;
  readonly name: string | null;
  readonly scopes: AdminResourceServer['scopes'];
}): void {
  const pending: AdminResourceServer = {
    id: '00000000-0000-0000-0000-000000000000',
    resource: server.resource,
    scopes: [],
    clients: ANY_CLIENT,
    accessTokenSigningAlg: null,
    name: server.name,
    owner: null,
    status: 'pending',
    version: 1,
    createdAt: '1970-01-01T00:00:00.000Z',
    updatedAt: '1970-01-01T00:00:00.000Z',
  };
  const { problems } = resourceServerChangeLines(
    pending,
    {
      scopes: server.scopes,
      clients: ANY_CLIENT,
      name: server.name,
      status: 'approved',
    },
    UPDATE_HEADER_LINES
  );
  if (problems.length > 0) {
    throw new UnprocessableContentError(
      problems,
      'The resource server cannot be shown to an approver in full: give it fewer scopes, or fewer and shorter consent texts.'
    );
  }
}
