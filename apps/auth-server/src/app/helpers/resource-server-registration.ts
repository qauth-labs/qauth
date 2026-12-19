import type { RealmPolicyStoreOfRealms } from '@qauth-labs/fastify-plugin-realm-policy';
import { ForbiddenError } from '@qauth-labs/shared-errors';
import {
  ANY_CLIENT,
  developerResourceIndicatorProblem,
  type ProtectedResourceStatus,
} from '@qauth-labs/shared-validation';

import {
  resourceServerChangeLines,
  UPDATE_HEADER_LINES,
} from '../admin/resource-servers/approval-lines';
import { scopesDirection } from '../admin/resource-servers/directions';
import type { AdminResourceServer } from '../admin/resource-servers/representation';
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
 *   of a loopback host; it has no fragment and is unique in the realm.
 * - Its scopes are open to every client of the realm (`any_client`), the
 *   MCP model: any MCP client may connect. An admin narrows them with the
 *   admin API.
 * - Every registration fits what an approver is shown in full, so an admin
 *   can approve each one (`admin/resource-servers/approval-lines.ts`).
 */

/**
 * The most resource servers one developer registers in a realm. The
 * authorization and token endpoints read every registered resource of a
 * realm for every request that names one (`registeredResourcesOf`), so the
 * developer API keeps one account from growing that list without bound.
 */
export const MAX_RESOURCE_SERVERS_PER_DEVELOPER = 20;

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
  return sources.policyStore.ofRealm(realm).policies.resourceServers.approvalRequired;
}

/** The status a new registration takes under the realm's policy. */
export function statusOfNewRegistration(approvalRequired: boolean): ProtectedResourceStatus {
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
      return approvalRequired && scopesDirection(scopes.before, scopes.after) === 'loosening'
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
 * realm), has a fragment, or is no absolute URI.
 *
 * @throws UnprocessableContentError naming `/resource`
 */
export function assertDeveloperResourceIndicator(
  realm: Pick<RealmRow, 'maxEnvironmentLaxity'>,
  resource: string
): void {
  const loopbackAllowed =
    resolveEnvironmentPolicy({ environment: 'development' }, realm).environment === 'development';
  const problem = developerResourceIndicatorProblem(resource, { loopbackAllowed });
  if (problem !== undefined) {
    throw new UnprocessableContentError(
      [{ pointer: '/resource', message: `resource ${problem}` }],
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
    { scopes: server.scopes, clients: ANY_CLIENT, name: server.name, status: 'approved' },
    UPDATE_HEADER_LINES
  );
  if (problems.length > 0) {
    throw new UnprocessableContentError(
      problems,
      'The resource server cannot be shown to an approver in full: give it fewer scopes, or fewer and shorter consent texts.'
    );
  }
}
