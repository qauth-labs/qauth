import type { WalkPath } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { expect } from 'vitest';

import { adminCallHeaders } from './admin-dpop';
import {
  expectScopeNamed,
  realmAdmins,
  type TestAdmin,
  WRITE_SCOPES,
} from './realm-admins';

/**
 * TEST SUPPORT — one request of a walk of the admin API's identity provider flows (`admin.plugin-enable`,
 * `admin.upstream-providers` and `admin.upstream-mappers`), whose graphs name the caller and the approval
 * alike.
 */

type Given = WalkPath['given'];

export interface WalkedRequest {
  readonly operation: string;
  readonly method: 'POST' | 'PATCH' | 'DELETE';
  /** The path below the realm. */
  readonly path: string;
  readonly params?: Record<string, string>;
  readonly body?: Record<string, unknown>;
  readonly etag?: string;
  /** What changes between the approval and the request. */
  readonly meanwhile?: () => Promise<unknown>;
}

export type AdminWalks = Awaited<ReturnType<typeof adminWalks>>;

/** Call it once the server is booted: the boot resets the modules it imports. */
export async function adminWalks(app: FastifyInstance, admin: FastifyInstance) {
  const admins = await realmAdmins(app, admin);

  const callerOf = ({ caller }: Given): Promise<TestAdmin> =>
    admins.person(
      caller === 'noSecurityRole'
        ? { role: 'editor' }
        : caller === 'writeScopeOnly'
          ? { scope: WRITE_SCOPES }
          : {}
    );

  /**
   * Sends one request as the caller `given` says, with an approval for exactly it when `given` says so. An
   * approval is used by the request that succeeds, and by no other.
   */
  async function ask(
    realmId: string,
    given: Given,
    request: WalkedRequest
  ): Promise<LightMyRequestResponse> {
    const { operation, method, params = {}, body, etag, meanwhile } = request;
    const by = await callerOf(given);
    const approval =
      given['approval'] === 'approved'
        ? await admins.approved(by, realmId, {
            operation,
            params,
            ...(body === undefined ? {} : { body }),
          })
        : undefined;
    await meanwhile?.();
    const url = `/admin/v1-rc.0/realms/${realmId}/${request.path}`;
    const response = await admin.inject({
      method,
      url,
      headers: {
        ...(await adminCallHeaders(by.token, method, url)),
        ...(etag === undefined ? {} : { 'if-match': etag }),
        ...approval,
        ...(method === 'PATCH'
          ? { 'content-type': 'application/merge-patch+json' }
          : {}),
      },
      ...(body === undefined
        ? {}
        : { payload: method === 'PATCH' ? JSON.stringify(body) : body }),
    });
    if (approval !== undefined)
      expect(await admins.approvalStatus(approval), response.body).toBe(
        response.statusCode < 300 ? 'consumed' : 'approved'
      );
    return response;
  }

  return { ...admins, ask };
}

/** Holds the two 403 answers of a missing permission apart, for a walk that ends in one of them. */
export function expectRefusal(
  ends: string,
  response: LightMyRequestResponse
): void {
  if (ends === 'forbidden.no_permission') expectScopeNamed(response, undefined);
  if (ends === 'insufficient_scope.no_security_scope')
    expectScopeNamed(response, 'qauth:admin:security');
}
