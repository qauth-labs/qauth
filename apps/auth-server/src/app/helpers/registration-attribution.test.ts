import { ForbiddenError, JWTInvalidError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// The management-token check has its own tests (management-token.test.ts);
// here it is a seam, so these tests keep exercising attribution alone.
vi.mock('./management-token', () => ({
  assertManagementToken: vi.fn(async () => undefined),
}));
// The system client's id is read from the env (`systemClientId`): `system`.
vi.mock('../../config/env', () => ({ env: {} }));

import { testRealm } from '../../testing/request-realm';
import { assertManagementToken } from './management-token';
import { resolveRegistrationDeveloperId } from './registration-attribution';

/**
 * Ownership of a dynamically registered client (#374, ADR-012).
 *
 * Both self-registration paths pinned `developerId: null`, and every
 * developer-scoped query is an equality match on that column, so a dynamically
 * registered client was invisible and unmanageable from the portal. The decision
 * is NOT to invent an owner — it is to attribute when, and only when, the caller
 * proved who they are.
 */

const DEVELOPER_ID = '11111111-1111-4111-8111-111111111111';
/** The claims of the developer portal's token since #933, beside `sub`. */
const PORTAL = {
  clientId: 'system',
  scope: 'qauth:developer:read qauth:developer:write',
};
/** The realm the realm resolver (#486) decorated the request with. */
const REALM = testRealm({ id: 'realm-attribution' });

function makeFastify(onVerify?: (request: FastifyRequest) => void) {
  const requireJwt = vi.fn(async (request: FastifyRequest) => {
    onVerify?.(request);
  });
  return { requireJwt } as unknown as FastifyInstance;
}

function makeRequest(authorization?: string): FastifyRequest {
  return {
    headers: authorization ? { authorization } : {},
    realm: REALM,
  } as unknown as FastifyRequest;
}

describe('resolveRegistrationDeveloperId', () => {
  beforeEach(() => {
    vi.mocked(assertManagementToken).mockClear();
    vi.mocked(assertManagementToken).mockImplementation(async () => undefined);
  });

  it('returns null with no Authorization header — open-mode DCR is unchanged', async () => {
    const fastify = makeFastify();
    const request = makeRequest();

    await expect(
      resolveRegistrationDeveloperId(fastify, request)
    ).resolves.toBeNull();
    // The verifier is never invoked, so an anonymous registration costs nothing
    // and cannot fail on a JWT path it never enters.
    expect(fastify.requireJwt).not.toHaveBeenCalled();
  });

  it('attributes to the token subject when a developer token is presented', async () => {
    const fastify = makeFastify((request) => {
      (request as { jwtPayload?: unknown }).jwtPayload = {
        sub: DEVELOPER_ID,
        ...PORTAL,
      };
    });

    await expect(
      resolveRegistrationDeveloperId(fastify, makeRequest('Bearer dev.token'))
    ).resolves.toBe(DEVELOPER_ID);
  });

  it('verifies through the SHARED preHandler, not a second implementation', async () => {
    // Issuer pinning (RFC 9700 mix-up defence) and revocation live in
    // `requireJwt`. Re-implementing verification here would let the two drift,
    // and this path would be the one nobody remembers to update.
    const fastify = makeFastify((request) => {
      (request as { jwtPayload?: unknown }).jwtPayload = {
        sub: DEVELOPER_ID,
        ...PORTAL,
      };
    });
    const request = makeRequest('Bearer dev.token');

    await resolveRegistrationDeveloperId(fastify, request);

    expect(fastify.requireJwt).toHaveBeenCalledTimes(1);
    expect(vi.mocked(fastify.requireJwt).mock.calls[0]?.[0]).toBe(request);
  });

  it('REJECTS a token that does not verify — never falls back to anonymous', async () => {
    // The important case. Silently registering an unowned client for a caller
    // who presented a token would reproduce the exact failure #374 is about: a
    // client the developer believes they own and cannot find.
    const fastify = makeFastify(() => {
      throw new JWTInvalidError('bad signature');
    });

    await expect(
      resolveRegistrationDeveloperId(
        fastify,
        makeRequest('Bearer forged.token')
      )
    ).rejects.toThrow(JWTInvalidError);
  });

  it('REJECTS a verified token whose sub is not a user UUID', async () => {
    // A `client_credentials` token's `sub` is a client_id. `developer_id` is a
    // UUID column with a foreign key, so attributing to it would produce a row
    // with a dangling owner.
    const fastify = makeFastify((request) => {
      (request as { jwtPayload?: unknown }).jwtPayload = {
        sub: 'some-client-id',
      };
    });

    await expect(
      resolveRegistrationDeveloperId(
        fastify,
        makeRequest('Bearer machine.token')
      )
    ).rejects.toThrow(JWTInvalidError);
  });

  it('REJECTS a verified token carrying no sub at all', async () => {
    const fastify = makeFastify((request) => {
      (request as { jwtPayload?: unknown }).jwtPayload = {};
    });

    await expect(
      resolveRegistrationDeveloperId(
        fastify,
        makeRequest('Bearer subless.token')
      )
    ).rejects.toThrow(JWTInvalidError);
  });
  it('requires the developer-portal management token, not any token for the user', async () => {
    // Attribution makes the caller a client's owner, so it takes the token
    // POST /api/clients takes. A token issued to another client carries the
    // same sub and must not be enough.
    const fastify = makeFastify((request) => {
      (request as { jwtPayload?: unknown }).jwtPayload = {
        sub: DEVELOPER_ID,
        clientId: 'third-party-app',
      };
    });
    vi.mocked(assertManagementToken).mockRejectedValueOnce(
      new JWTInvalidError('Access token was not issued for the management API')
    );
    const request = makeRequest('Bearer other-client.token');

    await expect(
      resolveRegistrationDeveloperId(fastify, request)
    ).rejects.toThrow(JWTInvalidError);
    // Checked against the request's realm (#487): a management token of another
    // realm does not attribute here.
    expect(assertManagementToken).toHaveBeenCalledWith(fastify, REALM, {
      sub: DEVELOPER_ID,
      clientId: 'third-party-app',
    });
  });

  it('needs the developer write scope, as POST /api/clients does (#933)', async () => {
    for (const scope of [
      'qauth:developer:read',
      'openid',
      'qauth:developer:writer',
    ]) {
      const fastify = makeFastify((request) => {
        (request as { jwtPayload?: unknown }).jwtPayload = {
          sub: DEVELOPER_ID,
          ...PORTAL,
          scope,
        };
      });
      const refused = await resolveRegistrationDeveloperId(
        fastify,
        makeRequest('Bearer read-only.token')
      ).then(
        () => undefined,
        (error: unknown) => error
      );
      expect(refused, scope).toBeInstanceOf(ForbiddenError);
      expect((refused as ForbiddenError).requiredScope, scope).toBe(
        'qauth:developer:write'
      );
    }
  });

  it('takes a portal token of the release before #933, which names no scope, for this release', async () => {
    // REMOVE IN THE NEXT RELEASE, with `isPortalTokenBeforeScopes`.
    const before = makeFastify((request) => {
      (request as { jwtPayload?: unknown }).jwtPayload = {
        sub: DEVELOPER_ID,
        clientId: 'system',
      };
    });
    await expect(
      resolveRegistrationDeveloperId(before, makeRequest('Bearer before.token'))
    ).resolves.toBe(DEVELOPER_ID);
    // Only the system client's: another client's token without a scope is
    // refused, if the management-token check ever let one through.
    const other = makeFastify((request) => {
      (request as { jwtPayload?: unknown }).jwtPayload = {
        sub: DEVELOPER_ID,
        clientId: 'app',
      };
    });
    await expect(
      resolveRegistrationDeveloperId(other, makeRequest('Bearer other.token'))
    ).rejects.toThrow(ForbiddenError);
  });

  it('checks the management token only after requireJwt verified it', async () => {
    const forged = new JWTInvalidError('bad signature');
    const fastify = makeFastify(() => {
      throw forged;
    });

    // requireJwt's own refusal, unchanged.
    await expect(
      resolveRegistrationDeveloperId(
        fastify,
        makeRequest('Bearer forged.token')
      )
    ).rejects.toBe(forged);
    expect(assertManagementToken).not.toHaveBeenCalled();
  });
});
