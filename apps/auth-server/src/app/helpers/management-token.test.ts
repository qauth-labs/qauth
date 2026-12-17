import { ForbiddenError, JWTInvalidError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// management-token → client-auth → client-resolution → cimd pulls in the env
// module; stub it so the real env-schema parse does not run in tests.
vi.mock('../../config/env', () => ({ env: {} }));

const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.0';

const systemClient = {
  id: '00000000-0000-4000-8000-00000000000a',
  clientId: 'system',
  audience: [DEVELOPER_AUDIENCE] as unknown,
  notValidBefore: null as number | null,
  suspended: false,
};

vi.mock('./oauth-client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./oauth-client')>()),
  getOrCreateSystemClient: vi.fn(async () => systemClient),
}));

import { assertManagementToken, createRequireManagementJwt } from './management-token';
import { getOrCreateSystemClient } from './oauth-client';
import { inactiveSubjectError } from './token-subject';

const USER_ID = '11111111-1111-4111-8111-111111111111';
/** The realm of the request (`request.realm`), and the user's. */
const REALM = { id: '0190e3c4-0000-7000-8000-00000000000a' };
const OTHER_REALM_ID = '0190e3c4-0000-7000-8000-00000000000b';
const users = { findById: vi.fn() };
const oauthClients = { findByClientId: vi.fn() };
const fastify = { repositories: { users, oauthClients } } as unknown as FastifyInstance;

/** The operator-listed public CLI client (#656): on the management API's allowlist. */
const CLI_CLIENT_ID = 'qauth-cli';
const cliClient = {
  id: '00000000-0000-4000-8000-00000000000c',
  clientId: CLI_CLIENT_ID,
  tokenEndpointAuthMethod: 'none',
  audience: [DEVELOPER_AUDIENCE] as unknown,
  managementApiAccess: true as boolean | null,
  enabled: true,
  notValidBefore: null as number | null,
  suspended: false,
};

/** A public client the operator did not list: otherwise the CLI client's twin. */
const UNLISTED_CLIENT_ID = 'other-cli';

/**
 * The claims `/auth/login` puts on the developer-portal token: the developer
 * audience since #524, both developer scopes since #933.
 */
function portalClaims(overrides: Record<string, unknown> = {}) {
  return {
    sub: USER_ID,
    clientId: 'system',
    aud: DEVELOPER_AUDIENCE,
    scope: 'qauth:developer:read qauth:developer:write',
    ...overrides,
  };
}

/**
 * Make {@link USER_ID} a user of the other realm: the realm-scoped lookup
 * (#489) finds it there only, and no user at the request realm.
 */
function userOfOtherRealmOnly(enabled = true) {
  users.findById.mockImplementation(async (realmId: string, id: string) =>
    realmId === OTHER_REALM_ID && id === USER_ID
      ? { id: USER_ID, enabled, realmId: OTHER_REALM_ID }
      : undefined
  );
}

/** The refusal as the client sees it, to compare two refusals by. */
async function refusal(promise: Promise<unknown>) {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e
  );
  expect(error).toBeInstanceOf(JWTInvalidError);
  const { name, message, statusCode, code } = error as JWTInvalidError;
  return { name, message, statusCode, code };
}

beforeEach(() => {
  systemClient.audience = [DEVELOPER_AUDIENCE];
  systemClient.notValidBefore = null;
  systemClient.suspended = false;
  cliClient.managementApiAccess = true;
  cliClient.enabled = true;
  cliClient.notValidBefore = null;
  cliClient.suspended = false;
  oauthClients.findByClientId.mockReset();
  oauthClients.findByClientId.mockImplementation(async (realmId: string, clientId: string) => {
    if (realmId !== REALM.id) return undefined;
    if (clientId === CLI_CLIENT_ID) return cliClient;
    if (clientId === UNLISTED_CLIENT_ID) {
      return { ...cliClient, id: 'unlisted', clientId, managementApiAccess: null };
    }
    return undefined;
  });
  users.findById.mockReset();
  users.findById.mockResolvedValue({ id: USER_ID, enabled: true, realmId: REALM.id });
  vi.mocked(getOrCreateSystemClient).mockClear();
});

describe('assertManagementToken', () => {
  it('accepts the developer-portal token minted for the system client', async () => {
    await expect(assertManagementToken(fastify, REALM, portalClaims())).resolves.toBeUndefined();
  });

  it('rejects a token issued to any other client', async () => {
    await expect(
      assertManagementToken(fastify, REALM, portalClaims({ clientId: 'third-party-app' }))
    ).rejects.toThrow(JWTInvalidError);
  });

  it('rejects a token bound to an RFC 8707 resource instead of the system audience', async () => {
    await expect(
      assertManagementToken(fastify, REALM, portalClaims({ aud: 'https://mcp.example.com' }))
    ).rejects.toThrow(JWTInvalidError);
  });

  it('rejects a token with no audience', async () => {
    await expect(
      assertManagementToken(fastify, REALM, portalClaims({ aud: undefined }))
    ).rejects.toThrow(JWTInvalidError);
  });

  it('rejects a delegated token carrying an act claim', async () => {
    await expect(
      assertManagementToken(fastify, REALM, portalClaims({ act: { sub: 'agent-client' } }))
    ).rejects.toThrow(JWTInvalidError);
  });

  it('rejects a missing payload', async () => {
    await expect(assertManagementToken(fastify, REALM, undefined)).rejects.toThrow(JWTInvalidError);
  });

  it('rejects a token whose user has been disabled since it was minted', async () => {
    users.findById.mockResolvedValue({ id: USER_ID, enabled: false, realmId: REALM.id });

    await expect(assertManagementToken(fastify, REALM, portalClaims())).rejects.toThrow(
      JWTInvalidError
    );
    // Looked up in the request's realm (#489).
    expect(users.findById).toHaveBeenCalledWith(REALM.id, USER_ID);
  });

  it('rejects a token minted before its user was last disabled, as a disabled user’s token (#748)', async () => {
    // Disabled a minute ago and enabled again since; the token is older.
    const disabledAt = Date.now() - 60_000;
    users.findById.mockResolvedValue({
      id: USER_ID,
      enabled: true,
      notValidBefore: disabledAt,
      realmId: REALM.id,
    });
    const issuedBefore = await refusal(
      assertManagementToken(
        fastify,
        REALM,
        portalClaims({ iat: Math.floor((disabledAt - 60_000) / 1000) })
      )
    );
    expect(users.findById).toHaveBeenCalledWith(REALM.id, USER_ID);

    users.findById.mockResolvedValue({ id: USER_ID, enabled: false, realmId: REALM.id });
    const disabled = await refusal(assertManagementToken(fastify, REALM, portalClaims()));

    // One answer: the caller cannot tell the two apart.
    expect(issuedBefore).toEqual(disabled);
    expect(issuedBefore).toEqual(await refusal(Promise.reject(inactiveSubjectError())));
    expect(issuedBefore.statusCode).toBe(401);
  });

  it('accepts a token minted after its user was enabled again (#748)', async () => {
    const disabledAt = Date.now() - 600_000;
    users.findById.mockResolvedValue({
      id: USER_ID,
      enabled: true,
      notValidBefore: disabledAt,
      realmId: REALM.id,
    });

    await expect(
      assertManagementToken(
        fastify,
        REALM,
        portalClaims({ iat: Math.floor((disabledAt + 60_000) / 1000) })
      )
    ).resolves.toBeUndefined();
  });

  it('rejects a token whose user no longer exists', async () => {
    users.findById.mockResolvedValue(undefined);

    await expect(assertManagementToken(fastify, REALM, portalClaims())).rejects.toThrow(
      JWTInvalidError
    );
  });

  it('rejects a subject that is not a user id without touching the database', async () => {
    await expect(
      assertManagementToken(fastify, REALM, portalClaims({ sub: 'system' }))
    ).rejects.toThrow(JWTInvalidError);
    await expect(
      assertManagementToken(fastify, REALM, portalClaims({ sub: undefined }))
    ).rejects.toThrow(JWTInvalidError);
    expect(users.findById).not.toHaveBeenCalled();
  });

  it('rejects a token minted before the system client was last suspended, also once lifted (#1111)', async () => {
    const now = Date.now();
    systemClient.notValidBefore = now - 60_000;
    const before = Math.floor((now - 120_000) / 1000);
    await expect(
      assertManagementToken(fastify, REALM, portalClaims({ iat: before }))
    ).rejects.toBeInstanceOf(JWTInvalidError);
    // One minted after the lift is accepted.
    await expect(
      assertManagementToken(fastify, REALM, portalClaims({ iat: Math.floor(now / 1000) }))
    ).resolves.toBeUndefined();
  });

  it('rejects every token while the system client is suspended (#1111)', async () => {
    systemClient.notValidBefore = Date.now() - 60_000;
    systemClient.suspended = true;
    await expect(
      assertManagementToken(fastify, REALM, portalClaims({ iat: Math.floor(Date.now() / 1000) }))
    ).rejects.toBeInstanceOf(JWTInvalidError);
  });

  it('lets a caller that only ends access sign out with a token of a suspended system client (#1111)', async () => {
    systemClient.notValidBefore = Date.now() - 60_000;
    systemClient.suspended = true;
    await expect(
      assertManagementToken(
        fastify,
        REALM,
        portalClaims({ iat: Math.floor((Date.now() - 120_000) / 1000) }),
        { requireActiveUser: false }
      )
    ).resolves.toBeUndefined();
  });

  it('skips the enabled check for a caller that only ends access (logout)', async () => {
    users.findById.mockResolvedValue({ id: USER_ID, enabled: false, realmId: REALM.id });

    await expect(
      assertManagementToken(fastify, REALM, portalClaims(), { requireActiveUser: false })
    ).resolves.toBeUndefined();
    // No user lookup at all: the caller looks the subject up in its realm (#489).
    expect(users.findById).not.toHaveBeenCalled();
  });

  it('leaves a subject that names no user to a caller that only ends access', async () => {
    users.findById.mockResolvedValue(undefined);

    await expect(
      assertManagementToken(fastify, REALM, portalClaims(), { requireActiveUser: false })
    ).resolves.toBeUndefined();
    expect(users.findById).not.toHaveBeenCalled();
  });

  describe('the realm of the request (#487)', () => {
    it('reads the system client of the request realm', async () => {
      await assertManagementToken(fastify, REALM, portalClaims());

      expect(getOrCreateSystemClient).toHaveBeenCalledWith(REALM.id, fastify);
    });

    // #489: the subject is looked up in the request's realm only. Another
    // realm's user is no user here, refused as an unknown subject is, so the
    // answer does not tell that the subject exists in another realm.
    it('rejects a token whose user belongs to another realm, as a token of an unknown user (#489)', async () => {
      userOfOtherRealmOnly();
      const otherRealmUser = await refusal(assertManagementToken(fastify, REALM, portalClaims()));
      expect(users.findById).toHaveBeenCalledWith(REALM.id, USER_ID);

      users.findById.mockReset();
      users.findById.mockResolvedValue(undefined);
      const unknownUser = await refusal(assertManagementToken(fastify, REALM, portalClaims()));

      expect(otherRealmUser).toEqual(unknownUser);
      expect(otherRealmUser.message).toBe(inactiveSubjectError().message);
    });

    it("leaves another realm's user to a caller that only ends access, which looks it up in its realm (#489)", async () => {
      // Logout refuses a subject that names no user of its realm itself
      // (logout.test.ts); this check reads no user for it.
      userOfOtherRealmOnly(false);

      await expect(
        assertManagementToken(fastify, REALM, portalClaims(), { requireActiveUser: false })
      ).resolves.toBeUndefined();
      expect(users.findById).not.toHaveBeenCalled();
    });
  });

  // #524, the contract step after #509's expand (ADR-018 §5): the portal
  // token carries the developer API's audience, and nothing else is accepted.
  describe('the developer audience, and only it (#524)', () => {
    it("refuses the system client's id as audience, the portal token of before #524", async () => {
      await expect(
        assertManagementToken(fastify, REALM, portalClaims({ aud: 'system' }))
      ).rejects.toThrow(JWTInvalidError);
      // Expired tokens reach the check at sign-out: refused there too.
      await expect(
        assertManagementToken(fastify, REALM, portalClaims({ aud: 'system' }), {
          requireActiveUser: false,
        })
      ).rejects.toThrow(JWTInvalidError);
    });

    // The rolling-upgrade grace of this release: a live pre-#524 portal token
    // still signs out. Remove with the grace in the next release.
    it("accepts the system client's id as the whole audience only where the caller asks for it", async () => {
      await expect(
        assertManagementToken(fastify, REALM, portalClaims({ aud: 'system' }), {
          requireActiveUser: false,
          acceptPreDeveloperAudience: true,
        })
      ).resolves.toBeUndefined();
      // Not beside another audience, and not from another client.
      await expect(
        assertManagementToken(
          fastify,
          REALM,
          portalClaims({ aud: ['system', 'https://mcp.example.com'] }),
          { requireActiveUser: false, acceptPreDeveloperAudience: true }
        )
      ).rejects.toThrow(JWTInvalidError);
      await expect(
        assertManagementToken(
          fastify,
          REALM,
          portalClaims({ clientId: 'third-party-app', aud: 'system' }),
          { requireActiveUser: false, acceptPreDeveloperAudience: true }
        )
      ).rejects.toThrow(JWTInvalidError);
    });

    it('accepts it for a sign-out too', async () => {
      await expect(
        assertManagementToken(fastify, REALM, portalClaims(), { requireActiveUser: false })
      ).resolves.toBeUndefined();
    });

    it('refuses it beside another audience, as the developer family does', async () => {
      await expect(
        assertManagementToken(
          fastify,
          REALM,
          portalClaims({ aud: [DEVELOPER_AUDIENCE, 'https://mcp.example.com'] })
        )
      ).rejects.toThrow(JWTInvalidError);
    });

    it('keeps the client id and delegation pins', async () => {
      await expect(
        assertManagementToken(fastify, REALM, portalClaims({ clientId: 'third-party-app' }))
      ).rejects.toThrow(JWTInvalidError);
      await expect(
        assertManagementToken(fastify, REALM, portalClaims({ act: { sub: 'agent' } }))
      ).rejects.toThrow(JWTInvalidError);
    });

    it('refuses another family audience', async () => {
      await expect(
        assertManagementToken(
          fastify,
          REALM,
          portalClaims({ aud: 'urn:qauth:aud:account:v1-rc.1' })
        )
      ).rejects.toThrow(JWTInvalidError);
    });
  });
});

/** The claims the CLI client's token carries: the portal token's, issued to the CLI. */
function cliClaims(overrides: Record<string, unknown> = {}) {
  return portalClaims({ clientId: CLI_CLIENT_ID, ...overrides });
}

// ADR-017 Decision 12 and question 8 (#656): an operator-listed public CLI
// client gives scripts their management tokens. Every other check holds.
describe('assertManagementToken and the management API allowlist (#656)', () => {
  it("accepts a listed client's token, read in the request's realm", async () => {
    await expect(assertManagementToken(fastify, REALM, cliClaims())).resolves.toBeUndefined();
    expect(oauthClients.findByClientId).toHaveBeenCalledWith(REALM.id, CLI_CLIENT_ID);
    // The subject is still looked up, in the same realm.
    expect(users.findById).toHaveBeenCalledWith(REALM.id, USER_ID);
  });

  it('refuses the token of a client the operator did not list, as any other client’s', async () => {
    const unlisted = await refusal(
      assertManagementToken(fastify, REALM, cliClaims({ clientId: UNLISTED_CLIENT_ID }))
    );
    expect(unlisted.message).toBe('Access token was not issued for the management API');
    cliClient.managementApiAccess = false;
    expect(await refusal(assertManagementToken(fastify, REALM, cliClaims()))).toEqual(unlisted);
    // A client the realm does not hold, and a token that names no client.
    expect(
      await refusal(assertManagementToken(fastify, REALM, cliClaims({ clientId: 'nobody' })))
    ).toEqual(unlisted);
    expect(
      await refusal(assertManagementToken(fastify, REALM, cliClaims({ clientId: undefined })))
    ).toEqual(unlisted);
    expect(users.findById).not.toHaveBeenCalled();
  });

  it("refuses a listed client of another realm: the request's realm holds none", async () => {
    oauthClients.findByClientId.mockImplementation(async (realmId: string) =>
      realmId === OTHER_REALM_ID ? cliClient : undefined
    );
    await expect(assertManagementToken(fastify, REALM, cliClaims())).rejects.toThrow(
      'Access token was not issued for the management API'
    );
  });

  it("still refuses a delegated token, the listed client's too", async () => {
    await expect(
      assertManagementToken(fastify, REALM, cliClaims({ act: { sub: 'agent-client' } }))
    ).rejects.toThrow('A delegated access token cannot use the management API');
    await expect(
      assertManagementToken(fastify, REALM, cliClaims({ act: { sub: 'agent-client' } }), {
        requireActiveUser: false,
      })
    ).rejects.toThrow(JWTInvalidError);
  });

  it("still requires exactly the developer API's audience", async () => {
    for (const aud of [
      undefined,
      'https://mcp.example.com',
      [DEVELOPER_AUDIENCE, 'https://mcp.example.com'],
      'urn:qauth:aud:account:v1-rc.0',
      CLI_CLIENT_ID,
    ]) {
      await expect(
        assertManagementToken(fastify, REALM, cliClaims({ aud })),
        JSON.stringify(aud)
      ).rejects.toThrow('Access token audience does not match the management API');
    }
    // The pre-#524 grace is the system client's alone, also where a caller
    // asks for it.
    await expect(
      assertManagementToken(fastify, REALM, cliClaims({ aud: 'system' }), {
        requireActiveUser: false,
        acceptPreDeveloperAudience: true,
      })
    ).rejects.toThrow(JWTInvalidError);
  });

  it('still requires an active subject of the realm', async () => {
    users.findById.mockResolvedValue({ id: USER_ID, enabled: false, realmId: REALM.id });
    await expect(assertManagementToken(fastify, REALM, cliClaims())).rejects.toThrow(
      inactiveSubjectError().message
    );
    await expect(
      assertManagementToken(fastify, REALM, cliClaims({ sub: CLI_CLIENT_ID }))
    ).rejects.toThrow(JWTInvalidError);
  });

  it('refuses the token of a listed client that is switched off or suspended', async () => {
    cliClient.enabled = false;
    await expect(assertManagementToken(fastify, REALM, cliClaims())).rejects.toThrow(
      'Access token client is not an active client of this realm'
    );
    cliClient.enabled = true;
    cliClient.suspended = true;
    cliClient.notValidBefore = Date.now() - 60_000;
    await expect(assertManagementToken(fastify, REALM, cliClaims())).rejects.toThrow(
      'Access token client is not an active client of this realm'
    );
    // Lifted: a token issued before the suspension stays refused, one after passes.
    cliClient.suspended = false;
    await expect(
      assertManagementToken(
        fastify,
        REALM,
        cliClaims({ iat: Math.floor((Date.now() - 120_000) / 1000) })
      )
    ).rejects.toThrow(JWTInvalidError);
    await expect(
      assertManagementToken(fastify, REALM, cliClaims({ iat: Math.floor(Date.now() / 1000) }))
    ).resolves.toBeUndefined();
  });

  it("takes the system client's token alone where the caller asks for it (sign-out everywhere)", async () => {
    await expect(
      assertManagementToken(fastify, REALM, cliClaims(), {
        requireActiveUser: false,
        systemClientOnly: true,
      })
    ).rejects.toThrow('Access token was not issued for the management API');
    expect(oauthClients.findByClientId).not.toHaveBeenCalled();
    await expect(
      assertManagementToken(fastify, REALM, portalClaims(), {
        requireActiveUser: false,
        systemClientOnly: true,
      })
    ).resolves.toBeUndefined();
  });

  it("reads no client row for the system client's token", async () => {
    await assertManagementToken(fastify, REALM, portalClaims());
    expect(oauthClients.findByClientId).not.toHaveBeenCalled();
  });
});

describe('createRequireManagementJwt', () => {
  it('runs the shared requireJwt first, then the management-token check', async () => {
    const requireJwt = vi.fn(async (request: FastifyRequest) => {
      request.jwtPayload = portalClaims({ clientId: 'third-party-app' }) as never;
    });
    const guard = createRequireManagementJwt(
      { requireJwt, repositories: { users, oauthClients } } as unknown as FastifyInstance,
      'read'
    );
    const request = { headers: {}, realm: REALM } as unknown as FastifyRequest;
    const reply = {} as FastifyReply;

    await expect(guard(request, reply)).rejects.toThrow(JWTInvalidError);
    expect(requireJwt).toHaveBeenCalledWith(request, reply);
  });

  it('does not run the management-token check when requireJwt rejects', async () => {
    const requireJwt = vi.fn(async () => {
      throw new JWTInvalidError('bad signature');
    });
    const guard = createRequireManagementJwt({ requireJwt } as unknown as FastifyInstance, 'write');

    await expect(
      guard({ headers: {}, realm: REALM } as unknown as FastifyRequest, {} as FastifyReply)
    ).rejects.toThrow('bad signature');
  });

  it('passes the developer-portal token through', async () => {
    const requireJwt = vi.fn(async (request: FastifyRequest) => {
      request.jwtPayload = portalClaims() as never;
    });
    const guard = createRequireManagementJwt(
      { requireJwt, repositories: { users, oauthClients } } as unknown as FastifyInstance,
      'read'
    );

    await expect(
      guard({ headers: {}, realm: REALM } as unknown as FastifyRequest, {} as FastifyReply)
    ).resolves.toBeUndefined();
  });

  /** The guard of `operationClass`, over a token with `claims`. */
  function guardOver(operationClass: 'read' | 'write', claims: Record<string, unknown>) {
    const requireJwt = vi.fn(async (request: FastifyRequest) => {
      request.jwtPayload = claims as never;
    });
    const guard = createRequireManagementJwt(
      { requireJwt, repositories: { users, oauthClients } } as unknown as FastifyInstance,
      operationClass
    );
    return guard({ headers: {}, realm: REALM } as unknown as FastifyRequest, {} as FastifyReply);
  }

  /** The 403 `guardOver` ended in, or `undefined` if it passed. */
  async function forbidden(promise: Promise<unknown>): Promise<ForbiddenError | undefined> {
    const error = await promise.then(
      () => undefined,
      (e: unknown) => e
    );
    if (error !== undefined) expect(error).toBeInstanceOf(ForbiddenError);
    return error as ForbiddenError | undefined;
  }

  it('needs the developer scope of the operation the route aliases (#933)', async () => {
    const read = 'qauth:developer:read';
    const write = 'qauth:developer:write';
    expect(await forbidden(guardOver('read', portalClaims({ scope: read })))).toBeUndefined();
    expect(await forbidden(guardOver('write', portalClaims({ scope: write })))).toBeUndefined();
    // Each scope reaches its own class only, and nothing else stands in for it.
    for (const [operationClass, scope, needed] of [
      ['write', read, write],
      ['read', write, read],
      ['write', 'openid profile', write],
      ['read', '', read],
      ['write', `${write}x`, write],
      ['read', 'QAuth:developer:read', read],
    ] as const) {
      const refused = await forbidden(guardOver(operationClass, portalClaims({ scope })));
      expect(refused?.requiredScope, `${operationClass} with "${scope}"`).toBe(needed);
    }
  });

  it('takes a portal token of the release before #933, which names no scope, for this release', async () => {
    // REMOVE IN THE NEXT RELEASE, with `isPortalTokenBeforeScopes`.
    const before = portalClaims();
    delete (before as { scope?: string }).scope;
    expect(await forbidden(guardOver('read', before))).toBeUndefined();
    expect(await forbidden(guardOver('write', before))).toBeUndefined();
    // Still the management token: another client's token is refused first.
    await expect(guardOver('write', { ...before, clientId: 'third-party-app' })).rejects.toThrow(
      JWTInvalidError
    );
  });

  it("passes a listed client's token with the operation's scope, and grants no scope-less grace (#656)", async () => {
    expect(
      await forbidden(guardOver('read', cliClaims({ scope: 'qauth:developer:read' })))
    ).toBeUndefined();
    expect(
      (await forbidden(guardOver('write', cliClaims({ scope: 'qauth:developer:read' }))))
        ?.requiredScope
    ).toBe('qauth:developer:write');
    // The release-before-#933 grace is the portal's: a CLI token with no
    // scope reaches nothing.
    const scopeless = cliClaims();
    delete (scopeless as { scope?: string }).scope;
    expect((await forbidden(guardOver('read', scopeless)))?.requiredScope).toBe(
      'qauth:developer:read'
    );
    await expect(guardOver('read', cliClaims({ clientId: UNLISTED_CLIENT_ID }))).rejects.toThrow(
      JWTInvalidError
    );
  });

  it('refuses at registration a class that is no developer operation class', () => {
    expect(() => createRequireManagementJwt({} as FastifyInstance, 'security' as never)).toThrow(
      /no class of an operation of the developer API/
    );
  });

  it('refuses a token of another realm’s user at the request realm, as an unknown user (#489)', async () => {
    userOfOtherRealmOnly();
    const requireJwt = vi.fn(async (request: FastifyRequest) => {
      request.jwtPayload = portalClaims() as never;
    });
    const guard = createRequireManagementJwt(
      { requireJwt, repositories: { users, oauthClients } } as unknown as FastifyInstance,
      'read'
    );

    expect(
      await refusal(
        guard({ headers: {}, realm: REALM } as unknown as FastifyRequest, {} as FastifyReply)
      )
    ).toEqual(await refusal(Promise.reject(inactiveSubjectError())));
    expect(users.findById).toHaveBeenCalledWith(REALM.id, USER_ID);
  });
});
