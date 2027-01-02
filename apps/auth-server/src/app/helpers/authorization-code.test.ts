import { defined } from '@qauth-labs/shared-testing/defined';
import {
  AGENT_TASK_TYPE,
  type AgentTaskRequest,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  AUTHORIZATION_CHALLENGE_CODE_TTL_MS,
  AUTHORIZATION_CODE_TTL_MS,
  MINT_TRANSACTION,
} from '../constants';
import {
  type AuthorizationCodeGrant,
  type AuthorizationCodeTransaction,
  type BrowserAuthorizationCodeGrant,
  type ChallengeAuthorizationCodeGrant,
  isMintableCodeChallenge,
  mintAuthorizationCode,
  PkceChallengeRequiredError,
  waivesPkce,
} from './authorization-code';

type CodeRepository = FastifyInstance['repositories']['authorizationCodes'];
type CreateCode = CodeRepository['create'];
type SessionRepository = FastifyInstance['repositories']['sessions'];
type RecordClient = SessionRepository['recordClient'];
type ClientRepository = FastifyInstance['repositories']['oauthClients'];
type FindClient = ClientRepository['findById'];

/** The RFC 7636 Appendix B challenge: 43 characters of base64url. */
const S256_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

const GRANT: BrowserAuthorizationCodeGrant = {
  issuedVia: 'authorize',
  oauthClientId: 'client-row-1',
  userId: 'user-1',
  redirectUri: 'https://app.example.com/callback',
  codeChallenge: S256_CHALLENGE,
  codeChallengeMethod: 'S256',
  scopes: ['openid', 'email'],
  resource: ['https://api.example.com'],
  nonce: 'n-0S6_WzA2Mj',
  state: 'af0ifjsldkj',
  authTime: 1_700_000_000_000,
  amr: ['pwd'],
  upstream: null,
  assuranceLevel: null,
  sessionExpiresAt: 1_700_086_400_000,
  dpopJkt: null,
  remembered: true,
  agentClient: false,
  consentBasis: 'user',
  agentTask: null,
  spawnAudience: null,
  agentId: null,
  session: null,
};

/** The grant of a code issued under a browser session (#549). */
const SESSION_GRANT: AuthorizationCodeGrant = {
  ...GRANT,
  session: { realmId: 'realm-1', sid: 'sid-1' },
};

/**
 * The grant of a code of the authorization challenge endpoint (#664): a
 * password sign-in, PKCE-bound, with no redirect URI.
 */
const CHALLENGE_GRANT: ChallengeAuthorizationCodeGrant = {
  ...GRANT,
  issuedVia: 'authorization_challenge',
  realmId: 'realm-1',
  challengeRedirectUri: null,
  sessionExpiresAt: null,
};

/** {@link CHALLENGE_GRANT} without PKCE: no challenge and no method. */
const PKCE_LESS_GRANT: ChallengeAuthorizationCodeGrant = {
  ...CHALLENGE_GRANT,
  codeChallenge: null,
  codeChallengeMethod: null,
};

/** The first-party fields of a `native_backend` client with `pkce_required` as given. */
function nativeBackend(pkceRequired: boolean) {
  return {
    firstPartyProfile: 'native_backend',
    firstPartyPolicy: {
      flows: ['login'],
      email_code_after_password: false,
      pkce_required: pkceRequired,
    },
    tokenEndpointAuthMethod: 'private_key_jwt',
    grantTypes: ['authorization_code', 'refresh_token'],
    developerId: null,
    isAgent: false,
    dynamicRegisteredAt: null,
    metadata: null,
  };
}

/** A pg unique violation, wrapped the way drizzle-orm wraps driver errors. */
function uniqueViolation(): Error {
  return Object.assign(new Error('Failed query'), {
    cause: Object.assign(new Error('duplicate key'), {
      code: '23505',
      constraint: 'authorization_codes_code_unique',
    }),
  });
}

/** A transaction handle whose `transaction()` (a savepoint) runs in itself. */
function transactionHandle(): AuthorizationCodeTransaction {
  const tx = {
    transaction: vi.fn(async (run: (inner: unknown) => Promise<unknown>) =>
      run(tx)
    ),
  };
  return tx as unknown as AuthorizationCodeTransaction;
}

/**
 * A Fastify instance whose code repository is `create` alone, whose session
 * repository is `recordClient` alone (a live session unless a test says
 * otherwise), and whose `db.transaction` hands every mint the same handle.
 */
function stub(
  create: CreateCode = vi.fn<CreateCode>(async (row) => row as never),
  recordClient: RecordClient = vi.fn<RecordClient>(async () => true),
  findClient: FindClient = vi.fn<FindClient>(
    async () => nativeBackend(false) as never
  )
) {
  const tx = transactionHandle();
  const transaction = vi.fn(async (run: (inner: unknown) => Promise<unknown>) =>
    run(tx)
  );
  const fastify = {
    repositories: {
      authorizationCodes: { create } as unknown as CodeRepository,
      sessions: { recordClient } as unknown as SessionRepository,
      oauthClients: { findById: findClient } as unknown as ClientRepository,
    },
    db: { transaction },
  } as unknown as Pick<FastifyInstance, 'repositories' | 'db'>;
  return {
    fastify,
    tx,
    transaction,
    create: vi.mocked(create),
    recordClient: vi.mocked(recordClient),
    findClient: vi.mocked(findClient),
  };
}

/** The row a grant of the redirect flow writes, but for its code and its expiry. */
function rowOf(grant: BrowserAuthorizationCodeGrant) {
  const { session, agentTask: _agentTask, ...binding } = grant;
  const sid = session !== null && 'sid' in session ? session.sid : null;
  return {
    ...binding,
    authorizationDetails: null,
    sessionRef: null,
    silentSignIn: null,
    challengeRedirectUri: null,
    codeChallengeMethod: 'S256',
    sessionId: sid,
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('mintAuthorizationCode (ADR-017 Decision 10)', () => {
  it('writes a 32-byte base64url code that binds the whole grant and lives AUTHORIZATION_CODE_TTL_MS', async () => {
    vi.useFakeTimers({ now: 1_800_000_000_000, toFake: ['Date'] });
    const { fastify, create, tx } = stub();

    const minted = await mintAuthorizationCode(fastify, GRANT);

    const { code } = minted as { code: string };
    expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(create).toHaveBeenCalledOnce();
    expect(create.mock.calls[0]).toEqual([
      {
        ...rowOf(GRANT),
        code,
        expiresAt: 1_800_000_000_000 + AUTHORIZATION_CODE_TTL_MS,
      },
      tx,
    ]);
  });

  it('writes a challenge code with no redirect URI that lives AUTHORIZATION_CHALLENGE_CODE_TTL_MS (#664)', async () => {
    vi.useFakeTimers({ now: 1_800_000_000_000, toFake: ['Date'] });
    const { fastify, create, findClient, tx } = stub();

    const minted = await mintAuthorizationCode(fastify, CHALLENGE_GRANT);

    const { code } = minted as { code: string };
    const {
      session: _session,
      realmId: _realmId,
      agentTask: _agentTask,
      ...binding
    } = CHALLENGE_GRANT;
    expect(create.mock.calls[0]).toEqual([
      {
        ...binding,
        authorizationDetails: null,
        sessionRef: null,
        silentSignIn: null,
        code,
        redirectUri: null,
        challengeRedirectUri: null,
        codeChallengeMethod: 'S256',
        sessionId: null,
        expiresAt: 1_800_000_000_000 + AUTHORIZATION_CHALLENGE_CODE_TTL_MS,
      },
      tx,
    ]);
    expect(AUTHORIZATION_CHALLENGE_CODE_TTL_MS).toBe(60_000);
    // A PKCE-bound code needs no word from the client's policy.
    expect(findClient).not.toHaveBeenCalled();
  });

  it('keeps the redirect URI of a challenge request apart from the redirect flow’s (#664)', async () => {
    const { fastify, create } = stub();

    await mintAuthorizationCode(fastify, {
      ...CHALLENGE_GRANT,
      challengeRedirectUri: 'com.example.notes:/callback',
    });

    expect(create.mock.calls[0]?.[0]).toMatchObject({
      issuedVia: 'authorization_challenge',
      redirectUri: null,
      challengeRedirectUri: 'com.example.notes:/callback',
    });
  });

  it('writes a challenge code without PKCE for a client whose operator set pkce_required false, as its row says in the transaction (#664)', async () => {
    const { fastify, create, findClient, tx } = stub();

    const minted = await mintAuthorizationCode(fastify, PKCE_LESS_GRANT);

    expect(minted).toMatchObject({ code: expect.any(String) });
    expect(findClient).toHaveBeenCalledExactlyOnceWith(
      'realm-1',
      'client-row-1',
      tx
    );
    // No challenge, and so no method: the row never reads as PKCE-bound.
    expect(create.mock.calls[0]?.[0]).toMatchObject({
      issuedVia: 'authorization_challenge',
      codeChallenge: null,
      codeChallengeMethod: null,
    });
  });

  it.each([
    ['a client that keeps PKCE', nativeBackend(true)],
    [
      'a client that is not first party',
      { ...nativeBackend(false), firstPartyProfile: null },
    ],
    [
      'a client whose policy does not parse',
      { ...nativeBackend(false), firstPartyPolicy: { pkce_required: 'no' } },
    ],
    ['a client the realm does not hold', undefined],
  ])(
    'refuses a challenge code without PKCE for %s, and writes nothing (#664)',
    async (_label, client) => {
      const sessionCreate = vi.fn();
      const { fastify, create, recordClient } = stub(
        undefined,
        undefined,
        vi.fn<FindClient>(async () => client as never)
      );
      (
        fastify.repositories.sessions as unknown as {
          create: typeof sessionCreate;
        }
      ).create = sessionCreate;

      await expect(
        mintAuthorizationCode(fastify, {
          ...PKCE_LESS_GRANT,
          session: {
            realmId: 'realm-1',
            logoutOnly: 'registration',
            expiresAt: 1_700_086_400_000,
            ipAddress: null,
            userAgent: null,
          },
        })
      ).rejects.toBeInstanceOf(PkceChallengeRequiredError);
      expect(sessionCreate).not.toHaveBeenCalled();
      expect(recordClient).not.toHaveBeenCalled();
      expect(create).not.toHaveBeenCalled();
    }
  );

  it.each([
    [
      'a challenge without its method',
      { codeChallenge: S256_CHALLENGE, codeChallengeMethod: null },
    ],
    [
      'a method without its challenge',
      { codeChallenge: null, codeChallengeMethod: 'S256' },
    ],
    ['a short challenge', { codeChallenge: S256_CHALLENGE.slice(0, 42) }],
    ['the plain method', { codeChallengeMethod: 'plain' }],
  ])(
    'refuses a challenge code with %s, whatever the client’s policy (#664)',
    async (_label, override) => {
      const { fastify, create, findClient } = stub();

      await expect(
        mintAuthorizationCode(fastify, { ...CHALLENGE_GRANT, ...override })
      ).rejects.toBeInstanceOf(PkceChallengeRequiredError);
      expect(findClient).not.toHaveBeenCalled();
      expect(create).not.toHaveBeenCalled();
    }
  );

  it('refuses a code of the redirect flow without PKCE, even for a client that waives it (#664)', async () => {
    const { fastify, create, findClient } = stub();

    await expect(
      mintAuthorizationCode(fastify, {
        ...GRANT,
        codeChallenge: null,
        codeChallengeMethod: null,
      } as unknown as AuthorizationCodeGrant)
    ).rejects.toBeInstanceOf(PkceChallengeRequiredError);
    expect(findClient).not.toHaveBeenCalled();
    expect(create).not.toHaveBeenCalled();
  });

  it('writes whether the approval was remembered, as the grant says (#916)', async () => {
    const remembered = stub();
    await mintAuthorizationCode(remembered.fastify, {
      ...GRANT,
      remembered: true,
    });
    expect(remembered.create.mock.calls[0]?.[0]).toMatchObject({
      remembered: true,
    });

    const once = stub();
    await mintAuthorizationCode(once.fastify, { ...GRANT, remembered: false });
    expect(once.create.mock.calls[0]?.[0]).toMatchObject({ remembered: false });
  });

  it('writes whether the approval was given to an agent, as the grant says (#916)', async () => {
    const agent = stub();
    await mintAuthorizationCode(agent.fastify, { ...GRANT, agentClient: true });
    expect(agent.create.mock.calls[0]?.[0]).toMatchObject({
      agentClient: true,
    });

    const other = stub();
    await mintAuthorizationCode(other.fastify, {
      ...GRANT,
      agentClient: false,
    });
    expect(other.create.mock.calls[0]?.[0]).toMatchObject({
      agentClient: false,
    });
  });

  it('writes what the person approved an agent for, and the session it named, as the grant says (#1695)', async () => {
    const details: AgentTaskRequest['details'] = [
      { type: AGENT_TASK_TYPE, purpose: 'Release' },
    ];
    for (const [agentTask, row] of [
      [
        { details, sessionRef: 's 1' },
        { authorizationDetails: details, sessionRef: 's 1' },
      ],
      [
        { sessionRef: 's 1' },
        { authorizationDetails: null, sessionRef: 's 1' },
      ],
      [null, { authorizationDetails: null, sessionRef: null }],
    ] as const) {
      const { fastify, create } = stub();
      await mintAuthorizationCode(fastify, { ...GRANT, agentTask });
      expect(create.mock.calls[0]?.[0]).toMatchObject(row);
    }
  });

  it('writes what authorized the code, as the grant says (#958)', async () => {
    const administrative = stub();
    await mintAuthorizationCode(administrative.fastify, {
      ...GRANT,
      consentBasis: 'administrative',
    });
    expect(administrative.create.mock.calls[0]?.[0]).toMatchObject({
      consentBasis: 'administrative',
    });

    const user = stub();
    await mintAuthorizationCode(user.fastify, {
      ...GRANT,
      consentBasis: 'user',
    });
    expect(user.create.mock.calls[0]?.[0]).toMatchObject({
      consentBasis: 'user',
    });
  });

  it('writes the agents the consent step showed, and null where none did (#1687)', async () => {
    const shown = stub();
    await mintAuthorizationCode(shown.fastify, {
      ...GRANT,
      spawnAudience: ['lead', 'reviewer'],
    });
    expect(shown.create.mock.calls[0]?.[0]).toMatchObject({
      spawnAudience: ['lead', 'reviewer'],
    });

    const none = stub();
    await mintAuthorizationCode(none.fastify, GRANT);
    expect(none.create.mock.calls[0]?.[0]).toMatchObject({
      spawnAudience: null,
    });
  });

  it('writes the agent the tree roots in, and null where the request names none (#1696)', async () => {
    for (const agentId of ['019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e', null]) {
      const { fastify, create } = stub();
      await mintAuthorizationCode(fastify, { ...GRANT, agentId });
      expect(create.mock.calls[0]?.[0]).toMatchObject({ agentId });
    }
  });

  it('writes the sign-in methods as a list of their own, and none for a grant with none (#662)', async () => {
    const amr = ['pwd', 'otp', 'mfa'];
    const signedIn = stub();
    await mintAuthorizationCode(signedIn.fastify, { ...GRANT, amr });
    const written = signedIn.create.mock.calls[0]?.[0];
    expect(written?.amr).toEqual(amr);
    // A copy: the grant's list is never the row's.
    expect(written?.amr).not.toBe(amr);

    const registered = stub();
    await mintAuthorizationCode(registered.fastify, {
      ...GRANT,
      authTime: null,
      amr: null,
    });
    expect(registered.create.mock.calls[0]?.[0]).toMatchObject({
      authTime: null,
      amr: null,
    });
  });

  it('writes no sign-in methods for an empty list, or for a list without an authentication time (#662)', async () => {
    // What the column's CHECK refuses never reaches it.
    const empty = stub();
    await mintAuthorizationCode(empty.fastify, { ...GRANT, amr: [] });
    expect(empty.create.mock.calls[0]?.[0]).toMatchObject({
      authTime: GRANT.authTime,
      amr: null,
    });

    const untimed = stub();
    await mintAuthorizationCode(untimed.fastify, {
      ...GRANT,
      authTime: null,
      amr: ['pwd'],
    });
    expect(untimed.create.mock.calls[0]?.[0]).toMatchObject({
      authTime: null,
      amr: null,
    });
  });

  it('writes the upstream provider of the sign-in, and none without an auth_time (#1176)', async () => {
    const upstream = stub();
    await mintAuthorizationCode(upstream.fastify, {
      ...GRANT,
      amr: null,
      upstream: 'oidc_corp',
    });
    expect(upstream.create.mock.calls[0]?.[0]).toMatchObject({
      amr: null,
      upstream: 'oidc_corp',
    });

    const password = stub();
    await mintAuthorizationCode(password.fastify, GRANT);
    expect(password.create.mock.calls[0]?.[0]).toMatchObject({
      upstream: null,
    });

    // The column's CHECK refuses a provider with no auth_time: never written.
    const timeless = stub();
    await mintAuthorizationCode(timeless.fastify, {
      ...GRANT,
      authTime: null,
      upstream: 'oidc_corp',
    });
    expect(timeless.create.mock.calls[0]?.[0]).toMatchObject({
      authTime: null,
      upstream: null,
    });
  });

  it('writes whether the provider’s answer showed no sign-in, beside the auth_time', async () => {
    for (const silentSignIn of [true, false]) {
      const upstream = stub();
      await mintAuthorizationCode(upstream.fastify, {
        ...GRANT,
        amr: null,
        upstream: 'oidc_corp',
        silentSignIn,
      });
      expect(upstream.create.mock.calls[0]?.[0]).toMatchObject({
        authTime: GRANT.authTime,
        upstream: 'oidc_corp',
        silentSignIn,
      });
    }
    // Only a provider's sign-in says it.
    const password = stub();
    await mintAuthorizationCode(password.fastify, {
      ...GRANT,
      silentSignIn: true,
    });
    expect(password.create.mock.calls[0]?.[0]).toMatchObject({
      silentSignIn: null,
    });
  });

  it('opens its own READ COMMITTED transaction when the caller has none', async () => {
    const { fastify, transaction } = stub();

    await mintAuthorizationCode(fastify, GRANT);

    expect(transaction).toHaveBeenCalledExactlyOnceWith(
      expect.any(Function),
      MINT_TRANSACTION
    );
  });

  it('accepts a 128-character challenge of every unreserved character (RFC 7636 §4.2)', async () => {
    const { fastify, create } = stub();
    const challenge = `${'A'.repeat(124)}-._~`;

    await mintAuthorizationCode(fastify, {
      ...GRANT,
      codeChallenge: challenge,
    });

    expect(create.mock.calls[0]?.[0]).toMatchObject({
      codeChallenge: challenge,
    });
  });

  it.each([
    ['a missing challenge', { codeChallenge: '' }],
    [
      'an undefined challenge',
      { codeChallenge: undefined as unknown as string },
    ],
    [
      'a 42-character challenge',
      { codeChallenge: S256_CHALLENGE.slice(0, 42) },
    ],
    ['a 129-character challenge', { codeChallenge: 'A'.repeat(129) }],
    [
      'a challenge outside the unreserved set',
      { codeChallenge: `${'A'.repeat(42)}=` },
    ],
    ['a challenge with whitespace', { codeChallenge: `${'A'.repeat(42)} ` }],
    ['the plain method', { codeChallengeMethod: 'plain' }],
    ['a lower-case method', { codeChallengeMethod: 's256' }],
    ['a missing method', { codeChallengeMethod: '' }],
  ])('refuses %s and writes nothing', async (_label, override) => {
    const { fastify, create } = stub();

    await expect(
      mintAuthorizationCode(fastify, { ...GRANT, ...override })
    ).rejects.toBeInstanceOf(PkceChallengeRequiredError);
    expect(create).not.toHaveBeenCalled();
  });

  it('writes in the caller’s transaction under a savepoint', async () => {
    const { fastify, create, transaction } = stub();
    const savepoint = {
      savepoint: true,
    } as unknown as AuthorizationCodeTransaction;
    const tx = {
      transaction: vi.fn(async (run: (inner: unknown) => Promise<unknown>) =>
        run(savepoint)
      ),
    } as unknown as AuthorizationCodeTransaction;

    await mintAuthorizationCode(fastify, GRANT, tx);

    expect(transaction).not.toHaveBeenCalled();
    expect(tx.transaction).toHaveBeenCalledOnce();
    expect(create.mock.calls[0]?.[1]).toBe(savepoint);
  });

  it('records the client against the session, then stores the session’s sid on the code (#549)', async () => {
    const { fastify, create, recordClient, tx } = stub();

    const minted = await mintAuthorizationCode(fastify, SESSION_GRANT);

    expect(minted).toMatchObject({ code: expect.any(String) });
    expect(recordClient).toHaveBeenCalledExactlyOnceWith(
      'realm-1',
      'sid-1',
      'client-row-1',
      tx
    );
    expect(create.mock.calls[0]?.[0]).toMatchObject({ sessionId: 'sid-1' });
    expect(create.mock.calls[0]?.[1]).toBe(tx);
    expect(recordClient.mock.invocationCallOrder[0]).toBeLessThan(
      defined(create.mock.invocationCallOrder[0])
    );
  });

  it('records the client in the caller’s transaction, outside the code’s savepoint (#549)', async () => {
    const { fastify, recordClient } = stub();
    const tx = transactionHandle();

    await mintAuthorizationCode(fastify, SESSION_GRANT, tx);

    expect(recordClient).toHaveBeenCalledExactlyOnceWith(
      'realm-1',
      'sid-1',
      'client-row-1',
      tx
    );
  });

  it('writes no code when the session ended under the request (#549)', async () => {
    const { fastify, create } = stub(
      undefined,
      vi.fn<RecordClient>(async () => false)
    );

    await expect(mintAuthorizationCode(fastify, SESSION_GRANT)).resolves.toBe(
      'session_ended'
    );
    expect(create).not.toHaveBeenCalled();
  });

  it('writes a registration’s logout-only session in the code’s transaction, then binds it like a browser session (#1144)', async () => {
    const { fastify, create, recordClient, tx } = stub();
    const sessionCreate = vi.fn(async (row: Record<string, unknown>) => ({
      ...row,
      id: 'logout-only-sid',
    }));
    (
      fastify.repositories.sessions as unknown as {
        create: typeof sessionCreate;
      }
    ).create = sessionCreate;

    const minted = await mintAuthorizationCode(fastify, {
      ...GRANT,
      authTime: null,
      amr: null,
      sessionExpiresAt: 1_700_086_400_000,
      session: {
        realmId: 'realm-1',
        logoutOnly: 'registration',
        expiresAt: 1_700_086_400_000,
        ipAddress: '192.0.2.7',
        userAgent: 'Firefox',
      },
    });

    expect(minted).toMatchObject({ code: expect.any(String) });
    expect(sessionCreate).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        realmId: 'realm-1',
        userId: 'user-1',
        kind: 'registration',
        amr: [],
        assuranceLevel: null,
        ipAddress: '192.0.2.7',
        userAgent: 'Firefox',
        expiresAt: 1_700_086_400_000,
      }),
      tx
    );
    expect(recordClient).toHaveBeenCalledExactlyOnceWith(
      'realm-1',
      'logout-only-sid',
      'client-row-1',
      tx
    );
    expect(minted).toMatchObject({ sid: 'logout-only-sid' });
    // No authentication on the code: only the session's `sid` and end.
    expect(create.mock.calls[0]?.[0]).toMatchObject({
      sessionId: 'logout-only-sid',
      authTime: null,
      amr: null,
      sessionExpiresAt: 1_700_086_400_000,
    });
  });

  it('writes an app sign-in’s logout-only session with the sign-in the code carries (#665)', async () => {
    const { fastify, create, recordClient, tx } = stub();
    const sessionCreate = vi.fn(async (row: Record<string, unknown>) => ({
      ...row,
      id: 'app-sign-in-sid',
    }));
    (
      fastify.repositories.sessions as unknown as {
        create: typeof sessionCreate;
      }
    ).create = sessionCreate;

    const minted = await mintAuthorizationCode(fastify, {
      ...CHALLENGE_GRANT,
      upstream: 'oidc_corp',
      consentBasis: 'administrative',
      sessionExpiresAt: 1_700_086_400_000,
      session: {
        realmId: 'realm-1',
        logoutOnly: 'app_sign_in',
        expiresAt: 1_700_086_400_000,
        ipAddress: '192.0.2.7',
        userAgent: null,
        recoveryCodeUsed: true,
        newCredentialIds: ['cred-new-1'],
      },
    });

    expect(minted).toMatchObject({ code: expect.any(String) });
    expect(sessionCreate).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        realmId: 'realm-1',
        userId: 'user-1',
        kind: 'app_sign_in',
        // The code's sign-in, so the session's `auth_time` is its family's.
        authTime: 1_700_000_000_000,
        amr: ['pwd'],
        upstream: 'oidc_corp',
        recoveryCodeUsed: true,
        newCredentialIds: ['cred-new-1'],
        assuranceLevel: null,
        ipAddress: '192.0.2.7',
        userAgent: null,
        expiresAt: 1_700_086_400_000,
      }),
      tx
    );
    expect(recordClient).toHaveBeenCalledExactlyOnceWith(
      'realm-1',
      'app-sign-in-sid',
      'client-row-1',
      tx
    );
    expect(create.mock.calls[0]?.[0]).toMatchObject({
      sessionId: 'app-sign-in-sid',
      authTime: 1_700_000_000_000,
      amr: ['pwd'],
      upstream: 'oidc_corp',
      sessionExpiresAt: 1_700_086_400_000,
    });
  });

  it('refuses to write an app sign-in’s session for a code that records no sign-in, and writes nothing (#665)', async () => {
    const { fastify, create, recordClient } = stub();
    const sessionCreate = vi.fn();
    (
      fastify.repositories.sessions as unknown as {
        create: typeof sessionCreate;
      }
    ).create = sessionCreate;

    await expect(
      mintAuthorizationCode(fastify, {
        ...CHALLENGE_GRANT,
        authTime: null,
        amr: null,
        session: {
          realmId: 'realm-1',
          logoutOnly: 'app_sign_in',
          expiresAt: 1_700_086_400_000,
          ipAddress: null,
          userAgent: null,
          recoveryCodeUsed: false,
          newCredentialIds: [],
        },
      })
    ).rejects.toThrow(
      'an app sign-in session is written only for a code that records a sign-in'
    );
    expect(sessionCreate).not.toHaveBeenCalled();
    expect(recordClient).not.toHaveBeenCalled();
    expect(create).not.toHaveBeenCalled();
  });

  it('records no client for a code with no session (the Bearer path, #549)', async () => {
    const { fastify, create, recordClient } = stub();

    await mintAuthorizationCode(fastify, GRANT);

    expect(recordClient).not.toHaveBeenCalled();
    expect(create.mock.calls[0]?.[0]).toMatchObject({ sessionId: null });
  });

  it('records the client once however many times the code collides (#549)', async () => {
    const create = vi
      .fn<CreateCode>()
      .mockRejectedValueOnce(uniqueViolation())
      .mockImplementation(async (row) => row as never);
    const { fastify, recordClient } = stub(create);

    await mintAuthorizationCode(fastify, SESSION_GRANT);

    expect(create).toHaveBeenCalledTimes(2);
    expect(recordClient).toHaveBeenCalledOnce();
  });

  it('retries a code collision with a fresh code', async () => {
    const create = vi
      .fn<CreateCode>()
      .mockRejectedValueOnce(uniqueViolation())
      .mockImplementation(async (row) => row as never);
    const { fastify } = stub(create);

    const minted = await mintAuthorizationCode(fastify, GRANT);

    expect(create).toHaveBeenCalledTimes(2);
    const [first, second] = create.mock.calls.map(([row]) => row.code);
    expect(first).not.toBe(second);
    expect(minted).toMatchObject({ code: second });
  });

  it('gives up after three collisions', async () => {
    const create = vi.fn<CreateCode>().mockRejectedValue(uniqueViolation());
    const { fastify } = stub(create);

    await expect(mintAuthorizationCode(fastify, GRANT)).rejects.toThrow(
      'Failed query'
    );
    expect(create).toHaveBeenCalledTimes(3);
  });

  it('does not retry any other failure', async () => {
    const create = vi
      .fn<CreateCode>()
      .mockRejectedValue(new Error('connection lost'));
    const { fastify } = stub(create);

    await expect(mintAuthorizationCode(fastify, GRANT)).rejects.toThrow(
      'connection lost'
    );
    expect(create).toHaveBeenCalledOnce();
  });
});

describe('waivesPkce (ADR-017 Decision 2, question 11)', () => {
  it('holds only for a native_backend client whose policy says pkce_required false', () => {
    expect(waivesPkce(nativeBackend(false))).toBe(true);
    expect(waivesPkce(nativeBackend(true))).toBe(false);
    // The policy's default keeps PKCE.
    expect(waivesPkce({ ...nativeBackend(false), firstPartyPolicy: {} })).toBe(
      false
    );
    expect(
      waivesPkce({
        ...nativeBackend(false),
        firstPartyProfile: 'web_redirect',
        firstPartyPolicy: null,
      })
    ).toBe(false);
    expect(
      waivesPkce({ ...nativeBackend(false), tokenEndpointAuthMethod: 'none' })
    ).toBe(false);
  });
});

describe('isMintableCodeChallenge', () => {
  it('holds for S256 only, in every environment: there is no policy argument', () => {
    expect(isMintableCodeChallenge(S256_CHALLENGE, 'S256')).toBe(true);
    expect(isMintableCodeChallenge(S256_CHALLENGE, 'plain')).toBe(false);
    expect(isMintableCodeChallenge(null, 'S256')).toBe(false);
    expect(isMintableCodeChallenge(42, 'S256')).toBe(false);
  });
});
