import { generateKeyPairSync, randomUUID } from 'node:crypto';

import {
  createTestSigner,
  type TestSigner,
} from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import {
  InvalidAuthorizationDetailsError,
  InvalidClientError,
  InvalidDpopProofError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  JWTInvalidError,
  NotFoundError,
  PqcSignatureUnavailableError,
  UnauthorizedClientError,
  UnsupportedGrantTypeError,
  UseDpopNonceError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import {
  createLocalJWKSet,
  type CryptoKey,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importPKCS8,
  type JSONWebKeySet,
  type JWK,
  jwtVerify,
  SignJWT,
} from 'jose';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  type Mock,
  vi,
} from 'vitest';

import { clientSecretsStub } from '../../../testing/client-secrets';

vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

// The access-token records of a grant (#627) live in Redis; their own suite
// covers them. Here: what the route asks of them, and when.
vi.mock('../../helpers/grant-access-tokens', () => ({
  recordGrantAccessToken: vi.fn(async () => undefined),
  recordDelegatedAccessToken: vi.fn(async () => undefined),
  revokeGrantAccessTokens: vi.fn(async () => 0),
}));

// So has the ledger of an Authority Tree's tokens (#1686), in Postgres.
vi.mock('../../helpers/agent-token-ledger', async (importOriginal) => ({
  ...(await importOriginal<
    typeof import('../../helpers/agent-token-ledger')
  >()),
  assertTreeTakes: vi.fn(async () => undefined),
  recordTreeToken: vi.fn(async () => undefined),
}));

vi.mock('../../helpers/timing', () => ({
  ensureMinimumResponseTime: vi.fn().mockResolvedValue(undefined),
}));

// Whether a wallet row's issuer is still trusted is `email-claims.test.ts`'s and
// `wallet-issuer-trust.test.ts`'s subject; here every one is.
vi.mock('../../helpers/wallet-issuer-trust', () => ({
  isWalletAttributeIssuerStillTrusted: vi.fn().mockResolvedValue(true),
}));

/** A fresh Ed25519 pair in the PKCS#8 / SPKI PEM form the config carries. */
function generateEd25519Pem(): { privateKeyPem: string; publicKeyPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  return { privateKeyPem: privateKey, publicKeyPem: publicKey };
}

/** The enterprise IdP's signing key — used to mint ID-JAG fixtures to CONSUME. */
const IDP_KEYS = generateEd25519Pem();

/**
 * Mutable env stand-in. The pre-ADR-011 values are the DEFAULTS and are restored
 * after every test, so the ID-JAG flag is off unless a test turns it on — which
 * is exactly the production posture the deny-path tests below assert.
 */
const { mockEnv } = vi.hoisted(() => ({
  mockEnv: {} as Record<string, unknown>,
}));

function resetMockEnv(): void {
  for (const key of Object.keys(mockEnv)) delete mockEnv[key];
  Object.assign(mockEnv, {
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    EMAIL_FROM_ADDRESS: 'noreply@example.com',
    EMAIL_BASE_URL: 'http://localhost:3000',
    TOKEN_RATE_LIMIT: 60,
    TOKEN_RATE_WINDOW: 60,
    // The Authority Tree (ADR-014, #1660) is off unless a test turns it on.
    AUTHORITY_TREE_ENABLED: false,
    AGENT_BEARER_LEAF_RESOURCES: [] as string[],
    AGENT_RESOURCE_REVOCATION_WINDOWS: [],
    // ADR-011 defaults: OFF, and an EMPTY allowlist.
    ID_JAG_ENABLED: false,
    ID_JAG_TRUSTED_ISSUERS: [] as string[],
    ID_JAG_FETCH_TIMEOUT_MS: 5000,
    ID_JAG_JWKS_CACHE_TTL: 300,
    ID_JAG_JWKS_REFRESH_COOLDOWN: 30,
    ID_JAG_JWKS_NEGATIVE_CACHE_TTL: 30,
    ID_JAG_MAX_DOCUMENT_BYTES: 65536,
    ID_JAG_CLOCK_SKEW_LEEWAY: 60,
    ID_JAG_MAX_ASSERTION_LIFETIME: 300,
    ID_JAG_ISSUED_LIFETIME: 300,
  });
}
resetMockEnv();

vi.mock('../../../config/env', () => ({ env: mockEnv }));

const { egressGet } = vi.hoisted(() => ({ egressGet: vi.fn() }));

vi.mock('../../helpers/egress-get', () => ({ egressGet }));

import { DpopProofError } from '@qauth-labs/fastify-plugin-dpop';
import { defined } from '@qauth-labs/shared-testing/defined';

import { createFakeSessionService } from '../../../testing/browser-sessions';
import { blockedEgress } from '../../../testing/egress';
import { createMemoryInteractionRedis } from '../../../testing/interaction-redis';
import { testPolicyStore } from '../../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import {
  recordTreeToken,
  RefreshUsedError,
  TreeEndedError,
} from '../../helpers/agent-token-ledger';
import {
  decideDeviceAuthorization,
  deviceCodeHash,
  startDeviceAuthorization,
} from '../../helpers/device-authorization';
import {
  recordDelegatedAccessToken,
  recordGrantAccessToken,
  revokeGrantAccessTokens,
} from '../../helpers/grant-access-tokens';
import { emitUserEvent, userEventFor } from '../../helpers/user-events';
import tokenRoute from './token';

const emitUserEventMock = vi.mocked(emitUserEvent);
const recordGrantAccessTokenMock = vi.mocked(recordGrantAccessToken);
const revokeGrantAccessTokensMock = vi.mocked(revokeGrantAccessTokens);
const recordTreeTokenMock = vi.mocked(recordTreeToken);
/** The realm and client a replay's revoked access tokens are kept under (#607). */
const DENYLIST_OWNER = {
  realmId: expect.any(String),
  clientId: expect.any(String),
};

/** The realm every request of this file reaches the route in (#487). */
const REALM = testRealm({ id: 'realm-1', name: 'default' });

/**
 * The realm argument of every token the route signs: the request's, whose keys
 * sign it and whose issuer is its `iss` (#491).
 */
const IN_REQUEST_REALM = expect.objectContaining({ id: REALM.id });

const TOKEN_ISSUED = 'urn:qauth:event:token.issued:v1-rc.0';
const TOKEN_REQUEST_FAILED = 'urn:qauth:event:token.request_failed:v1-rc.0';
const TOKEN_FAMILY_REVOKED = 'urn:qauth:event:token.family_revoked:v1-rc.0';
const TOKEN_REFRESH_REPEATED = 'urn:qauth:event:token.refresh_repeated:v1-rc.0';

/**
 * The key of every test client below that lists the admin API's audience:
 * only a `private_key_jwt` client may hold it (#522), so each such client
 * authenticates with an assertion signed with this key, never with a secret.
 */
let adminClientKey: { privateKey: CryptoKey; jwk: JWK } | undefined;

beforeAll(async () => {
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  adminClientKey = {
    privateKey,
    jwk: { ...(await exportJWK(publicKey)), kid: 'admin-client-key' },
  };
});

/** `client` as a `private_key_jwt` client whose key set holds {@link adminClientKey}'s public half. */
function keyedClient<T extends object>(client: T) {
  if (adminClientKey === undefined)
    throw new Error('the admin client key is made before the tests');
  return {
    ...client,
    tokenEndpointAuthMethod: 'private_key_jwt',
    jwks: { keys: [adminClientKey.jwk as unknown as Record<string, unknown>] },
    jwksUri: null,
  };
}

/**
 * The members of a token request that authenticate `clientId` with an
 * assertion of {@link adminClientKey} (RFC 7523 §2.2), for the realm's issuer,
 * and that send no secret.
 */
async function assertionOf(
  clientId: string,
  header: { typ?: string } = {}
): Promise<Record<string, string | undefined>> {
  if (adminClientKey === undefined)
    throw new Error('the admin client key is made before the tests');
  const now = Math.floor(Date.now() / 1000);
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: 'ES256', kid: 'admin-client-key', ...header })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(REALM.issuer as string)
    .setJti(`jti-${Math.random().toString(36).slice(2)}`)
    .setIssuedAt(now)
    .setExpirationTime(now + 60)
    .sign(adminClientKey.privateKey);
  return {
    client_secret: undefined,
    client_assertion_type:
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: assertion,
  };
}

/** A live admin grant of a built-in role on every realm, as `adminGrants.listLive` lists it (#510). */
function liveBuiltInGrant(role: string) {
  return {
    grant: {
      id: `grant-${role}`,
      userId: 'granted-user',
      builtInRole: role,
      roleId: null,
      targetRealmId: null,
      createdBy: null,
      createdAt: 0,
      revokedAt: null,
      lastSecurityChangeAt: 0,
    },
    role: null,
  };
}

const ADMIN_API_AUDIENCE = 'urn:qauth:aud:admin:v1-rc.0';

/** A `tree_id` (ADR-014 §1, #1679): a random UUID. */
const TREE_ID = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
const RANDOM_UUID = expect.stringMatching(
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
);

/** The `jti` the stub reads in every access token it signed. */
const NEW_ACCESS_JTI = randomUUID();

/** The payload of each access token the stub signed. */
function signedAccessTokens(
  fastify: FastifyInstance
): Record<string, unknown>[] {
  return (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls.map(
    ([, payload]) => payload as Record<string, unknown>
  );
}

/** Give the stub realm a registered resource, and its client a mapper that adds it to `aud` (#703). */
function withAudienceMapper(fastify: FastifyInstance, resource: string): void {
  Object.assign(fastify.repositories, {
    protectedResources: {
      listForRequest: async () => [
        { resource, scopes: [], anyClient: true, clientIds: [] },
      ],
    },
  });
  (
    fastify.repositories.tokenMappers.listForToken as unknown as Mock
  ).mockResolvedValue([
    { id: 'mapper-1', definition: { type: 'audience', resource } },
  ]);
}

/** What a person approved an agent for (#1695), its members in the order QAuth gives them. */
const AGENT_TASK = {
  type: 'https://schemas.qauth.dev/agent-task/v1-rc.0',
  locations: ['https://git.example.com/acme/widgets'],
  actions: ['contents:read', 'pull_requests:write'],
} as const;

/** The agent types of the realm, as `agentTypesAmong` finds those of a `spawn_allowlist` (#1687). */
function withAgentTypes(fastify: FastifyInstance, ...types: string[]): void {
  Object.assign(fastify.repositories.oauthClients, {
    agentTypesAmong: async (_realmId: string, clientIds: readonly string[]) =>
      types
        .filter((type) => clientIds.includes(type))
        .map((clientId) => ({ clientId, name: clientId })),
  });
}

/** What the route asked the ledger of an Authority Tree to record, in order (#1686). */
function ledgerTokens(): unknown[] {
  return recordTreeTokenMock.mock.calls.map(([, token]) => token);
}

/** `request` at the stub's realm, which lets a client be as lax as development. */
const atLaxRealm = <T extends object>(request: T) => ({
  ...request,
  realm: testRealm({
    id: REALM.id,
    name: 'default',
    maxEnvironmentLaxity: 'development',
  }),
});

/** An agent's environment, and the seconds a token of a tree lives there at most (ADR-014 §6, #1703). */
const TREE_LIFETIMES: readonly [string, number][] = [
  ['production', 300],
  ['staging', 300],
  ['development', 900],
];

/** List each resource with its seconds in `AGENT_RESOURCE_REVOCATION_WINDOWS` (#1703). */
function withRevocationWindows(windows: Readonly<Record<string, number>>) {
  mockEnv['AGENT_RESOURCE_REVOCATION_WINDOWS'] = Object.entries(windows).map(
    ([resource, seconds]) => ({ resource, seconds })
  );
}

/** How long the last token issued lives: what is signed, answered and recorded is one number. */
function issuedLifetime(fastify: FastifyInstance, answer: unknown): unknown {
  const signed = signedAccessTokens(fastify).at(-1)?.['expiresInOverride'];
  expect(answer).toMatchObject({ expires_in: signed });
  expect(emittedData(TOKEN_ISSUED).at(-1)).toMatchObject({ expiresIn: signed });
  return signed;
}

/** The transaction of the one `token.issued` event, or `undefined` when it was written alone. */
function issuedEventTransaction(): unknown {
  const issued = emitUserEventMock.mock.calls.filter(
    ([, type]) => type === TOKEN_ISSUED
  );
  expect(issued).toHaveLength(1);
  return issued[0]?.[3]?.tx;
}

/** The thumbprint the stub's DPoP verifier finds under a request's proof. */
const PROOF_KEY = 'p'.repeat(43);

/** `request`, with a DPoP proof the stub's verifier takes as one under {@link PROOF_KEY}. */
function withProof(
  fastify: FastifyInstance,
  request: { headers: Record<string, string> }
) {
  Object.assign(fastify, {
    dpop: {
      algorithms: ['ES256'],
      verifyRequest: async () => ({ thumbprint: PROOF_KEY }),
    },
  });
  return { ...request, headers: { ...request.headers, dpop: 'proof.jwt' } };
}

/** The `data` of every event of the given type the route emitted. */
function emittedData(type: string): unknown[] {
  return emitUserEventMock.mock.calls
    .filter(([, t]) => t === type)
    .map(([, , data]) => data);
}

/**
 * What of a refusal reaches the wire: its class, status, OAuth error code and
 * description. Two refusals that agree here answer alike (#748).
 */
function wireAnswer(error: unknown): Record<string, unknown> {
  const { name, statusCode, code, message, errorDescription } = error as Record<
    string,
    unknown
  >;
  return { name, statusCode, code, message, errorDescription };
}

beforeEach(() => {
  emitUserEventMock.mockClear();
  recordGrantAccessTokenMock.mockClear();
  revokeGrantAccessTokensMock.mockClear();
  recordTreeTokenMock.mockClear();
  vi.mocked(recordDelegatedAccessToken).mockClear();
});

afterEach(() => {
  resetMockEnv();
  egressGet.mockReset();
});

/** What a test hands the captured handler: only the realm is read by the stub itself. */
type StubRequest = Record<string, unknown> & {
  realm?: ReturnType<typeof testRealm>;
};
type StubHandler = (request: unknown, reply: unknown) => Promise<unknown>;

interface TestContext {
  handler?: StubHandler;
}

/** Minimal reply stub supporting chainable .header() and .send(). */
function createReply(onSend?: (body: unknown) => void): {
  header: (k: string, v: string) => unknown;
  send: (b: unknown) => unknown;
} {
  const reply = {
    header(_k: string, _v: string): unknown {
      return reply;
    },
    send(body: unknown) {
      onSend?.(body);
      return body;
    },
  };
  return reply;
}

function createFastifyStub() {
  const ctx: TestContext = {};
  const redisStore = new Map<string, string>();
  // The browser-session service (#488): no grant may reach it.
  const sessionService = createFakeSessionService();

  const fastify: Record<string, unknown> = {
    withTypeProvider: () => ({
      post: (_url: string, _opts: unknown, handler: StubHandler) => {
        ctx.handler = (request, reply) => {
          // The realm resolver's decoration (#486): a request reaches its
          // handler with the realm of its host.
          (request as StubRequest).realm ??= REALM;
          return handler(request, reply);
        };
        return fastify;
      },
    }),
    repositories: {
      oauthClientSecrets: clientSecretsStub(),
      oauthClients: {
        findByClientId: vi.fn(),
        markCimdClientUsed: vi.fn().mockResolvedValue(undefined),
      },
      authorizationCodes: {
        findByCodeIncludingUsed: vi.fn(),
        markUsed: vi.fn(),
      },
      users: {
        findById: vi.fn(),
      },
      userCredentials: {
        // ADR-011 subject resolution: an ID-JAG `sub` is linked to a QAuth user
        // through `(realm, oidc_<issuer>, external_sub)`. Deny-by-default here —
        // an unlinked subject is rejected, never provisioned — so the ID-JAG
        // tests opt IN by overriding this mock.
        findByRealmProviderSub: vi.fn().mockResolvedValue(undefined),
        // The passkey rule's read (#623): an account holds no passkey.
        findAllByUserIdAndType: vi.fn().mockResolvedValue([]),
      },
      // The verified switch of a provider (#714): the realm has none here.
      realmUpstreamProviders: {
        findSummary: vi.fn().mockResolvedValue(undefined),
      },
      userAttributes: {
        // #229 claim resolution: default fixture is ONE verified self_reported
        // email attribute matching the auth-code user fixture, so pre-#229
        // presence assertions keep their exact values. Omission / trust-order
        // cases override this mock per test.
        // The display name (#1094) is read of every row: none by default.
        listForAccount: vi.fn().mockResolvedValue([]),
        findVerifiedByUserIdAndKey: vi.fn().mockResolvedValue([
          {
            id: 'attr-1',
            userId: 'user-1',
            source: 'self_reported',
            attrKey: 'email',
            attrValue: 'user@example.com',
            verified: true,
            expiresAt: null,
            createdAt: 1,
            updatedAt: 1,
          },
        ]),
      },
      refreshTokens: {
        create: vi.fn(),
        findByTokenHashIncludingRevoked: vi.fn(),
        revoke: vi.fn().mockResolvedValue(undefined),
        // Rotation's compare-and-set: resolves the revoked row when this
        // request won the race, undefined when the token was already rotated.
        revokeIfActive: vi.fn().mockResolvedValue({ id: 'rotated-row' }),
        // What a rotated token of a tree was rotated into (#1729): nothing
        // live unless a test says so, so its second use is a replay.
        lockRotation: vi.fn().mockResolvedValue(undefined),
        revokeFamily: vi.fn().mockResolvedValue(0),
        revokeFamilyByAuthorizationCode: vi
          .fn()
          .mockResolvedValue({ familyId: null, revokedCount: 0 }),
        // An administrative family's session (#958). Deny-by-default: no
        // link, so such a family is refused unless a test says otherwise.
        findFamilySession: vi.fn().mockResolvedValue(undefined),
        // The person's token lock, which an agent's grant holds (#1727).
        lockForIssue: vi.fn().mockResolvedValue(undefined),
      },
      // No realm-wide sign-out covers a device's approval (#1510) unless a
      // test says so.
      realmSessionRevocations: {
        coversSignIn: vi.fn().mockResolvedValue(false),
      },
      // The session behind a waived code (#958). Deny-by-default: none, so
      // such a code starts no family unless a test says otherwise.
      sessions: {
        findById: vi.fn().mockResolvedValue(undefined),
      },
      // No registered protected resource (#1087): the client's list alone.
      protectedResources: { listForRequest: async () => [] },
      realmScopes: { listByRealm: async () => [] },
      // No token mapper (#703): the claim step adds nothing.
      tokenMappers: { listForToken: vi.fn().mockResolvedValue([]) },
      // The service account of no client holds a role (#1511).
      roles: { listOfClient: vi.fn().mockResolvedValue([]) },
      oauthConsents: {
        // Deny-by-default: no stored consent means no refresh token on the
        // authorization_code grant, so those tests opt IN by overriding this.
        findActive: vi.fn().mockResolvedValue(undefined),
      },
      // The admin issuance gate (#510) reads these only when a token would
      // carry a `qauth:` scope or the admin audience. Deny-by-default: no
      // live grant, so the tests of that gate opt IN by overriding them.
      realms: {
        findById: vi
          .fn()
          .mockResolvedValue({ id: 'realm-1', isOperator: true }),
      },
      adminGrants: {
        listLive: vi.fn().mockResolvedValue([]),
      },
      // #522: no client is a service account's unless a test says so.
      serviceAccounts: {
        findByClient: vi.fn().mockResolvedValue(undefined),
      },
    },
    passwordHasher: {
      verifyPassword: vi.fn(),
    },
    jwtUtils: {
      signAccessToken: vi.fn(),
      // #275: classical posture — issueAccessToken takes the non-hybrid branch.
      isHybridSigningEnabled: () => false,
      signIdToken: vi.fn(),
      verifyOwnAccessToken: vi.fn(),
      // The access token a rotation in a tree stores beside its refresh token (#1729).
      decodeTokenUnsafe: vi.fn(() => ({ jti: NEW_ACCESS_JTI })),
      generateRefreshToken: vi.fn(),
      hashRefreshToken: vi.fn().mockImplementation((t: string) => `hash:${t}`),
      getAccessTokenLifespan: vi.fn().mockReturnValue(900),
      getRefreshTokenLifespan: vi.fn().mockReturnValue(604800),
    },
    // The realm's token lifetimes (#527): read from the request's realm row.
    policyStore: testPolicyStore(),
    pkceUtils: {
      verifyCodeChallenge: vi.fn(),
    },
    sessionService,
    // In-memory `fastify.redis` with real SET NX semantics — the ID-JAG replay
    // store depends on NX returning null for an already-present key, so a stub
    // that always says 'OK' would make every replay test pass vacuously.
    redis: {
      get: vi.fn(async (key: string) => redisStore.get(key) ?? null),
      // RFC 7009 jti denylist lookups (`isJtiRevoked`).
      exists: vi.fn(async (key: string) => (redisStore.has(key) ? 1 : 0)),
      set: vi.fn(
        async (
          key: string,
          value: string,
          _ex?: string,
          _ttl?: number,
          nx?: string
        ) => {
          if (nx === 'NX' && redisStore.has(key)) return null;
          redisStore.set(key, value);
          return 'OK';
        }
      ),
    },
    db: {
      transaction: vi.fn(async (cb: (tx: unknown) => Promise<unknown>) =>
        cb({})
      ),
    },
    log: {
      debug: vi.fn(),
      info: vi.fn(),
      warn: vi.fn(),
      error: vi.fn(),
    },
    metrics: {
      tokensIssued: { inc: vi.fn() },
    },
  };

  return {
    fastify: fastify as unknown as FastifyInstance,
    ctx,
    redisStore,
    sessionService,
  };
}

/** A realm with its policies: a token flow reads its lifetimes from the row (#527). */
const REALM_WITH_POLICIES = testRealm({
  id: REALM.id,
  name: 'default',
  policiesVersion: 3,
});

/** That realm's token lifetimes, unlike the JWT plugin's (900 s and a week in the stub). */
const REALM_LIFETIMES = Object.freeze({
  accessTokenLifespanSeconds: 300,
  developmentAccessTokenLifespanSeconds: 3_600,
  refreshTokenLifespanSeconds: 7_200,
});

/**
 * Give the stub server {@link REALM_LIFETIMES} as its realm's policies, and
 * count every call of the realms repository and of `policyStore.get`: a token
 * request reads the realm's lifetimes from the row the resolver gave it (#527),
 * so the count stays empty.
 *
 * @returns the names of the realm reads, in call order
 */
function withRealmLifetimes(fastify: FastifyInstance): string[] {
  const reads: string[] = [];
  const store = testPolicyStore(REALM_LIFETIMES);
  store.get.mockImplementation(async () => {
    reads.push('policyStore.get');
    return undefined as never;
  });
  const stub = fastify as unknown as {
    policyStore: unknown;
    repositories: { realms: unknown };
  };
  stub.policyStore = store;
  stub.repositories.realms = new Proxy(
    {},
    {
      get: (_target, name) => {
        if (typeof name !== 'string' || name === 'then') return undefined;
        return async () => {
          reads.push(`realms.${name}`);
          return undefined;
        };
      },
    }
  );
  return reads;
}

/**
 * Put the stub server in the hybrid posture (ADR-022 §3, #1233): every access
 * token is signed hybrid as `token`, with a detached signature the stub's
 * Redis keeps under the token's digest.
 *
 * @returns the detached signature, as the token response must carry it
 */
function signHybrid(fastify: FastifyInstance, token: string): string {
  const pqcSignature = 'ZGV0YWNoZWQtbWwtZHNhLXNpZ25hdHVyZQ';
  Object.assign(fastify.jwtUtils, {
    isHybridSigningEnabled: () => true,
    signHybridAccessToken: vi.fn().mockResolvedValue({
      token,
      pqcSignature,
      pqcAlg: 'ML-DSA-65',
    }),
    decodeTokenUnsafe: () => ({
      jti: 'hybrid-jti',
      exp: Math.floor(Date.now() / 1000) + 300,
    }),
  });
  Object.assign(fastify.redis, { setex: vi.fn().mockResolvedValue('OK') });
  return pqcSignature;
}

/** A resource the stub realm registers as asking for RS256 access tokens (#1177). */
const RSA_RESOURCE = 'https://api.example.com/v1';

/**
 * Register `resource`, {@link RSA_RESOURCE} unless named, in the stub realm as a resource whose access
 * tokens are signed with RS256 (#1177), and give the stub a signer whose
 * realm holds an EdDSA key and, unless `keyHeld` is false, an active RS256
 * `token_signing` key.
 *
 * @returns the signer's key-list mock
 */
function withRsaResource(
  fastify: FastifyInstance,
  keyHeld = true,
  resource: string = RSA_RESOURCE
): Mock {
  Object.assign(fastify.repositories, {
    protectedResources: {
      listForRequest: async () => [
        {
          resource,
          scopes: [],
          anyClient: true,
          clientIds: [],
          accessTokenSigningAlg: 'RS256',
        },
      ],
    },
  });
  const getVerificationKeys = vi.fn(async () => [
    { kid: 'ed-1', algorithm: 'EdDSA', status: 'active' },
    ...(keyHeld
      ? [{ kid: 'rsa-1', algorithm: 'RS256', status: 'active' }]
      : []),
  ]);
  Object.assign(fastify, { signer: { getVerificationKeys } });
  return getVerificationKeys;
}

/** The algorithm-conflict refusal's event data, for `grantType` (#1177). */
function conflictEvent(grantType: string) {
  return {
    grantType,
    error: 'invalid_target',
    reason: 'audience_algorithm_conflict',
  };
}

/**
 * Have the stub's client list `resources` in its `audience`, beside what it
 * lists already: a token for a resource that asks for RS256 is issued only
 * to a client that lists it (#1177). Call it once the client is stubbed.
 */
function listingResources(
  fastify: FastifyInstance,
  resources: string[] = [RSA_RESOURCE]
): void {
  const find = fastify.repositories.oauthClients
    .findByClientId as unknown as Mock;
  const found = find.getMockImplementation();
  find.mockImplementation(async (...args: unknown[]) => {
    const client = await found?.(...args);
    return client === undefined || client === null
      ? client
      : { ...client, audience: [...(client.audience ?? []), ...resources] };
  });
}

/** The refusal's event data for a resource the client does not list, for `grantType` (#1177). */
function notListedEvent(grantType: string) {
  return {
    grantType,
    error: 'invalid_target',
    reason: 'resource_outside_client_audience',
  };
}

/** The missing-key refusal's event data, for `grantType` (#1177). */
function missingKeyEvent(grantType: string) {
  return {
    grantType,
    error: 'server_error',
    reason: 'access_token_signing_key_missing',
  };
}

describe('POST /oauth/token route — client_credentials grant', () => {
  it("signs with the realm's access lifetime and answers it as expires_in, without a realm query (#527)", async () => {
    const { fastify, ctx } = createFastifyStub();
    const realmReads = withRealmLifetimes(fastify);
    await tokenRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      id: 'client-uuid-1',
      clientId: 'test-client-1',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
      name: 'Report Bot',
    });
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );
    if (!ctx.handler) throw new Error('Handler missing');

    const result = await ctx.handler(
      {
        realm: REALM_WITH_POLICIES,
        body: {
          grant_type: 'client_credentials',
          client_id: 'test-client-1',
          client_secret: 'secret',
          scope: 'read:foo',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      createReply()
    );

    expect(result).toMatchObject({ expires_in: 300 });
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      // The client's declared name rides beside client_id (#1148).
      expect.objectContaining({
        expiresInOverride: 300,
        clientName: 'Report Bot',
      })
    );
    expect(fastify.policyStore.ofRealm).toHaveBeenCalledExactlyOnceWith(
      REALM_WITH_POLICIES
    );
    expect(realmReads).toEqual([]);
    expect(fastify.jwtUtils.getAccessTokenLifespan).not.toHaveBeenCalled();
  });

  it('records the first token of a client stored as unused, and hands it out if that fails', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const { oauthClients } = fastify.repositories;
    const client = {
      id: 'client-uuid-1',
      clientId: 'test-client-1',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
      unusedSince: 1_800_000_000_000,
    };
    (oauthClients.findByClientId as unknown as Mock).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );
    if (!ctx.handler) throw new Error('Handler missing');
    const { handler } = ctx;
    const ask = (scope: string) =>
      handler(
        {
          body: {
            grant_type: 'client_credentials',
            client_id: client.clientId,
            client_secret: 'secret',
            scope,
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
          log: { error: vi.fn() },
        },
        createReply()
      );

    // A refused request is no use.
    await expect(ask('write:bar')).rejects.toThrow();
    expect(oauthClients.markCimdClientUsed).not.toHaveBeenCalled();

    await expect(ask('read:foo')).resolves.toMatchObject({
      access_token: 'signed.jwt.token',
    });
    expect(oauthClients.markCimdClientUsed).toHaveBeenCalledExactlyOnceWith(
      'client-uuid-1'
    );

    (oauthClients.markCimdClientUsed as unknown as Mock).mockRejectedValue(
      new Error('down')
    );
    await expect(ask('read:foo')).resolves.toMatchObject({
      access_token: 'signed.jwt.token',
    });

    // A client in use costs no write.
    (oauthClients.markCimdClientUsed as unknown as Mock).mockClear();
    (oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...client,
      unusedSince: null,
    });
    await ask('read:foo');
    expect(oauthClients.markCimdClientUsed).not.toHaveBeenCalled();
  });

  it("carries the roles the client's service account holds, through its role mapper (#1511)", async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const client = {
      id: 'client-uuid-1',
      clientId: 'reports-worker',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['reports:read'],
      audience: null,
    };
    const { oauthClients, roles, tokenMappers } = fastify.repositories;
    (oauthClients.findByClientId as unknown as Mock).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );
    (roles.listOfClient as unknown as Mock).mockResolvedValue([
      { id: 'r1', name: 'report-reader', clientId: null },
    ]);
    (tokenMappers.listForToken as unknown as Mock).mockResolvedValue([
      {
        id: 'm1',
        definition: {
          type: 'role',
          claim: ['roles'],
          tokens: ['access_token'],
        },
      },
    ]);

    if (!ctx.handler) throw new Error('Handler missing');
    await ctx.handler(
      {
        body: {
          grant_type: 'client_credentials',
          client_id: client.clientId,
          client_secret: 'secret',
          scope: 'reports:read',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      createReply(() => undefined)
    );

    expect(tokenMappers.listForToken).toHaveBeenCalledWith(expect.any(String), {
      oauthClientId: client.id,
      scopes: ['reports:read'],
    });
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        sub: client.clientId,
        additionalClaims: { roles: ['report-reader'] },
      })
    );
  });

  it('issues an access token for a valid client_credentials request (client_secret_post)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: 'client-uuid-1',
      clientId: 'test-client-1',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo', 'write:foo'],
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'secret',
        scope: 'read:foo',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const replyBody: unknown[] = [];
    const reply = createReply((body) => replyBody.push(body));

    if (!handler) throw new Error('Handler missing');
    const result = await handler(request, reply);

    // Verify JWT signed with client_id as sub, scope string, and aud falling back to client_id
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        sub: client.clientId,
        clientId: client.clientId,
        scope: 'read:foo',
        aud: client.clientId,
      })
    );

    // No refresh token per RFC 6749 4.4.3
    expect(result).toMatchObject({
      access_token: 'signed.jwt.token',
      expires_in: 900,
      token_type: 'Bearer',
      scope: 'read:foo',
    });
    expect(result).not.toHaveProperty('refresh_token');

    // No refresh token persisted
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
  });

  describe('a QAuth API audience (#509)', () => {
    const ADMIN_AUDIENCE = 'urn:qauth:aud:admin:v1-rc.0';
    const ACCOUNT_AUDIENCE = 'urn:qauth:aud:account:v1-rc.1';

    async function issue(client: Record<string, unknown>, resource?: string[]) {
      const { fastify, ctx } = createFastifyStub();
      await tokenRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        id: 'client-uuid-family',
        clientSecretHash: 'hash',
        enabled: true,
        grantTypes: ['client_credentials'],
        scopes: ['read:foo'],
        ...client,
      });
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'signed.jwt.token'
      );
      if (!ctx.handler) throw new Error('Handler missing');
      const request = {
        body: {
          grant_type: 'client_credentials',
          client_id: client['clientId'],
          client_secret: 'secret',
          scope: 'read:foo',
          ...(resource ? { resource } : {}),
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      };
      const result = ctx.handler(request, createReply());
      return { fastify, result };
    }

    it('maps the resource value to the audience of a client that lists it', async () => {
      const { fastify, result } = await issue(
        {
          clientId: 'family-client',
          audience: [ACCOUNT_AUDIENCE, 'https://api.example.com'],
        },
        [ACCOUNT_AUDIENCE]
      );
      await expect(result).resolves.toMatchObject({
        access_token: 'signed.jwt.token',
      });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: ACCOUNT_AUDIENCE })
      );
    });

    // Only a private_key_jwt client may hold the admin audience (#522): it is
    // refused to a client that authenticates with a secret even when its row
    // lists it, asked for or in its default, and nothing reads a grant. A
    // private_key_jwt client that is no service account names no account,
    // and is refused it all the same (#510, the private_key_jwt suite below).
    it.each([
      ['asked for with resource', [ADMIN_AUDIENCE]],
      ['in the default audience', undefined],
    ])('refuses the admin audience %s', async (_label, resource) => {
      const { fastify, result } = await issue(
        {
          clientId: 'family-client',
          audience: [ADMIN_AUDIENCE, 'https://api.example.com'],
        },
        resource
      );
      await expect(result).rejects.toThrow(InvalidTargetError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(fastify.repositories.adminGrants.listLive).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        expect.objectContaining({
          error: 'invalid_target',
          reason: 'admin_audience_requires_private_key_jwt',
        }),
      ]);
    });

    it('never falls back to a client id in the reserved namespace', async () => {
      const { fastify, result } = await issue({
        clientId: ADMIN_AUDIENCE,
        audience: null,
      });
      await expect(result).rejects.toThrow(InvalidTargetError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    });

    // No user consents to client_credentials: the client's default audience
    // stands, a listed family audience included (#509).
    it("keeps a listed family audience in the client's default audience", async () => {
      const { fastify, result } = await issue({
        clientId: 'family-client',
        audience: [ACCOUNT_AUDIENCE, 'https://api.example.com'],
      });
      await expect(result).resolves.toMatchObject({
        access_token: 'signed.jwt.token',
      });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({
          aud: [ACCOUNT_AUDIENCE, 'https://api.example.com'],
        })
      );
    });

    // A self-registered client lists no reserved audience, whatever its row
    // holds: the allowlist check lets the resource through, the gate refuses.
    // The CIMD client has the operator's `client_credentials` list, without
    // which it gets no scope on this grant at all (#956).
    it.each([
      [
        'a dynamically registered client',
        { metadata: { registrationType: 'dynamic' } },
      ],
      [
        'a CIMD client',
        {
          metadata: { registrationType: 'cimd' },
          clientCredentialsScopes: ['read:foo'],
        },
      ],
    ])('refuses it to %s whose row lists it', async (_label, origin) => {
      const { fastify, result } = await issue(
        { clientId: 'self-registered', audience: [ADMIN_AUDIENCE], ...origin },
        [ADMIN_AUDIENCE]
      );
      await expect(result).rejects.toThrow(InvalidTargetError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        expect.objectContaining({
          error: 'invalid_target',
          reason: 'reserved_audience_not_listed',
        }),
      ]);
    });
  });

  it('authenticates the client in the realm of the request, and records the token there (#487)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      id: 'client-uuid-tenant',
      clientId: 'tenant-client',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    });
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );

    await handler(
      {
        // A request to another realm's host: the resolver found that realm.
        realm: testRealm({ id: 'realm-tenant', name: 'tenant' }),
        body: {
          grant_type: 'client_credentials',
          client_id: 'tenant-client',
          client_secret: 'secret',
          scope: 'read:foo',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      createReply()
    );

    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledWith('realm-tenant', 'tenant-client');
    // Signed in that realm too: its keys, its issuer (#491).
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'realm-tenant' }),
      expect.objectContaining({ sub: 'tenant-client' })
    );
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_ISSUED,
      expect.anything(),
      expect.objectContaining({ realmId: 'realm-tenant' })
    );
  });

  it('issues a client_credentials token with aud = requested resource when inside audience allowlist (RFC 8707)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-ccr-1',
      clientId: 'machine-client',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: ['https://api.example.com/v1', 'https://api2.example.com/v1'],
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'cc.jwt'
    );

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'secret',
        scope: 'read:foo',
        resource: ['https://api.example.com/v1'],
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await handler(request, reply);

    // aud must be the requested resource, narrowing from the allowlist.
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ aud: 'https://api.example.com/v1' })
    );
  });

  it('rejects client_credentials with resource outside the client audience allowlist (RFC 8707 §2.2)', async () => {
    // Security: without this check, a compromised machine credential could
    // mint tokens for arbitrary resource servers it was never configured to reach.
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-ccr-2',
      clientId: 'machine-client-2',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: ['https://api.example.com/v1'],
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'secret',
        scope: 'read:foo',
        // Client asks for a resource NOT in its audience allowlist.
        resource: ['https://unauthorized.example.com/v1'],
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(InvalidTargetError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  // #434: ID-JAG targets are a separate column precisely so that listing a
  // foreign authorization server there grants no QAuth access token naming it.
  describe('client_credentials ignores the ID-JAG targets (ADR-011, #434)', () => {
    const FOREIGN_AS = 'https://as.partner.example';

    function setupTargetsClient(audience: string[] | null) {
      const { fastify, ctx } = createFastifyStub();
      const client = {
        id: 'client-uuid-ccr-idjag',
        clientId: 'machine-client-idjag',
        clientSecretHash: 'hash',
        enabled: true,
        grantTypes: ['client_credentials'],
        scopes: ['read:foo'],
        audience,
        idJagTargets: [FOREIGN_AS, 'https://mcp.partner.example/mcp'],
      };
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(client);
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'cc.jwt'
      );
      return { fastify, ctx, client };
    }

    function ccRequest(clientId: string, resource?: string[]) {
      return {
        body: {
          grant_type: 'client_credentials',
          client_id: clientId,
          client_secret: 'secret',
          scope: 'read:foo',
          ...(resource ? { resource } : {}),
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      };
    }

    it.each([
      ['an audience of its own', ['https://api.example.com/v1']],
      ['no audience', null],
    ])(
      'refuses a resource listed only among the ID-JAG targets, for a client with %s',
      async (_label, audience) => {
        const { fastify, ctx, client } = setupTargetsClient(audience);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        await expect(
          ctx.handler(ccRequest(client.clientId, [FOREIGN_AS]), createReply())
        ).rejects.toThrow(InvalidTargetError);
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      }
    );

    it('never defaults the token audience to an ID-JAG target', async () => {
      const { fastify, ctx, client } = setupTargetsClient(null);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(ccRequest(client.clientId), createReply());

      // The light-mode default (the client's own id), not the targets.
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: client.clientId })
      );
    });
  });

  // #891: a relying party that signs users in and receives SSF events as
  // itself holds `client_credentials` beside `authorization_code`. Its
  // `client_credentials_scopes` keeps the scopes its users grant it off the
  // tokens that name no user.
  describe('client_credentials_scopes narrows the grant (#891)', () => {
    const RP_SCOPES = ['openid', 'notes:read', 'ssf:stream'];

    async function issue(
      clientCredentialsScopes: unknown,
      scope: string,
      extra: Record<string, unknown> = {}
    ) {
      const { fastify, ctx } = createFastifyStub();
      await tokenRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        id: 'client-uuid-notes',
        clientId: 'notes-app',
        clientSecretHash: 'hash',
        enabled: true,
        grantTypes: [
          'authorization_code',
          'refresh_token',
          'client_credentials',
        ],
        scopes: RP_SCOPES,
        audience: ['https://auth.example.com'],
        clientCredentialsScopes,
        ...extra,
      });
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'cc.jwt'
      );
      if (!ctx.handler) throw new Error('Handler missing');
      const result = ctx.handler(
        {
          body: {
            grant_type: 'client_credentials',
            client_id: 'notes-app',
            client_secret: 'secret',
            scope,
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        createReply()
      );
      return { fastify, result };
    }

    it('issues a scope the list names', async () => {
      const { fastify, result } = await issue(['ssf:stream'], 'ssf:stream');

      await expect(result).resolves.toMatchObject({ scope: 'ssf:stream' });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ sub: 'notes-app', scope: 'ssf:stream' })
      );
    });

    it.each([
      ['alone', 'notes:read', 'notes:read'],
      [
        'beside a scope the list names',
        'ssf:stream notes:read openid',
        'notes:read openid',
      ],
    ])(
      'refuses a scope the client holds but the list leaves out, %s',
      async (_label, scope, refused) => {
        const { fastify, result } = await issue(['ssf:stream'], scope);

        const error = await result.then(
          () => undefined,
          (thrown: unknown) => thrown
        );
        expect(error).toBeInstanceOf(InvalidScopeError);
        expect(wireAnswer(error)).toMatchObject({
          statusCode: 400,
          message: 'invalid_scope',
          errorDescription: `${refused} not permitted for this client with the client_credentials grant`,
        });
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'client_credentials',
            error: 'invalid_scope',
            reason: 'scope_not_allowed_for_grant',
          },
        ]);
      }
    );

    it('keeps scopes the ceiling: a listed scope the client does not hold is refused', async () => {
      const { fastify, result } = await issue(
        ['ssf:stream', 'notes:write'],
        'notes:write'
      );

      await expect(result).rejects.toThrow(InvalidScopeError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'client_credentials',
          error: 'invalid_scope',
          reason: 'scope_not_allowed_for_client',
        },
      ]);
    });

    it.each([
      ['NULL', null],
      ['absent', undefined],
    ])(
      'leaves the grant as it was when the list is %s: any scope of scopes',
      async (_l, list) => {
        const { result } = await issue(list, 'notes:read ssf:stream');

        await expect(result).resolves.toMatchObject({
          scope: 'notes:read ssf:stream',
        });
      }
    );

    it.each([
      ['a string', 'ssf:stream'],
      ['an object', { scopes: ['ssf:stream'] }],
      ['an empty string member', ['ssf:stream', '']],
      ['a number member', ['ssf:stream', 1]],
    ])(
      'refuses every scope when the stored list is %s',
      async (_label, list) => {
        const { fastify, result } = await issue(list, 'ssf:stream');

        await expect(result).rejects.toThrow(InvalidScopeError);
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'client_credentials',
            error: 'invalid_scope',
            reason: 'scope_not_allowed_for_grant',
          },
        ]);
      }
    );

    // #956: a CIMD client's grant types are its document's, so the document's
    // host gave it `client_credentials`, and its `scopes` are the operator's
    // grant for its users. Without the operator's list it gets no token that
    // names no user.
    describe('a CIMD client (#956)', () => {
      const CIMD = {
        metadata: {
          registrationType: 'cimd',
          client_id_metadata_url: 'https://notes.example.com/oauth/client.json',
        },
      };

      it.each([
        ['NULL', null, 'notes:read'],
        ['NULL', null, 'ssf:stream'],
        ['NULL', null, 'openid notes:read ssf:stream'],
        ['absent', undefined, 'notes:read'],
      ])(
        'refuses every scope when the list is %s: %s',
        async (_label, list, scope) => {
          const { fastify, result } = await issue(list, scope, CIMD);

          const error = await result.then(
            () => undefined,
            (thrown: unknown) => thrown
          );
          expect(error).toBeInstanceOf(InvalidScopeError);
          expect(wireAnswer(error)).toMatchObject({
            statusCode: 400,
            message: 'invalid_scope',
            errorDescription: `${scope} not permitted for this client with the client_credentials grant`,
          });
          expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
          expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
            {
              grantType: 'client_credentials',
              error: 'invalid_scope',
              reason: 'scope_not_allowed_for_grant',
            },
          ]);
        }
      );

      it('issues only the scopes the operator listed', async () => {
        const { fastify, result } = await issue(
          ['ssf:stream'],
          'ssf:stream',
          CIMD
        );

        await expect(result).resolves.toMatchObject({ scope: 'ssf:stream' });
        expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
          IN_REQUEST_REALM,
          expect.objectContaining({ sub: 'notes-app', scope: 'ssf:stream' })
        );
      });

      it('refuses a scope the list leaves out', async () => {
        const { fastify, result } = await issue(
          ['ssf:stream'],
          'notes:read',
          CIMD
        );

        await expect(result).rejects.toThrow(InvalidScopeError);
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'client_credentials',
            error: 'invalid_scope',
            reason: 'scope_not_allowed_for_grant',
          },
        ]);
      });

      it('leaves a dynamically registered client as it was: any scope of scopes', async () => {
        const { result } = await issue(null, 'notes:read', {
          metadata: { registrationType: 'dynamic' },
        });

        await expect(result).resolves.toMatchObject({ scope: 'notes:read' });
      });
    });
  });

  it('authenticates client via Authorization: Basic header', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-2',
      clientId: 'test-client-2',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: ['https://api.example.com'],
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'jwt'
    );

    const creds = Buffer.from('test-client-2:secret', 'utf8').toString(
      'base64'
    );

    const request = {
      body: {
        grant_type: 'client_credentials',
        scope: 'read:foo',
      },
      ip: '10.0.0.1',
      headers: {
        'user-agent': 'vitest',
        authorization: `Basic ${creds}`,
      },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await handler(request, reply);

    // Verify Basic header decoded + client looked up by decoded client_id
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledWith('realm-1', 'test-client-2');
    // Verify audience resolved from client.audience (single-item array collapses to string)
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        aud: 'https://api.example.com',
      })
    );
  });

  it('rejects when Basic header is combined with body client_secret (RFC 6749 2.3)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const creds = Buffer.from('test-client-dual:secret', 'utf8').toString(
      'base64'
    );

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_secret: 'another-secret', // present alongside Basic — must fail
        scope: 'read:foo',
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
        authorization: `Basic ${creds}`,
      },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(InvalidClientError);

    // Must reject before reaching the client lookup.
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).not.toHaveBeenCalled();
  });

  it('rejects requested scopes not in client.scopes allowlist', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-3',
      clientId: 'test-client-3',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'secret',
        scope: 'admin:all',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(InvalidScopeError);
  });

  it('rejects client_credentials with unauthorized_client when grant not enabled for client', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-4',
      clientId: 'test-client-4',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['authorization_code'],
      scopes: [],
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(
      UnauthorizedClientError
    );
  });

  it('rejects when client authentication fails', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-5',
      clientId: 'test-client-5',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(false);

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'wrong-secret',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(InvalidClientError);
  });

  it('falls back to client_id as aud when client.audience is null', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-6',
      clientId: 'test-client-6',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'jwt'
    );

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'secret',
        scope: 'read:foo',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await handler(request, reply);

    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ aud: client.clientId })
    );
  });

  it('preserves multi-audience array when client has >1 audiences', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-7',
      clientId: 'test-client-7',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: ['https://a.example.com', 'https://b.example.com'],
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'jwt'
    );

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'secret',
        scope: 'read:foo',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await handler(request, reply);

    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        aud: ['https://a.example.com', 'https://b.example.com'],
      })
    );
  });

  it('rejects client_credentials with no scope requested when client has scopes configured', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-8',
      clientId: 'test-client-8',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'secret',
        // scope deliberately omitted
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(InvalidScopeError);

    // No token should be signed when the grant fails at the scope guard.
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects client_credentials when the client is disabled', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-disabled',
      clientId: 'test-client-disabled',
      clientSecretHash: 'hash',
      enabled: false,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: 'secret',
        scope: 'read:foo',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(InvalidClientError);
    // Secret must not be verified for a disabled client.
    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
  });

  it('rejects client_credentials when the client_id is unknown', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(null);

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: 'does-not-exist',
        client_secret: 'secret',
        scope: 'read:foo',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(InvalidClientError);
  });

  it('rejects client_credentials when no credentials are supplied', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const request = {
      body: {
        grant_type: 'client_credentials',
        scope: 'read:foo',
        // no client_id, no client_secret, no Basic header
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(InvalidClientError);
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).not.toHaveBeenCalled();
  });

  it('rejects when Basic header is combined with conflicting body client_id (no body secret)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const creds = Buffer.from('real-client:secret', 'utf8').toString('base64');

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: 'different-client', // contradicts Basic
        scope: 'read:foo',
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
        authorization: `Basic ${creds}`,
      },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await expect(handler(request, reply)).rejects.toThrow(InvalidClientError);
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).not.toHaveBeenCalled();
  });

  it('URL-decodes Basic auth credentials per RFC 6749 §2.3.1', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-encoded',
      clientId: 'client id with space',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'jwt'
    );

    // `+` encodes a space in application/x-www-form-urlencoded; `%40` encodes `@`.
    // Credentials: clientId="client id with space", secret="p@ss:word"
    const raw = 'client+id+with+space:p%40ss%3Aword';
    const encoded = Buffer.from(raw, 'utf8').toString('base64');

    const request = {
      body: { grant_type: 'client_credentials', scope: 'read:foo' },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
        authorization: `Basic ${encoded}`,
      },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    await handler(request, reply);

    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledWith('realm-1', 'client id with space');
    expect(fastify.passwordHasher.verifyPassword).toHaveBeenCalledWith(
      'hash',
      'p@ss:word',
      {
        queue: 'client_secret',
      }
    );
  });

  it('accepts Basic auth with a matching body client_id (non-conflicting)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;

    const client = {
      id: 'client-uuid-match',
      clientId: 'match-client',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'jwt'
    );

    const creds = Buffer.from('match-client:secret', 'utf8').toString('base64');

    const request = {
      body: {
        grant_type: 'client_credentials',
        client_id: 'match-client', // same as Basic
        scope: 'read:foo',
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
        authorization: `Basic ${creds}`,
      },
    };

    const reply = createReply();
    if (!handler) throw new Error('Handler missing');
    const result = await handler(request, reply);

    expect(result).toMatchObject({ access_token: 'jwt', token_type: 'Bearer' });
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledWith('realm-1', 'match-client');
  });

  // ADR-007 §2 (#184): agent scope-mode cap on the client_credentials path.
  // The cap is enforced via validateScopes(..., toAgentScopeContext(client))
  // and is deny-by-default — a non-agent client (or one without/over its
  // server-side max_agent_mode) can never mint a machine token carrying a
  // reserved agent-mode scope, even when that scope is in its raw allowlist.
  describe('agent scope-mode cap (#184 wiring)', () => {
    function ccAgentClient(opts: {
      isAgent?: boolean;
      maxAgentMode?: string | null;
    }) {
      return {
        id: 'cc-agent-uuid',
        clientId: 'cc-agent',
        clientSecretHash: 'hash',
        enabled: true,
        grantTypes: ['client_credentials'],
        // Raw allowlist deliberately INCLUDES agent:exec to prove the cap, not
        // the allowlist, is what blocks an over-mode request.
        scopes: ['read:foo', 'agent:readonly', 'agent:exec'],
        audience: null,
        isAgent: opts.isAgent ?? true,
        maxAgentMode: opts.maxAgentMode ?? null,
      };
    }

    function ccRequest(scope: string) {
      return {
        body: {
          grant_type: 'client_credentials',
          client_id: 'cc-agent',
          client_secret: 'secret',
          scope,
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      };
    }

    it('issues an agent-mode scope within the cap (readonly ⊆ admin)', async () => {
      const { fastify, ctx } = createFastifyStub();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(ccAgentClient({ maxAgentMode: 'admin' }));
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'jwt'
      );

      if (!handler) throw new Error('Handler missing');
      const result = await handler(ccRequest('agent:readonly'), createReply());

      expect(result).toMatchObject({
        scope: 'agent:readonly',
        token_type: 'Bearer',
      });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ scope: 'agent:readonly' })
      );
    });

    it('per-agent audit (#186): agent client_credentials success attributes actor + scope mode', async () => {
      const { fastify, ctx } = createFastifyStub();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(ccAgentClient({ maxAgentMode: 'exec' }));
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'jwt'
      );

      if (!handler) throw new Error('Handler missing');
      await handler(ccRequest('agent:exec'), createReply());

      // No subject user (machine token) and no delegation chain, but the agent
      // and its effective scope mode are attributed for the agent-activity view.
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        TOKEN_ISSUED,
        expect.objectContaining({
          grantType: 'client_credentials',
          scopeMode: 'exec',
        }),
        expect.objectContaining({ clientId: 'cc-agent', actor: 'client' })
      );
      const options = defined(emitUserEventMock.mock.calls[0])[3];
      expect(options?.userId).toBeUndefined();
      expect(options?.act).toBeUndefined();
    });

    it('per-agent audit (#186): client_credentials success records no secret/token material', async () => {
      const { fastify, ctx } = createFastifyStub();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(ccAgentClient({ maxAgentMode: 'exec' }));
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'cc-access.jwt'
      );

      if (!handler) throw new Error('Handler missing');
      await handler(
        {
          body: {
            grant_type: 'client_credentials',
            client_id: 'cc-agent',
            client_secret: 'cc-super-secret',
            scope: 'agent:exec',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        createReply()
      );

      const successCall = emitUserEventMock.mock.calls.find(
        ([, type]) => type === TOKEN_ISSUED
      );
      expect(successCall).toBeDefined();
      const serialized = JSON.stringify(successCall?.slice(2));
      expect(serialized).not.toContain('cc-super-secret');
      expect(serialized).not.toContain('cc-access.jwt');
    });

    it('per-agent audit (#186): NON-agent client_credentials success records no scope mode', async () => {
      const { fastify, ctx } = createFastifyStub();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      const plainClient = {
        id: 'plain-uuid',
        clientId: 'plain-machine',
        clientSecretHash: 'hash',
        enabled: true,
        grantTypes: ['client_credentials'],
        scopes: ['read:foo'],
        audience: null,
        isAgent: false,
      };
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(plainClient);
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'jwt'
      );

      if (!handler) throw new Error('Handler missing');
      await handler(
        {
          body: {
            grant_type: 'client_credentials',
            client_id: 'plain-machine',
            client_secret: 'secret',
            scope: 'read:foo',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        createReply()
      );

      // The client is the actor, as on every token request; no scope mode.
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        TOKEN_ISSUED,
        {
          grantType: 'client_credentials',
          scopes: ['read:foo'],
          audience: ['plain-machine'],
          expiresIn: 900,
        },
        expect.objectContaining({ clientId: 'plain-machine', actor: 'client' })
      );
    });

    it('rejects an agent-mode scope above the cap (exec > readonly) with invalid_scope', async () => {
      const { fastify, ctx } = createFastifyStub();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(ccAgentClient({ maxAgentMode: 'readonly' }));
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);

      if (!handler) throw new Error('Handler missing');
      await expect(
        handler(ccRequest('agent:exec'), createReply())
      ).rejects.toThrow(InvalidScopeError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    });

    it('rejects ANY agent-mode scope for a non-agent client (default-deny, fail-closed)', async () => {
      const { fastify, ctx } = createFastifyStub();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      // isAgent:false even though a cap is set and the scope is allowlisted.
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(
        ccAgentClient({ isAgent: false, maxAgentMode: 'exec' })
      );
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);

      if (!handler) throw new Error('Handler missing');
      await expect(
        handler(ccRequest('agent:readonly'), createReply())
      ).rejects.toThrow(InvalidScopeError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    });

    it('rejects an agent-mode scope when the agent has no cap configured (null = deny)', async () => {
      const { fastify, ctx } = createFastifyStub();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(ccAgentClient({ isAgent: true, maxAgentMode: null }));
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);

      if (!handler) throw new Error('Handler missing');
      await expect(
        handler(ccRequest('agent:readonly'), createReply())
      ).rejects.toThrow(InvalidScopeError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    });
  });
  describe('a client named like a registered resource, with no audience of its own', () => {
    it('gets no token for that resource, unless its audience lists it', async () => {
      const { fastify, ctx } = createFastifyStub();
      const resource = 'https://api.example.com/v1';
      const client = {
        id: 'client-uuid-1',
        clientId: resource,
        clientSecretHash: 'hash',
        enabled: true,
        grantTypes: ['client_credentials'],
        scopes: ['read:foo'],
        audience: null as string[] | null,
      };
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockImplementation(async () => client);
      Object.assign(fastify.repositories, {
        protectedResources: {
          listForRequest: async () => [
            {
              resource,
              scopes: [],
              anyClient: true,
              clientIds: [],
              accessTokenSigningAlg: null,
            },
          ],
        },
      });
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'signed.jwt.token'
      );
      await tokenRoute(fastify);
      const { handler } = ctx;
      if (!handler) throw new Error('Handler missing');
      const ask = (extra: Record<string, unknown> = {}) =>
        handler(
          {
            body: {
              grant_type: 'client_credentials',
              client_id: resource,
              client_secret: 'secret',
              scope: 'read:foo',
              ...extra,
            },
            ip: '127.0.0.1',
            headers: { 'user-agent': 'vitest' },
          },
          createReply()
        );
      await expect(ask()).rejects.toBeInstanceOf(InvalidTargetError);
      await expect(ask({ resource: [resource] })).rejects.toBeInstanceOf(
        InvalidTargetError
      );
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();

      client.audience = [resource];
      await expect(ask()).resolves.toMatchObject({
        access_token: 'signed.jwt.token',
      });
    });
  });

  describe('a registered resource that asks for RS256 (#1177)', () => {
    function rsaClient(fastify: FastifyInstance) {
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        id: 'client-uuid-rsa',
        clientId: 'machine-rsa',
        clientSecretHash: 'hash',
        enabled: true,
        grantTypes: ['client_credentials'],
        scopes: ['read:foo'],
        audience: [RSA_RESOURCE, 'https://api2.example.com/v1'],
      });
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'cc.rsa.jwt'
      );
    }

    function rsaRequest(resource: string[]) {
      return {
        body: {
          grant_type: 'client_credentials',
          client_id: 'machine-rsa',
          client_secret: 'secret',
          scope: 'read:foo',
          resource,
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      };
    }

    it('signs the token for it with RS256, and one for another audience with the realm own', async () => {
      const { fastify, ctx } = createFastifyStub();
      withRsaResource(fastify);
      rsaClient(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(rsaRequest([RSA_RESOURCE]), createReply());
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenLastCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: RSA_RESOURCE }),
        { algorithm: 'RS256' }
      );

      await ctx.handler(
        rsaRequest(['https://api2.example.com/v1']),
        createReply()
      );
      const last = (
        fastify.jwtUtils.signAccessToken as unknown as Mock
      ).mock.calls.at(-1);
      expect(last).toEqual([
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: 'https://api2.example.com/v1' }),
      ]);
    });

    it("signs it hybrid with the RS256 key's own set while hybrid signing is on (#1235)", async () => {
      const { fastify, ctx } = createFastifyStub();
      withRsaResource(fastify);
      rsaClient(fastify);
      const pqcSignature = signHybrid(fastify, 'hybrid.rsa.jwt');
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = (await ctx.handler(
        rsaRequest([RSA_RESOURCE]),
        createReply()
      )) as Record<string, unknown>;
      expect(result['access_token']).toBe('hybrid.rsa.jwt');
      expect(result['access_token_pqc_signature']).toBe(pqcSignature);
      expect(fastify.jwtUtils.signHybridAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: RSA_RESOURCE }),
        { algorithm: 'RS256' }
      );
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(fastify.redis.setex).toHaveBeenCalledTimes(1);
    });

    it('refuses audiences of different algorithms with invalid_target, signing nothing', async () => {
      const { fastify, ctx } = createFastifyStub();
      withRsaResource(fastify);
      rsaClient(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const refusal = ctx.handler(
        rsaRequest([RSA_RESOURCE, 'https://api2.example.com/v1']),
        createReply()
      );
      await expect(refusal).rejects.toThrow(InvalidTargetError);
      await expect(refusal).rejects.toMatchObject({
        errorDescription: expect.stringContaining('different algorithms'),
      });
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        conflictEvent('client_credentials'),
      ]);
    });

    it('refuses the token with server_error while the realm holds no active RS256 key', async () => {
      const { fastify, ctx } = createFastifyStub();
      withRsaResource(fastify, false);
      rsaClient(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const refusal = ctx.handler(rsaRequest([RSA_RESOURCE]), createReply());
      await expect(refusal).rejects.toThrow(
        /no active RS256 token_signing key/
      );
      await expect(
        refusal.catch((error: unknown) => wireAnswer(error))
      ).resolves.not.toMatchObject({ code: expect.any(String) });
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        missingKeyEvent('client_credentials'),
      ]);
    });
  });
});

describe('POST /oauth/token route — authorization_code grant', () => {
  function setupAuthCodeStub() {
    const { fastify, ctx, sessionService } = createFastifyStub();

    const client = {
      id: 'client-uuid-ac-1',
      clientId: 'test-client-1',
      clientSecretHash: 'hash',
      enabled: true,
      // A client that refreshes: only one registered for the `refresh_token`
      // grant is given a refresh token (#1078).
      grantTypes: ['authorization_code', 'refresh_token'],
      scopes: ['openid', 'profile', 'email', 'read:foo', 'write:foo'],
      audience: ['https://api.example.com'],
    };

    const user = {
      id: 'user-uuid-1',
      email: 'user@example.com',
      emailVerified: true,
      enabled: true,
      firstName: 'Ada',
      lastName: 'Lovelace',
    };

    const authCode = {
      id: 'authcode-uuid-1',
      oauthClientId: client.id,
      userId: user.id,
      redirectUri: 'https://app.example.com/callback',
      codeChallenge: 'challenge-value',
      scopes: ['read:foo'],
      nonce: null,
      used: false,
      expiresAt: Date.now() + 60_000,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue(authCode);
    (
      fastify.repositories.authorizationCodes.markUsed as unknown as Mock
    ).mockResolvedValue(undefined);
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue(
      user
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-uuid-1',
      userId: user.id,
      oauthClientId: client.id,
      scopes: ['read:foo'],
      // The column's default: a consent stored for no RFC 8707 resource.
      resourceScopes: {},
      revokedAt: null,
    });
    (
      fastify.repositories.refreshTokens.create as unknown as Mock
    ).mockResolvedValue(undefined);
    (fastify.pkceUtils.verifyCodeChallenge as unknown as Mock).mockReturnValue(
      true
    );
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );
    (fastify.jwtUtils.signIdToken as unknown as Mock).mockResolvedValue(
      'signed.id.token'
    );
    (fastify.jwtUtils.generateRefreshToken as unknown as Mock).mockReturnValue({
      token: 'refresh-token-plain',
      tokenHash: 'refresh-token-hash',
    });

    return { fastify, ctx, client, user, authCode, sessionService };
  }

  function baseRequest(overrides: Partial<Record<string, unknown>> = {}) {
    return {
      body: {
        grant_type: 'authorization_code',
        code: 'auth-code-plain',
        redirect_uri: 'https://app.example.com/callback',
        code_verifier: 'verifier-value',
        client_id: 'test-client-1',
        client_secret: 'secret',
        ...overrides,
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };
  }

  /** The thumbprint the stub DPoP verifier gives every proof (#480, #520). */
  const PROOF_JKT = 'j'.repeat(43);

  /** Turn DPoP on in the stub, with a verifier that accepts every proof under {@link PROOF_JKT}. */
  function withDpop(fastify: FastifyInstance) {
    const verifyRequest = vi.fn(async () => ({ thumbprint: PROOF_JKT }));
    Object.assign(fastify, { dpop: { algorithms: ['ES256'], verifyRequest } });
    return verifyRequest;
  }

  /** {@link baseRequest} with a `DPoP` header, in the realm that has policies. */
  function requestWithProof(overrides: Partial<Record<string, unknown>> = {}) {
    const request = baseRequest(overrides);
    return {
      ...request,
      headers: { ...request.headers, dpop: 'proof.header.signature' },
      realm: REALM_WITH_POLICIES,
    };
  }

  /**
   * {@link requestWithProof}, authenticated with an assertion: the client of
   * {@link adminCodeStub} holds a key, as only a client that may get the admin
   * audience does (#522).
   */
  async function keyedRequestWithProof() {
    return requestWithProof(await assertionOf('test-client-1'));
  }

  /** {@link baseRequest} in the realm that has policies, authenticated with an assertion. */
  async function keyedRequest() {
    return {
      ...baseRequest(await assertionOf('test-client-1')),
      realm: REALM_WITH_POLICIES,
    };
  }

  /**
   * The stub for a code of `scopes` for `resource`, redeemed by a client that
   * lists the admin API and authenticates with `private_key_jwt`, for an
   * account with a viewer grant, in a realm whose policies hold `tokens`,
   * from a sign-in with a passkey unless `signIn` says otherwise (#623).
   */
  function adminCodeStub(
    scopes: string[],
    resource: string,
    tokens: Record<string, number> = { adminAccessTokenLifespanSeconds: 120 },
    signIn: 'passkey' | 'password' = 'passkey'
  ) {
    const stub = setupAuthCodeStub();
    const { fastify, client, authCode } = stub;
    client.scopes = [...new Set([...client.scopes, ...scopes])];
    client.audience = ['https://api.example.com', ADMIN_API_AUDIENCE];
    // Only a private_key_jwt client may hold the admin audience (#522).
    Object.assign(client, keyedClient({}));
    (fastify as unknown as { policyStore: unknown }).policyStore =
      testPolicyStore({
        ...REALM_LIFETIMES,
        ...tokens,
      });
    (
      fastify.repositories.adminGrants.listLive as unknown as Mock
    ).mockResolvedValue([liveBuiltInGrant('viewer')]);
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes,
      resource: [resource],
      amr: amrOf(signIn),
    });
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-uuid-1',
      scopes,
      resourceScopes: { [resource]: scopes },
      revokedAt: null,
    });
    return stub;
  }

  /** The `amr` a code records for a sign-in with a passkey, or with a password alone (#623). */
  function amrOf(signIn: 'passkey' | 'password'): string[] {
    return signIn === 'passkey' ? ['pop', 'mfa'] : ['pwd'];
  }

  // ADR-019 Decision 7: a token for the admin API lives at most the realm's
  // admin lifetime, whatever the client's tier gives; the ID token keeps the
  // realm's access lifetime. An admin token is DPoP-bound (#520).
  it.each([
    [
      'caps a token for the admin API at the admin lifetime',
      ADMIN_API_AUDIENCE,
      120,
    ],
    [
      'leaves a token for any other audience at the tier lifetime',
      'https://api.example.com',
      300,
    ],
  ])('%s', async (_label, resource, expected) => {
    const { fastify, ctx } = adminCodeStub(['openid', 'read:foo'], resource);
    withDpop(fastify);
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    const result = await ctx.handler(
      await keyedRequestWithProof(),
      createReply()
    );

    expect(result).toMatchObject({ expires_in: expected, token_type: 'DPoP' });
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        aud: resource,
        expiresInOverride: expected,
        cnf: { jkt: PROOF_JKT },
      })
    );
    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ expiresInOverride: 300 }),
      {}
    );
  });

  describe('an admin token is DPoP-bound and short-lived (#520)', () => {
    it('never lets an admin token live longer than 900 seconds, even when the policy asks for more', async () => {
      const { fastify, ctx } = adminCodeStub(
        ['openid', 'qauth:admin:read'],
        ADMIN_API_AUDIENCE,
        {
          accessTokenLifespanSeconds: 3_600,
          adminAccessTokenLifespanSeconds: 3_600,
        }
      );
      withDpop(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(
        await keyedRequestWithProof(),
        createReply()
      );

      expect(result).toMatchObject({
        expires_in: 900,
        scope: 'openid qauth:admin:read',
      });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({
          aud: ADMIN_API_AUDIENCE,
          expiresInOverride: 900,
        })
      );
    });

    it('refuses the admin audience to a request without a DPoP proof, and leaves the code unspent', async () => {
      // With DPoP off no proof could lift the refusal: it names the audience.
      for (const [dpopOn, refusal, error] of [
        [true, InvalidDpopProofError, 'invalid_dpop_proof'],
        [false, InvalidTargetError, 'invalid_target'],
      ] as const) {
        emitUserEventMock.mockClear();
        const { fastify, ctx } = adminCodeStub(
          ['openid', 'qauth:admin:read'],
          ADMIN_API_AUDIENCE
        );
        if (dpopOn) withDpop(fastify);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        await expect(
          ctx.handler(await keyedRequest(), createReply())
        ).rejects.toBeInstanceOf(refusal);
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(
          fastify.repositories.authorizationCodes.markUsed
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          expect.objectContaining({
            error,
            reason: 'admin_token_without_dpop',
          }),
        ]);
      }
    });

    it('withholds the admin scopes from a request without a DPoP proof, and issues the rest', async () => {
      const { fastify, ctx } = adminCodeStub(
        ['read:foo', 'qauth:admin:read'],
        'https://api.example.com'
      );
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await keyedRequest(), createReply());

      expect(result).toMatchObject({ scope: 'read:foo', token_type: 'Bearer' });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ scope: 'read:foo' })
      );
    });

    it('refuses a request without a DPoP proof that asked for admin scopes only', async () => {
      // With DPoP off no proof could lift the refusal: it names the scope.
      for (const [dpopOn, refusal] of [
        [true, InvalidDpopProofError],
        [false, InvalidScopeError],
      ] as const) {
        const { fastify, ctx } = adminCodeStub(
          ['qauth:admin:read'],
          'https://api.example.com'
        );
        if (dpopOn) withDpop(fastify);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        await expect(
          ctx.handler(await keyedRequest(), createReply())
        ).rejects.toBeInstanceOf(refusal);
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      }
    });

    it("binds a confidential client's refresh token to the proof key when it comes with an admin token", async () => {
      const { fastify, ctx } = adminCodeStub(
        ['openid', 'qauth:admin:read'],
        ADMIN_API_AUDIENCE
      );
      withDpop(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(await keyedRequestWithProof(), createReply());

      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ cnfJkt: PROOF_JKT }),
        expect.anything()
      );
    });

    it("leaves a confidential client's refresh token unbound beside any other token", async () => {
      const { fastify, ctx } = adminCodeStub(
        ['openid', 'read:foo'],
        'https://api.example.com'
      );
      withDpop(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(await keyedRequestWithProof(), createReply());

      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ cnfJkt: null }),
        expect.anything()
      );
    });
  });

  describe('an admin token comes only from a sign-in with a passkey (#623)', () => {
    it('withholds the admin scopes from a code of a password sign-in, and issues the rest', async () => {
      const { fastify, ctx } = adminCodeStub(
        ['openid', 'read:foo', 'qauth:admin:read'],
        'https://api.example.com',
        undefined,
        'password'
      );
      withDpop(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(
        await keyedRequestWithProof(),
        createReply()
      );

      expect(result).toMatchObject({ scope: 'openid read:foo' });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ scope: 'openid read:foo' })
      );
    });

    it('refuses the admin audience, or admin scopes alone, and leaves the code unspent', async () => {
      for (const [scopes, resource, refusal, error] of [
        [
          ['openid', 'qauth:admin:read'],
          ADMIN_API_AUDIENCE,
          InvalidTargetError,
          'invalid_target',
        ],
        [
          ['qauth:admin:read'],
          'https://api.example.com',
          InvalidScopeError,
          'invalid_scope',
        ],
      ] as const) {
        emitUserEventMock.mockClear();
        const { fastify, ctx } = adminCodeStub(
          [...scopes],
          resource,
          undefined,
          'password'
        );
        withDpop(fastify);
        // The account holds a passkey: it signed in without it.
        (
          fastify.repositories.userCredentials
            .findAllByUserIdAndType as unknown as Mock
        ).mockResolvedValue([{ realmId: REALM.id, disabledAt: null }]);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const refused = ctx.handler(
          await keyedRequestWithProof(),
          createReply()
        );
        await expect(refused).rejects.toBeInstanceOf(refusal);
        await expect(refused).rejects.toMatchObject({
          errorDescription: expect.stringMatching(
            /sign in again with the account's passkey$/
          ),
        });
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(
          fastify.repositories.authorizationCodes.markUsed
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          expect.objectContaining({ error, reason: 'admin_without_passkey' }),
        ]);
      }
    });

    it('points an account with no passkey to its admin enrolment', async () => {
      const { fastify, ctx } = adminCodeStub(
        ['openid', 'qauth:admin:read'],
        ADMIN_API_AUDIENCE,
        undefined,
        'password'
      );
      withDpop(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(
        ctx.handler(await keyedRequestWithProof(), createReply())
      ).rejects.toMatchObject({
        errorDescription:
          'the admin API audience is issued only to a sign-in with a passkey, and this account has none: an admin account registers one at its one-time admin enrolment (the break-glass command enrol-admin)',
      });
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        expect.objectContaining({
          error: 'invalid_target',
          reason: 'admin_account_without_passkey',
        }),
      ]);
    });

    it('refuses for want of a passkey before it asks for a proof', async () => {
      const { fastify, ctx } = adminCodeStub(
        ['openid', 'qauth:admin:read'],
        ADMIN_API_AUDIENCE,
        undefined,
        'password'
      );
      withDpop(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(
        ctx.handler(await keyedRequest(), createReply())
      ).rejects.toBeInstanceOf(InvalidTargetError);
    });
  });

  it("signs the access, ID and refresh tokens with the realm's lifetimes, from the row it already has (#527)", async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    const realmReads = withRealmLifetimes(fastify);
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({ ...authCode, scopes: ['openid', 'read:foo'] });
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-uuid-1',
      scopes: ['openid', 'read:foo'],
      revokedAt: null,
    });
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    const result = await ctx.handler(
      { ...baseRequest(), realm: REALM_WITH_POLICIES },
      createReply()
    );

    // `expires_in` is the lifetime the access token was signed with.
    expect(result).toMatchObject({
      expires_in: 300,
      id_token: 'signed.id.token',
    });
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ expiresInOverride: 300 })
    );
    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ expiresInOverride: 300 }),
      {}
    );
    const stored = defined(
      (fastify.repositories.refreshTokens.create as unknown as Mock).mock
        .calls[0]
    )[0] as { familyCreatedAt: number; expiresAt: number };
    expect(stored.expiresAt).toBe(stored.familyCreatedAt + 7_200_000);
    // One read of the row the resolver gave the request; no realm query.
    expect(fastify.policyStore.ofRealm).toHaveBeenCalledExactlyOnceWith(
      REALM_WITH_POLICIES
    );
    expect(realmReads).toEqual([]);
    expect(fastify.jwtUtils.getAccessTokenLifespan).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.getRefreshTokenLifespan).not.toHaveBeenCalled();
  });

  it('signs the ID token while the access token is still signing, and opens the redemption only once both are (#1248)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({ ...authCode, scopes: ['openid', 'read:foo'] });
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-uuid-1',
      scopes: ['openid', 'read:foo'],
      revokedAt: null,
    });
    // The access token waits, as one of a set with an SLH-DSA key waits on
    // the signing pool.
    let finishAccessToken: (token: string) => void = () => undefined;
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockReturnValue(
      new Promise<string>((resolve) => {
        finishAccessToken = resolve;
      })
    );
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    const answer = ctx.handler(baseRequest(), createReply());
    await vi.waitFor(() =>
      expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledTimes(1)
    );
    // No connection is taken while a token waits on the pool.
    expect(fastify.db.transaction).not.toHaveBeenCalled();
    finishAccessToken('signed.jwt.token');

    await expect(answer).resolves.toMatchObject({
      access_token: 'signed.jwt.token',
      id_token: 'signed.id.token',
    });
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledTimes(1);
  });

  it('issues access + refresh tokens on a valid authorization_code exchange', async () => {
    const { fastify, ctx, client, user } = setupAuthCodeStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const request = baseRequest();
    const reply = createReply();

    if (!handler) throw new Error('Handler missing');
    const result = await handler(request, reply);

    // The code, its user and the consent are all read in the request's realm
    // (#489).
    expect(
      fastify.repositories.authorizationCodes.findByCodeIncludingUsed
    ).toHaveBeenCalledExactlyOnceWith(REALM.id, 'auth-code-plain');
    expect(fastify.repositories.users.findById).toHaveBeenCalledWith(
      REALM.id,
      user.id
    );
    expect(fastify.repositories.oauthConsents.findActive).toHaveBeenCalledWith(
      REALM.id,
      user.id,
      client.id
    );
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        sub: user.id,
        clientId: client.clientId,
        scope: 'read:foo',
        aud: 'https://api.example.com',
      })
    );
    // ANT-2026-2O0T72HY: the grant has no `email` scope, so the access token
    // carries no email claim although the user has a verified address, and
    // the attribute is not even looked up.
    const accessClaims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in accessClaims).toBe(false);
    expect('email_verified' in accessClaims).toBe(false);
    expect(
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
    ).not.toHaveBeenCalled();

    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: user.id,
        oauthClientId: client.id,
        tokenHash: 'refresh-token-hash',
        scopes: ['read:foo'],
      }),
      expect.anything()
    );
    // The exchange starts the family (#552). The realm sets no
    // sso_max_lifespan, so the token gets the whole refresh lifespan.
    const stored = defined(
      (fastify.repositories.refreshTokens.create as unknown as Mock).mock
        .calls[0]
    )[0] as { familyCreatedAt: number; expiresAt: number };
    expect(stored.familyCreatedAt).toBeGreaterThan(Date.now() - 60_000);
    expect(stored.familyCreatedAt).toBeLessThanOrEqual(Date.now());
    expect(stored.expiresAt).toBe(stored.familyCreatedAt + 604_800_000);

    expect(result).toMatchObject({
      access_token: 'signed.jwt.token',
      refresh_token: 'refresh-token-plain',
      expires_in: 900,
      token_type: 'Bearer',
      scope: 'read:foo',
    });

    // No `openid` scope was granted → no ID token issued (OIDC Core §3.1.3.3).
    expect(fastify.jwtUtils.signIdToken).not.toHaveBeenCalled();
    expect(result).not.toHaveProperty('id_token');
  });

  it("caps the new family's first token at the realm's sso_max_lifespan (#552)", async () => {
    const { fastify, ctx } = setupAuthCodeStub();
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    await ctx.handler(
      {
        ...baseRequest(),
        realm: testRealm({ id: 'realm-1', ssoMaxLifespan: 3600 }),
      },
      createReply()
    );

    // One hour is shorter than the week of REFRESH_TOKEN_LIFESPAN, so the
    // family's end is the token's expiry.
    const stored = defined(
      (fastify.repositories.refreshTokens.create as unknown as Mock).mock
        .calls[0]
    )[0] as { familyCreatedAt: number; expiresAt: number };
    expect(stored.expiresAt).toBe(stored.familyCreatedAt + 3_600_000);
  });

  it('caps the new family at the end of the browser session behind the code (#552)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    // A silent re-authorization one minute before the session's end.
    const sessionExpiresAt = Date.now() + 60_000;
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      sessionExpiresAt,
    });
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    await ctx.handler(
      {
        ...baseRequest(),
        realm: testRealm({ id: 'realm-1', ssoMaxLifespan: 3600 }),
      },
      createReply()
    );

    const stored = defined(
      (fastify.repositories.refreshTokens.create as unknown as Mock).mock
        .calls[0]
    )[0] as { familySessionExpiresAt: number | null; expiresAt: number };
    expect(stored.familySessionExpiresAt).toBe(sessionExpiresAt);
    expect(stored.expiresAt).toBe(sessionExpiresAt);
  });

  it('leaves a family uncapped by its session when the realm sets no limit (#552)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    const sessionExpiresAt = Date.now() + 60_000;
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      sessionExpiresAt,
    });
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    await ctx.handler(
      { ...baseRequest(), realm: testRealm({ id: 'realm-1' }) },
      createReply()
    );

    // The session's end is still recorded, for a limit the realm sets later.
    const stored = defined(
      (fastify.repositories.refreshTokens.create as unknown as Mock).mock
        .calls[0]
    )[0] as { familySessionExpiresAt: number | null; expiresAt: number };
    expect(stored.familySessionExpiresAt).toBe(sessionExpiresAt);
    expect(stored.expiresAt).toBeGreaterThan(sessionExpiresAt + 60_000);
  });

  it('creates no browser session on a successful exchange (#488)', async () => {
    // The session this grant once wrote was never returned or read: the
    // browser's session is the one its sign-in created before /oauth/authorize.
    const { fastify, ctx, sessionService } = setupAuthCodeStub();
    // The Redis store a session was once written to, to show none is now.
    const sessionUtils = { setSession: vi.fn() };
    Object.assign(fastify, { sessionUtils });
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    const result = await ctx.handler(baseRequest(), createReply());

    expect(result).toMatchObject({
      access_token: 'signed.jwt.token',
      refresh_token: 'refresh-token-plain',
    });
    expect(sessionService.create).not.toHaveBeenCalled();
    expect(sessionUtils.setSession).not.toHaveBeenCalled();
    // Nothing failed quietly on the way either: the removed write logged its
    // failures as a warning and answered anyway.
    expect(fastify.log.warn).not.toHaveBeenCalled();
  });

  // The consent row is what `/consents` lists and what revocation reaches the
  // refresh tokens through, so a refresh token without one could be neither
  // seen nor withdrawn by the user.
  it.each([
    [
      'no consent is stored ("Remember this decision" unticked, or revoked since)',
      undefined,
    ],
    ['the stored consent does not cover the code scopes', ['write:foo']],
  ])(
    'issues the access token but NO refresh token when %s',
    async (_label, consentScopes) => {
      const { fastify, ctx, client, user, authCode } = setupAuthCodeStub();
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue(
        consentScopes && {
          id: 'consent-uuid-1',
          scopes: consentScopes,
          revokedAt: null,
        }
      );
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      const result = await handler(baseRequest(), createReply());

      expect(
        fastify.repositories.oauthConsents.findActive
      ).toHaveBeenCalledWith(REALM.id, user.id, client.id);
      expect(result).toMatchObject({
        access_token: 'signed.jwt.token',
        scope: 'read:foo',
      });
      expect(result).not.toHaveProperty('refresh_token');
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
      expect(fastify.metrics.tokensIssued.inc).not.toHaveBeenCalledWith(
        expect.objectContaining({ type: 'refresh' })
      );
      // The code is spent all the same: it cannot be redeemed a second time.
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).toHaveBeenCalledWith(authCode.id, expect.anything());
    }
  );

  // #1078: the refresh grant refuses a client whose `grant_types` leave out
  // `refresh_token`, so the code exchange gives it no refresh token, however
  // well a stored consent covers the code.
  describe('a refresh token only for a client whose grant_types list refresh_token (#1078)', () => {
    it.each([
      ['no other grant', ['authorization_code']],
      [
        'other grants',
        [
          'authorization_code',
          'client_credentials',
          'urn:ietf:params:oauth:grant-type:token-exchange',
        ],
      ],
    ])(
      'issues the access token but NO refresh token to a client with %s, under a covering consent',
      async (_label, grantTypes) => {
        const { fastify, ctx, client, authCode } = setupAuthCodeStub();
        client.grantTypes = grantTypes;
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const result = await ctx.handler(baseRequest(), createReply());

        expect(result).toMatchObject({
          access_token: 'signed.jwt.token',
          scope: 'read:foo',
        });
        expect(result).not.toHaveProperty('refresh_token');
        // The consent decides nothing for such a client, so it is not read.
        expect(
          fastify.repositories.oauthConsents.findActive
        ).not.toHaveBeenCalled();
        expect(fastify.jwtUtils.generateRefreshToken).not.toHaveBeenCalled();
        expect(
          fastify.repositories.refreshTokens.create
        ).not.toHaveBeenCalled();
        expect(fastify.metrics.tokensIssued.inc).not.toHaveBeenCalledWith(
          expect.objectContaining({ type: 'refresh' })
        );
        // The code is spent all the same.
        expect(
          fastify.repositories.authorizationCodes.markUsed
        ).toHaveBeenCalledWith(authCode.id, expect.anything());
      }
    );

    it('still issues the ID token to such a client when the scope holds openid', async () => {
      const { fastify, ctx, client, authCode } = setupAuthCodeStub();
      client.grantTypes = ['authorization_code'];
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({ ...authCode, scopes: ['openid', 'read:foo'] });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(baseRequest(), createReply());

      expect(result).toMatchObject({
        access_token: 'signed.jwt.token',
        id_token: 'signed.id.token',
      });
      expect(result).not.toHaveProperty('refresh_token');
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it('issues a refresh token to a client with the grant under the same consent', async () => {
      const { fastify, ctx, client, user } = setupAuthCodeStub();
      client.grantTypes = ['authorization_code', 'refresh_token'];
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(baseRequest(), createReply());

      expect(
        fastify.repositories.oauthConsents.findActive
      ).toHaveBeenCalledWith(REALM.id, user.id, client.id);
      expect(result).toMatchObject({ refresh_token: 'refresh-token-plain' });
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledOnce();
    });
  });

  // #916: an agent client sees the consent screen on every request (ADR-015
  // Decision 11), so without the code's `remembered` a consent stored on an
  // earlier visit would give it a refresh token for an approval given with
  // "Remember this decision" unticked.
  describe('a refresh token for an agent client only for a remembered code (#916)', () => {
    /**
     * The stub, its client an agent or not, its code remembered or not, and
     * approved for an agent (`agent_client`) as the client is unless said.
     */
    function stubFor(
      isAgent: boolean,
      remembered: boolean,
      agentClient = isAgent
    ) {
      const stub = setupAuthCodeStub();
      Object.assign(stub.client, {
        isAgent,
        maxAgentMode: isAgent ? 'readonly' : null,
      });
      (
        stub.fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({ ...stub.authCode, remembered, agentClient });
      return stub;
    }

    it('issues the access token but NO refresh token for an agent code not remembered, under a covering consent', async () => {
      const { fastify, ctx, authCode } = stubFor(true, false);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(baseRequest(), createReply());

      expect(result).toMatchObject({
        access_token: 'signed.jwt.token',
        scope: 'read:foo',
      });
      expect(result).not.toHaveProperty('refresh_token');
      // The stored consent decides nothing for such a code, so it is not read.
      expect(
        fastify.repositories.oauthConsents.findActive
      ).not.toHaveBeenCalled();
      expect(fastify.jwtUtils.generateRefreshToken).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
      // The code is spent all the same.
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).toHaveBeenCalledWith(authCode.id, expect.anything());
    });

    it('issues a refresh token for an agent code remembered, under the same consent', async () => {
      const { fastify, ctx, client, user } = stubFor(true, true);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(baseRequest(), createReply());

      expect(
        fastify.repositories.oauthConsents.findActive
      ).toHaveBeenCalledWith(REALM.id, user.id, client.id);
      expect(result).toMatchObject({ refresh_token: 'refresh-token-plain' });
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledOnce();
    });

    it('still asks a remembered agent code for a stored consent: none, no refresh token', async () => {
      const { fastify, ctx } = stubFor(true, true);
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue(undefined);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(baseRequest(), createReply());

      expect(result).not.toHaveProperty('refresh_token');
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it('holds a code approved for an agent to the rule after the client stops being one', async () => {
      // A Client ID Metadata Document can drop is_agent between the approval
      // and the exchange; the code remembers what the approval was given to.
      const { fastify, ctx } = stubFor(false, false, true);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(baseRequest(), createReply());

      expect(result).toMatchObject({ access_token: 'signed.jwt.token' });
      expect(result).not.toHaveProperty('refresh_token');
      expect(
        fastify.repositories.oauthConsents.findActive
      ).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it('holds a code to the rule when the client became an agent after the approval', async () => {
      const { fastify, ctx } = stubFor(true, false, false);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(baseRequest(), createReply());

      expect(result).not.toHaveProperty('refresh_token');
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it('leaves any other client to the stored consent, whatever the code says', async () => {
      const { fastify, ctx } = stubFor(false, false);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(baseRequest(), createReply());

      expect(result).toMatchObject({ refresh_token: 'refresh-token-plain' });
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledOnce();
    });
  });

  describe('the Authority Tree a code starts (ADR-014 §1, #1679)', () => {
    /** The stub of a code a person approved for an agent, with the tree on. */
    function treeStub(
      code: Record<string, unknown> = {},
      client: Record<string, unknown> = {}
    ) {
      mockEnv['AUTHORITY_TREE_ENABLED'] = true;
      const stub = setupAuthCodeStub();
      Object.assign(stub.client, { isAgent: true, ...client });
      (
        stub.fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...stub.authCode,
        scopes: ['openid', 'read:foo'],
        remembered: true,
        agentClient: true,
        consentBasis: 'user',
        ...code,
      });
      (
        stub.fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        id: 'consent-uuid-1',
        scopes: ['openid', 'read:foo'],
        resourceScopes: {},
        revokedAt: null,
      });
      (
        stub.fastify.repositories.authorizationCodes.markUsed as unknown as Mock
      ).mockResolvedValue(undefined);
      return stub;
    }

    async function redeem(
      { fastify, ctx }: Pick<ReturnType<typeof treeStub>, 'fastify' | 'ctx'>,
      request: unknown = baseRequest()
    ) {
      if (!ctx.handler) await tokenRoute(fastify);
      return defined(ctx.handler)(request, createReply());
    }

    const storedTokens = (fastify: FastifyInstance) =>
      (
        fastify.repositories.refreshTokens.create as unknown as Mock
      ).mock.calls.map(([row]) => row as Record<string, unknown>);

    it('puts one new tree on the access token and the refresh row, and none on the ID token', async () => {
      const stub = treeStub();

      expect(await redeem(stub)).toMatchObject({
        id_token: 'signed.id.token',
        refresh_token: 'refresh-token-plain',
      });

      const [signed] = signedAccessTokens(stub.fastify);
      expect(signed).toMatchObject({ treeId: RANDOM_UUID });
      expect(storedTokens(stub.fastify)).toEqual([
        expect.objectContaining({
          treeId: signed?.['treeId'],
          grantedAud: ['https://api.example.com'],
        }),
      ]);
      const idToken = (stub.fastify.jwtUtils.signIdToken as unknown as Mock)
        .mock.calls[0]?.[1];
      expect(idToken).not.toHaveProperty('treeId');
      expect(idToken).not.toHaveProperty('act');
    });

    it.each([true, false])(
      'names its own agent as the actor, also when the client says is_agent=%s now (ADR-014 §3, #1700)',
      async (isAgent) => {
        const stub = treeStub({}, { isAgent });

        await redeem(stub);

        expect(signedAccessTokens(stub.fastify)[0]?.['act']).toEqual({
          iss: REALM.issuer,
          sub: stub.client.clientId,
          sub_profile: 'ai_agent',
        });
      }
    );

    describe('once its person ended every agent session (ADR-015 Decision 1, #1727)', () => {
      const ENDED_AT = Date.now() - 30_000;

      /** The account's row as it stands from now on, and what was read of it in a transaction. */
      function endedAt(
        { fastify, user }: ReturnType<typeof treeStub>,
        agentSessionsRevokedAt: number | null
      ) {
        const row = { ...user, agentSessionsRevokedAt };
        (
          fastify.repositories.users.findById as unknown as Mock
        ).mockResolvedValue(row);
      }

      it.each([
        ['an agent, whose code starts a tree', {}, {}],
        [
          'an agent whose approval starts none',
          { consentBasis: 'administrative' },
          {},
        ],
        ['an agent that says it is none now', {}, { isAgent: false }],
        ['an app that says it is an agent now', { agentClient: false }, {}],
      ])(
        'refuses the older code of %s, which stays spent',
        async (_case, code, client) => {
          const stub = treeStub(
            { ...code, createdAt: ENDED_AT - 1000 },
            client
          );
          endedAt(stub, ENDED_AT);

          await expect(redeem(stub)).rejects.toMatchObject({
            errorDescription: 'Invalid or expired authorization code',
          });

          const { authorizationCodes, refreshTokens } =
            stub.fastify.repositories;
          // In the transaction that commits: no second write has to spend it.
          expect(authorizationCodes.markUsed).toHaveBeenCalledExactlyOnceWith(
            stub.authCode.id,
            expect.anything()
          );
          expect(refreshTokens.create).not.toHaveBeenCalled();
          expect(
            refreshTokens.revokeFamilyByAuthorizationCode
          ).not.toHaveBeenCalled();
          expect(ledgerTokens()).toEqual([]);
          expect(recordGrantAccessTokenMock).not.toHaveBeenCalled();
          expect(emittedData(TOKEN_ISSUED)).toEqual([]);
          expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
            {
              grantType: 'authorization_code',
              error: 'invalid_grant',
              reason: 'issued_before_agent_sessions_ended',
            },
          ]);
        }
      );

      it('reads the time under the lock of the person, after the code and before anything is stored', async () => {
        const stub = treeStub({ createdAt: ENDED_AT - 1000 });
        const { authorizationCodes, refreshTokens, users } =
          stub.fastify.repositories;
        const calls: string[] = [];
        const noted = (method: unknown, name: string, answer?: unknown) =>
          (method as Mock).mockImplementation(async (...args: unknown[]) => {
            // The reads before the transaction have none.
            if (args.some((arg) => arg === transaction)) calls.push(name);
            return answer;
          });
        const transaction = { of: 'the grant' };
        (stub.fastify.db.transaction as unknown as Mock).mockImplementation(
          async (work: (tx: unknown) => Promise<unknown>) => work(transaction)
        );
        noted(authorizationCodes.markUsed, 'code');
        noted(refreshTokens.lockForIssue, 'lock');
        noted(users.findById, 'time', {
          ...stub.user,
          agentSessionsRevokedAt: null,
        });
        noted(refreshTokens.create, 'refresh token');

        await redeem(stub);

        expect(calls).toEqual(['code', 'lock', 'time', 'refresh token']);
        expect(refreshTokens.lockForIssue).toHaveBeenCalledWith(
          stub.user.id,
          transaction
        );
      });

      it('takes a code from after it, and one of an app whenever it is from', async () => {
        const later = treeStub({ createdAt: ENDED_AT + 5000 });
        endedAt(later, ENDED_AT);
        await expect(redeem(later)).resolves.toHaveProperty('refresh_token');

        const app = treeStub(
          { agentClient: false, createdAt: ENDED_AT - 1000 },
          { isAgent: false }
        );
        endedAt(app, ENDED_AT);
        await expect(redeem(app)).resolves.toHaveProperty('refresh_token');
        expect(
          app.fastify.repositories.refreshTokens.lockForIssue
        ).not.toHaveBeenCalled();
      });

      it('asks nothing of it while the tree is off', async () => {
        const stub = treeStub({ createdAt: ENDED_AT - 1000 });
        endedAt(stub, ENDED_AT);
        mockEnv['AUTHORITY_TREE_ENABLED'] = false;

        await expect(redeem(stub)).resolves.toHaveProperty('access_token');
        expect(
          stub.fastify.repositories.refreshTokens.lockForIssue
        ).not.toHaveBeenCalled();
      });
    });

    it('starts another tree at each redemption', async () => {
      const stub = treeStub();
      await redeem(stub);
      await redeem(stub);

      const [first, second] = signedAccessTokens(stub.fastify);
      expect(second).toMatchObject({ treeId: RANDOM_UUID });
      expect(second?.['treeId']).not.toBe(first?.['treeId']);
    });

    it('starts one for an approval that gives no refresh token', async () => {
      const stub = treeStub({ remembered: false });

      expect(await redeem(stub)).not.toHaveProperty('refresh_token');
      expect(signedAccessTokens(stub.fastify)).toEqual([
        expect.objectContaining({ treeId: RANDOM_UUID }),
      ]);
      expect(storedTokens(stub.fastify)).toEqual([]);
    });

    it('starts one for a client that says it is no agent any more', async () => {
      const stub = treeStub({}, { isAgent: false });

      await redeem(stub);

      const [signed] = signedAccessTokens(stub.fastify);
      expect(signed).toMatchObject({ treeId: RANDOM_UUID });
      expect(storedTokens(stub.fastify)).toEqual([
        expect.objectContaining({
          treeId: signed?.['treeId'],
          grantedAud: ['https://api.example.com'],
        }),
      ]);
    });

    it.each(TREE_LIFETIMES)(
      'lets its token live at most what a tree allows in %s, %i seconds (#1703)',
      async (environment, seconds) => {
        const stub = treeStub({}, { environment });

        const answer = await redeem(stub, atLaxRealm(baseRequest()));

        expect(issuedLifetime(stub.fastify, answer)).toBe(seconds);
      }
    );

    it("keeps the realm's own lifetime where that is shorter (#1703)", async () => {
      const stub = treeStub();
      Object.assign(stub.fastify, {
        policyStore: testPolicyStore({ accessTokenLifespanSeconds: 120 }),
      });

      const answer = await redeem(stub, {
        ...baseRequest(),
        realm: REALM_WITH_POLICIES,
      });

      expect(issuedLifetime(stub.fastify, answer)).toBe(120);
    });

    it('holds its token to the window of a resource that a token mapper added (#1703)', async () => {
      const stub = treeStub({}, { environment: 'development' });
      withAudienceMapper(stub.fastify, 'https://mapped.example.com');
      withRevocationWindows({ 'https://mapped.example.com': 60 });

      const answer = await redeem(stub, atLaxRealm(baseRequest()));

      expect(issuedLifetime(stub.fastify, answer)).toBe(60);
      // The ID token is read once, at sign-in: no window is for it.
      expect(
        (stub.fastify.jwtUtils.signIdToken as unknown as Mock).mock
          .calls[0]?.[1]
      ).toMatchObject({ expiresInOverride: 900 });
    });

    it.each([
      ['for a client that is no agent', true, { agentClient: false }],
      ['while the tree is off', false, {}],
    ])(
      'leaves a token %s its lifetime, for a listed resource too (#1703)',
      async (_case, on, code) => {
        const stub = treeStub(code);
        mockEnv['AUTHORITY_TREE_ENABLED'] = on;
        withRevocationWindows({ 'https://api.example.com': 60 });

        const answer = await redeem(stub);

        expect(issuedLifetime(stub.fastify, answer)).toBe(900);
      }
    );

    it('stores the audience it issued, with the one a token mapper added', async () => {
      const stub = treeStub();
      withAudienceMapper(stub.fastify, 'https://mapped.example.com');

      await redeem(stub);

      const aud = ['https://api.example.com', 'https://mapped.example.com'];
      expect(signedAccessTokens(stub.fastify)).toEqual([
        expect.objectContaining({ aud }),
      ]);
      expect(storedTokens(stub.fastify)).toEqual([
        expect.objectContaining({ grantedAud: aud }),
      ]);
    });

    describe('whose client is an agent type that may start others (§11, #1687)', () => {
      const API = 'https://api.example.com';
      const NOTES = 'https://notes.example.com';

      /** The stub of its code, in a realm where `gone` is no agent type any more. */
      function leadStub(
        code: Record<string, unknown> = {},
        client: Record<string, unknown> = {}
      ) {
        const stub = treeStub(
          {
            spawnAudience: ['lead', 'reviewer', 'gone', 'tester'],
            ...code,
          },
          {
            ...keyedClient({ clientId: 'lead' }),
            maxAgentMode: 'readonly',
            spawnAllowlist: ['reviewer', 'gone', 'tester'],
            ...client,
          }
        );
        withAgentTypes(stub.fastify, 'tester', 'reviewer');
        return stub;
      }

      const redeemAs = async (stub: ReturnType<typeof leadStub>) =>
        redeem(
          stub,
          withProof(
            stub.fastify,
            baseRequest({
              client_id: 'lead',
              ...(await assertionOf('lead', {
                typ: 'client-authentication+jwt',
              })),
            })
          )
        );

      it('adds it and them to the aud of the token, of the family and of the event', async () => {
        const stub = leadStub();

        await redeemAs(stub);

        const aud = [API, 'lead', 'reviewer', 'tester'];
        expect(signedAccessTokens(stub.fastify)).toEqual([
          expect.objectContaining({ aud }),
        ]);
        expect(storedTokens(stub.fastify)).toEqual([
          expect.objectContaining({ grantedAud: aud }),
        ]);
        expect(emittedData(TOKEN_ISSUED)).toEqual([
          expect.objectContaining({ audience: aud }),
        ]);
      });

      it('adds them after the resources the code is bound to, and keeps those the family’s only ones', async () => {
        const stub = leadStub({ resource: [NOTES] });
        (
          stub.fastify.repositories.oauthConsents.findActive as unknown as Mock
        ).mockResolvedValue({
          id: 'consent-uuid-1',
          scopes: ['openid', 'read:foo'],
          resourceScopes: { [NOTES]: ['openid', 'read:foo'] },
          revokedAt: null,
        });

        await redeemAs(stub);

        const aud = [NOTES, 'lead', 'reviewer', 'tester'];
        expect(signedAccessTokens(stub.fastify)).toEqual([
          expect.objectContaining({ aud }),
        ]);
        expect(storedTokens(stub.fastify)).toEqual([
          expect.objectContaining({ grantedAud: aud, resource: [NOTES] }),
        ]);
      });

      it('refuses a QAuth API audience that is the name of a type, as one named otherwise', async () => {
        const stub = leadStub(
          { spawnAudience: ['lead', ADMIN_API_AUDIENCE] },
          { spawnAllowlist: [ADMIN_API_AUDIENCE] }
        );
        withAgentTypes(stub.fastify, ADMIN_API_AUDIENCE);

        await expect(redeemAs(stub)).rejects.toThrow(InvalidTargetError);

        expect(signedAccessTokens(stub.fastify)).toEqual([]);
        expect(
          stub.fastify.repositories.authorizationCodes.markUsed
        ).not.toHaveBeenCalled();
      });

      it('leaves out a type listed since the approval, which the consent step did not show', async () => {
        const stub = leadStub({ spawnAudience: ['lead', 'reviewer'] });

        await redeemAs(stub);

        const aud = [API, 'lead', 'reviewer'];
        expect(signedAccessTokens(stub.fastify)).toEqual([
          expect.objectContaining({ aud }),
        ]);
        expect(storedTokens(stub.fastify)).toEqual([
          expect.objectContaining({ grantedAud: aud }),
        ]);
      });

      it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
        ['with an empty list', {}, { spawnAllowlist: [] }],
        ['whose consent step showed none', { spawnAudience: null }, {}],
        ['that is no agent type any more', {}, { maxAgentMode: null }],
        ['whose code starts no tree', { agentClient: false }, {}],
      ])('adds nothing for one %s', async (_case, code, client) => {
        const stub = leadStub(code, client);

        await redeemAs(stub);

        expect(signedAccessTokens(stub.fastify)).toEqual([
          expect.objectContaining({ aud: API }),
        ]);
      });
    });

    it.each<
      [string, Record<string, unknown>, Record<string, unknown>, boolean]
    >([
      ['while the tree is off', {}, {}, false],
      [
        'for a client that is an agent only since the approval',
        { agentClient: false },
        {},
        true,
      ],
      [
        'for a client that is no agent',
        { agentClient: false },
        { isAgent: false },
        true,
      ],
    ])('starts none %s', async (_case, code, client, on) => {
      const stub = treeStub(code, client);
      mockEnv['AUTHORITY_TREE_ENABLED'] = on;

      expect(await redeem(stub)).toHaveProperty('refresh_token');

      expect(signedAccessTokens(stub.fastify)[0]).not.toHaveProperty('act');
      expect(signedAccessTokens(stub.fastify)[0]).not.toHaveProperty('treeId');
      expect(storedTokens(stub.fastify)).toEqual([
        expect.objectContaining({ treeId: null, grantedAud: null }),
      ]);
      expect(ledgerTokens()).toEqual([]);
    });

    it('puts what the person approved the agent for on the token, the answer and the refresh row, and the session in the ledger alone (RFC 9396 §7, #1695)', async () => {
      const { locations, actions } = AGENT_TASK;
      // As the database gives the members of an object back.
      const stored = [{ type: AGENT_TASK.type, actions, locations }];
      const stub = treeStub({
        authorizationDetails: stored,
        sessionRef: 'session 7',
      });

      const answer = await redeem(stub);

      expect(answer).toHaveProperty('authorization_details', [AGENT_TASK]);
      expect(JSON.stringify(answer)).toContain(JSON.stringify([AGENT_TASK]));
      expect(JSON.stringify(answer)).not.toContain('session 7');
      const [signed] = signedAccessTokens(stub.fastify);
      expect(signed).toMatchObject({ authorizationDetails: [AGENT_TASK] });
      expect(JSON.stringify(signed)).not.toContain('session 7');
      expect(storedTokens(stub.fastify)).toEqual([
        expect.objectContaining({ authorizationDetails: [AGENT_TASK] }),
      ]);
      expect(ledgerTokens()).toEqual([
        expect.objectContaining({
          mint: { kind: 'root', sessionRef: 'session 7' },
        }),
      ]);
    });

    it('says nothing of them for a grant that has none, or once the tree is off (#1695)', async () => {
      const none = treeStub();
      expect(await redeem(none)).not.toHaveProperty('authorization_details');
      expect(signedAccessTokens(none.fastify)[0]).not.toHaveProperty(
        'authorizationDetails'
      );
      expect(storedTokens(none.fastify)).toEqual([
        expect.objectContaining({ authorizationDetails: null }),
      ]);

      const off = treeStub({ authorizationDetails: [AGENT_TASK] });
      mockEnv['AUTHORITY_TREE_ENABLED'] = false;
      expect(await redeem(off)).not.toHaveProperty('authorization_details');
      expect(storedTokens(off.fastify)).toEqual([
        expect.objectContaining({ treeId: null, authorizationDetails: null }),
      ]);
    });

    it('takes no authorization_details with the code, and spends nothing for it (#1695)', async () => {
      const stub = treeStub();

      await expect(
        redeem(stub, baseRequest({ authorization_details: '[]' }))
      ).rejects.toThrow(InvalidRequestError);

      expect(
        stub.fastify.repositories.authorizationCodes.markUsed
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'authorization_code',
          error: 'invalid_request',
          reason: 'authorization_details_not_taken',
        },
      ]);
    });

    it.each([
      ['without a value', true, ''],
      ['while the tree is off', false, 'whatever'],
    ])('ignores the parameter %s (#1695)', async (_case, on, value) => {
      const stub = treeStub();
      mockEnv['AUTHORITY_TREE_ENABLED'] = on;

      expect(
        await redeem(stub, baseRequest({ authorization_details: value }))
      ).toHaveProperty('access_token');
    });

    it('records the root with its event, once the refresh token is stored (#1686)', async () => {
      const stub = treeStub();

      await redeem(stub, withProof(stub.fastify, baseRequest()));

      expect(ledgerTokens()).toEqual([
        {
          token: 'signed.jwt.token',
          realmId: REALM.id,
          userId: 'user-uuid-1',
          treeId: signedAccessTokens(stub.fastify)[0]?.['treeId'],
          proofKey: PROOF_KEY,
          mint: { kind: 'root' },
        },
      ]);
      expect(recordTreeTokenMock.mock.calls[0]?.[2]).toBe(
        issuedEventTransaction()
      );
      // The order of the locks: the family's rows before the tree's.
      expect(recordTreeTokenMock).toHaveBeenCalledAfter(
        stub.fastify.repositories.refreshTokens.create as unknown as Mock
      );
    });

    it('answers no token whose row cannot be written (#1686)', async () => {
      const stub = treeStub();
      recordTreeTokenMock.mockRejectedValueOnce(new Error('no row'));

      await expect(redeem(stub)).rejects.toThrow('no row');

      expect(emittedData(TOKEN_ISSUED)).toEqual([]);
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        { grantType: 'authorization_code', error: 'server_error' },
      ]);
    });

    describe('that roots in an agent of the person (ADR-014 §13, #1696)', () => {
      const BOT = '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e';
      type Agent = {
        id: string;
        ownerUserId: string;
        active: boolean;
        rootCeiling: { scopes: string[]; rights: object };
      };
      const agentWith = (agent: Partial<Agent> = {}): Agent => ({
        id: BOT,
        ownerUserId: 'user-uuid-1',
        active: true,
        rootCeiling: { scopes: ['openid', 'read:foo'], rights: {} },
        ...agent,
      });

      /**
       * The stub of a code whose approval named the agent, which is `agent` when the
       * code is read and `locked` once its row is locked.
       */
      function namedStub(
        agent: Partial<Agent> = {},
        locked: Partial<Agent> = agent,
        verified = true,
        code: Record<string, unknown> = {},
        client: Record<string, unknown> = {}
      ) {
        const stub = treeStub({ agentId: BOT, ...code }, client);
        const findById = vi.fn(async () => agentWith(agent));
        const lockOwned = vi.fn(async (..._args: unknown[]) =>
          agentWith(locked)
        );
        Object.assign(stub.fastify.repositories, {
          agents: { findById, lockOwned },
          userCredentials: {
            ...stub.fastify.repositories.userCredentials,
            findPrimaryByUserId: vi.fn(async () => ({
              providerType: 'password',
              credentialData: {
                password_hash: '$argon2id$h',
                email_verified: verified,
              },
            })),
          },
        });
        return { ...stub, findById, lockOwned };
      }
      const redeemNamed = (stub: ReturnType<typeof namedStub>) =>
        redeem(stub, { ...baseRequest(), server: stub.fastify });

      it('has it on the root row and on the refresh token, and on no token', async () => {
        const stub = namedStub();

        const answer = await redeemNamed(stub);

        expect(ledgerTokens()).toEqual([
          expect.objectContaining({ mint: { kind: 'root', agentId: BOT } }),
        ]);
        expect(storedTokens(stub.fastify)).toEqual([
          expect.objectContaining({ agentId: BOT }),
        ]);
        expect(
          JSON.stringify([answer, signedAccessTokens(stub.fastify)])
        ).not.toContain(BOT);
      });

      it('locks the agent before the code, then the person’s tokens, and all before the rows of the tree', async () => {
        const stub = namedStub();
        const markUsed = stub.fastify.repositories.authorizationCodes
          .markUsed as unknown as Mock;
        const lockForIssue = stub.fastify.repositories.refreshTokens
          .lockForIssue as unknown as Mock;

        await redeemNamed(stub);

        expect(stub.lockOwned.mock.calls).toEqual([
          [REALM.id, 'user-uuid-1', BOT, issuedEventTransaction()],
        ]);
        expect(stub.lockOwned).toHaveBeenCalledBefore(markUsed);
        expect(markUsed).toHaveBeenCalledBefore(lockForIssue);
        expect(lockForIssue).toHaveBeenCalledBefore(
          stub.fastify.repositories.refreshTokens.create as unknown as Mock
        );
      });

      const lower = { rootCeiling: { scopes: ['openid'], rights: {} } };
      it.each<
        [string, Partial<Agent>, Partial<Agent>, boolean, string, string]
      >([
        [
          'inactive when the code is read',
          { active: false },
          {},
          true,
          'invalid_grant',
          'agent_inactive',
        ],
        [
          'inactive once it is locked',
          {},
          { active: false },
          true,
          'invalid_grant',
          'agent_inactive',
        ],
        [
          'another person’s',
          { ownerUserId: 'user-uuid-2' },
          {},
          true,
          'invalid_grant',
          'agent_not_owned',
        ],
        [
          'of a person who is no verified owner any more',
          {},
          {},
          false,
          'invalid_grant',
          'agent_owner_not_verified',
        ],
        [
          'of a lower ceiling when the code is read',
          lower,
          {},
          true,
          'invalid_scope',
          'outside_root_ceiling',
        ],
        [
          'of a lower ceiling once it is locked',
          {},
          lower,
          true,
          'invalid_scope',
          'outside_root_ceiling',
        ],
      ])(
        'gives no token for one that is %s, and spends the code',
        async (_what, agent, locked, verified, error, reason) => {
          const stub = namedStub(agent, locked, verified);

          await expect(redeemNamed(stub)).rejects.toThrow(
            error === 'invalid_grant' ? InvalidGrantError : InvalidScopeError
          );

          expect(
            stub.fastify.repositories.authorizationCodes.markUsed
          ).toHaveBeenCalledOnce();
          expect(ledgerTokens()).toEqual([]);
          expect(storedTokens(stub.fastify)).toEqual([]);
          expect(emittedData(TOKEN_ISSUED)).toEqual([]);
          expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
            { grantType: 'authorization_code', error, reason },
          ]);
        }
      );

      describe('with rights the person approved (#1705)', () => {
        const { type: _, ...rights } = AGENT_TASK;
        const details = [AGENT_TASK];
        const withRights = (held: object) => ({
          rootCeiling: { scopes: ['openid', 'read:foo'], rights: held },
        });
        const within = withRights({ git: rights });
        const redeemFor = (
          agent: Partial<Agent>,
          locked: Partial<Agent> = agent,
          registeredRights: object = { git: rights }
        ) => {
          const stub = namedStub(
            agent,
            locked,
            true,
            { authorizationDetails: details },
            { registeredRights }
          );
          return { stub, redeemed: redeemNamed(stub) };
        };

        it('gives a token with them while the ceiling holds them', async () => {
          const { stub, redeemed } = redeemFor(within);
          expect(await redeemed).toMatchObject({
            authorization_details: details,
          });
          expect(storedTokens(stub.fastify)).toEqual([
            expect.objectContaining({
              agentId: BOT,
              authorizationDetails: details,
            }),
          ]);
        });

        it.each<[string, Parameters<typeof redeemFor>, string]>([
          [
            'the ceiling lost one when the code is read',
            [withRights({})],
            'outside_root_ceiling',
          ],
          [
            'the ceiling lost one once the agent is locked',
            [within, withRights({})],
            'outside_root_ceiling',
          ],
          [
            'the ceiling has them for another adapter by now',
            [withRights({ mirror: rights })],
            'outside_root_ceiling',
          ],
          // Both bounds hold here as they do on the consent step.
          [
            'the agent type is registered for none of them any more',
            [within, within, {}],
            'outside_registered_rights',
          ],
        ])(
          'gives no token when %s, and spends the code',
          async (_what, bounds, reason) => {
            const { stub, redeemed } = redeemFor(...bounds);

            await expect(redeemed).rejects.toThrow(
              InvalidAuthorizationDetailsError
            );

            expect(
              stub.fastify.repositories.authorizationCodes.markUsed
            ).toHaveBeenCalledOnce();
            expect(ledgerTokens()).toEqual([]);
            expect(storedTokens(stub.fastify)).toEqual([]);
            expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
              {
                grantType: 'authorization_code',
                error: 'invalid_authorization_details',
                reason,
                outsideRights: [rights],
              },
            ]);
          }
        );
      });

      it('reads no agent for a code that names none, and for one redeemed once the tree is off', async () => {
        const none = treeStub();
        await redeem(none);
        expect(storedTokens(none.fastify)).toEqual([
          expect.objectContaining({ agentId: null }),
        ]);

        recordTreeTokenMock.mockClear();
        const off = namedStub({ active: false });
        mockEnv['AUTHORITY_TREE_ENABLED'] = false;
        expect(await redeemNamed(off)).toHaveProperty('access_token');
        expect(off.findById).not.toHaveBeenCalled();
        expect(off.lockOwned).not.toHaveBeenCalled();
        expect(storedTokens(off.fastify)).toEqual([
          expect.objectContaining({ treeId: null, agentId: null }),
        ]);
      });
    });

    it('refuses a code whose client may hold no tree any more, and revokes nothing (#1725)', async () => {
      const stub = treeStub();
      recordTreeTokenMock.mockRejectedValueOnce(new TreeEndedError());

      await expect(redeem(stub)).rejects.toThrow(InvalidGrantError);

      expect(emittedData(TOKEN_ISSUED)).toEqual([]);
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'authorization_code',
          error: 'invalid_grant',
          reason: 'authority_tree_refused',
        },
      ]);
      expect(
        stub.fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
      ).not.toHaveBeenCalled();
    });

    it('starts none under an administrative consent', async () => {
      const stub = treeStub({ consentBasis: 'administrative' });

      await redeem(stub);

      expect(signedAccessTokens(stub.fastify)[0]).not.toHaveProperty('treeId');
    });
  });

  // #958 (ADR-017 Decision 9): a code the administrative consent let through
  // starts a refresh family under that consent's own rule, never a stored
  // consent's: the client's first-party profile still resolves, no scope is
  // dangerous, and the browser session behind the code is live.
  describe('a refresh family for a code under administrative consent (#958)', () => {
    const SESSION_ID = '0199f9a1-0000-7000-8000-0000000000aa';

    /**
     * The stub of a waived code: its client the operator's `web_redirect`
     * first-party client, which authenticates with `private_key_jwt` as the
     * profile requires; its code minted under administrative consent from a
     * live browser session; and no stored consent.
     */
    function waivedStub(code: Record<string, unknown> = {}) {
      const stub = setupAuthCodeStub();
      const { fastify, client, authCode } = stub;
      Object.assign(client, keyedClient({}), {
        firstPartyProfile: 'web_redirect',
        firstPartyPolicy: null,
        developerId: null,
        dynamicRegisteredAt: null,
        metadata: null,
        isAgent: false,
      });
      const sessionExpiresAt = Date.now() + 3_600_000;
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...authCode,
        consentBasis: 'administrative',
        remembered: true,
        agentClient: false,
        sessionId: SESSION_ID,
        sessionExpiresAt,
        ...code,
      });
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue(undefined);
      (
        fastify.repositories.sessions.findById as unknown as Mock
      ).mockResolvedValue({
        id: SESSION_ID,
        revokedAt: null,
        expiresAt: sessionExpiresAt,
      });
      return { ...stub, sessionExpiresAt };
    }

    async function waivedRequest() {
      return baseRequest(await assertionOf('test-client-1'));
    }

    it('starts an administrative family with no stored consent, ending with the session', async () => {
      const { fastify, ctx, sessionExpiresAt } = waivedStub();
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await waivedRequest(), createReply());

      expect(result).toMatchObject({
        access_token: 'signed.jwt.token',
        refresh_token: 'refresh-token-plain',
      });
      // The code's basis decides: no stored consent is read for it.
      expect(
        fastify.repositories.oauthConsents.findActive
      ).not.toHaveBeenCalled();
      expect(fastify.repositories.sessions.findById).toHaveBeenCalledWith(
        REALM.id,
        SESSION_ID
      );
      // The realm sets no sso_max_lifespan, and the session's end caps the
      // family all the same, ahead of the week-long refresh lifetime.
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({
          consentBasis: 'administrative',
          familySessionExpiresAt: sessionExpiresAt,
          expiresAt: sessionExpiresAt,
          authorizationCodeId: 'authcode-uuid-1',
        }),
        expect.anything()
      );
    });

    it('starts none once the profile is removed between authorize and token, whatever is stored', async () => {
      const { fastify, ctx, client } = waivedStub();
      Object.assign(client, { firstPartyProfile: null });
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        id: 'consent-uuid-1',
        scopes: ['read:foo'],
        resourceScopes: {},
        revokedAt: null,
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await waivedRequest(), createReply());

      expect(result).toMatchObject({
        access_token: 'signed.jwt.token',
        scope: 'read:foo',
      });
      expect(result).not.toHaveProperty('refresh_token');
      expect(
        fastify.repositories.oauthConsents.findActive
      ).not.toHaveBeenCalled();
      expect(fastify.jwtUtils.generateRefreshToken).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it('starts none for a profile that no longer resolves', async () => {
      const { fastify, ctx, client } = waivedStub();
      // A web_redirect row that carries a policy breaks the profile's rules.
      Object.assign(client, { firstPartyPolicy: { flows: ['login'] } });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await waivedRequest(), createReply());

      expect(result).not.toHaveProperty('refresh_token');
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it('never starts one for a dangerous scope', async () => {
      const { fastify, ctx } = waivedStub({
        scopes: ['read:foo', 'write:foo'],
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await waivedRequest(), createReply());

      expect(result).toMatchObject({ access_token: 'signed.jwt.token' });
      expect(result).not.toHaveProperty('refresh_token');
      expect(
        fastify.repositories.oauthConsents.findActive
      ).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it.each([
      ['has been ended', { revokedAt: Date.now() - 1_000 }],
      ['has passed its end', { expiresAt: Date.now() - 1_000 }],
    ])(
      'starts none when the session behind the code %s',
      async (_label, session) => {
        const { fastify, ctx } = waivedStub();
        (
          fastify.repositories.sessions.findById as unknown as Mock
        ).mockResolvedValue({
          id: SESSION_ID,
          revokedAt: null,
          expiresAt: Date.now() + 3_600_000,
          ...session,
        });
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const result = await ctx.handler(await waivedRequest(), createReply());

        expect(result).not.toHaveProperty('refresh_token');
        expect(
          fastify.repositories.refreshTokens.create
        ).not.toHaveBeenCalled();
      }
    );

    it.each([
      ['names no session', { sessionId: null }],
      ['records no session end', { sessionExpiresAt: null }],
    ])('starts none for a code that %s', async (_label, code) => {
      const { fastify, ctx } = waivedStub(code);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await waivedRequest(), createReply());

      expect(result).not.toHaveProperty('refresh_token');
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it('starts none for a code approved for an agent', async () => {
      const { fastify, ctx } = waivedStub({ agentClient: true });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await waivedRequest(), createReply());

      expect(result).not.toHaveProperty('refresh_token');
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it('starts none for a client whose grant_types leave out refresh_token (#1078)', async () => {
      const { fastify, ctx, client } = waivedStub();
      client.grantTypes = ['authorization_code'];
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await waivedRequest(), createReply());

      expect(result).not.toHaveProperty('refresh_token');
      expect(fastify.repositories.sessions.findById).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    it("leaves a first-party client's code the user approved to the stored consent", async () => {
      const { fastify, ctx } = waivedStub({ consentBasis: 'user' });
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        id: 'consent-uuid-1',
        scopes: ['read:foo'],
        resourceScopes: {},
        revokedAt: null,
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await waivedRequest(), createReply());

      expect(result).toMatchObject({ refresh_token: 'refresh-token-plain' });
      expect(fastify.repositories.sessions.findById).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ consentBasis: 'user' }),
        expect.anything()
      );
    });
  });

  // #633: a consent stored for one resource server says nothing about
  // another (RFC 8707), so the refresh family a code starts is bound to
  // resources the stored consent covers, as the consent skip requires. A code
  // approved for a second resource without "Remember this decision" gets the
  // access token alone. (A code under an administrative consent has its own
  // rule, #958, above.)
  describe('the stored consent covers the resources the refresh family is bound to (#633)', () => {
    const API_A = 'https://api-a.example.com/v1';
    const API_B = 'https://api-b.example.com/v1';

    function withCodeAndConsent(
      fastify: FastifyInstance,
      authCode: object,
      codeResource: string[] | undefined,
      resourceScopes: Record<string, string[]>
    ) {
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({ ...authCode, resource: codeResource });
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        id: 'consent-uuid-1',
        scopes: ['read:foo'],
        resourceScopes,
        revokedAt: null,
      });
    }

    it.each([
      ['the stored consent names another resource', { [API_A]: ['read:foo'] }],
      [
        'the stored consent names the resource for other scopes',
        { [API_B]: ['write:foo'] },
      ],
      ['the stored consent names no resource', {}],
    ])(
      'issues the access token but NO refresh token when the scopes are covered and %s',
      async (_label, resourceScopes) => {
        const { fastify, ctx, authCode } = setupAuthCodeStub();
        withCodeAndConsent(fastify, authCode, [API_B], resourceScopes);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const result = await ctx.handler(baseRequest(), createReply());

        expect(result).toMatchObject({
          access_token: 'signed.jwt.token',
          scope: 'read:foo',
        });
        expect(result).not.toHaveProperty('refresh_token');
        expect(
          fastify.repositories.refreshTokens.create
        ).not.toHaveBeenCalled();
        expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
          IN_REQUEST_REALM,
          expect.objectContaining({ aud: API_B })
        );
      }
    );

    it('issues a refresh token bound to the resource when the stored consent covers the scopes there', async () => {
      const { fastify, ctx, authCode } = setupAuthCodeStub();
      withCodeAndConsent(fastify, authCode, [API_B], {
        [API_A]: ['read:foo'],
        [API_B]: ['read:foo', 'write:foo'],
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(baseRequest(), createReply());

      expect(result).toMatchObject({ refresh_token: 'refresh-token-plain' });
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ resource: [API_B], scopes: ['read:foo'] }),
        expect.anything()
      );
    });

    it('checks the resources the redemption binds the family to, after a narrowing resource', async () => {
      const { fastify, ctx, authCode } = setupAuthCodeStub();
      withCodeAndConsent(fastify, authCode, [API_A, API_B], {
        [API_A]: ['read:foo'],
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const narrowed = await ctx.handler(
        baseRequest({ resource: [API_A] }),
        createReply()
      );

      expect(narrowed).toMatchObject({ refresh_token: 'refresh-token-plain' });
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ resource: [API_A] }),
        expect.anything()
      );
    });

    it('refuses the family when the redemption keeps a resource the stored consent does not cover', async () => {
      const { fastify, ctx, authCode } = setupAuthCodeStub();
      withCodeAndConsent(fastify, authCode, [API_A, API_B], {
        [API_A]: ['read:foo'],
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const whole = await ctx.handler(baseRequest(), createReply());

      expect(whole).not.toHaveProperty('refresh_token');
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    });

    // Without a resource the scopes alone decide, as before #633.
    it.each([
      ['a stored consent for no resource', {}],
      ['a stored consent for some resource', { [API_A]: ['read:foo'] }],
    ])(
      'issues a refresh token for a code that binds no resource, under %s',
      async (_label, resourceScopes) => {
        const { fastify, ctx, authCode } = setupAuthCodeStub();
        withCodeAndConsent(fastify, authCode, undefined, resourceScopes);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const result = await ctx.handler(baseRequest(), createReply());

        expect(result).toMatchObject({ refresh_token: 'refresh-token-plain' });
        expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
          expect.objectContaining({ resource: [] }),
          expect.anything()
        );
      }
    );
  });

  it('refuses a scope taken off the client since the consent, and spends the code', async () => {
    const { fastify, ctx, client, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({ ...authCode, scopes: ['openid', 'write:foo'] });
    client.scopes = ['openid', 'read:foo'];
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    await expect(ctx.handler(baseRequest(), createReply())).rejects.toThrow(
      InvalidScopeError
    );

    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(authCode.id);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(
      emittedData(TOKEN_REQUEST_FAILED).map(
        (data) => (data as Record<string, unknown>)['reason']
      )
    ).toEqual(['scope_not_allowed_for_client']);
  });

  it('issues an id_token when the granted scope includes openid (OIDC Core §3.1.3.3)', async () => {
    const { fastify, ctx, client, user, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid', 'email', 'profile'],
      nonce: 'n-0S6_WzA2Mj',
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    const result = await handler(baseRequest(), reply);

    // ID token `aud` is the client_id (NOT the resource audience). Nonce from
    // the authorization request is echoed; name derives from first/last name
    // under the `profile` scope.
    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        sub: user.id,
        audience: client.clientId,
        email: user.email,
        email_verified: user.emailVerified,
        name: 'Ada Lovelace',
        nonce: 'n-0S6_WzA2Mj',
      }),
      {}
    );
    expect(result).toMatchObject({
      access_token: 'signed.jwt.token',
      id_token: 'signed.id.token',
      scope: 'openid email profile',
    });
  });

  it.each([
    ['openid alone', ['openid']],
    ['openid email', ['openid', 'email']],
  ])(
    'omits name from the id_token under %s although the user has one — BREAKING #755',
    async (_label, scopes) => {
      const { fastify, ctx, authCode } = setupAuthCodeStub();
      // The stub user is "Ada Lovelace", so only the scope gate can explain
      // the omission (OIDC Core §5.4: `name` is a `profile` claim).
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...authCode,
        scopes,
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      const result = await handler(baseRequest(), createReply());

      expect(result).toHaveProperty('id_token', 'signed.id.token');
      const idClaims = defined(
        (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
      )[1] as Record<string, unknown>;
      // Absent, not undefined-valued: the key itself is missing.
      expect('name' in idClaims).toBe(false);
      // The access token never carries `name`, under any scope.
      const accessClaims = defined(
        (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
      )[1] as Record<string, unknown>;
      expect('name' in accessClaims).toBe(false);
    }
  );

  it('threads the code auth_time (epoch ms) into the id_token (OIDC Core §2)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    // A fixed session establishment time captured on the code at authorize time.
    const authTimeMs = 1_700_000_000_000;
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid'],
      authTime: authTimeMs,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    // The route passes epoch ms; signIdToken (jwt plugin) floors to seconds.
    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ authTime: authTimeMs }),
      {}
    );
  });

  it('omits auth_time when the code carries none (legacy in-flight code)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid'],
      authTime: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    const idClaims = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect(idClaims['authTime']).toBeUndefined();
  });

  it('puts the code’s auth_time and amr on the ID token, the access token and the family it starts (#662)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    const authTimeMs = 1_700_000_000_000;
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid', 'read:foo'],
      authTime: authTimeMs,
      amr: ['pwd'],
    });
    // A stored consent that covers the code, so the exchange starts a family.
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-uuid-1',
      userId: authCode.userId,
      oauthClientId: authCode.oauthClientId,
      scopes: ['openid', 'read:foo'],
      resourceScopes: {},
      revokedAt: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    // RFC 9068 §2.2.1 and OIDC Core §2: the same sign-in on both tokens.
    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ authTime: authTimeMs, amr: ['pwd'] }),
      {}
    );
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ authTime: authTimeMs, amr: ['pwd'] })
    );
    // The family keeps them for every rotation.
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ authTime: authTimeMs, amr: ['pwd'] }),
      expect.anything()
    );
  });

  it('puts neither claim on any token of a code that carries no sign-in, as a registration’s or a reset’s (#662)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid', 'read:foo'],
      authTime: null,
      amr: null,
    });
    // A stored consent that covers the code, so the exchange starts a family.
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-uuid-1',
      userId: authCode.userId,
      oauthClientId: authCode.oauthClientId,
      scopes: ['openid', 'read:foo'],
      resourceScopes: {},
      revokedAt: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    const idClaims = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect(idClaims['authTime']).toBeUndefined();
    expect(idClaims['amr']).toBeUndefined();
    const accessClaims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('authTime' in accessClaims).toBe(false);
    expect('amr' in accessClaims).toBe(false);
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ authTime: null, amr: null }),
      expect.anything()
    );
  });

  it('puts auth_time but no amr on the tokens of a session that stored no method (#662)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    const authTimeMs = 1_700_000_000_000;
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid'],
      authTime: authTimeMs,
      amr: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    const accessClaims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect(accessClaims['authTime']).toBe(authTimeMs);
    expect('amr' in accessClaims).toBe(false);
    const idClaims = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect(idClaims['authTime']).toBe(authTimeMs);
    expect(idClaims['amr']).toBeUndefined();
  });

  it('names the code’s upstream provider in qauth_upstream on the ID token, the access token and the family it starts, with no amr (#1176)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    const authTimeMs = 1_700_000_000_000;
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid', 'read:foo'],
      authTime: authTimeMs,
      amr: null,
      upstream: 'oidc_corp',
      silentSignIn: false,
    });
    // A stored consent that covers the code, so the exchange starts a family.
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-uuid-1',
      userId: authCode.userId,
      oauthClientId: authCode.oauthClientId,
      scopes: ['openid', 'read:foo'],
      resourceScopes: {},
      revokedAt: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ authTime: authTimeMs, upstream: 'oidc_corp' }),
      {}
    );
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ authTime: authTimeMs, upstream: 'oidc_corp' })
    );
    const idClaims = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect(idClaims['amr']).toBeUndefined();
    const accessClaims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('amr' in accessClaims).toBe(false);
    // The family keeps it for every rotation.
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({
        authTime: authTimeMs,
        amr: null,
        upstream: 'oidc_corp',
        silentSignIn: false,
        // It starts in no Authority Tree yet (#1672).
        treeId: null,
        grantedAud: null,
      }),
      expect.anything()
    );
  });

  it.each([
    ['says so', { silentSignIn: true }],
    // Written by a release that did not record it.
    ['does not say', { silentSignIn: null }],
  ])(
    'puts no auth_time on the tokens of a provider sign-in that showed none, when the code %s',
    async (_, recorded) => {
      const { fastify, ctx, authCode } = setupAuthCodeStub();
      const authTimeMs = 1_700_000_000_000;
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...authCode,
        scopes: ['openid', 'read:foo'],
        authTime: authTimeMs,
        amr: null,
        upstream: 'oidc_corp',
        ...recorded,
      });
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        id: 'consent-uuid-1',
        userId: authCode.userId,
        oauthClientId: authCode.oauthClientId,
        scopes: ['openid', 'read:foo'],
        resourceScopes: {},
        revokedAt: null,
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await handler(baseRequest(), createReply());

      for (const sign of [
        fastify.jwtUtils.signIdToken,
        fastify.jwtUtils.signAccessToken,
      ]) {
        const claims = defined(
          (sign as unknown as Mock).mock.calls[0]
        )[1] as object;
        expect(claims).toMatchObject({ upstream: 'oidc_corp' });
        expect((claims as { authTime?: number }).authTime).toBeUndefined();
      }
      // The family keeps the time, by which it is found and ended, and why no token shows it.
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({
          authTime: authTimeMs,
          upstream: 'oidc_corp',
          ...recorded,
        }),
        expect.anything()
      );
    }
  );

  it('names no upstream provider on any token of a code that holds none, or no sign-in (#1176)', async () => {
    for (const recorded of [
      { authTime: 1_700_000_000_000, amr: ['pwd'], upstream: null },
      // A code from a registration or a reset: no sign-in, so nothing of one.
      { authTime: null, amr: null, upstream: 'oidc_corp' },
    ]) {
      const { fastify, ctx, authCode } = setupAuthCodeStub();
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...authCode,
        scopes: ['openid', 'read:foo'],
        ...recorded,
      });
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        id: 'consent-uuid-1',
        userId: authCode.userId,
        oauthClientId: authCode.oauthClientId,
        scopes: ['openid', 'read:foo'],
        resourceScopes: {},
        revokedAt: null,
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await handler(baseRequest(), createReply());

      const idClaims = defined(
        (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
      )[1] as Record<string, unknown>;
      expect(idClaims['upstream']).toBeUndefined();
      const accessClaims = defined(
        (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
      )[1] as Record<string, unknown>;
      expect('upstream' in accessClaims).toBe(false);
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ upstream: null }),
        expect.anything()
      );
    }
  });

  it('threads the code assurance level into the id_token as acr (#237)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid'],
      assuranceLevel: 'high',
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    // Rendered into the deployment's vocabulary at ISSUANCE, from the internal
    // level stored on the code (ADR-010).
    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ acr: 'http://eidas.europa.eu/LoA/high' }),
      {}
    );
  });

  it('omits acr entirely when the code records no assurance — the password-login invariant (#237/#240)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid'],
      // What /oauth/authorize writes for a password session: ADR-003 makes a
      // password credential `'low'`, and `'low'` bears no `acr`.
      assuranceLevel: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    const idClaims = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    // Not "present and low" — ABSENT. An RP may gate on presence, so the two
    // are not interchangeable.
    expect('acr' in idClaims).toBe(false);
  });

  it.each([
    ['low', 'low'],
    ['an unreadable value', 'medium'],
  ])('omits acr when the code carries %s', async (_label, assuranceLevel) => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid'],
      assuranceLevel,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    const idClaims = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('acr' in idClaims).toBe(false);
  });

  it('puts the code’s browser session in the id_token as sid, and nowhere else (#549)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    const sid = '0199f9a1-0000-7000-8000-000000000549';
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid', 'read:foo'],
      sessionId: sid,
    });
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-uuid-1',
      scopes: ['openid', 'read:foo'],
      revokedAt: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ sid }),
      {}
    );
    // Not on the access token, nor on the refresh row the exchange stores.
    const [, accessClaims] = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    );
    expect(JSON.stringify(accessClaims)).not.toContain(sid);
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledOnce();
    const [refreshRow] = defined(
      (fastify.repositories.refreshTokens.create as unknown as Mock).mock
        .calls[0]
    );
    expect(JSON.stringify(refreshRow)).not.toContain(sid);
  });

  it.each([
    ['no browser session backs it (the legacy Bearer path)', null],
    ['it predates the session column', undefined],
  ])('gives the id_token no sid when %s (#549)', async (_label, sessionId) => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid'],
      sessionId,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    const idClaims = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect(idClaims).toMatchObject({ sub: expect.any(String) });
    expect(idClaims['sid']).toBeUndefined();
  });

  it('gates ID-token AND access-token email claims on the email scope: openid-only omits them even for a verified user — BREAKING #259, ANT-2026-2O0T72HY', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      // openid WITHOUT email: the default stub fixture has a VERIFIED email
      // attribute, so only the scope gate can explain the omission.
      scopes: ['openid'],
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    const idClaims = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in idClaims).toBe(false);
    expect('email_verified' in idClaims).toBe(false);
    // The access token follows the same rule (ANT-2026-2O0T72HY). Before, it
    // carried the address anyway, in the same response as the ID token that
    // withheld it.
    const accessClaims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in accessClaims).toBe(false);
    expect('email_verified' in accessClaims).toBe(false);
  });

  it('releases the email claims in BOTH tokens under the email scope (ANT-2026-2O0T72HY)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid', 'email'],
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        email: 'user@example.com',
        email_verified: true,
      })
    );
    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        email: 'user@example.com',
        email_verified: true,
      }),
      {}
    );
  });

  it('omits BOTH email claims from access AND id token when no verified attribute exists — BREAKING #229', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid', 'email'],
    });
    (
      fastify.repositories.userAttributes
        .findVerifiedByUserIdAndKey as unknown as Mock
    ).mockResolvedValue([]);
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    // Omitted means the KEYS are absent — never null (proof standard: `in`).
    const accessClaims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in accessClaims).toBe(false);
    expect('email_verified' in accessClaims).toBe(false);
    const idClaims = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in idClaims).toBe(false);
    expect('email_verified' in idClaims).toBe(false);
  });

  it('omits the email claims when the only verified attribute has expired (#229)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    // The `email` scope is granted, so only the expiry can explain the omission.
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['email'],
    });
    (
      fastify.repositories.userAttributes
        .findVerifiedByUserIdAndKey as unknown as Mock
    ).mockResolvedValue([
      {
        id: 'attr-expired',
        userId: 'user-1',
        source: 'wallet',
        attrKey: 'email',
        attrValue: 'expired@example.com',
        verified: true,
        expiresAt: Date.now() - 1000,
        createdAt: 1,
        updatedAt: 1,
      },
    ]);
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    const accessClaims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in accessClaims).toBe(false);
    expect('email_verified' in accessClaims).toBe(false);
  });

  it('applies the ADR-002 trust order across sources at emission (#229)', async () => {
    const attrRow = (source: string, attrValue: string) => ({
      id: `attr-${source}`,
      userId: 'user-1',
      source,
      attrKey: 'email',
      attrValue,
      verified: true,
      expiresAt: null,
      createdAt: 1,
      updatedAt: 1,
    });
    const wallet = attrRow('wallet', 'wallet@example.com');
    const oidc = attrRow('oidc_google', 'oidc@example.com');
    const self = attrRow('self_reported', 'self@example.com');

    // Real selector, mocked storage: the chain walks down as higher-trust
    // sources disappear (the repository's verified-only SQL filter is proven
    // separately at the integration layer).
    for (const [rows, expected] of [
      [[self, oidc, wallet], 'wallet@example.com'],
      [[self, oidc], 'oidc@example.com'],
      [[self], 'self@example.com'],
    ] as const) {
      const { fastify, ctx, authCode } = setupAuthCodeStub();
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...authCode,
        scopes: ['openid', 'email'],
      });
      (
        fastify.repositories.userAttributes
          .findVerifiedByUserIdAndKey as unknown as Mock
      ).mockResolvedValue(rows);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(baseRequest(), createReply());

      // ONE shared resolution: access token and ID token agree by construction.
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ email: expected, email_verified: true })
      );
      expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ email: expected, email_verified: true }),
        {}
      );
    }
  });

  it('issues an id_token with no nonce when the authorization request omitted it', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid'],
      nonce: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    const result = await handler(baseRequest(), reply);

    expect(fastify.jwtUtils.signIdToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ nonce: undefined }),
      {}
    );
    expect(result).toHaveProperty('id_token', 'signed.id.token');
  });

  it('omits the name claim from the id_token when the user has no name set', async () => {
    const { fastify, ctx, authCode, user } = setupAuthCodeStub();
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      ...user,
      firstName: null,
      lastName: null,
    });
    // `profile` IS granted, so only the missing name can explain the omission.
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['openid', 'profile'],
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await handler(baseRequest(), reply);

    const call = defined(
      (fastify.jwtUtils.signIdToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('name' in call).toBe(false);
  });

  it('carries the name the person gave in the id_token, and never in the access token (#1094)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({ ...authCode, scopes: ['openid', 'profile'] });
    (
      fastify.repositories.userAttributes.listForAccount as unknown as Mock
    ).mockResolvedValue([
      {
        key: 'name',
        source: 'self_reported',
        value: 'Dot',
        verified: false,
        expiresAt: null,
      },
    ]);
    await tokenRoute(fastify);
    await ctx.handler?.(baseRequest(), createReply());

    const signed = (sign: unknown) =>
      defined((sign as Mock).mock.calls[0])[1] as Record<string, unknown>;
    expect(signed(fastify.jwtUtils.signIdToken)['name']).toBe('Dot');
    expect('name' in signed(fastify.jwtUtils.signAccessToken)).toBe(false);
  });

  it('rejects when authorization code was issued to a different client', async () => {
    const { fastify, ctx } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      id: 'authcode-uuid-1',
      oauthClientId: 'some-other-client-id',
      userId: 'user-uuid-1',
      redirectUri: 'https://app.example.com/callback',
      codeChallenge: 'challenge-value',
      scopes: ['read:foo'],
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(handler(baseRequest(), reply)).rejects.toThrow(
      InvalidGrantError
    );
  });

  it('rejects when redirect_uri does not match the authorization request', async () => {
    const { fastify, ctx } = setupAuthCodeStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(
      handler(
        baseRequest({ redirect_uri: 'https://evil.example.com/callback' }),
        reply
      )
    ).rejects.toThrow(InvalidGrantError);
  });

  describe('loopback redirect_uri port (RFC 8252 §7.3 / RFC 6749 §4.1.3, #414)', () => {
    // The authorization request may use any port on a registered loopback
    // redirect, but the code stores the URI AS REQUESTED — so the token
    // request must repeat it exactly, port included.
    const ISSUED_TO = 'http://127.0.0.1:53817/callback';

    function setupLoopbackCode() {
      const stub = setupAuthCodeStub();
      (
        stub.fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({ ...stub.authCode, redirectUri: ISSUED_TO });
      return stub;
    }

    it('exchanges the code when redirect_uri repeats the requested port', async () => {
      const { fastify, ctx } = setupLoopbackCode();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await handler(baseRequest({ redirect_uri: ISSUED_TO }), createReply());
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledOnce();
    });

    it.each([
      ['the portless registered form', 'http://127.0.0.1/callback'],
      ['another port', 'http://127.0.0.1:53818/callback'],
    ])(
      'rejects %s — only the port differs, still invalid_grant',
      async (_label, redirectUri) => {
        const { fastify, ctx } = setupLoopbackCode();
        await tokenRoute(fastify);
        const handler = ctx.handler;
        if (!handler) throw new Error('Handler missing');

        await expect(
          handler(baseRequest({ redirect_uri: redirectUri }), createReply())
        ).rejects.toThrow(InvalidGrantError);
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      }
    );
  });

  it('rejects an unknown code (invalid_grant, code_invalid)', async () => {
    const { fastify, ctx } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue(undefined);
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(handler(baseRequest(), reply)).rejects.toThrow(
      InvalidGrantError
    );
    // No token issued, and the code was never (re-)marked used.
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).not.toHaveBeenCalled();
    expect(
      fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
    ).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: 'authorization_code',
        error: 'invalid_grant',
        reason: 'code_invalid',
      },
    ]);
  });

  it('answers a code issued in another realm exactly as an unknown code (#489)', async () => {
    // Codes carry no realm column: `findByCodeIncludingUsed` joins the client
    // and filters on its realm, so a code of another realm is no row in the
    // request's — the same `undefined` an unknown code gets, and so the same
    // answer. A spent one too: its replay revokes nothing here.
    async function redeem(
      codeRealmId: string | null,
      fields: Record<string, unknown> = {}
    ) {
      emitUserEventMock.mockClear();
      const stub = setupAuthCodeStub();
      (
        stub.fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockImplementation(async (realmId: string, code: string) =>
        realmId === codeRealmId && code === 'auth-code-plain'
          ? { ...stub.authCode, ...fields }
          : undefined
      );
      await tokenRoute(stub.fastify);
      if (!stub.ctx.handler) throw new Error('Handler missing');
      const error = await stub.ctx.handler(baseRequest(), createReply()).then(
        () => undefined,
        (err: unknown) => err
      );
      // Every event but its request, which differs per run.
      const events = emitUserEventMock.mock.calls.map(([, ...rest]) => rest);
      return { fastify: stub.fastify, error, events };
    }

    const unknown = await redeem(null);
    const foreign = await redeem('realm-other');

    expect(
      foreign.fastify.repositories.authorizationCodes.findByCodeIncludingUsed
    ).toHaveBeenCalledExactlyOnceWith(REALM.id, 'auth-code-plain');
    expect(foreign.error).toBeInstanceOf(InvalidGrantError);
    expect(foreign.error).toEqual(unknown.error);
    expect(foreign.events).toEqual(unknown.events);
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_grant',
        reason: 'code_invalid',
      }),
    ]);
    expect(foreign.fastify.repositories.users.findById).not.toHaveBeenCalled();
    expect(
      foreign.fastify.repositories.authorizationCodes.markUsed
    ).not.toHaveBeenCalled();
    expect(foreign.fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();

    // Another realm's SPENT code is no replay here: unknown, and no family of
    // its realm is revoked.
    const foreignSpent = await redeem('realm-other', {
      used: true,
      usedAt: Date.now() - 1_000,
    });
    expect(foreignSpent.error).toEqual(unknown.error);
    expect(foreignSpent.events).toEqual(unknown.events);
    expect(
      foreignSpent.fastify.repositories.refreshTokens
        .revokeFamilyByAuthorizationCode
    ).not.toHaveBeenCalled();

    // The control: the same code in the request's realm is redeemed.
    const own = await redeem(REALM.id);
    expect(own.error).toBeUndefined();
    expect(own.fastify.jwtUtils.signAccessToken).toHaveBeenCalledOnce();
  });

  it('rejects an unspent code past its expiry like an unknown one, and revokes nothing', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({ ...authCode, expiresAt: Date.now() - 1 });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(baseRequest(), createReply())).rejects.toThrow(
      InvalidGrantError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).not.toHaveBeenCalled();
    expect(
      fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
    ).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: 'authorization_code',
        error: 'invalid_grant',
        reason: 'code_invalid',
      },
    ]);
  });

  describe('a second redemption of a code (OAuth 2.1 draft-17 §4.1.3, RFC 6749 §4.1.2, RFC 9700 §4.2.4)', () => {
    /** The refresh family the first redemption started. */
    const CODE_FAMILY_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42';

    /** The authorization-code stub, with the code read as spent a second ago and `fields` over it. */
    function setupSpentCode(fields: Record<string, unknown> = {}) {
      const stub = setupAuthCodeStub();
      (
        stub.fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...stub.authCode,
        used: true,
        usedAt: Date.now() - 1_000,
        ...fields,
      });
      return stub;
    }

    it('denies a replayed code with invalid_grant and revokes the refresh family it started', async () => {
      const { fastify, ctx, authCode } = setupSpentCode();
      const tx = { tx: 'replay' };
      const steps: string[] = [];
      (fastify.db.transaction as unknown as Mock).mockImplementation(
        async (cb: (tx: unknown) => Promise<unknown>) => {
          steps.push('begin');
          const result = await cb(tx);
          steps.push('commit');
          return result;
        }
      );
      (
        fastify.repositories.refreshTokens
          .revokeFamilyByAuthorizationCode as unknown as Mock
      ).mockImplementation(async () => {
        steps.push('revoke family');
        return { familyId: CODE_FAMILY_ID, revokedCount: 2 };
      });
      revokeGrantAccessTokensMock.mockImplementationOnce(async () => {
        steps.push('revoke access tokens');
        return 1;
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidGrantError
      );
      // Nothing is issued and the code is not spent again.
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).not.toHaveBeenCalled();
      // The family's revocation and its event commit together (ADR-019
      // Decision 8); the access tokens of the code and of the family go on
      // the denylist after that commit.
      expect(
        fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
      ).toHaveBeenCalledWith(authCode.id, 'code_replay', tx);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        TOKEN_REQUEST_FAILED,
        {
          grantType: 'authorization_code',
          error: 'invalid_grant',
          reason: 'code_replay',
          refreshFamilyId: CODE_FAMILY_ID,
          revokedRefreshCount: 2,
        },
        expect.objectContaining({
          tx,
          userId: 'user-uuid-1',
          clientId: 'test-client-1',
        })
      );
      // The security event of the revocation, in the same transaction (#540).
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        TOKEN_FAMILY_REVOKED,
        {
          reason: 'code_replay',
          refreshFamilyId: CODE_FAMILY_ID,
          revokedRefreshCount: 2,
        },
        expect.objectContaining({
          tx,
          userId: 'user-uuid-1',
          clientId: 'test-client-1',
        })
      );
      expect(revokeGrantAccessTokensMock).toHaveBeenCalledWith(
        fastify,
        {
          authorizationCodeId: authCode.id,
          refreshFamilyId: CODE_FAMILY_ID,
        },
        DENYLIST_OWNER
      );
      expect(steps).toEqual([
        'begin',
        'revoke family',
        'commit',
        'revoke access tokens',
      ]);
      expect(emittedData(TOKEN_ISSUED)).toEqual([]);
    });

    it('revokes the access token of a code that started no refresh family', async () => {
      const { fastify, ctx, authCode } = setupSpentCode();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidGrantError
      );
      expect(revokeGrantAccessTokensMock).toHaveBeenCalledWith(
        fastify,
        {
          authorizationCodeId: authCode.id,
          refreshFamilyId: null,
        },
        DENYLIST_OWNER
      );
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'authorization_code',
          error: 'invalid_grant',
          reason: 'code_replay',
          revokedRefreshCount: 0,
        },
      ]);
      // Nothing was revoked, so no security event (#540).
      expect(emittedData(TOKEN_FAMILY_REVOKED)).toEqual([]);
    });

    it('still answers invalid_grant when the access tokens cannot be revoked', async () => {
      const { fastify, ctx } = setupSpentCode();
      revokeGrantAccessTokensMock.mockResolvedValueOnce(undefined);
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidGrantError
      );
    });

    it('treats a replay past the code’s expiry as a replay too', async () => {
      const { fastify, ctx, authCode } = setupSpentCode({
        expiresAt: Date.now() - 1,
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidGrantError
      );
      expect(
        fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
      ).toHaveBeenCalledWith(authCode.id, 'code_replay', expect.anything());
    });

    // OAuth 2.1 draft-17 §7.5.3: whoever holds the code but not the client's
    // credentials or the verifier must not be able to end the client's tokens.
    it.each([
      [
        'a wrong code_verifier (OAuth 2.1 draft-17 §7.5.3)',
        'pkce_mismatch',
        {},
        (stub: ReturnType<typeof setupSpentCode>) =>
          (
            stub.fastify.pkceUtils.verifyCodeChallenge as unknown as Mock
          ).mockReturnValue(false),
      ],
      [
        'another client (OAuth 2.1 draft-17 §7.5.3)',
        'client_mismatch',
        {},
        (stub: ReturnType<typeof setupSpentCode>) =>
          (
            stub.fastify.repositories.authorizationCodes
              .findByCodeIncludingUsed as unknown as Mock
          ).mockResolvedValue({
            ...stub.authCode,
            used: true,
            oauthClientId: 'another-client',
          }),
      ],
      [
        'a different redirect_uri',
        'redirect_uri_mismatch',
        { redirect_uri: 'https://x.test/cb' },
      ],
      ['no redirect_uri', 'redirect_uri_missing', { redirect_uri: undefined }],
    ] as const)(
      'refuses a replay with %s and revokes nothing',
      async (
        _label,
        reason,
        body,
        arrange?: (stub: ReturnType<typeof setupSpentCode>) => void
      ) => {
        const stub = setupSpentCode();
        arrange?.(stub);
        const { fastify, ctx } = stub;
        await tokenRoute(fastify);
        const handler = ctx.handler;
        if (!handler) throw new Error('Handler missing');

        await expect(handler(baseRequest(body), createReply())).rejects.toThrow(
          InvalidGrantError
        );
        expect(
          fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          { grantType: 'authorization_code', error: 'invalid_grant', reason },
        ]);
      }
    );

    it('refuses a replay of a DPoP-bound code without its key and revokes nothing (OAuth 2.1 draft-17 §7.5.3)', async () => {
      // DPoP is off in this stub, so a code bound to a key is refused outright
      // (`dpop_disabled`), the way a proof under another key is.
      const { fastify, ctx } = setupSpentCode({ dpopJkt: 'k'.repeat(43) });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidGrantError
      );
      expect(
        fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'authorization_code',
          error: 'invalid_grant',
          reason: 'dpop_disabled',
        },
      ]);
    });

    it('refuses a replay without the proof a DPoP-bound code needs with invalid_grant, and revokes nothing (OAuth 2.1 draft-17 §7.5.3)', async () => {
      // DPoP on: an unspent code would answer invalid_dpop_proof here; a spent
      // one answers invalid_grant, as it did before spent codes were read.
      const { fastify, ctx } = setupSpentCode({ dpopJkt: 'k'.repeat(43) });
      Object.assign(fastify, { dpop: { verifyRequest: vi.fn() } });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidGrantError
      );
      expect(
        fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'authorization_code',
          error: 'invalid_grant',
          reason: 'dpop_missing_proof',
        },
      ]);
    });

    it('refuses a replay naming a resource outside the code’s binding with invalid_grant, and revokes nothing (OAuth 2.1 draft-17 §7.5.3)', async () => {
      // An unspent code answers invalid_target here; a spent one invalid_grant.
      const { fastify, ctx } = setupSpentCode({
        resource: ['https://api.example.com'],
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(
        handler(
          baseRequest({ resource: ['https://other.example.com'] }),
          createReply()
        )
      ).rejects.toThrow(InvalidGrantError);
      expect(
        fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'authorization_code',
          error: 'invalid_grant',
          reason: 'resource_outside_binding',
        },
      ]);
    });

    it('a replay for a user disabled since is still a replay, and spends nothing', async () => {
      const { fastify, ctx, authCode } = setupSpentCode();
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        id: 'user-uuid-1',
        enabled: false,
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidGrantError
      );
      expect(
        fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
      ).toHaveBeenCalledWith(authCode.id, 'code_replay', expect.anything());
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).not.toHaveBeenCalled();
    });

    it('a redemption that loses the race to a concurrent one is a replay: invalid_grant, family revoked', async () => {
      // Models the concurrent-redemption window: a code passes the lookup (it
      // was still unspent when read), but a parallel exchange spent it first,
      // so the atomic markUsed CAS (`WHERE used = false`) matches no row and
      // throws NotFoundError. No second token for the same code; the family
      // the winner started is revoked once the losing transaction is over.
      const { fastify, ctx, authCode } = setupAuthCodeStub();
      let transactions = 0;
      let open: number | undefined;
      (fastify.db.transaction as unknown as Mock).mockImplementation(
        async (cb: (tx: unknown) => Promise<unknown>) => {
          transactions += 1;
          open = transactions;
          try {
            return await cb({ tx: transactions });
          } finally {
            open = undefined;
          }
        }
      );
      (
        fastify.repositories.authorizationCodes.markUsed as unknown as Mock
      ).mockRejectedValue(
        new NotFoundError('AuthorizationCode', 'authcode-uuid-1')
      );
      const revokedInTransaction: (number | undefined)[] = [];
      (
        fastify.repositories.refreshTokens
          .revokeFamilyByAuthorizationCode as unknown as Mock
      ).mockImplementation(async () => {
        revokedInTransaction.push(open);
        return { familyId: CODE_FAMILY_ID, revokedCount: 2 };
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      // RFC 6749 §5.2 `invalid_grant` with the usual wording: not a 404
      // naming the row (#513).
      const refused = await handler(baseRequest(), createReply()).catch(
        (error: unknown) => error
      );
      expect(refused).toBeInstanceOf(InvalidGrantError);
      expect(refused).toMatchObject({
        errorDescription: 'Invalid or expired authorization code',
      });
      // Signed before the transaction (#1248), the lost race's token is
      // discarded: never recorded, never answered.
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledTimes(1);
      expect(recordGrantAccessTokenMock).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
      expect(
        fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
      ).toHaveBeenCalledWith(authCode.id, 'code_replay', { tx: 2 });
      // In a transaction of its own after the losing one, so the winner's
      // family is committed.
      expect(revokedInTransaction).toEqual([2]);
      expect(revokeGrantAccessTokensMock).toHaveBeenCalledWith(
        fastify,
        {
          authorizationCodeId: authCode.id,
          refreshFamilyId: CODE_FAMILY_ID,
        },
        DENYLIST_OWNER
      );
      expect(emittedData(TOKEN_ISSUED)).toEqual([]);
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'authorization_code',
          error: 'invalid_grant',
          reason: 'code_replay',
          refreshFamilyId: CODE_FAMILY_ID,
          revokedRefreshCount: 2,
        },
      ]);
    });

    it('a failure other than a lost compare-and-set is not a replay', async () => {
      const { fastify, ctx } = setupAuthCodeStub();
      (
        fastify.repositories.authorizationCodes.markUsed as unknown as Mock
      ).mockRejectedValue(new Error('connection lost'));
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(handler(baseRequest(), createReply())).rejects.toThrow(
        'connection lost'
      );
      expect(
        fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
      ).not.toHaveBeenCalled();
    });
  });

  it('links the refresh token the exchange starts to the code', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ authorizationCodeId: authCode.id }),
      expect.anything()
    );
  });

  // ADR-017 Decision 10: a second redemption revokes the access token too, so
  // it is recorded against the code and the family it starts, before the
  // redemption commits.
  it('records the access token against the code and the family it starts, inside the redemption', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    let open = false;
    (fastify.db.transaction as unknown as Mock).mockImplementation(
      async (cb: (tx: unknown) => Promise<unknown>) => {
        open = true;
        try {
          return await cb({ tx: 'redemption' });
        } finally {
          open = false;
        }
      }
    );
    const recordedInTransaction: boolean[] = [];
    recordGrantAccessTokenMock.mockImplementationOnce(async () => {
      recordedInTransaction.push(open);
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    const [family] = defined(
      (fastify.repositories.refreshTokens.create as unknown as Mock).mock
        .calls[0]
    );
    expect(recordGrantAccessTokenMock).toHaveBeenCalledWith(
      fastify,
      'signed.jwt.token',
      {
        authorizationCodeId: authCode.id,
        refreshFamilyId: (family as { familyId: string }).familyId,
      }
    );
    expect(recordedInTransaction).toEqual([true]);
  });

  it('records the access token against the code alone when no refresh family starts', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue(undefined);
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(recordGrantAccessTokenMock).toHaveBeenCalledWith(
      fastify,
      'signed.jwt.token',
      {
        authorizationCodeId: authCode.id,
        refreshFamilyId: null,
      }
    );
  });

  // ADR-017 Decision 10: whether the parameter is needed depends on the code,
  // so a missing value is a mismatch (RFC 6749 §5.2 invalid_grant), not a
  // malformed request.
  it.each([
    ['without redirect_uri', { redirect_uri: undefined }],
    [
      'with an empty redirect_uri (RFC 6749 §3.2: treated as omitted)',
      { redirect_uri: '' },
    ],
  ])(
    'answers a browser code presented %s with invalid_grant and leaves the code unspent',
    async (_label, body) => {
      const { fastify, ctx } = setupAuthCodeStub();
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      const refused = await handler(baseRequest(body), createReply()).catch(
        (error: unknown) => error
      );
      expect(refused).toBeInstanceOf(InvalidGrantError);
      // Says what to send: a client written for OAuth 2.1 alone leaves the
      // parameter out (the caller has already authenticated).
      expect(refused).toMatchObject({
        errorDescription: 'redirect_uri is required for this code',
      });
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'authorization_code',
          error: 'invalid_grant',
          reason: 'redirect_uri_missing',
        },
      ]);
    }
  );

  describe('a code of the authorization challenge endpoint (ADR-017 Decision 10, #664)', () => {
    const CHALLENGE_REDIRECT_URI = 'com.example.notes:/callback';

    /**
     * The stub of a challenge code: no redirect URI, the challenge request's
     * own as `code`'s `challengeRedirectUri` says, PKCE-bound unless `code`
     * says otherwise. Its client is an operator-flagged `native_backend`
     * client that authenticates with `private_key_jwt`, with PKCE as
     * `pkceRequired` says.
     */
    function challengeStub(
      code: Record<string, unknown> = {},
      pkceRequired = true
    ) {
      const stub = setupAuthCodeStub();
      const { fastify, client, authCode } = stub;
      Object.assign(client, keyedClient({}), {
        firstPartyProfile: 'native_backend',
        firstPartyPolicy: {
          flows: ['login'],
          email_code_after_password: false,
          pkce_required: pkceRequired,
        },
        developerId: null,
        dynamicRegisteredAt: null,
        metadata: null,
        isAgent: false,
      });
      const challengeCode = {
        ...authCode,
        issuedVia: 'authorization_challenge',
        redirectUri: null,
        challengeRedirectUri: null,
        authTime: 1_700_000_000_000,
        amr: ['pwd'],
        ...code,
      };
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue(challengeCode);
      return { ...stub, authCode: challengeCode };
    }

    /** A token request of the native backend, its body as `overrides` says. */
    async function challengeRequest(
      overrides: Partial<Record<string, unknown>> = {}
    ) {
      return baseRequest({
        redirect_uri: undefined,
        ...(await assertionOf('test-client-1')),
        ...overrides,
      });
    }

    it.each([
      ['without redirect_uri', {}, {}],
      ['with an empty redirect_uri', {}, { redirect_uri: '' }],
      [
        'without the redirect_uri its challenge request carried',
        { challengeRedirectUri: CHALLENGE_REDIRECT_URI },
        {},
      ],
      [
        'with the redirect_uri its challenge request carried',
        { challengeRedirectUri: CHALLENGE_REDIRECT_URI },
        { redirect_uri: CHALLENGE_REDIRECT_URI },
      ],
    ])('redeems a challenge code %s', async (_label, code, body) => {
      const { fastify, ctx } = challengeStub(code);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(
        await challengeRequest(body),
        createReply()
      );

      expect(result).toMatchObject({ access_token: 'signed.jwt.token' });
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([]);
    });

    it('puts the auth_time and amr the code records in the access token (RFC 9068 §2.2.1)', async () => {
      const { fastify, ctx } = challengeStub();
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(await challengeRequest(), createReply());

      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ authTime: 1_700_000_000_000, amr: ['pwd'] })
      );
    });

    it.each([
      [
        'a redirect_uri, where its challenge request carried none',
        {},
        { redirect_uri: CHALLENGE_REDIRECT_URI },
      ],
      [
        'another redirect_uri than its challenge request carried',
        { challengeRedirectUri: CHALLENGE_REDIRECT_URI },
        { redirect_uri: 'com.example.notes:/other' },
      ],
      [
        'the registered redirect URI of the redirect flow',
        {},
        { redirect_uri: 'https://app.example.com/callback' },
      ],
    ])(
      'refuses a challenge code presented with %s, with invalid_grant, and leaves it unspent',
      async (_label, code, body) => {
        const { fastify, ctx } = challengeStub(code);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const refused = await ctx
          .handler(await challengeRequest(body), createReply())
          .catch((error: unknown) => error);

        expect(refused).toBeInstanceOf(InvalidGrantError);
        expect(refused).toMatchObject({
          errorDescription: 'Invalid or expired authorization code',
        });
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(
          fastify.repositories.authorizationCodes.markUsed
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'authorization_code',
            error: 'invalid_grant',
            reason: 'redirect_uri_mismatch',
          },
        ]);
      }
    );

    describe('bound to a DPoP key (FiPA draft-04 §9.5.1, RFC 9449, #716)', () => {
      /** The service of DPOP_ENABLED=true, whose verifier answers as `verdict` says. */
      function dpopOn(fastify: FastifyInstance, verdict: () => string) {
        const verifyRequest = vi.fn(async () => ({
          thumbprint: verdict(),
          nextNonce: 'next-1',
        }));
        Object.assign(fastify, {
          dpop: { algorithms: ['ES256'], verifyRequest },
        });
        return verifyRequest;
      }

      async function provedRequest() {
        const request = await challengeRequest();
        return {
          ...request,
          headers: { ...request.headers, dpop: 'eyJ.proof' },
        };
      }

      const JKT_A = 'A'.repeat(43);
      const JKT_B = 'B'.repeat(43);

      it('redeems it with a proof of its key: cnf.jkt, token_type DPoP (RFC 9449 §5) and the next nonce (§8.2)', async () => {
        const { fastify, ctx } = challengeStub({ dpopJkt: JKT_A });
        const verifyRequest = dpopOn(fastify, () => JKT_A);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');
        const reply = createReply();
        const header = vi.spyOn(reply, 'header');

        const result = await ctx.handler(await provedRequest(), reply);

        expect(result).toMatchObject({ token_type: 'DPoP' });
        expect(verifyRequest).toHaveBeenCalledWith(
          expect.anything(),
          expect.objectContaining({ requireNonce: true })
        );
        expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
          IN_REQUEST_REALM,
          expect.objectContaining({ cnf: { jkt: JKT_A } })
        );
        expect(header).toHaveBeenCalledWith('DPoP-Nonce', 'next-1');
        // A confidential client's refresh token stays bound to the client (RFC 9449 §5).
        expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
          expect.objectContaining({ cnfJkt: null }),
          expect.anything()
        );
      });

      it('refuses it with a proof of another key, and leaves the code unspent', async () => {
        const { fastify, ctx } = challengeStub({ dpopJkt: JKT_A });
        dpopOn(fastify, () => JKT_B);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        await expect(
          ctx.handler(await provedRequest(), createReply())
        ).rejects.toBeInstanceOf(InvalidDpopProofError);
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(
          fastify.repositories.authorizationCodes.markUsed
        ).not.toHaveBeenCalled();
      });

      it('answers a proof without a nonce use_dpop_nonce, and leaves the code unspent (RFC 9449 §8)', async () => {
        const { fastify, ctx } = challengeStub({ dpopJkt: JKT_A });
        dpopOn(fastify, () => {
          throw new DpopProofError('nonce-required', 'fresh-1');
        });
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const refused = await ctx
          .handler(await provedRequest(), createReply())
          .catch((error: unknown) => error);

        expect(refused).toBeInstanceOf(UseDpopNonceError);
        expect(refused).toMatchObject({ nonce: 'fresh-1' });
        expect(
          fastify.repositories.authorizationCodes.markUsed
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          expect.objectContaining({ error: 'use_dpop_nonce' }),
        ]);
      });
    });

    it('still checks the PKCE verifier of a PKCE-bound challenge code', async () => {
      const { fastify, ctx } = challengeStub();
      (
        fastify.pkceUtils.verifyCodeChallenge as unknown as Mock
      ).mockReturnValue(false);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const refused = await ctx
        .handler(await challengeRequest(), createReply())
        .catch((error: unknown) => error);

      expect(refused).toBeInstanceOf(InvalidGrantError);
      expect(fastify.pkceUtils.verifyCodeChallenge).toHaveBeenCalledWith(
        'verifier-value',
        'challenge-value'
      );
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'authorization_code',
          error: 'invalid_grant',
          reason: 'pkce_mismatch',
        },
      ]);
    });

    describe('minted without PKCE, for a client whose operator set pkce_required false (Decision 2)', () => {
      /** A body the route's schema refused for want of a `code_verifier`. */
      const SCHEMA_REFUSAL = Object.assign(
        new Error('body/code_verifier Required'),
        {
          statusCode: 400,
          validation: [{ instancePath: '/code_verifier', message: 'Required' }],
        }
      );

      /** The request as the route hands it over: the raw body, the schema's refusal attached. */
      async function refusedRequest(
        overrides: Partial<Record<string, unknown>> = {}
      ) {
        const request = await challengeRequest({
          code_verifier: undefined,
          ...overrides,
        });
        const body = Object.fromEntries(
          Object.entries(request.body).filter(
            ([, value]) => value !== undefined
          )
        );
        return { ...request, body, validationError: SCHEMA_REFUSAL };
      }

      it('redeems it without a code_verifier, bound to the client alone, in a production realm', async () => {
        const { fastify, ctx } = challengeStub({ codeChallenge: null }, false);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const result = await ctx.handler(await refusedRequest(), createReply());

        expect(result).toMatchObject({ access_token: 'signed.jwt.token' });
        expect(fastify.pkceUtils.verifyCodeChallenge).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([]);
      });

      it('refuses it once the client’s operator switched PKCE back on, and leaves it unspent', async () => {
        const { fastify, ctx } = challengeStub({ codeChallenge: null }, true);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const refused = await ctx
          .handler(await refusedRequest(), createReply())
          .catch((error: unknown) => error);

        expect(refused).toBeInstanceOf(InvalidGrantError);
        expect(
          fastify.repositories.authorizationCodes.markUsed
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'authorization_code',
            error: 'invalid_grant',
            reason: 'pkce_required',
          },
        ]);
      });

      it('refuses a code_verifier presented for it as a downgrade (RFC 9700 §4.5)', async () => {
        const { fastify, ctx } = challengeStub({ codeChallenge: null }, false);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const refused = await ctx
          .handler(await challengeRequest(), createReply())
          .catch((error: unknown) => error);

        expect(refused).toBeInstanceOf(InvalidGrantError);
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'authorization_code',
            error: 'invalid_grant',
            reason: 'pkce_downgrade',
          },
        ]);
      });

      it.each([
        ['a PKCE-bound challenge code', { codeChallenge: 'challenge-value' }],
        [
          'a code of the redirect flow',
          {
            issuedVia: 'authorize',
            redirectUri: 'https://app.example.com/callback',
            codeChallenge: 'challenge-value',
          },
        ],
        // A row no release writes: it is still no exception.
        [
          'a code of the redirect flow with no challenge',
          {
            issuedVia: 'authorize',
            redirectUri: 'https://app.example.com/callback',
            codeChallenge: null,
          },
        ],
      ])(
        'throws the schema’s own refusal for %s presented without a code_verifier, and spends no code',
        async (_label, code) => {
          const { fastify, ctx } = challengeStub(code, false);
          await tokenRoute(fastify);
          if (!ctx.handler) throw new Error('Handler missing');

          const refused = await ctx
            .handler(await refusedRequest(), createReply())
            .catch((error: unknown) => error);

          expect(refused).toBe(SCHEMA_REFUSAL);
          expect(
            fastify.repositories.authorizationCodes.markUsed
          ).not.toHaveBeenCalled();
          expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([]);
        }
      );

      it('throws the schema’s own refusal when the code cannot be read, as before the read existed', async () => {
        const { fastify, ctx } = challengeStub({ codeChallenge: null }, false);
        (
          fastify.repositories.authorizationCodes
            .findByCodeIncludingUsed as unknown as Mock
        ).mockRejectedValue(new Error('connection terminated'));
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        await expect(
          ctx.handler(await refusedRequest(), createReply())
        ).rejects.toBe(SCHEMA_REFUSAL);
        expect(
          fastify.repositories.authorizationCodes.markUsed
        ).not.toHaveBeenCalled();
      });

      it('throws the schema’s own refusal for a code it does not know, and for a body with another fault, without reading a code for the latter', async () => {
        const unknown = challengeStub({ codeChallenge: null }, false);
        (
          unknown.fastify.repositories.authorizationCodes
            .findByCodeIncludingUsed as unknown as Mock
        ).mockResolvedValue(undefined);
        await tokenRoute(unknown.fastify);
        if (!unknown.ctx.handler) throw new Error('Handler missing');
        await expect(
          unknown.ctx.handler(await refusedRequest(), createReply())
        ).rejects.toBe(SCHEMA_REFUSAL);

        const malformed = challengeStub({ codeChallenge: null }, false);
        await tokenRoute(malformed.fastify);
        if (!malformed.ctx.handler) throw new Error('Handler missing');
        for (const fault of [
          { code_verifier: 'short' },
          { code_verifier: '' },
          { code: '' },
        ]) {
          await expect(
            malformed.ctx.handler(await refusedRequest(fault), createReply())
          ).rejects.toBe(SCHEMA_REFUSAL);
        }
        expect(
          malformed.fastify.repositories.authorizationCodes
            .findByCodeIncludingUsed
        ).not.toHaveBeenCalled();
      });
    });
  });

  it('marks the authorization code used before issuing tokens (single-use)', async () => {
    // The route MUST consume the code via markUsed (the atomic CAS that makes a
    // replay of the same code fail on the second exchange — see the repository
    // integration test for the race). Assert the consume happens AND precedes
    // the record of the token on a successful exchange: the tokens are signed
    // before the transaction (#1248), and none is recorded or answered unless
    // the code was spent.
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await handler(baseRequest(), reply);

    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(authCode.id, expect.anything());
    const markUsedOrder = (
      fastify.repositories.authorizationCodes.markUsed as unknown as Mock
    ).mock.invocationCallOrder[0];
    const recordOrder = defined(
      recordGrantAccessTokenMock.mock.invocationCallOrder[0]
    );
    expect(markUsedOrder).toBeLessThan(recordOrder);
  });

  it('spends the code and stores the refresh token in one transaction', async () => {
    // A logout or consent revocation landing between the two would find the
    // code already used and no refresh token to revoke yet (see the repository
    // integration test for the race). Both writes must carry the tx handle of
    // the same fastify.db.transaction call.
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    const tx = { tx: true };
    (fastify.db.transaction as unknown as Mock).mockImplementation(
      async (cb: (tx: unknown) => Promise<unknown>) => cb(tx)
    );
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(baseRequest(), createReply());

    expect(fastify.db.transaction).toHaveBeenCalledTimes(1);
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(authCode.id, tx);
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.anything(),
      tx
    );
    // The token.issued event commits with the redemption, or neither does.
    expect(emitUserEventMock).toHaveBeenCalledTimes(1);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_ISSUED,
      {
        grantType: 'authorization_code',
        scopes: ['read:foo'],
        audience: ['https://api.example.com'],
        expiresIn: 900,
        refreshFamilyId: expect.any(String),
      },
      expect.objectContaining({
        tx,
        realmId: 'realm-1',
        userId: 'user-uuid-1',
        clientId: 'test-client-1',
        actor: 'client',
      })
    );
  });

  it('signs before the redemption transaction opens, so a signing failure spends nothing and records none (#1248)', async () => {
    // token.issued records tokens that exist. Signed before the transaction,
    // so a hybrid token waiting on the signing pool holds no database
    // connection, a token that cannot be signed leaves the code unspent and
    // commits no token.issued.
    const { fastify, ctx } = setupAuthCodeStub();
    let open = false;
    (fastify.db.transaction as unknown as Mock).mockImplementation(
      async (cb: (tx: unknown) => Promise<unknown>) => {
        open = true;
        try {
          return await cb({ tx: true });
        } finally {
          open = false;
        }
      }
    );
    const signedInTransaction: boolean[] = [];
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockImplementation(
      async () => {
        signedInTransaction.push(open);
        throw new Error('signing failed');
      }
    );
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(baseRequest(), createReply())).rejects.toThrow();
    expect(signedInTransaction).toEqual([false]);
    expect(fastify.db.transaction).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_ISSUED)).toEqual([]);
  });

  it('rejects when PKCE verification fails', async () => {
    const { fastify, ctx } = setupAuthCodeStub();
    (fastify.pkceUtils.verifyCodeChallenge as unknown as Mock).mockReturnValue(
      false
    );
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(handler(baseRequest(), reply)).rejects.toThrow(
      InvalidGrantError
    );
  });

  // A refusal that burns the code and loses the compare-and-set to a
  // concurrent request finds the code burned already: the refusal stands as
  // it is, and nothing is revoked as a replay.
  it('answers invalid_grant for a disabled user when the code it burns was spent meanwhile', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-uuid-1',
      email: 'u@example.com',
      emailVerified: true,
      enabled: false,
    });
    (
      fastify.repositories.authorizationCodes.markUsed as unknown as Mock
    ).mockRejectedValue(
      new NotFoundError('AuthorizationCode', 'authcode-uuid-1')
    );
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const refused = await handler(baseRequest(), createReply()).catch(
      (error: unknown) => error
    );
    expect(refused).toBeInstanceOf(InvalidGrantError);
    expect(refused).toMatchObject({
      errorDescription: 'Invalid or expired authorization code',
    });
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(authCode.id);
    expect(
      fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
    ).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: 'authorization_code',
        error: 'invalid_grant',
        reason: 'user_disabled',
      },
    ]);
  });

  it("answers invalid_scope for the agent's cap when the code it burns was spent meanwhile", async () => {
    const { fastify, ctx, client, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...client,
      isAgent: true,
      maxAgentMode: 'readonly',
    });
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({ ...authCode, scopes: ['read:foo', 'agent:exec'] });
    (
      fastify.repositories.authorizationCodes.markUsed as unknown as Mock
    ).mockRejectedValue(
      new NotFoundError('AuthorizationCode', 'authcode-uuid-1')
    );
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(baseRequest(), createReply())).rejects.toThrow(
      InvalidScopeError
    );
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(authCode.id);
    expect(
      fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode
    ).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: 'authorization_code',
        error: 'invalid_scope',
        reason: 'scope_exceeds_agent_mode',
      },
    ]);
  });

  it('lets a failure other than a lost compare-and-set through when burning a code', async () => {
    const { fastify, ctx } = setupAuthCodeStub();
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-uuid-1',
      enabled: false,
    });
    const lost = new Error('connection lost');
    (
      fastify.repositories.authorizationCodes.markUsed as unknown as Mock
    ).mockRejectedValue(lost);
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(baseRequest(), createReply())).rejects.toBe(lost);
    // Only the catch-all's server_error is recorded, not the refusal's reason.
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      { grantType: 'authorization_code', error: 'server_error' },
    ]);
  });

  // RFC 9700 §4.14: a user disabled between code issuance and redemption gets
  // no tokens — the same gate the refresh, exchange and jwt-bearer grants apply.
  it('rejects a code whose user has been disabled (invalid_grant, no tokens)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-uuid-1',
      email: 'u@example.com',
      emailVerified: true,
      enabled: false,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(baseRequest(), createReply())).rejects.toThrow(
      InvalidGrantError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    // The code is still burned, so the exchange cannot be retried.
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(authCode.id);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'authorization_code',
        error: 'invalid_grant',
        reason: 'user_disabled',
      },
      expect.objectContaining({
        userId: 'user-uuid-1',
        clientId: 'test-client-1',
      })
    );
  });

  // A code issued before the account was last disabled stays refused after it
  // is enabled again, with the answer a disabled user's code gets.
  it('rejects a code issued before its user was last disabled, as for a disabled user (invalid_grant, #748)', async () => {
    const notValidBefore = Date.now() - 60_000;
    const redeem = async (enabled: boolean) => {
      const { fastify, ctx, authCode, user } = setupAuthCodeStub();
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({ ...authCode, createdAt: notValidBefore - 60_000 });
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        ...user,
        enabled,
        notValidBefore,
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');
      const refused = await handler(baseRequest(), createReply()).catch(
        (error: unknown) => error
      );
      return { fastify, authCode, user, refused };
    };

    const disabled = await redeem(false);
    emitUserEventMock.mockClear();
    const { fastify, authCode, user, refused } = await redeem(true);

    expect(refused).toBeInstanceOf(InvalidGrantError);
    expect(refused).toMatchObject({
      errorDescription: 'Invalid or expired authorization code',
    });
    expect(wireAnswer(refused)).toEqual(wireAnswer(disabled.refused));
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    // The code is still burned, so the exchange cannot be retried.
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(authCode.id);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'authorization_code',
        error: 'invalid_grant',
        reason: 'issued_before_disablement',
      },
      expect.objectContaining({ userId: user.id, clientId: 'test-client-1' })
    );
  });

  it('redeems a code issued after its user was last disabled and enabled again (#748)', async () => {
    const notValidBefore = Date.now() - 600_000;
    const { fastify, ctx, authCode, user } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({ ...authCode, createdAt: notValidBefore + 60_000 });
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      ...user,
      notValidBefore,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(baseRequest(), createReply())).resolves.toMatchObject({
      access_token: 'signed.jwt.token',
      refresh_token: 'refresh-token-plain',
    });
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([]);
  });

  // A disablement that commits while the account is being read is not seen
  // by the read: the family it starts counts from before the read, so it
  // cannot postdate that disablement's time.
  it('starts the refresh family at the time taken before the account is read (#748)', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const { fastify, ctx, user } = setupAuthCodeStub();
      const beforeRead = Date.now();
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockImplementation(async () => {
        // The read waits, on the disabling transaction's row lock say, while
        // the clock moves on.
        vi.setSystemTime(Date.now() + 5_000);
        return user;
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');

      await expect(
        handler(baseRequest(), createReply())
      ).resolves.toMatchObject({
        refresh_token: 'refresh-token-plain',
      });
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ familyCreatedAt: beforeRead }),
        expect.anything()
      );
    } finally {
      vi.useRealTimers();
    }
  });

  // A code the previous release minted after the account was enabled again,
  // from a session older than the disablement: the sign-in behind it counts.
  it('rejects a new code minted from a sign-in older than the last disablement (#748)', async () => {
    const notValidBefore = Date.now() - 600_000;
    const { fastify, ctx, authCode, user } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      authTime: notValidBefore - 60_000,
      createdAt: notValidBefore + 60_000,
    });
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      ...user,
      notValidBefore,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(baseRequest(), createReply())).rejects.toBeInstanceOf(
      InvalidGrantError
    );
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(authCode.id);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_grant',
        reason: 'issued_before_disablement',
      }),
    ]);
  });

  // A code issued to the client before its last suspension does not come back
  // when the suspension lifts (#1111): the code's own creation decides, not
  // the sign-in behind it.
  it('rejects a code issued to its client before the client was last suspended (#1111)', async () => {
    const suspendedAt = Date.now() - 600_000;
    const redeem = async (createdAt: number, authTime: number) => {
      const { fastify, ctx, client, authCode } = setupAuthCodeStub();
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        ...client,
        notValidBefore: suspendedAt,
      });
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({ ...authCode, authTime, createdAt });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');
      emitUserEventMock.mockClear();
      const outcome = await handler(baseRequest(), createReply()).catch(
        (error: unknown) => error
      );
      return { fastify, authCode, outcome };
    };

    const before = await redeem(suspendedAt - 60_000, suspendedAt - 120_000);
    expect(before.outcome).toBeInstanceOf(InvalidGrantError);
    expect(
      before.fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(before.authCode.id);
    expect(before.fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_grant',
        reason: 'issued_before_client_suspension',
      }),
    ]);

    // A code minted after the lift, from a sign-in older than the suspension:
    // the sign-in is the account's, and the client's suspension ended none.
    const after = await redeem(suspendedAt + 60_000, suspendedAt - 120_000);
    expect(after.outcome).toMatchObject({ access_token: expect.any(String) });
  });

  // ADR-007 §2 (#184): the authorization_code grant enforces the agent's
  // CURRENT cap, like every other grant. A code approved under agent:exec must
  // not redeem into agent:exec after the operator lowers the cap.
  it("rejects a code whose agent scope exceeds the client's current max_agent_mode", async () => {
    const { fastify, ctx, client, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...client,
      isAgent: true,
      maxAgentMode: 'readonly',
    });
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      scopes: ['read:foo', 'agent:exec'],
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(baseRequest(), createReply())).rejects.toThrow(
      InvalidScopeError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'authorization_code',
        error: 'invalid_scope',
        reason: 'scope_exceeds_agent_mode',
      },
      expect.objectContaining({ userId: 'user-uuid-1' })
    );
    // The code is burned all the same: a client cannot narrow a code, so it
    // goes back through /oauth/authorize.
    expect(
      fastify.repositories.authorizationCodes.markUsed
    ).toHaveBeenCalledWith(authCode.id);
  });

  it('rejects with invalid_grant, as for a disabled user, when the user bound to the code cannot be found', async () => {
    const { fastify, ctx } = setupAuthCodeStub();
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue(
      null
    );
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    // The answer does not tell a deleted account from a disabled one (#513);
    // the event's reason does.
    await expect(handler(baseRequest(), reply)).rejects.toBeInstanceOf(
      InvalidGrantError
    );
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.request_failed:v1-rc.0',
      expect.objectContaining({
        error: 'invalid_grant',
        reason: 'user_not_found',
      }),
      expect.anything()
    );
  });

  it('rejects with unauthorized_client when the client is not authorized for the authorization_code grant', async () => {
    const { fastify, ctx } = setupAuthCodeStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      id: 'client-uuid-ac-1',
      clientId: 'test-client-1',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(handler(baseRequest(), reply)).rejects.toThrow(
      UnauthorizedClientError
    );
  });

  it('issues access token with aud = resource bound to the auth code (RFC 8707)', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    // Simulate the authorize step having stored `resource` on the auth code.
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      resource: ['https://api.example.com/v1'],
    });
    // The user remembered the consent for that resource, so a family starts.
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-uuid-1',
      scopes: ['read:foo'],
      resourceScopes: { 'https://api.example.com/v1': ['read:foo'] },
      revokedAt: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await handler(baseRequest(), reply);

    const signArg = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1];
    expect(signArg.aud).toBe('https://api.example.com/v1');
    const rtArg = defined(
      (fastify.repositories.refreshTokens.create as unknown as Mock).mock
        .calls[0]
    )[0];
    expect(rtArg.resource).toEqual(['https://api.example.com/v1']);
  });

  it('rejects authorization_code exchange when request resource is outside code binding', async () => {
    const { fastify, ctx, authCode } = setupAuthCodeStub();
    (
      fastify.repositories.authorizationCodes
        .findByCodeIncludingUsed as unknown as Mock
    ).mockResolvedValue({
      ...authCode,
      resource: ['https://api.example.com/v1'],
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    // Client tries to request a different resource at token time — must fail
    // with RFC 8707 §2.2 `invalid_target` (not invalid_grant).
    await expect(
      handler(baseRequest({ resource: ['https://api2.example.com/v1'] }), reply)
    ).rejects.toThrow(InvalidTargetError);
  });

  describe('a QAuth API audience (#509)', () => {
    const ACCOUNT_AUDIENCE = 'urn:qauth:aud:account:v1-rc.1';

    it('is refused with invalid_target when the code binds one the client does not list', async () => {
      const { fastify, ctx, authCode } = setupAuthCodeStub();
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...authCode,
        resource: [ACCOUNT_AUDIENCE],
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(ctx.handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidTargetError
      );
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
      // Not spent, like a `resource` outside the binding: the client may redeem
      // the code again with a `resource` that names no such audience.
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).not.toHaveBeenCalled();
    });

    it('is the token audience when the client lists it', async () => {
      const { fastify, ctx, client, authCode } = setupAuthCodeStub();
      client.audience = ['https://api.example.com', ACCOUNT_AUDIENCE];
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...authCode,
        resource: [ACCOUNT_AUDIENCE],
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(baseRequest(), createReply());
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: ACCOUNT_AUDIENCE })
      );
    });

    // #663: the account API finds the browser session behind its token,
    // which a recovery code's sign-in says it took, through the token's sid.
    it('carries the code’s browser session as sid on the account API’s token alone', async () => {
      const sid = '0199f9a1-0000-7000-8000-000000000663';
      const { fastify, ctx, client, authCode } = setupAuthCodeStub();
      client.audience = ['https://api.example.com', ACCOUNT_AUDIENCE];
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...authCode,
        resource: [ACCOUNT_AUDIENCE],
        sessionId: sid,
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(baseRequest(), createReply());
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: ACCOUNT_AUDIENCE, sid })
      );
    });

    it.each([
      ['another audience', ['https://api.example.com'], 'session'],
      [
        'the account audience beside another',
        [ACCOUNT_AUDIENCE, 'https://api.example.com'],
        'session',
      ],
      ['no browser session behind the code', [ACCOUNT_AUDIENCE], null],
    ])(
      'gives no sid to a token for %s (#549, #663)',
      async (_label, resource, session) => {
        const sid = '0199f9a1-0000-7000-8000-000000000664';
        const { fastify, ctx, client, authCode } = setupAuthCodeStub();
        client.audience = ['https://api.example.com', ACCOUNT_AUDIENCE];
        (
          fastify.repositories.authorizationCodes
            .findByCodeIncludingUsed as unknown as Mock
        ).mockResolvedValue({
          ...authCode,
          resource,
          sessionId: session === null ? null : sid,
        });
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        await ctx.handler(baseRequest(), createReply());
        const [, accessClaims] = defined(
          (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
        );
        expect(Object.hasOwn(accessClaims as object, 'sid')).toBe(false);
        expect(JSON.stringify(accessClaims)).not.toContain(sid);
      }
    );

    // #509: a family audience reaches a user's token only when a `resource`
    // named it, so the consent the user gave covers it.
    it("is left out of the client's default audience when the code binds no resource", async () => {
      const { fastify, ctx, client } = setupAuthCodeStub();
      client.audience = ['https://api.example.com', ACCOUNT_AUDIENCE];
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(baseRequest(), createReply());
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: 'https://api.example.com' })
      );
    });

    it('falls back to the client id when the family audience is all the client lists', async () => {
      const { fastify, ctx, client } = setupAuthCodeStub();
      client.audience = [ACCOUNT_AUDIENCE];
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(baseRequest(), createReply());
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: client.clientId })
      );
    });

    it('is matched exactly: another spelling of a listed audience is still refused', async () => {
      const { fastify, ctx, client, authCode } = setupAuthCodeStub();
      client.audience = [ACCOUNT_AUDIENCE];
      (
        fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        ...authCode,
        resource: ['URN:qauth:aud:account:v1-rc.1'],
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(ctx.handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidTargetError
      );
    });
  });

  it('authenticates a public client (token_endpoint_auth_method=none) by client_id alone', async () => {
    // PKCE-capable public client — OAuth 2.1 §4.1.3. No client_secret sent;
    // PKCE code_verifier + client_id is sufficient to bind the code to the
    // client. Previously failed with invalid_client because the token route
    // only accepted the public-client path for refresh_token.
    const { fastify, ctx } = setupAuthCodeStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      id: 'client-uuid-ac-1',
      clientId: 'test-client-1',
      clientSecretHash: null,
      enabled: true,
      grantTypes: ['authorization_code', 'refresh_token'],
      scopes: ['read:foo'],
      audience: null,
      tokenEndpointAuthMethod: 'none',
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const request = baseRequest({ client_secret: undefined });
    // No Authorization header, no client_secret — just client_id + PKCE verifier.
    const reply = createReply();
    const result = (await handler(request, reply)) as Record<string, unknown>;

    expect(result['access_token']).toBe('signed.jwt.token');
    expect(result['refresh_token']).toBe('refresh-token-plain');
    // Password hasher MUST NOT have been called — public client, no secret to verify.
    expect(
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).not.toHaveBeenCalled();
  });
  describe('a registered resource that asks for RS256 (#1177)', () => {
    function rsaCodeStub(resource: string[], keyHeld = true, listed = true) {
      const stub = setupAuthCodeStub();
      withRsaResource(stub.fastify, keyHeld);
      (
        stub.fastify.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({ ...stub.authCode, resource });
      if (listed) listingResources(stub.fastify);
      return stub;
    }

    it('signs the token for the resource the code binds with RS256', async () => {
      const { fastify, ctx } = rsaCodeStub([RSA_RESOURCE]);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(baseRequest(), createReply());
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledExactlyOnceWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: RSA_RESOURCE }),
        { algorithm: 'RS256' }
      );
    });

    it('refuses a code bound to audiences of different algorithms, and leaves it unspent', async () => {
      const { fastify, ctx } = rsaCodeStub([
        RSA_RESOURCE,
        'https://api2.example.com/v1',
      ]);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(ctx.handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidTargetError
      );
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        conflictEvent('authorization_code'),
      ]);

      // Redeemed for one of them, it is issued.
      await ctx.handler(
        baseRequest({ resource: [RSA_RESOURCE] }),
        createReply()
      );
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledExactlyOnceWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: RSA_RESOURCE }),
        { algorithm: 'RS256' }
      );
    });

    it('refuses a client whose audience does not list the resource, leaving the code unspent', async () => {
      const { fastify, ctx } = rsaCodeStub([RSA_RESOURCE], true, false);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(ctx.handler(baseRequest(), createReply())).rejects.toThrow(
        InvalidTargetError
      );
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        notListedEvent('authorization_code'),
      ]);
    });

    it('refuses the token with server_error while the realm holds no active RS256 key, leaving the code unspent', async () => {
      const { fastify, ctx } = rsaCodeStub([RSA_RESOURCE], false);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(ctx.handler(baseRequest(), createReply())).rejects.toThrow(
        /no active RS256 token_signing key/
      );
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(
        fastify.repositories.authorizationCodes.markUsed
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        missingKeyEvent('authorization_code'),
      ]);
    });

    it("signs the token for the client's own audience with the realm's own, reading no key", async () => {
      const { fastify, ctx } = setupAuthCodeStub();
      const keys = withRsaResource(fastify);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(baseRequest(), createReply());
      const [call] = (fastify.jwtUtils.signAccessToken as unknown as Mock).mock
        .calls;
      expect(call).toHaveLength(2);
      expect(keys).not.toHaveBeenCalled();
    });
  });
});

describe('POST /oauth/token route — refresh_token grant', () => {
  const REFRESH_TOKEN_HEX = 'a'.repeat(64);
  const OTHER_REFRESH_HEX = 'b'.repeat(64);
  /** A refresh family id: a UUID, as the store makes it and the event carries it. */
  const REFRESH_FAMILY_ID = '0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b';

  function setupRefreshStub() {
    const { fastify, ctx } = createFastifyStub();

    const confidentialClient = {
      id: 'client-uuid-rt-1',
      clientId: 'confidential-client',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['authorization_code', 'refresh_token'],
      scopes: ['read:foo', 'write:foo'],
      audience: ['https://api.example.com'],
      tokenEndpointAuthMethod: 'client_secret_post',
    };
    const publicClient = {
      id: 'client-uuid-rt-pub',
      clientId: 'public-client',
      clientSecretHash: '',
      enabled: true,
      grantTypes: ['authorization_code', 'refresh_token'],
      scopes: ['read:foo'],
      audience: null,
      tokenEndpointAuthMethod: 'none',
    };
    const user = {
      id: 'user-uuid-rt',
      email: 'rt@example.com',
      emailVerified: true,
      enabled: true,
    };
    // #229: the attribute fixture DELIBERATELY diverges from the users-row
    // email (rt@example.com) so the rotation assertion is sourcing-decisive —
    // a revert to users-row claim sourcing emits the wrong value and fails.
    (
      fastify.repositories.userAttributes
        .findVerifiedByUserIdAndKey as unknown as Mock
    ).mockResolvedValue([
      {
        id: 'attr-rt',
        userId: user.id,
        source: 'self_reported',
        attrKey: 'email',
        attrValue: 'rt-attr@example.com',
        verified: true,
        expiresAt: null,
        createdAt: 1,
        updatedAt: 1,
      },
    ]);
    const storedToken = {
      id: 'token-uuid-rt-1',
      tokenHash: `hash:${REFRESH_TOKEN_HEX}`,
      userId: user.id,
      oauthClientId: confidentialClient.id,
      familyId: REFRESH_FAMILY_ID,
      familyCreatedAt: Date.now() - 30 * 60_000,
      scopes: ['read:foo', 'write:foo'],
      expiresAt: Date.now() + 60_000,
      revoked: false,
    };

    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'new.access.jwt'
    );
    (fastify.jwtUtils.generateRefreshToken as unknown as Mock).mockReturnValue({
      token: 'new-refresh-token',
      tokenHash: 'new-refresh-token-hash',
    });
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue(
      user
    );

    return {
      fastify,
      ctx,
      confidentialClient,
      publicClient,
      user,
      storedToken,
    };
  }

  function refreshRequest(
    overrides: Record<string, unknown> = {},
    headers = {}
  ) {
    return {
      body: {
        grant_type: 'refresh_token',
        refresh_token: REFRESH_TOKEN_HEX,
        client_id: 'confidential-client',
        client_secret: 'secret',
        ...overrides,
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest', ...headers },
    };
  }

  describe('a family of an Authority Tree (ADR-014 §1, ADR-015 Decision 2, #1679)', () => {
    const A = 'https://api.example.com';
    const B = 'https://other.example.com';
    const LATER = 'https://later.example.com';

    /** The stub of such a family, whose grant issued `A` and `B`, with the tree on. */
    function treeStub(
      token: Record<string, unknown> = {},
      client: Record<string, unknown> = {}
    ) {
      mockEnv['AUTHORITY_TREE_ENABLED'] = true;
      const stub = setupRefreshStub();
      const stored = {
        ...stub.storedToken,
        treeId: TREE_ID,
        grantedAud: [A, B],
        ...token,
      };
      const agent = {
        ...stub.confidentialClient,
        isAgent: true,
        audience: [A, B],
        ...client,
      };
      (
        stub.fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(agent);
      (
        stub.fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue(stored);
      return { ...stub, agent };
    }

    async function refresh(
      { fastify, ctx }: Pick<ReturnType<typeof treeStub>, 'fastify' | 'ctx'>,
      body: Record<string, unknown> = {},
      prove = false,
      at = <T extends object>(request: T): T => request
    ) {
      if (!ctx.handler) await tokenRoute(fastify);
      const request = at(refreshRequest(body));
      return defined(ctx.handler)(
        prove ? withProof(fastify, request) : request,
        createReply()
      );
    }

    /** The one access token signed and the one refresh row stored. */
    function issued(fastify: FastifyInstance) {
      const signed = signedAccessTokens(fastify);
      const { calls } = (
        fastify.repositories.refreshTokens.create as unknown as Mock
      ).mock;
      expect([signed.length, calls.length]).toEqual([1, 1]);
      return {
        token: defined(signed[0]),
        row: defined(calls[0])[0] as Record<string, unknown>,
      };
    }

    function expectNothingSpent(fastify: FastifyInstance): void {
      const { revokeFamily, revokeIfActive, revoke, create } =
        fastify.repositories.refreshTokens;
      for (const write of [revokeFamily, revokeIfActive, revoke, create])
        expect(write).not.toHaveBeenCalled();
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    }

    it.each([true, false])(
      'keeps its tree when the client says is_agent=%s now',
      async (isAgent) => {
        const stub = treeStub({}, { isAgent });

        await refresh(stub);

        const { token, row } = issued(stub.fastify);
        expect(token).toMatchObject({ treeId: TREE_ID, aud: [A, B] });
        expect(row).toMatchObject({ treeId: TREE_ID, grantedAud: [A, B] });
        // The actor its code grant wrote, and nothing of it stored (#1700).
        expect(JSON.stringify(token['act'])).toBe(
          JSON.stringify({
            iss: REALM.issuer,
            sub: stub.agent.clientId,
            sub_profile: 'ai_agent',
          })
        );
        expect(row).not.toHaveProperty('act');
      }
    );

    it.each([null, undefined])(
      'gives a family that holds %s for its tree none, though its client is an agent now, and leaves its audience open',
      async (treeId) => {
        const stub = treeStub(
          { treeId, grantedAud: treeId },
          { audience: [A, LATER] }
        );

        await refresh(stub);

        const { token, row } = issued(stub.fastify);
        expect(token).not.toHaveProperty('treeId');
        expect(token).not.toHaveProperty('act');
        expect(token).toMatchObject({ aud: [A, LATER] });
        expect(row).toMatchObject({ treeId: null, grantedAud: null });
        expect(ledgerTokens()).toEqual([]);
      }
    );

    it.each(TREE_LIFETIMES)(
      'lets its token live at most what a tree allows in %s, %i seconds (#1703)',
      async (environment, seconds) => {
        const stub = treeStub({}, { environment });

        const answer = await refresh(stub, {}, false, atLaxRealm);

        expect(issuedLifetime(stub.fastify, answer)).toBe(seconds);
      }
    );

    it('holds its token to the shortest window of the audience it is issued for, and of no other (#1703)', async () => {
      const stub = treeStub({}, { audience: [A, B, LATER] });
      withRevocationWindows({ [A]: 200, [B]: 60, [LATER]: 10 });

      const answer = await refresh(stub);

      expect(issued(stub.fastify).token).toMatchObject({ aud: [A, B] });
      expect(issuedLifetime(stub.fastify, answer)).toBe(60);
    });

    it('leaves a token of a family of no tree its lifetime, for a listed resource too (#1703)', async () => {
      const stub = treeStub({ treeId: null, grantedAud: null });
      withRevocationWindows({ [A]: 60 });

      expect(issuedLifetime(stub.fastify, await refresh(stub))).toBe(900);
    });

    it('goes on with what the person approved the agent for, whatever the refresh narrows (RFC 9396 §7, #1695)', async () => {
      const stub = treeStub({ authorizationDetails: [AGENT_TASK] });

      const answer = await refresh(stub, { resource: undefined });

      expect(answer).toHaveProperty('authorization_details', [AGENT_TASK]);
      const { token, row } = issued(stub.fastify);
      expect(token).toMatchObject({ authorizationDetails: [AGENT_TASK] });
      expect(row).toMatchObject({ authorizationDetails: [AGENT_TASK] });

      const none = treeStub();
      expect(await refresh(none)).not.toHaveProperty('authorization_details');
      expect(issued(none.fastify).row).toMatchObject({
        authorizationDetails: null,
      });
    });

    it('goes on with the agent the tree roots in (#1696)', async () => {
      for (const agentId of ['019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e', null]) {
        const stub = treeStub({ agentId });
        await refresh(stub);
        expect(issued(stub.fastify).row).toMatchObject({ agentId });
      }
    });

    it('takes no authorization_details with the refresh token, and ends nothing for it (#1695)', async () => {
      const stub = treeStub();

      await expect(
        refresh(stub, { authorization_details: '[]' })
      ).rejects.toThrow(InvalidRequestError);

      expectNothingSpent(stub.fastify);
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'refresh_token',
          error: 'invalid_request',
          reason: 'authorization_details_not_taken',
        },
      ]);
    });

    it('records the token with its event, once the rotated token is stored (#1686)', async () => {
      const stub = treeStub();

      await refresh(stub, {}, true);

      expect(ledgerTokens()).toEqual([
        {
          token: 'new.access.jwt',
          realmId: REALM.id,
          userId: 'user-uuid-rt',
          treeId: TREE_ID,
          proofKey: PROOF_KEY,
          mint: { kind: 'refresh' },
        },
      ]);
      expect(recordTreeTokenMock.mock.calls[0]?.[2]).toBe(
        issuedEventTransaction()
      );
      // The order of the locks: the family's rows before the tree's.
      expect(recordTreeTokenMock).toHaveBeenCalledAfter(
        stub.fastify.repositories.refreshTokens.create as unknown as Mock
      );
    });

    it.each([
      [
        'refuses a refresh in a tree that has ended',
        new TreeEndedError(),
        InvalidGrantError,
        { error: 'invalid_grant', reason: 'authority_tree_ended' },
      ],
      [
        'answers no token whose row cannot be written',
        new Error('no row'),
        'no row',
        { error: 'server_error' },
      ],
    ])(
      '%s, and ends no family for it (#1686)',
      async (_case, failure, thrown, event) => {
        const stub = treeStub();
        recordTreeTokenMock.mockRejectedValueOnce(failure);

        await expect(refresh(stub)).rejects.toThrow(thrown);

        expect(
          stub.fastify.repositories.refreshTokens.revokeFamily
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_ISSUED)).toEqual([]);
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          { grantType: 'refresh_token', ...event },
        ]);
      }
    );

    describe('sent again after its answer was lost (ADR-015 Decision 2, #1729)', () => {
      const LOST_JTI = '0199f2b4-7c3e-4a51-9d2b-3a6c8e1f0a98';

      /** The refresh token of the lost answer, as the rotation stored it. */
      const successor = (stub: ReturnType<typeof treeStub>, id = 'lost') => ({
        ...stub.storedToken,
        id,
        tokenHash: `hash-of-${id}`,
        previousTokenHash: stub.storedToken.tokenHash,
        treeId: TREE_ID,
        grantedAud: [A, B],
        scopes: ['read:foo'],
        accessTokenJti: LOST_JTI,
      });
      type Successor = ReturnType<typeof successor>;

      /**
       * A tree whose refresh token was rotated 20 seconds ago under {@link PROOF_KEY}.
       * `lives` gives the live token each time the family is read, the last one for good.
       */
      function lostStub({
        lives = (stub) => [successor(stub)],
        unused = { jti: LOST_JTI, instanceJkt: PROOF_KEY },
        presented = {},
      }: {
        lives?: (
          stub: ReturnType<typeof treeStub>
        ) => (Partial<Successor> | undefined)[];
        unused?: { jti: string; instanceJkt: string | null } | null;
        presented?: Record<string, unknown>;
      } = {}) {
        const rotatedAt = Date.now() - 20_000;
        const stub = treeStub({
          revoked: true,
          revokedAt: rotatedAt,
          revokedReason: 'rotated',
          ...presented,
        });
        const { lockRotation } = stub.fastify.repositories
          .refreshTokens as unknown as { lockRotation: Mock };
        const live = lives(stub);
        for (const [n, token] of live.entries()) {
          const rotation = token && { rotatedAt, successor: token };
          if (n === live.length - 1) lockRotation.mockResolvedValue(rotation);
          else lockRotation.mockResolvedValueOnce(rotation);
        }
        const listRevoked = vi.fn(async () => []);
        Object.assign(stub.fastify.repositories, {
          agentTokenLedger: {
            findUnusedRefresh: vi.fn(async () => unused ?? undefined),
            listRevoked,
          },
        });
        return { ...stub, lockRotation, listRevoked };
      }

      function expectReplay(fastify: FastifyInstance): void {
        expect(
          fastify.repositories.refreshTokens.revokeFamily
        ).toHaveBeenCalledExactlyOnceWith(
          REFRESH_FAMILY_ID,
          'replay_detected',
          expect.anything()
        );
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          expect.objectContaining({
            error: 'invalid_grant',
            reason: 'refresh_replay',
          }),
        ]);
        expect(emittedData(TOKEN_ISSUED)).toEqual([]);
        expect(emittedData(TOKEN_REFRESH_REPEATED)).toEqual([]);
      }

      it('replaces the pair of the lost answer, with what that one was for', async () => {
        const stub = lostStub();

        const answer = await refresh(stub, {}, true);

        expect(answer).toMatchObject({
          access_token: 'new.access.jwt',
          refresh_token: 'new-refresh-token',
          scope: 'read:foo',
        });
        const { revokeIfActive, revokeFamily } =
          stub.fastify.repositories.refreshTokens;
        const tx = issuedEventTransaction();
        expect(revokeIfActive).toHaveBeenCalledExactlyOnceWith(
          'lost',
          'rotated',
          tx
        );
        expect(revokeFamily).not.toHaveBeenCalled();
        expect(issued(stub.fastify).row).toMatchObject({
          familyId: REFRESH_FAMILY_ID,
          treeId: TREE_ID,
          grantedAud: [A, B],
          scopes: ['read:foo'],
          // The presented token's, so that the next repeat finds this one.
          previousTokenHash: `hash:${REFRESH_TOKEN_HEX}`,
          accessTokenJti: NEW_ACCESS_JTI,
        });
        expect(ledgerTokens()).toMatchObject([
          {
            proofKey: PROOF_KEY,
            mint: { kind: 'refresh', replaces: LOST_JTI },
          },
        ]);
        // Judged once before the checks, and once more in the transaction.
        expect(stub.lockRotation.mock.calls.map(([token]) => token.id)).toEqual(
          ['token-uuid-rt-1', 'token-uuid-rt-1']
        );
        expect(stub.lockRotation.mock.calls[1]?.[1]).toBe(tx);
      });

      it('records how long ago the first rotation was, with the tokens, and names no token', async () => {
        await refresh(lostStub(), {}, true);

        expect(emittedData(TOKEN_REFRESH_REPEATED)).toEqual([
          { refreshFamilyId: REFRESH_FAMILY_ID, secondsSinceRotation: 20 },
        ]);
        expect(emittedData(TOKEN_ISSUED)).toHaveLength(1);
        const recorded = emitUserEventMock.mock.calls.find(
          ([, type]) => type === TOKEN_REFRESH_REPEATED
        );
        expect(recorded?.[3]).toMatchObject({
          tx: issuedEventTransaction(),
          userId: 'user-uuid-rt',
          clientId: 'confidential-client',
        });
      });

      it('puts what it replaced on the denylist, and answers also when that fails', async () => {
        const stub = lostStub();
        await refresh(stub, {}, true);
        expect(stub.listRevoked).toHaveBeenCalledExactlyOnceWith(
          expect.objectContaining({
            tree: { realmId: REALM.id, treeId: TREE_ID },
          })
        );

        const down = lostStub();
        down.listRevoked.mockRejectedValue(new Error('Connection is closed.'));
        expect(await refresh(down, {}, true)).toHaveProperty('refresh_token');
        expect(down.fastify.log.warn).toHaveBeenCalledOnce();
      });

      it('asks no ordinary refresh for the denylist, and stores the access token of each in a tree', async () => {
        const stub = lostStub({ presented: { revoked: false } });
        await refresh(stub, {}, true);
        expect(stub.lockRotation).not.toHaveBeenCalled();
        expect(stub.listRevoked).not.toHaveBeenCalled();
        expect(issued(stub.fastify).row).toMatchObject({
          accessTokenJti: NEW_ACCESS_JTI,
        });
        expect(ledgerTokens()).toMatchObject([
          { mint: { kind: 'refresh', replaces: undefined } },
        ]);

        const treeless = treeStub({ treeId: null, grantedAud: null });
        await refresh(treeless, {}, true);
        expect(issued(treeless.fastify).row).toMatchObject({
          accessTokenJti: null,
        });
      });

      it('holds it to the scope the first request left, and ends nothing for more', async () => {
        const stub = lostStub();

        await expect(
          refresh(stub, { scope: 'read:foo write:foo' }, true)
        ).rejects.toThrow(InvalidScopeError);

        expectNothingSpent(stub.fastify);
      });

      it('refuses it for a disabled account as any refresh, and revokes the live token', async () => {
        const stub = lostStub();
        (
          stub.fastify.repositories.users.findById as unknown as Mock
        ).mockResolvedValue({ ...stub.user, enabled: false });

        await expect(refresh(stub, {}, true)).rejects.toThrow(
          InvalidGrantError
        );

        expect(
          stub.fastify.repositories.refreshTokens.revoke
        ).toHaveBeenCalledExactlyOnceWith('lost', 'user_disabled');
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          expect.objectContaining({ reason: 'user_disabled' }),
        ]);
      });

      it.each([
        [
          'the family has no live token that replaced it',
          { lives: () => [undefined] },
          true,
        ],
        ['a token was made from the access token', { unused: null }, true],
        [
          'the first request proved another key',
          { unused: { jti: LOST_JTI, instanceJkt: 'o'.repeat(43) } },
          true,
        ],
        [
          'neither request proved a key',
          { unused: { jti: LOST_JTI, instanceJkt: null } },
          false,
        ],
        [
          'an earlier release rotated it',
          {
            lives: (stub: ReturnType<typeof treeStub>) => [
              { ...successor(stub), accessTokenJti: null as never },
            ],
          },
          true,
        ],
        ['the family is of no tree', { presented: { treeId: null } }, true],
      ] satisfies [string, Parameters<typeof lostStub>[0], boolean][])(
        'is a replay when %s',
        async (_case, lost, prove) => {
          const stub = lostStub(lost);

          await expect(refresh(stub, {}, prove)).rejects.toThrow(
            InvalidGrantError
          );

          expectReplay(stub.fastify);
          expect(stub.fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        }
      );

      it('is a replay while the tree is off, and nothing is asked', async () => {
        const stub = lostStub();
        mockEnv['AUTHORITY_TREE_ENABLED'] = false;

        await expect(refresh(stub, {}, true)).rejects.toThrow(
          InvalidGrantError
        );

        expectReplay(stub.fastify);
        expect(stub.lockRotation).not.toHaveBeenCalled();
      });

      it('goes on from the live token when another request rotated the presented one first, with one proof for both', async () => {
        const stub = lostStub({ presented: { revoked: false } });
        (
          stub.fastify.repositories.refreshTokens
            .revokeIfActive as unknown as Mock
        ).mockResolvedValueOnce(undefined);
        const request = withProof(stub.fastify, refreshRequest());
        const verifyRequest = vi.spyOn(
          defined(stub.fastify.dpop ?? undefined),
          'verifyRequest'
        );
        await tokenRoute(stub.fastify);

        const answer = await defined(stub.ctx.handler)(request, createReply());

        expect(answer).toMatchObject({ scope: 'read:foo' });
        expect(verifyRequest).toHaveBeenCalledOnce();
        const { revokeIfActive, revokeFamily, create } =
          stub.fastify.repositories.refreshTokens;
        expect(
          (revokeIfActive as unknown as Mock).mock.calls.map(([id]) => id)
        ).toEqual(['token-uuid-rt-1', 'lost']);
        expect(revokeFamily).not.toHaveBeenCalled();
        expect(create).toHaveBeenCalledOnce();
        // The token of the lost race is never recorded, and the second is signed anew.
        expect(signedAccessTokens(stub.fastify)).toMatchObject([
          { scope: 'read:foo write:foo' },
          { scope: 'read:foo' },
        ]);
        expect(ledgerTokens()).toHaveLength(1);
      });

      it('takes the token that another repeat stored meanwhile, without a second signature', async () => {
        const stub = lostStub({
          lives: (one) => [successor(one), successor(one, 'later')],
        });

        await refresh(stub, {}, true);

        expect(
          stub.fastify.repositories.refreshTokens.revokeIfActive
        ).toHaveBeenCalledExactlyOnceWith(
          'later',
          'rotated',
          expect.anything()
        );
        expect(signedAccessTokens(stub.fastify)).toHaveLength(1);
      });

      it('starts over when that one narrowed the grant, and never gives more than it left', async () => {
        const stub = lostStub({
          lives: (one) => [
            { ...successor(one), scopes: ['read:foo', 'write:foo'] },
            successor(one, 'later'),
          ],
        });

        const answer = await refresh(stub, {}, true);

        expect(answer).toMatchObject({ scope: 'read:foo' });
        expect(
          signedAccessTokens(stub.fastify).map(({ scope }) => scope)
        ).toEqual(['read:foo write:foo', 'read:foo']);
        expect(
          stub.fastify.repositories.refreshTokens.create
        ).toHaveBeenCalledExactlyOnceWith(
          expect.objectContaining({ scopes: ['read:foo'] }),
          expect.anything()
        );
      });

      it('is a replay when an agent was started with the access token while it was judged', async () => {
        const stub = lostStub();
        const ledger = stub.fastify.repositories.agentTokenLedger;
        recordTreeTokenMock.mockImplementationOnce(async () => {
          vi.mocked(ledger.findUnusedRefresh).mockResolvedValue(undefined);
          throw new RefreshUsedError();
        });

        await expect(refresh(stub, {}, true)).rejects.toThrow(
          InvalidGrantError
        );

        expectReplay(stub.fastify);
      });
    });

    it('issues no audience added to the client since, and none taken off it, and keeps what was granted', async () => {
      const stub = treeStub({}, { audience: [LATER, B] });

      await refresh(stub);

      const { token, row } = issued(stub.fastify);
      expect(token).toMatchObject({ aud: B });
      expect(row).toMatchObject({ grantedAud: [A, B] });
      expect(emittedData(TOKEN_ISSUED)).toEqual([
        expect.objectContaining({ audience: [B] }),
      ]);
    });

    it('issues no audience a token mapper adds since', async () => {
      const stub = treeStub();
      withAudienceMapper(stub.fastify, LATER);

      await refresh(stub);

      expect(issued(stub.fastify).token).toMatchObject({ aud: [A, B] });
    });

    it('still issues an audience a token mapper added at the grant', async () => {
      const stub = treeStub({}, { audience: [A] });
      withAudienceMapper(stub.fastify, B);

      await refresh(stub);

      expect(issued(stub.fastify).token).toMatchObject({ aud: [A, B] });
    });

    describe('of an agent type that may start others (ADR-014 §11, #1687)', () => {
      /** Its family, whose grant issued `aud`, in a realm with the agent types of the case. */
      function leadStub(
        grantedAud: readonly string[],
        spawnAllowlist: readonly string[],
        types: readonly string[] = ['reviewer', 'tester']
      ) {
        const stub = treeStub(
          { grantedAud },
          {
            ...keyedClient({ clientId: 'lead' }),
            maxAgentMode: 'readonly',
            audience: [A],
            spawnAllowlist,
          }
        );
        withAgentTypes(stub.fastify, ...types);
        return stub;
      }

      const refreshAs = async (stub: ReturnType<typeof leadStub>) =>
        refresh(
          stub,
          {
            client_id: 'lead',
            ...(await assertionOf('lead', {
              typ: 'client-authentication+jwt',
            })),
          },
          true
        );

      it.each<[string, string[], string[], string[] | undefined, unknown]>([
        [
          'the types its grant issued',
          [A, 'lead', 'reviewer'],
          ['reviewer'],
          undefined,
          [A, 'lead', 'reviewer'],
        ],
        [
          'no type added to its list since',
          [A, 'lead', 'reviewer'],
          ['reviewer', 'tester'],
          undefined,
          [A, 'lead', 'reviewer'],
        ],
        [
          'no type taken off its list since',
          [A, 'lead', 'reviewer', 'tester'],
          ['tester'],
          undefined,
          [A, 'lead', 'tester'],
        ],
        [
          'no type that is none any more',
          [A, 'lead', 'reviewer', 'tester'],
          ['reviewer', 'tester'],
          ['tester'],
          [A, 'lead', 'tester'],
        ],
        [
          'none once its list is empty, its own name neither',
          [A, 'lead', 'reviewer'],
          [],
          undefined,
          A,
        ],
        [
          'none for a grant that had none, whatever its list is now',
          [A],
          ['reviewer'],
          undefined,
          A,
        ],
      ])('issues %s', async (_case, granted, list, types, aud) => {
        const stub = leadStub(granted, list, types);

        await refreshAs(stub);

        const { token, row } = issued(stub.fastify);
        expect(token).toMatchObject({ aud });
        expect(row).toMatchObject({ grantedAud: granted });
      });
    });

    it('takes the signing algorithm from the audience it issues, not from one added since', async () => {
      const stub = treeStub(
        { grantedAud: [A] },
        { audience: [A, RSA_RESOURCE] }
      );
      withRsaResource(stub.fastify);

      await refresh(stub);

      expect(issued(stub.fastify).token).toMatchObject({ aud: A });
      expect(
        (stub.fastify.jwtUtils.signAccessToken as unknown as Mock).mock
          .calls[0]?.[2]
      ).toBeUndefined();
    });

    it.each<[string, string[] | null]>([
      ['only later ones', [LATER]],
      ['none', null],
    ])(
      'refuses a refresh with no audience left, the client listing %s, and keeps the token',
      async (_case, audience) => {
        const stub = treeStub({}, { audience });

        await expect(refresh(stub)).rejects.toThrow(InvalidGrantError);

        expectNothingSpent(stub.fastify);
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'refresh_token',
            error: 'invalid_grant',
            reason: 'audience_not_granted',
          },
        ]);

        // The operator gives the client an audience back.
        stub.agent.audience = [A];
        await refresh(stub);
        expect(issued(stub.fastify).token).toMatchObject({ aud: A });
      }
    );

    it('refuses a tree that kept no audience, which the database never holds', async () => {
      const stub = treeStub({ grantedAud: null });

      await expect(refresh(stub)).rejects.toThrow(InvalidGrantError);
      expectNothingSpent(stub.fastify);
    });

    it.each([
      ['as it is', {}],
      ['bound to a key the request does not prove', { cnfJkt: 'k'.repeat(43) }],
      ['past its expiry', { expiresAt: Date.now() - 1_000 }],
    ])(
      'ends the family while the tree is off, a token %s',
      async (_, token) => {
        const stub = treeStub(token);
        mockEnv['AUTHORITY_TREE_ENABLED'] = false;

        await expect(refresh(stub)).rejects.toThrow(InvalidGrantError);

        expect(
          stub.fastify.repositories.refreshTokens.revokeFamily
        ).toHaveBeenCalledExactlyOnceWith(
          REFRESH_FAMILY_ID,
          'authority_tree_off'
        );
        expect(stub.fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'refresh_token',
            error: 'invalid_grant',
            reason: 'authority_tree_off',
          },
        ]);
      }
    );

    it('takes a revoked token as a replay, also while the tree is off', async () => {
      const stub = treeStub({ revoked: true });
      mockEnv['AUTHORITY_TREE_ENABLED'] = false;

      await expect(refresh(stub)).rejects.toThrow(InvalidGrantError);

      expect(
        stub.fastify.repositories.refreshTokens.revokeFamily
      ).toHaveBeenCalledExactlyOnceWith(
        REFRESH_FAMILY_ID,
        'replay_detected',
        expect.anything()
      );
    });

    it('ends no family for another client while the tree is off', async () => {
      const stub = treeStub({ oauthClientId: 'another-client' });
      mockEnv['AUTHORITY_TREE_ENABLED'] = false;

      await expect(refresh(stub)).rejects.toThrow(InvalidGrantError);
      expectNothingSpent(stub.fastify);
    });
  });

  // #958 (ADR-017 Decision 9): a family the administrative consent started has
  // no consent row the user could revoke, so it refreshes only while the
  // client's first-party profile resolves and the browser session behind its
  // code is live, and never past that session's end.
  describe('a family the administrative consent started (#958)', () => {
    const SESSION_ID = '0199f9a1-0000-7000-8000-0000000000bb';

    /** The stub of such a family, its client the operator's `web_redirect` client. */
    function administrativeStub(
      session: Record<string, unknown> = {},
      clientOverrides: Record<string, unknown> = {}
    ) {
      const stub = setupRefreshStub();
      const { fastify, confidentialClient, storedToken } = stub;
      const client = {
        ...keyedClient(confidentialClient),
        firstPartyProfile: 'web_redirect',
        firstPartyPolicy: null,
        developerId: null,
        dynamicRegisteredAt: null,
        metadata: null,
        isAgent: false,
        ...clientOverrides,
      };
      const familySessionExpiresAt = Date.now() + 3_600_000;
      const token = {
        ...storedToken,
        scopes: ['read:foo'],
        consentBasis: 'administrative',
        familySessionExpiresAt,
      };
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(client);
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue(token);
      (
        fastify.repositories.refreshTokens.findFamilySession as unknown as Mock
      ).mockResolvedValue({
        id: SESSION_ID,
        revokedAt: null,
        expiresAt: familySessionExpiresAt,
        ...session,
      });
      return { ...stub, client, token };
    }

    async function administrativeRequest() {
      return refreshRequest(await assertionOf('confidential-client'));
    }

    it('rotates while the profile resolves and the session is live, keeping the basis and the session cap', async () => {
      const { fastify, ctx, token } = administrativeStub();
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(
        await administrativeRequest(),
        createReply()
      );

      expect(result).toMatchObject({ refresh_token: 'new-refresh-token' });
      expect(
        fastify.repositories.refreshTokens.findFamilySession
      ).toHaveBeenCalledWith(REALM.id, REFRESH_FAMILY_ID);
      // The realm sets no sso_max_lifespan; the session's end caps the token.
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({
          consentBasis: 'administrative',
          familySessionExpiresAt: token.familySessionExpiresAt,
          expiresAt: token.familySessionExpiresAt,
        }),
        expect.anything()
      );
      expect(
        fastify.repositories.refreshTokens.revokeFamily
      ).not.toHaveBeenCalled();
    });

    it.each([
      ['removed', { firstPartyProfile: null }],
      [
        'no longer resolving',
        { developerId: '0199f9a1-0000-7000-8000-0000000000dd' },
      ],
      ['on a client now an agent', { isAgent: true }],
    ])(
      'refuses the family and revokes it whole with the profile %s',
      async (_label, overrides) => {
        const { fastify, ctx } = administrativeStub({}, overrides);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const refused = await ctx
          .handler(await administrativeRequest(), createReply())
          .catch((error: unknown) => error);

        expect(refused).toBeInstanceOf(InvalidGrantError);
        expect(
          fastify.repositories.refreshTokens.revokeFamily
        ).toHaveBeenCalledWith(
          REFRESH_FAMILY_ID,
          'administrative_consent_lapsed'
        );
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(
          fastify.repositories.refreshTokens.create
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'refresh_token',
            error: 'invalid_grant',
            reason: 'administrative_consent_lapsed',
          },
        ]);
      }
    );

    it('refuses a family that holds a dangerous scope, which the administrative consent never covers', async () => {
      const { fastify, ctx, token } = administrativeStub();
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({ ...token, scopes: ['read:foo', 'write:foo'] });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const refused = await ctx
        .handler(await administrativeRequest(), createReply())
        .catch((error: unknown) => error);

      expect(refused).toBeInstanceOf(InvalidGrantError);
      expect(
        fastify.repositories.refreshTokens.revokeFamily
      ).toHaveBeenCalledWith(
        REFRESH_FAMILY_ID,
        'administrative_consent_lapsed'
      );
    });

    it.each([
      ['has been ended', { revokedAt: Date.now() - 1_000 }],
      ['is past its end', { expiresAt: Date.now() - 1_000 }],
    ])(
      'refuses the family and revokes it whole once the session behind it %s',
      async (_label, session) => {
        const { fastify, ctx } = administrativeStub(session);
        await tokenRoute(fastify);
        if (!ctx.handler) throw new Error('Handler missing');

        const refused = await ctx
          .handler(await administrativeRequest(), createReply())
          .catch((error: unknown) => error);

        expect(refused).toBeInstanceOf(InvalidGrantError);
        expect(
          fastify.repositories.refreshTokens.revokeFamily
        ).toHaveBeenCalledWith(REFRESH_FAMILY_ID, 'session_ended');
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'refresh_token',
            error: 'invalid_grant',
            reason: 'refresh_family_session_ended',
          },
        ]);
      }
    );

    it('refuses the family once its session is gone, purged with its link', async () => {
      const { fastify, ctx } = administrativeStub();
      (
        fastify.repositories.refreshTokens.findFamilySession as unknown as Mock
      ).mockResolvedValue(undefined);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const refused = await ctx
        .handler(await administrativeRequest(), createReply())
        .catch((error: unknown) => error);

      expect(refused).toBeInstanceOf(InvalidGrantError);
      expect(
        fastify.repositories.refreshTokens.revokeFamily
      ).toHaveBeenCalledWith(REFRESH_FAMILY_ID, 'session_ended');
    });

    it("ends the family at its session's end whatever the realm sets", async () => {
      const { fastify, ctx, token } = administrativeStub();
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({
        ...token,
        familySessionExpiresAt: Date.now() - 1_000,
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const refused = await ctx
        .handler(await administrativeRequest(), createReply())
        .catch((error: unknown) => error);

      expect(refused).toBeInstanceOf(InvalidGrantError);
      expect(
        fastify.repositories.refreshTokens.revokeFamily
      ).toHaveBeenCalledWith(REFRESH_FAMILY_ID, 'family_expired');
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'refresh_token',
          error: 'invalid_grant',
          reason: 'refresh_family_expired',
        },
      ]);
    });

    it('reads no session for a family a stored consent started', async () => {
      const { fastify, ctx, token } = administrativeStub(
        {},
        { firstPartyProfile: null }
      );
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({
        ...token,
        consentBasis: 'user',
        familySessionExpiresAt: null,
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(
        await administrativeRequest(),
        createReply()
      );

      expect(result).toMatchObject({ refresh_token: 'new-refresh-token' });
      expect(
        fastify.repositories.refreshTokens.findFamilySession
      ).not.toHaveBeenCalled();
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ consentBasis: 'user' }),
        expect.anything()
      );
    });
  });

  it('answers invalid_grant, not a 404, when the refresh token of a disabled user was revoked meanwhile', async () => {
    // The revocation is a compare-and-set: a concurrent request that revoked
    // the token first leaves no active row, and the repository says
    // NotFoundError. The token is unusable either way (RFC 6749 §5.2).
    const { fastify, ctx, confidentialClient, storedToken, user } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      ...user,
      enabled: false,
    });
    (
      fastify.repositories.refreshTokens.revoke as unknown as Mock
    ).mockRejectedValue(new NotFoundError('RefreshToken', storedToken.id));
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const refused = await handler(refreshRequest(), createReply()).catch(
      (error: unknown) => error
    );
    expect(refused).toBeInstanceOf(InvalidGrantError);
    expect(refused).toMatchObject({
      errorDescription: 'Invalid or expired refresh token',
    });
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    // The token is burned already; the refusal and its reason stand.
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: 'refresh_token',
        error: 'invalid_grant',
        reason: 'user_disabled',
      },
    ]);
  });

  // A refresh token nobody used while the account was disabled does not come
  // back when it is enabled again: it is burned, and the client is answered as
  // for a disabled user.
  it('revokes a refresh token issued before the user was last disabled, answering as for a disabled user (#748)', async () => {
    const notValidBefore = Date.now() - 60_000;
    const refresh = async (enabled: boolean) => {
      const { fastify, ctx, confidentialClient, storedToken, user } =
        setupRefreshStub();
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(confidentialClient);
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({
        ...storedToken,
        createdAt: notValidBefore - 60_000,
      });
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        ...user,
        enabled,
        notValidBefore,
      });
      await tokenRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Handler missing');
      const refused = await handler(refreshRequest(), createReply()).catch(
        (error: unknown) => error
      );
      return { fastify, confidentialClient, storedToken, user, refused };
    };

    const disabled = await refresh(false);
    expect(
      disabled.fastify.repositories.refreshTokens.revoke
    ).toHaveBeenCalledWith(disabled.storedToken.id, 'user_disabled');
    emitUserEventMock.mockClear();
    const { fastify, confidentialClient, storedToken, user, refused } =
      await refresh(true);

    expect(refused).toBeInstanceOf(InvalidGrantError);
    expect(refused).toMatchObject({
      errorDescription: 'Invalid or expired refresh token',
    });
    expect(wireAnswer(refused)).toEqual(wireAnswer(disabled.refused));
    // Burned with the refusal as its reason; nothing rotated, nothing signed.
    expect(
      fastify.repositories.refreshTokens.revoke
    ).toHaveBeenCalledExactlyOnceWith(
      storedToken.id,
      'issued_before_disablement'
    );
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'refresh_token',
        error: 'invalid_grant',
        reason: 'issued_before_disablement',
      },
      expect.objectContaining({
        userId: user.id,
        clientId: confidentialClient.clientId,
      })
    );
  });

  // A refresh token whose family began before its client was last suspended
  // stays refused once the suspension lifts (#1111): a suspension by hand
  // revoked nothing.
  it('revokes a refresh token whose family began before its client was last suspended (#1111)', async () => {
    const suspendedAt = Date.now() - 60_000;
    const { fastify, ctx, confidentialClient, storedToken, user } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      notValidBefore: suspendedAt,
    });
    // Rotated after the lift, from a family that began before the suspension.
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      ...storedToken,
      familyCreatedAt: suspendedAt - 60_000,
      createdAt: suspendedAt + 30_000,
    });
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      ...user,
      notValidBefore: null,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');
    emitUserEventMock.mockClear();

    const refused = await handler(refreshRequest(), createReply()).catch(
      (error: unknown) => error
    );

    expect(refused).toBeInstanceOf(InvalidGrantError);
    expect(refused).toMatchObject({
      errorDescription: 'Invalid or expired refresh token',
    });
    expect(
      fastify.repositories.refreshTokens.revoke
    ).toHaveBeenCalledExactlyOnceWith(
      storedToken.id,
      'issued_before_client_suspension'
    );
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'refresh_token',
        error: 'invalid_grant',
        reason: 'issued_before_client_suspension',
      },
      expect.objectContaining({
        userId: user.id,
        clientId: confidentialClient.clientId,
      })
    );
  });

  it('rotates a refresh token issued after the user was last disabled and enabled again (#748)', async () => {
    const notValidBefore = Date.now() - 600_000;
    const { fastify, ctx, confidentialClient, storedToken, user } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      ...storedToken,
      familyCreatedAt: notValidBefore + 30_000,
      createdAt: notValidBefore + 60_000,
    });
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      ...user,
      notValidBefore,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(
      handler(refreshRequest(), createReply())
    ).resolves.toMatchObject({
      access_token: 'new.access.jwt',
      refresh_token: 'new-refresh-token',
    });
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).toHaveBeenCalledWith(storedToken.id, 'rotated', expect.anything());
    expect(fastify.repositories.refreshTokens.revoke).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([]);
  });

  // A rotation made after the account was enabled again, by a node of the
  // previous release or while the disabling transaction was still open, gives
  // the token a new `created_at`; its family still began before.
  it('revokes a rotated refresh token whose family began before the user was last disabled (#748)', async () => {
    const notValidBefore = Date.now() - 600_000;
    const { fastify, ctx, storedToken, user, confidentialClient } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      ...storedToken,
      familyCreatedAt: notValidBefore - 60_000,
      createdAt: notValidBefore + 60_000,
    });
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      ...user,
      notValidBefore,
    });
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(
      handler(refreshRequest(), createReply())
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(
      fastify.repositories.refreshTokens.revoke
    ).toHaveBeenCalledExactlyOnceWith(
      storedToken.id,
      'issued_before_disablement'
    );
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: 'refresh_token',
        error: 'invalid_grant',
        reason: 'issued_before_disablement',
      },
    ]);
  });

  it('records the rotated access token against the family, inside the rotation', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);
    let open = false;
    (fastify.db.transaction as unknown as Mock).mockImplementation(
      async (cb: (tx: unknown) => Promise<unknown>) => {
        open = true;
        try {
          return await cb({ tx: 'rotation' });
        } finally {
          open = false;
        }
      }
    );
    const recordedInTransaction: boolean[] = [];
    recordGrantAccessTokenMock.mockImplementationOnce(async () => {
      recordedInTransaction.push(open);
    });
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'rotated.jwt.token'
    );
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(refreshRequest(), createReply());

    expect(recordGrantAccessTokenMock).toHaveBeenCalledWith(
      fastify,
      'rotated.jwt.token',
      {
        refreshFamilyId: storedToken.familyId,
      }
    );
    expect(recordedInTransaction).toEqual([true]);
  });

  it('signs before the rotation transaction opens, so a signing failure rotates nothing and records none (#1248)', async () => {
    // As for a code: a token that cannot be signed rotates nothing, so the
    // presented refresh token stays live and no token.issued commits.
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);
    let open = false;
    (fastify.db.transaction as unknown as Mock).mockImplementation(
      async (cb: (tx: unknown) => Promise<unknown>) => {
        open = true;
        try {
          return await cb({ tx: 'rotation' });
        } finally {
          open = false;
        }
      }
    );
    const signedInTransaction: boolean[] = [];
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockImplementation(
      async () => {
        signedInTransaction.push(open);
        throw new Error('signing failed');
      }
    );
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(refreshRequest(), createReply())).rejects.toThrow();
    expect(signedInTransaction).toEqual([false]);
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_ISSUED)).toEqual([]);
  });

  it('rotates the token and returns new access+refresh for a confidential client', async () => {
    const { fastify, ctx, confidentialClient, storedToken, user } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);
    const tx = { tx: 'rotation' };
    (fastify.db.transaction as unknown as Mock).mockImplementation(
      async (cb: (tx: unknown) => Promise<unknown>) => cb(tx)
    );

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    const result = await handler(refreshRequest(), reply);

    // The token and its user are read in the request's realm (#489).
    expect(
      fastify.repositories.refreshTokens.findByTokenHashIncludingRevoked
    ).toHaveBeenCalledExactlyOnceWith(REALM.id, `hash:${REFRESH_TOKEN_HEX}`);
    expect(fastify.repositories.users.findById).toHaveBeenCalledWith(
      REALM.id,
      user.id
    );
    // Old token revoked as 'rotated' BEFORE new token persisted, through the
    // compare-and-set. Third arg is the tx handle propagated from
    // fastify.db.transaction.
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).toHaveBeenCalledWith(storedToken.id, 'rotated', expect.anything());
    // New token inherits the same family_id and the family's start (#552).
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: user.id,
        oauthClientId: confidentialClient.id,
        tokenHash: 'new-refresh-token-hash',
        familyId: storedToken.familyId,
        familyCreatedAt: storedToken.familyCreatedAt,
        previousTokenHash: `hash:${REFRESH_TOKEN_HEX}`,
        scopes: ['read:foo', 'write:foo'],
      }),
      expect.anything()
    );
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        sub: user.id,
        scope: 'read:foo write:foo',
        aud: 'https://api.example.com',
      })
    );
    // ANT-2026-2O0T72HY: no `email` scope in the refreshed grant, so no email
    // claim, although the user has a verified address.
    const accessClaims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in accessClaims).toBe(false);
    expect('email_verified' in accessClaims).toBe(false);
    expect(
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
    ).not.toHaveBeenCalled();
    expect(result).toMatchObject({
      access_token: 'new.access.jwt',
      refresh_token: 'new-refresh-token',
      token_type: 'Bearer',
      scope: 'read:foo write:foo',
    });
    // The token.issued event commits with the rotation, in its transaction,
    // and names the family, never a token.
    expect(emitUserEventMock).toHaveBeenCalledTimes(1);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_ISSUED,
      {
        grantType: 'refresh_token',
        scopes: ['read:foo', 'write:foo'],
        audience: ['https://api.example.com'],
        expiresIn: 900,
        refreshFamilyId: REFRESH_FAMILY_ID,
      },
      expect.objectContaining({
        tx,
        realmId: 'realm-1',
        userId: user.id,
        clientId: confidentialClient.clientId,
        actor: 'client',
      })
    );
  });

  it('carries the email claims on rotation only under the email scope (ANT-2026-2O0T72HY)', async () => {
    const { fastify, ctx, confidentialClient, storedToken, user } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      scopes: [...confidentialClient.scopes, 'email'],
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, scopes: ['read:foo', 'email'] });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(refreshRequest(), createReply());

    // #229: the emitted email is the ATTRIBUTE value, not the users row's.
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        sub: user.id,
        email: 'rt-attr@example.com',
        email_verified: true,
        scope: 'read:foo email',
      })
    );
    expect(
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
    ).toHaveBeenCalledWith(user.id, 'email');
  });

  it('drops the email claims when the refresh narrows `email` out of the scope (ANT-2026-2O0T72HY)', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      scopes: [...confidentialClient.scopes, 'email'],
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, scopes: ['read:foo', 'email'] });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(refreshRequest({ scope: 'read:foo' }), createReply());

    const accessClaims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect(accessClaims['scope']).toBe('read:foo');
    expect('email' in accessClaims).toBe(false);
    expect('email_verified' in accessClaims).toBe(false);
  });

  it("rotates with the realm's lifetimes, from the row it already has, without a realm query (#527)", async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    const realmReads = withRealmLifetimes(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    const before = Date.now();
    const result = await ctx.handler(
      { ...refreshRequest(), realm: REALM_WITH_POLICIES },
      createReply()
    );

    expect(result).toMatchObject({ expires_in: 300 });
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ expiresInOverride: 300 })
    );
    // The new token gets the realm's refresh lifetime from now.
    const rotated = defined(
      (fastify.repositories.refreshTokens.create as unknown as Mock).mock
        .calls[0]
    )[0] as { expiresAt: number };
    expect(rotated.expiresAt).toBeGreaterThanOrEqual(before + 7_200_000);
    expect(rotated.expiresAt).toBeLessThanOrEqual(Date.now() + 7_200_000);
    expect(fastify.policyStore.ofRealm).toHaveBeenCalledExactlyOnceWith(
      REALM_WITH_POLICIES
    );
    expect(realmReads).toEqual([]);
  });

  it('returns expires_in from the configured access-token lifespan on rotation', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    const result = await handler(refreshRequest(), reply);

    // expires_in mirrors getAccessTokenLifespan() (900s in the stub), the
    // fallback of a realm with no policies yet (#527), not the refresh-token
    // lifespan.
    expect(fastify.jwtUtils.getAccessTokenLifespan).toHaveBeenCalled();
    expect(result).toMatchObject({ expires_in: 900 });
  });

  it('detects replay and revokes the whole family when a revoked token is presented', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, revoked: true });
    (
      fastify.repositories.refreshTokens.revokeFamily as unknown as Mock
    ).mockResolvedValue(3);

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(handler(refreshRequest(), reply)).rejects.toThrow(
      InvalidGrantError
    );

    // Family-wide revocation triggered with the correct family_id + reason,
    // in the transaction of the event that records it (ADR-019 Decision 8).
    const [, , tx] = defined(
      (fastify.repositories.refreshTokens.revokeFamily as unknown as Mock).mock
        .calls[0]
    );
    expect(tx).toBeDefined();
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).toHaveBeenCalledWith(storedToken.familyId, 'replay_detected', tx);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'refresh_token',
        error: 'invalid_grant',
        reason: 'refresh_replay',
        refreshFamilyId: storedToken.familyId,
        revokedRefreshCount: 3,
      },
      expect.objectContaining({ tx })
    );
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_FAMILY_REVOKED,
      {
        reason: 'refresh_replay',
        refreshFamilyId: storedToken.familyId,
        revokedRefreshCount: 3,
      },
      expect.objectContaining({ tx, userId: storedToken.userId })
    );
    // Every access token issued in the family goes on the denylist too.
    expect(revokeGrantAccessTokensMock).toHaveBeenCalledWith(
      fastify,
      {
        refreshFamilyId: storedToken.familyId,
      },
      DENYLIST_OWNER
    );
    // Replay path must NOT mint a new token.
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
  });

  // Two concurrent presentations of one live token both pass the snapshot
  // liveness check; only one can win the compare-and-set. The loser must not
  // mint a second child in the family — it is a replay, so the family goes.
  it('treats losing the rotation compare-and-set as replay: no token, family revoked', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken); // live on read …
    (
      fastify.repositories.refreshTokens.revokeIfActive as unknown as Mock
    ).mockResolvedValue(
      undefined // … but a concurrent request rotated it first
    );
    (
      fastify.repositories.refreshTokens.revokeFamily as unknown as Mock
    ).mockResolvedValue(2);

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(handler(refreshRequest(), reply)).rejects.toThrow(
      InvalidGrantError
    );

    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).toHaveBeenCalledWith(storedToken.id, 'rotated', expect.anything());
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    // Signed before the transaction (#1248), the lost race's token is
    // discarded: never recorded against the family, never answered.
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledTimes(1);
    expect(recordGrantAccessTokenMock).not.toHaveBeenCalled();
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).toHaveBeenCalledWith(
      storedToken.familyId,
      'replay_detected',
      expect.anything()
    );
    // The lost race is the replay it is: no token.issued, one refusal.
    expect(emittedData(TOKEN_ISSUED)).toEqual([]);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'refresh_token',
        error: 'invalid_grant',
        reason: 'refresh_replay',
        refreshFamilyId: storedToken.familyId,
        revokedRefreshCount: 2,
      },
      expect.objectContaining({
        userId: storedToken.userId,
        clientId: 'confidential-client',
      })
    );
    expect(revokeGrantAccessTokensMock).toHaveBeenCalledWith(
      fastify,
      {
        refreshFamilyId: storedToken.familyId,
      },
      DENYLIST_OWNER
    );
  });

  describe("the realm's sso_max_lifespan caps the family (ADR-019 Decision 3, #552)", () => {
    const MINUTE = 60_000;
    /** A realm whose families live at most one hour. */
    const CAPPED_REALM = testRealm({ id: 'realm-1', ssoMaxLifespan: 3600 });

    /** The refresh stub, with the presented token's family started `ageMs` ago. */
    function setupFamily(
      ageMs: number,
      overrides: Record<string, unknown> = {}
    ) {
      const setup = setupRefreshStub();
      const storedToken = {
        ...setup.storedToken,
        familyCreatedAt: Date.now() - ageMs,
        ...overrides,
      };
      (
        setup.fastify.repositories.oauthClients
          .findByClientId as unknown as Mock
      ).mockResolvedValue(setup.confidentialClient);
      (
        setup.fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue(storedToken);
      return { ...setup, storedToken };
    }

    async function refreshIn(
      setup: ReturnType<typeof setupFamily>,
      realm: ReturnType<typeof testRealm>
    ): Promise<unknown> {
      await tokenRoute(setup.fastify);
      if (!setup.ctx.handler) throw new Error('Handler missing');
      return setup.ctx.handler({ ...refreshRequest(), realm }, createReply());
    }

    it('copies the session end on rotation, and ends the family with the session', async () => {
      // The family started five minutes ago, one minute before its session
      // was due to end: the session's end, not start plus one hour, caps it.
      const sessionEnd = Date.now() + 1 * MINUTE;
      const setup = setupFamily(5 * MINUTE, {
        familySessionExpiresAt: sessionEnd,
      });

      await expect(refreshIn(setup, CAPPED_REALM)).resolves.toMatchObject({
        refresh_token: 'new-refresh-token',
      });
      const created = defined(
        (setup.fastify.repositories.refreshTokens.create as unknown as Mock)
          .mock.calls[0]
      )[0] as { familySessionExpiresAt: number | null; expiresAt: number };
      expect(created.familySessionExpiresAt).toBe(sessionEnd);
      expect(created.expiresAt).toBe(sessionEnd);
    });

    it('keeps the family’s auth_time and amr on the rotated token and its access token (RFC 9068 §2.2.1, #662)', async () => {
      const authTimeMs = Date.now() - 5 * MINUTE;
      const setup = setupFamily(5 * MINUTE, {
        authTime: authTimeMs,
        amr: ['pwd'],
      });

      await expect(refreshIn(setup, CAPPED_REALM)).resolves.toMatchObject({
        refresh_token: 'new-refresh-token',
      });
      expect(
        setup.fastify.repositories.refreshTokens.create
      ).toHaveBeenCalledWith(
        expect.objectContaining({ authTime: authTimeMs, amr: ['pwd'] }),
        expect.anything()
      );
      // The sign-in's own time, never the refresh's.
      expect(setup.fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({ authTime: authTimeMs, amr: ['pwd'] })
      );
    });

    it('keeps the family’s upstream provider on the rotated token and its access token (#1176)', async () => {
      const authTimeMs = Date.now() - 5 * MINUTE;
      const setup = setupFamily(5 * MINUTE, {
        authTime: authTimeMs,
        amr: ['pop', 'mfa'],
        upstream: 'oidc_corp',
      });

      await expect(refreshIn(setup, CAPPED_REALM)).resolves.toMatchObject({
        refresh_token: 'new-refresh-token',
      });
      expect(
        setup.fastify.repositories.refreshTokens.create
      ).toHaveBeenCalledWith(
        expect.objectContaining({
          authTime: authTimeMs,
          amr: ['pop', 'mfa'],
          upstream: 'oidc_corp',
        }),
        expect.anything()
      );
      expect(setup.fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          authTime: authTimeMs,
          amr: ['pop', 'mfa'],
          upstream: 'oidc_corp',
        })
      );
    });

    it.each([true, null, false])(
      'rotates a provider sign-in’s family that says %s of a silent one, auth_time only for false',
      async (silentSignIn) => {
        const authTimeMs = Date.now() - 5 * MINUTE;
        const setup = setupFamily(5 * MINUTE, {
          authTime: authTimeMs,
          amr: null,
          upstream: 'oidc_corp',
          silentSignIn,
        });

        await refreshIn(setup, CAPPED_REALM);
        expect(
          setup.fastify.repositories.refreshTokens.create
        ).toHaveBeenCalledWith(
          expect.objectContaining({
            authTime: authTimeMs,
            upstream: 'oidc_corp',
            silentSignIn,
          }),
          expect.anything()
        );
        const claims = defined(
          (setup.fastify.jwtUtils.signAccessToken as unknown as Mock).mock
            .calls[0]
        )[1] as { authTime?: number };
        expect(claims.authTime).toBe(
          silentSignIn === false ? authTimeMs : undefined
        );
      }
    );

    it('copies the family’s tree and the audience its grant issued onto the rotated token (#1672)', async () => {
      const tree = {
        treeId: '0192f1c4-7777-7000-8000-000000000007',
        grantedAud: ['https://api.example.com'],
      };
      mockEnv['AUTHORITY_TREE_ENABLED'] = true;
      const setup = setupFamily(5 * MINUTE, tree);

      await refreshIn(setup, CAPPED_REALM);

      expect(
        setup.fastify.repositories.refreshTokens.create
      ).toHaveBeenCalledWith(expect.objectContaining(tree), expect.anything());
    });

    it('names no upstream provider on the access token of a family that holds none (#1176)', async () => {
      const setup = setupFamily(5 * MINUTE, {
        authTime: Date.now() - MINUTE,
        amr: ['pwd'],
      });

      await refreshIn(setup, CAPPED_REALM);

      expect(
        setup.fastify.repositories.refreshTokens.create
      ).toHaveBeenCalledWith(
        expect.objectContaining({ upstream: null }),
        expect.anything()
      );
      const accessClaims = defined(
        (setup.fastify.jwtUtils.signAccessToken as unknown as Mock).mock
          .calls[0]
      )[1] as Record<string, unknown>;
      expect('upstream' in accessClaims).toBe(false);
    });

    it('puts neither claim on the access token of a family that holds no sign-in (#662)', async () => {
      const setup = setupFamily(5 * MINUTE, { authTime: null, amr: null });

      await refreshIn(setup, CAPPED_REALM);

      expect(
        setup.fastify.repositories.refreshTokens.create
      ).toHaveBeenCalledWith(
        expect.objectContaining({ authTime: null, amr: null }),
        expect.anything()
      );
      const accessClaims = defined(
        (setup.fastify.jwtUtils.signAccessToken as unknown as Mock).mock
          .calls[0]
      )[1] as Record<string, unknown>;
      expect('authTime' in accessClaims).toBe(false);
      expect('amr' in accessClaims).toBe(false);
    });

    it('refuses once the session that started the family has ended', async () => {
      const setup = setupFamily(5 * MINUTE, {
        familySessionExpiresAt: Date.now() - 1,
      });

      await expect(refreshIn(setup, CAPPED_REALM)).rejects.toThrow(
        InvalidGrantError
      );
      expect(
        setup.fastify.repositories.refreshTokens.revokeFamily
      ).toHaveBeenCalledWith(setup.storedToken.familyId, 'family_expired');
      expect(
        setup.fastify.repositories.refreshTokens.create
      ).not.toHaveBeenCalled();
    });

    it('rotates before the end, and the new token expires no later than the end', async () => {
      const setup = setupFamily(59 * MINUTE);
      const before = Date.now();

      await expect(refreshIn(setup, CAPPED_REALM)).resolves.toMatchObject({
        refresh_token: 'new-refresh-token',
      });

      const created = defined(
        (setup.fastify.repositories.refreshTokens.create as unknown as Mock)
          .mock.calls[0]
      )[0] as { familyCreatedAt: number; expiresAt: number };
      const familyEnd = setup.storedToken.familyCreatedAt + 60 * MINUTE;
      expect(created.familyCreatedAt).toBe(setup.storedToken.familyCreatedAt);
      expect(created.expiresAt).toBe(familyEnd);
      expect(created.expiresAt).toBeLessThan(before + 2 * MINUTE);
      expect(
        setup.fastify.repositories.refreshTokens.revokeFamily
      ).not.toHaveBeenCalled();
    });

    it('refuses past the end with invalid_grant and revokes the whole family', async () => {
      // The token was capped at the family's end, a minute ago, so it has
      // expired too: the family's end is what answers, and it takes the family.
      const setup = setupFamily(61 * MINUTE, {
        expiresAt: Date.now() - MINUTE,
      });

      await expect(refreshIn(setup, CAPPED_REALM)).rejects.toThrow(
        InvalidGrantError
      );

      expect(
        setup.fastify.repositories.refreshTokens.revokeFamily
      ).toHaveBeenCalledWith(REFRESH_FAMILY_ID, 'family_expired');
      // Nothing is rotated or minted.
      expect(
        setup.fastify.repositories.refreshTokens.revokeIfActive
      ).not.toHaveBeenCalled();
      expect(
        setup.fastify.repositories.refreshTokens.create
      ).not.toHaveBeenCalled();
      expect(setup.fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_ISSUED)).toEqual([]);
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'refresh_token',
          error: 'invalid_grant',
          reason: 'refresh_family_expired',
        },
      ]);
    });

    it('ends a family whose token outlives a lowered limit, at its next use', async () => {
      // Issued while the realm set no limit: the token itself is good for
      // another week, but the family started two hours ago.
      const setup = setupFamily(120 * MINUTE, {
        expiresAt: Date.now() + 7 * 24 * 60 * MINUTE,
      });

      await expect(refreshIn(setup, CAPPED_REALM)).rejects.toThrow(
        InvalidGrantError
      );

      expect(
        setup.fastify.repositories.refreshTokens.revokeFamily
      ).toHaveBeenCalledWith(REFRESH_FAMILY_ID, 'family_expired');
      expect(
        setup.fastify.repositories.refreshTokens.create
      ).not.toHaveBeenCalled();
    });

    it('slides as before when the realm sets no sso_max_lifespan', async () => {
      const setup = setupFamily(365 * 24 * 60 * MINUTE);
      const before = Date.now();

      await expect(refreshIn(setup, REALM)).resolves.toMatchObject({
        refresh_token: 'new-refresh-token',
      });

      const created = defined(
        (setup.fastify.repositories.refreshTokens.create as unknown as Mock)
          .mock.calls[0]
      )[0] as { familyCreatedAt: number; expiresAt: number };
      expect(created.familyCreatedAt).toBe(setup.storedToken.familyCreatedAt);
      expect(created.expiresAt).toBeGreaterThanOrEqual(before + 604_800_000);
      expect(created.expiresAt).toBeLessThanOrEqual(Date.now() + 604_800_000);
      expect(
        setup.fastify.repositories.refreshTokens.revokeFamily
      ).not.toHaveBeenCalled();
    });

    // RFC 9700 §4.14.2: the cap must not stand in the way of replay detection.
    it.each([
      ['before the end', 30 * MINUTE],
      ['after the end', 61 * MINUTE],
    ])(
      'still revokes the whole family on replay of an old token %s',
      async (_label, ageMs) => {
        const setup = setupFamily(ageMs, { revoked: true });

        await expect(refreshIn(setup, CAPPED_REALM)).rejects.toThrow(
          InvalidGrantError
        );

        expect(
          setup.fastify.repositories.refreshTokens.revokeFamily
        ).toHaveBeenCalledTimes(1);
        expect(
          setup.fastify.repositories.refreshTokens.revokeFamily
        ).toHaveBeenCalledWith(
          REFRESH_FAMILY_ID,
          'replay_detected',
          expect.anything()
        );
        expect(
          setup.fastify.repositories.refreshTokens.create
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: 'refresh_token',
            error: 'invalid_grant',
            reason: 'refresh_replay',
            refreshFamilyId: REFRESH_FAMILY_ID,
            revokedRefreshCount: 0,
          },
        ]);
        expect(emittedData(TOKEN_FAMILY_REVOKED)).toEqual([]);
      }
    );

    it('never lets a party without the DPoP key revoke a bound family past its end', async () => {
      // RFC 9449 §5: a public client's refresh token bound to its key. Whoever
      // holds a copy but not the key is refused before the family's end is
      // looked at, so cannot end the family for the client.
      const setup = setupFamily(61 * MINUTE, { cnfJkt: 'k'.repeat(43) });
      Object.assign(setup.fastify, { dpop: { verifyRequest: vi.fn() } });

      await expect(refreshIn(setup, CAPPED_REALM)).rejects.toThrow();

      expect(
        setup.fastify.repositories.refreshTokens.revokeFamily
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: 'refresh_token',
          error: 'invalid_dpop_proof',
          reason: 'dpop_missing_proof',
        },
      ]);
    });

    it("never lets another client's presentation revoke the family", async () => {
      const setup = setupFamily(61 * MINUTE, { oauthClientId: 'someone-else' });

      await expect(refreshIn(setup, CAPPED_REALM)).rejects.toThrow(
        InvalidGrantError
      );

      expect(
        setup.fastify.repositories.refreshTokens.revokeFamily
      ).not.toHaveBeenCalled();
    });
  });

  describe("a browser-based client's family ends with its first token (RFC 10017 §6.3.2.3, #928)", () => {
    const DAY = 24 * 60 * 60_000;
    /** The realm's refresh lifetime in these fixtures: a week. */
    const LIFESPAN_MS = 604_800_000;
    const WEB_REDIRECT = 'https://app.example.com/callback';
    const PUBLIC_CREDENTIALS = {
      client_id: 'public-client',
      client_secret: undefined,
    };

    type RefreshSetup = ReturnType<typeof setupRefreshStub>;
    type RefreshClient =
      | RefreshSetup['confidentialClient']
      | RefreshSetup['publicClient'];

    afterEach(() => {
      vi.useRealTimers();
    });

    /**
     * Start a family for the client, its first token issued now for the
     * refresh lifetime as the code exchange issues it, then refresh it once a
     * day for `days` days, each time presenting the token the previous refresh
     * stored.
     *
     * @returns the family's start and the expiry of each of its tokens, the
     *   first's included, and the handler to present the last one again
     */
    async function rotateDaily(
      clientOf: (
        setup: RefreshSetup
      ) => RefreshClient & { redirectUris: string[] },
      days: number,
      credentials: Record<string, unknown> = {}
    ): Promise<{
      start: number;
      expiries: number[];
      presentLast: (at: number) => Promise<unknown>;
    }> {
      const setup = setupRefreshStub();
      const client = clientOf(setup);
      (
        setup.fastify.repositories.oauthClients
          .findByClientId as unknown as Mock
      ).mockResolvedValue(client);
      const start = Date.now();
      vi.setSystemTime(start);
      let presented = {
        ...setup.storedToken,
        oauthClientId: client.id,
        scopes: client.scopes,
        familyCreatedAt: start,
        expiresAt: start + LIFESPAN_MS,
      };
      const expiries = [presented.expiresAt];
      await tokenRoute(setup.fastify);
      const handler = setup.ctx.handler;
      if (!handler) throw new Error('Handler missing');
      const present = (at: number): Promise<unknown> => {
        vi.setSystemTime(at);
        (
          setup.fastify.repositories.refreshTokens
            .findByTokenHashIncludingRevoked as unknown as Mock
        ).mockResolvedValueOnce(presented);
        return handler(
          { ...refreshRequest(credentials), realm: REALM },
          createReply()
        );
      };

      for (let day = 1; day <= days; day++) {
        await expect(present(start + day * DAY)).resolves.toMatchObject({
          refresh_token: 'new-refresh-token',
        });
        const calls = (
          setup.fastify.repositories.refreshTokens.create as unknown as Mock
        ).mock.calls;
        const created = defined(calls[calls.length - 1])[0] as {
          familyCreatedAt: number;
          expiresAt: number;
        };
        // A rotation never restarts the family's clock.
        expect(created.familyCreatedAt).toBe(start);
        expiries.push(created.expiresAt);
        presented = {
          ...presented,
          id: `token-rotated-${day}`,
          expiresAt: created.expiresAt,
        };
      }
      return { start, expiries, presentLast: present };
    }

    it('gives no rotated token of a browser-based public client a later expiry than its first', async () => {
      const { start, expiries, presentLast } = await rotateDaily(
        (setup) => ({ ...setup.publicClient, redirectUris: [WEB_REDIRECT] }),
        6,
        PUBLIC_CREDENTIALS
      );

      // Six refreshes, a day apart: each would slide a week from its own
      // time, and each is held at the first token's expiry instead.
      const firstExpiry = start + LIFESPAN_MS;
      expect(expiries).toHaveLength(7);
      expect(expiries).toEqual(Array.from({ length: 7 }, () => firstExpiry));

      // At the first token's expiry the family is over.
      await expect(presentLast(firstExpiry)).rejects.toThrow(InvalidGrantError);
      expect(emittedData(TOKEN_REQUEST_FAILED).at(-1)).toEqual({
        grantType: 'refresh_token',
        error: 'invalid_grant',
        reason: 'refresh_token_expired',
      });
    });

    it('keeps the sliding expiry for a confidential client with the same redirect URI', async () => {
      const { start, expiries } = await rotateDaily(
        (setup) => ({
          ...setup.confidentialClient,
          redirectUris: [WEB_REDIRECT],
        }),
        6
      );

      // Each refresh gives a whole lifetime from its own time.
      expect(expiries).toEqual(
        Array.from(
          { length: 7 },
          (_unused, day) => start + day * DAY + LIFESPAN_MS
        )
      );
    });

    it.each([
      ['a loopback', 'http://127.0.0.1/callback'],
      ['a private-use scheme', 'com.example.app:/callback'],
    ])(
      'keeps the sliding expiry for a native app calling back on %s URI',
      async (_kind, uri) => {
        const { start, expiries } = await rotateDaily(
          (setup) => ({ ...setup.publicClient, redirectUris: [uri] }),
          3,
          PUBLIC_CREDENTIALS
        );

        expect(expiries).toEqual(
          Array.from(
            { length: 4 },
            (_unused, day) => start + day * DAY + LIFESPAN_MS
          )
        );
      }
    );

    it('caps a public client that has a web redirect URI beside a native one', async () => {
      const { start, expiries } = await rotateDaily(
        (setup) => ({
          ...setup.publicClient,
          redirectUris: ['com.example.app:/callback', WEB_REDIRECT],
        }),
        3,
        PUBLIC_CREDENTIALS
      );

      expect(expiries).toEqual(
        Array.from({ length: 4 }, () => start + LIFESPAN_MS)
      );
    });
  });

  // ADR-007 §2 (#184): the refresh grant enforces the agent's CURRENT cap,
  // like every other grant. A token issued under agent:exec must not keep
  // refreshing into agent:exec after the operator lowers the cap.
  it("rejects refreshing into an agent scope above the client's current max_agent_mode", async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      isAgent: true,
      maxAgentMode: 'readonly',
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, scopes: ['read:foo', 'agent:exec'] });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(refreshRequest(), createReply())).rejects.toThrow(
      InvalidScopeError
    );
    // Rejected before rotation: the presented token is neither revoked nor replaced.
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.revoke).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'refresh_token',
        error: 'invalid_scope',
        reason: 'scope_not_allowed_for_client',
      },
      expect.objectContaining({ userId: 'user-uuid-rt' })
    );
  });

  // The allowlist is a ceiling on every grant, not only on the ones that start
  // one. A scope taken off `oauth_clients.scopes` after the user approved it
  // must not keep being refreshed.
  it("rejects refreshing into a scope that has left the client's allowlist", async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      scopes: ['read:foo'],
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, scopes: ['read:foo', 'write:foo'] });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(handler(refreshRequest(), createReply())).rejects.toThrow(
      InvalidScopeError
    );
    // Rejected before rotation: the presented token is neither revoked nor replaced.
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.revoke).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'refresh_token',
        error: 'invalid_scope',
        reason: 'scope_not_allowed_for_client',
      },
      expect.objectContaining({ userId: 'user-uuid-rt' })
    );
  });

  it('lets a client keep refreshing within its current allowlist by narrowing scope', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      scopes: ['read:foo'],
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, scopes: ['read:foo', 'write:foo'] });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(
      handler(refreshRequest({ scope: 'read:foo' }), createReply())
    ).resolves.toBeDefined();
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ scopes: ['read:foo'] }),
      expect.anything()
    );
  });

  // #891: `client_credentials_scopes` narrows only the grant whose tokens
  // name no user. A user's refresh token keeps the scopes the user granted.
  it('leaves the refresh grant the scopes client_credentials_scopes leaves out', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'],
      scopes: ['read:foo', 'ssf:stream'],
      clientCredentialsScopes: ['ssf:stream'],
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, scopes: ['read:foo'] });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(
      handler(refreshRequest(), createReply())
    ).resolves.toBeDefined();
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ scopes: ['read:foo'] }),
      expect.anything()
    );
  });

  it('lets a capped agent keep refreshing within its current mode by narrowing scope', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      isAgent: true,
      maxAgentMode: 'readonly',
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, scopes: ['read:foo', 'agent:exec'] });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await expect(
      handler(refreshRequest({ scope: 'read:foo' }), createReply())
    ).resolves.toBeDefined();
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ scopes: ['read:foo'] }),
      expect.anything()
    );
  });

  it('rejects when the refresh token is bound to a different client (cross-client)', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, oauthClientId: 'some-other-client' });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(handler(refreshRequest(), reply)).rejects.toThrow(
      InvalidGrantError
    );

    // Ownership check fires BEFORE family revocation — must never touch
    // the other client's family.
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.revoke).not.toHaveBeenCalled();
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).not.toHaveBeenCalled();
  });

  it('carries RFC 8707 resource binding across a refresh rotation', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      ...storedToken,
      resource: ['https://api.example.com/v1'],
    });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await handler(refreshRequest(), reply);

    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ aud: 'https://api.example.com/v1' })
    );
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ resource: ['https://api.example.com/v1'] }),
      expect.anything()
    );
  });

  it('rejects refresh with resource outside the refresh-token binding (RFC 8707)', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      ...storedToken,
      resource: ['https://api.example.com/v1'],
    });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(
      handler(
        refreshRequest({ resource: ['https://api2.example.com/v1'] }),
        reply
      )
    ).rejects.toThrow(InvalidTargetError);
  });

  it('refuses a QAuth API audience the client no longer lists, before rotating (#509)', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      ...storedToken,
      resource: ['urn:qauth:aud:developer:v1-rc.1'],
    });

    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    await expect(ctx.handler(refreshRequest(), createReply())).rejects.toThrow(
      InvalidTargetError
    );
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('leaves a listed QAuth API audience out of the default when the family binds no resource (#509)', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      audience: ['urn:qauth:aud:account:v1-rc.1', 'https://api.example.com'],
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);

    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    await ctx.handler(refreshRequest(), createReply());
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ aud: 'https://api.example.com' })
    );
  });

  it('issues a listed QAuth API audience the family binds (#509)', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...confidentialClient,
      audience: ['urn:qauth:aud:account:v1-rc.1'],
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      ...storedToken,
      resource: ['urn:qauth:aud:account:v1-rc.1'],
    });

    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');

    await ctx.handler(refreshRequest(), createReply());
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ aud: 'urn:qauth:aud:account:v1-rc.1' })
    );
  });

  describe('a family scope from a refresh token (#933)', () => {
    const ACCOUNT = 'urn:qauth:aud:account:v1-rc.1';

    it('carries an account scope forward in a family bound to no key', async () => {
      const { fastify, ctx, confidentialClient, storedToken } =
        setupRefreshStub();
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        ...confidentialClient,
        scopes: [...confidentialClient.scopes, 'qauth:account:read'],
        audience: [ACCOUNT],
      });
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({
        ...storedToken,
        scopes: ['read:foo', 'qauth:account:read'],
        resource: [ACCOUNT],
        cnfJkt: null,
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(refreshRequest(), createReply());

      expect(result).toMatchObject({ scope: 'read:foo qauth:account:read' });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({
          aud: ACCOUNT,
          scope: 'read:foo qauth:account:read',
        })
      );
      // Kept on the rotated token, so the next refresh issues it again.
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({
          cnfJkt: null,
          scopes: ['read:foo', 'qauth:account:read'],
        }),
        expect.anything()
      );
      // No admin scope was asked for, so no grant is read.
      expect(fastify.repositories.adminGrants.listLive).not.toHaveBeenCalled();
    });

    it('refuses a family that holds only a family scope its client no longer lists the audience of', async () => {
      const { fastify, ctx, confidentialClient, storedToken } =
        setupRefreshStub();
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        ...confidentialClient,
        scopes: [...confidentialClient.scopes, 'qauth:account:read'],
        audience: ['https://api.example.com'],
      });
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({
        ...storedToken,
        scopes: ['qauth:account:read'],
        resource: ['https://api.example.com'],
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(
        ctx.handler(refreshRequest(), createReply())
      ).rejects.toThrow(InvalidScopeError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        expect.objectContaining({
          error: 'invalid_scope',
          reason: 'reserved_scope_not_issued',
        }),
      ]);
    });
  });

  describe('an admin token from a refresh token (#520)', () => {
    /** The thumbprint the stub DPoP verifier gives every proof. */
    const KEY = 'k'.repeat(43);

    /**
     * A confidential client that lists the admin API and authenticates with
     * `private_key_jwt`, as only one that may get the admin audience does
     * (#522), a viewer grant, DPoP on with a verifier that accepts every proof
     * under {@link KEY}, and a family of `scopes` bound to `resource` and to
     * the DPoP key `cnfJkt`, started by a sign-in of `amr`: a passkey's by
     * default (#623).
     */
    function adminRefreshStub(
      cnfJkt: string | null,
      scopes: string[],
      resource: string[],
      amr: string[] = ['pop', 'mfa']
    ) {
      const stub = setupRefreshStub();
      const { fastify, confidentialClient, storedToken } = stub;
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(
        keyedClient({
          ...confidentialClient,
          scopes: [...confidentialClient.scopes, 'qauth:admin:read'],
          audience: ['https://api.example.com', ADMIN_API_AUDIENCE],
        })
      );
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({ ...storedToken, scopes, resource, cnfJkt, amr });
      (
        fastify.repositories.adminGrants.listLive as unknown as Mock
      ).mockResolvedValue([liveBuiltInGrant('viewer')]);
      Object.assign(fastify, {
        dpop: {
          algorithms: ['ES256'],
          verifyRequest: vi.fn(async () => ({ thumbprint: KEY })),
        },
      });
      return stub;
    }

    const withProof = async () =>
      refreshRequest(await assertionOf('confidential-client'), {
        dpop: 'proof.header.signature',
      });

    it('refuses the admin audience to a family bound to no key, whatever key the request proves', async () => {
      const { fastify, ctx } = adminRefreshStub(
        null,
        ['read:foo', 'qauth:admin:read'],
        [ADMIN_API_AUDIENCE]
      );
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(
        ctx.handler(await withProof(), createReply())
      ).rejects.toBeInstanceOf(InvalidGrantError);
      expect(
        fastify.repositories.refreshTokens.revokeIfActive
      ).not.toHaveBeenCalled();
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        expect.objectContaining({
          error: 'invalid_grant',
          reason: 'admin_refresh_token_unbound',
        }),
      ]);
    });

    it('withholds the admin scopes from a family bound to no key, and drops them from the new unbound token', async () => {
      const { fastify, ctx } = adminRefreshStub(
        null,
        ['read:foo', 'qauth:admin:read'],
        ['https://api.example.com']
      );
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await withProof(), createReply());

      expect(result).toMatchObject({ scope: 'read:foo' });
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ cnfJkt: null, scopes: ['read:foo'] }),
        expect.anything()
      );
    });

    it("binds a public client's unbound family to the proof key only without its admin scopes", async () => {
      const { fastify, ctx, publicClient, storedToken } = adminRefreshStub(
        null,
        ['read:foo', 'qauth:admin:read'],
        []
      );
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        ...publicClient,
        scopes: [...publicClient.scopes, 'qauth:admin:read'],
        audience: [ADMIN_API_AUDIENCE],
      });
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({
        ...storedToken,
        oauthClientId: publicClient.id,
        scopes: ['read:foo', 'qauth:admin:read'],
        resource: [],
        cnfJkt: null,
        amr: ['pop', 'mfa'],
      });
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(
        refreshRequest(
          { client_id: publicClient.clientId, client_secret: undefined },
          { dpop: 'proof.header.signature' }
        ),
        createReply()
      );

      // The new token is bound to the key, so it must not keep the admin
      // scope: its next refresh, a bound family's, would issue it.
      expect(result).toMatchObject({ scope: 'read:foo' });
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ cnfJkt: KEY, scopes: ['read:foo'] }),
        expect.anything()
      );
    });

    it('refreshes an admin token from a family bound to the key the request proves', async () => {
      const { fastify, ctx } = adminRefreshStub(
        KEY,
        ['read:foo', 'qauth:admin:read'],
        [ADMIN_API_AUDIENCE]
      );
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      const result = await ctx.handler(await withProof(), createReply());

      expect(result).toMatchObject({
        scope: 'read:foo qauth:admin:read',
        token_type: 'DPoP',
      });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: ADMIN_API_AUDIENCE, cnf: { jkt: KEY } })
      );
      expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
        expect.objectContaining({ cnfJkt: KEY }),
        expect.anything()
      );
    });

    it('refreshes no admin token for a family a sign-in with no passkey started (#623)', async () => {
      const withheld = adminRefreshStub(
        KEY,
        ['read:foo', 'qauth:admin:read'],
        ['https://api.example.com'],
        ['pwd']
      );
      await tokenRoute(withheld.fastify);
      if (!withheld.ctx.handler) throw new Error('Handler missing');
      await expect(
        withheld.ctx.handler(await withProof(), createReply())
      ).resolves.toMatchObject({
        scope: 'read:foo',
      });

      emitUserEventMock.mockClear();
      const refused = adminRefreshStub(
        KEY,
        ['read:foo', 'qauth:admin:read'],
        [ADMIN_API_AUDIENCE],
        ['pwd']
      );
      await tokenRoute(refused.fastify);
      if (!refused.ctx.handler) throw new Error('Handler missing');
      await expect(
        refused.ctx.handler(await withProof(), createReply())
      ).rejects.toBeInstanceOf(InvalidTargetError);
      expect(
        refused.fastify.repositories.refreshTokens.revokeIfActive
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        expect.objectContaining({
          error: 'invalid_target',
          reason: 'admin_account_without_passkey',
        }),
      ]);
    });
  });

  it('honours scope down-scoping when a subset is requested', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    const result = await handler(refreshRequest({ scope: 'read:foo' }), reply);

    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ scope: 'read:foo' })
    );
    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ scopes: ['read:foo'] }),
      expect.anything()
    );
    expect(result).toMatchObject({ scope: 'read:foo' });
  });

  it('stores a repeated scope ONCE on the rotated token', async () => {
    // A refresh with `scope` = 174,000 × `email` used to be stored as sent on
    // the rotated token, and the next refresh's up-scoping check scanned that
    // list once per requested scope: one 1 MiB request then held the event
    // loop for ~78 s. Token exchange already de-duplicates at the same point.
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    const result = await handler(
      refreshRequest({ scope: 'read:foo read:foo  read:foo\tread:foo' }),
      reply
    );

    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ scopes: ['read:foo'] }),
      expect.anything()
    );
    expect(result).toMatchObject({ scope: 'read:foo' });
  });

  it('de-duplicates a stored scope list that already holds repeats when carrying it forward', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      ...storedToken,
      scopes: ['read:foo', 'read:foo', 'read:foo'],
    });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    await handler(refreshRequest(), createReply());

    expect(fastify.repositories.refreshTokens.create).toHaveBeenCalledWith(
      expect.objectContaining({ scopes: ['read:foo'] }),
      expect.anything()
    );
  });

  it('rejects upscoping with invalid_scope', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(
      handler(refreshRequest({ scope: 'read:foo admin:all' }), reply)
    ).rejects.toThrow(InvalidScopeError);

    // No rotation when the grant fails validation.
    expect(fastify.repositories.refreshTokens.revoke).not.toHaveBeenCalled();
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
  });

  it('accepts a public client with client_id only (no client_secret)', async () => {
    const { fastify, ctx, publicClient, storedToken } = setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(publicClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      ...storedToken,
      oauthClientId: publicClient.id,
      scopes: ['read:foo'],
    });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    const request = {
      body: {
        grant_type: 'refresh_token',
        refresh_token: REFRESH_TOKEN_HEX,
        client_id: 'public-client',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const result = await handler(request, reply);

    // Secret verification must be skipped for a 'none' auth method.
    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
    expect(result).toMatchObject({
      access_token: 'new.access.jwt',
      refresh_token: 'new-refresh-token',
    });
  });

  it('rejects a confidential client presenting client_id without secret', async () => {
    const { fastify, ctx, confidentialClient } = setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    const request = {
      body: {
        grant_type: 'refresh_token',
        refresh_token: REFRESH_TOKEN_HEX,
        client_id: 'confidential-client',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    await expect(handler(request, reply)).rejects.toThrow(InvalidClientError);

    // Token lookup must not occur before client auth succeeds.
    expect(
      fastify.repositories.refreshTokens.findByTokenHashIncludingRevoked
    ).not.toHaveBeenCalled();
  });

  it('rejects with invalid_grant when the refresh token is unknown', async () => {
    const { fastify, ctx, confidentialClient } = setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(undefined);

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(
      handler(refreshRequest({ refresh_token: OTHER_REFRESH_HEX }), reply)
    ).rejects.toThrow(InvalidGrantError);
  });

  it("answers another realm's refresh token exactly as an unknown one, and revokes no family (#489)", async () => {
    // A REVOKED token: found, it would be a replay and revoke its family. The
    // lookup joins the client and filters on its realm, so another realm's
    // token is no row in the request's and never reaches the replay logic —
    // presenting it here cannot revoke that realm's family.
    async function refresh(tokenRealmId: string | null) {
      emitUserEventMock.mockClear();
      const stub = setupRefreshStub();
      (
        stub.fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(stub.confidentialClient);
      (
        stub.fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockImplementation(async (realmId: string, hash: string) =>
        realmId === tokenRealmId && hash === `hash:${REFRESH_TOKEN_HEX}`
          ? { ...stub.storedToken, revoked: true }
          : undefined
      );
      (
        stub.fastify.repositories.refreshTokens.revokeFamily as unknown as Mock
      ).mockResolvedValue(3);
      await tokenRoute(stub.fastify);
      if (!stub.ctx.handler) throw new Error('Handler missing');
      const error = await stub.ctx
        .handler(refreshRequest(), createReply())
        .then(
          () => undefined,
          (err: unknown) => err
        );
      // Every event but its request, which differs per run.
      const events = emitUserEventMock.mock.calls.map(([, ...rest]) => rest);
      return {
        fastify: stub.fastify,
        storedToken: stub.storedToken,
        error,
        events,
      };
    }

    const unknown = await refresh(null);
    const foreign = await refresh('realm-other');

    expect(
      foreign.fastify.repositories.refreshTokens.findByTokenHashIncludingRevoked
    ).toHaveBeenCalledExactlyOnceWith(REALM.id, `hash:${REFRESH_TOKEN_HEX}`);
    expect(foreign.error).toBeInstanceOf(InvalidGrantError);
    expect(foreign.error).toEqual(unknown.error);
    expect(foreign.events).toEqual(unknown.events);
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: 'refresh_token',
        error: 'invalid_grant',
        reason: 'refresh_token_unknown',
      },
    ]);
    expect(
      foreign.fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
    expect(
      foreign.fastify.repositories.refreshTokens.revoke
    ).not.toHaveBeenCalled();
    expect(
      foreign.fastify.repositories.refreshTokens.revokeIfActive
    ).not.toHaveBeenCalled();
    expect(foreign.fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();

    // The control: the same revoked token in the request's realm IS a replay.
    const own = await refresh(REALM.id);
    expect(own.error).toBeInstanceOf(InvalidGrantError);
    expect(
      own.fastify.repositories.refreshTokens.revokeFamily
    ).toHaveBeenCalledWith(
      own.storedToken.familyId,
      'replay_detected',
      expect.anything()
    );
  });

  it('rejects with invalid_grant when the refresh token is expired', async () => {
    const { fastify, ctx, confidentialClient, storedToken } =
      setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(confidentialClient);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({ ...storedToken, expiresAt: Date.now() - 1000 });

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(handler(refreshRequest(), reply)).rejects.toThrow(
      InvalidGrantError
    );
    expect(fastify.repositories.refreshTokens.revoke).not.toHaveBeenCalled();
    expect(
      fastify.repositories.refreshTokens.revokeIfActive
    ).not.toHaveBeenCalled();
  });

  it('rejects with unauthorized_client when the client lacks refresh_token grant', async () => {
    const { fastify, ctx, storedToken } = setupRefreshStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      id: 'client-uuid-rt-norefresh',
      clientId: 'confidential-client',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['authorization_code'], // refresh_token intentionally absent
      scopes: ['read:foo'],
      audience: null,
      tokenEndpointAuthMethod: 'client_secret_post',
    });
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(storedToken);

    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const reply = createReply();
    await expect(handler(refreshRequest(), reply)).rejects.toThrow(
      UnauthorizedClientError
    );
    // Unauthorized grant must short-circuit before hitting the token table.
    expect(
      fastify.repositories.refreshTokens.findByTokenHashIncludingRevoked
    ).not.toHaveBeenCalled();
  });
  describe('a registered resource that asks for RS256 (#1177)', () => {
    function rsaRefreshStub(resource: string[], keyHeld = true, listed = true) {
      const stub = setupRefreshStub();
      withRsaResource(stub.fastify, keyHeld);
      (
        stub.fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(stub.confidentialClient);
      (
        stub.fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({ ...stub.storedToken, resource });
      if (listed) listingResources(stub.fastify);
      return stub;
    }

    it('signs the refreshed token for the resource with RS256', async () => {
      const { fastify, ctx } = rsaRefreshStub([RSA_RESOURCE]);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await ctx.handler(refreshRequest(), createReply());
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledExactlyOnceWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: RSA_RESOURCE }),
        { algorithm: 'RS256' }
      );
    });

    it('refuses a family bound to audiences of different algorithms before rotating', async () => {
      const { fastify, ctx } = rsaRefreshStub([
        RSA_RESOURCE,
        'https://api2.example.com/v1',
      ]);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(
        ctx.handler(refreshRequest(), createReply())
      ).rejects.toThrow(InvalidTargetError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(
        fastify.repositories.refreshTokens.revokeIfActive
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        conflictEvent('refresh_token'),
      ]);
    });

    it('refuses a client whose audience no longer lists the resource, and keeps the refresh token live', async () => {
      const { fastify, ctx } = rsaRefreshStub([RSA_RESOURCE], true, false);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(
        ctx.handler(refreshRequest(), createReply())
      ).rejects.toThrow(InvalidTargetError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(
        fastify.repositories.refreshTokens.revokeIfActive
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        notListedEvent('refresh_token'),
      ]);
    });

    it('refuses the token with server_error once the RS256 key is gone, and keeps the refresh token live', async () => {
      const { fastify, ctx } = rsaRefreshStub([RSA_RESOURCE], false);
      await tokenRoute(fastify);
      if (!ctx.handler) throw new Error('Handler missing');

      await expect(
        ctx.handler(refreshRequest(), createReply())
      ).rejects.toThrow(/no active RS256 token_signing key/);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(
        fastify.repositories.refreshTokens.revokeIfActive
      ).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        missingKeyEvent('refresh_token'),
      ]);
    });
  });
});

describe('POST /oauth/token route — token-exchange grant (RFC 8693, ADR-007 §2)', () => {
  const GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
  const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

  const ISSUER = 'https://auth.example.com';
  const AGENT_CLIENT_ID = 'agent-client';

  /**
   * Set up a confidential AGENT client (is_agent: true) authorised for the
   * token-exchange grant, plus a verifiable subject token and an enabled user.
   *
   * The subject token defaults to a QAuth-issued access token whose `aud`
   * includes the requesting agent's `client_id` (so the agent-binding GATE 3c
   * passes by default). `confidential: false` simulates a PUBLIC agent
   * (token_endpoint_auth_method=none, no secret on the request).
   */
  function setupExchangeStub(
    opts: {
      isAgent?: boolean;
      confidential?: boolean;
      grantTypes?: string[];
      maxAgentMode?: string | null;
      subjectScope?: string;
      subjectAud?: string | string[] | undefined;
      subjectAct?: unknown;
      subjectIss?: string | undefined;
      subjectTokenUse?: string | undefined;
      subjectExp?: number;
      bindAgentInAud?: boolean;
      userEnabled?: boolean;
      userFound?: boolean;
    } = {}
  ) {
    const { fastify, ctx } = createFastifyStub();

    const client = {
      id: 'client-uuid-agent-1',
      clientId: AGENT_CLIENT_ID,
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: opts.grantTypes ?? [GRANT],
      scopes: [] as string[],
      audience: null,
      isAgent: opts.isAgent ?? true,
      maxAgentMode: opts.maxAgentMode ?? null,
      tokenEndpointAuthMethod:
        opts.confidential === false ? 'none' : 'client_secret_post',
    };

    const user = {
      id: 'user-uuid-subject',
      email: 'subject@example.com',
      emailVerified: true,
      enabled: opts.userEnabled ?? true,
    };

    // Resolve the subject audience, ensuring the agent's client_id is present
    // unless the test explicitly opts out (to exercise the binding failure).
    const baseAud =
      opts.subjectAud === undefined
        ? 'https://api.example.com'
        : opts.subjectAud;
    const bindAgent = opts.bindAgentInAud ?? true;
    let aud: string | string[] | undefined;
    if (!bindAgent) {
      aud = baseAud;
    } else {
      const arr =
        baseAud === undefined
          ? []
          : Array.isArray(baseAud)
            ? baseAud
            : [baseAud];
      aud = arr.includes(AGENT_CLIENT_ID) ? baseAud : [...arr, AGENT_CLIENT_ID];
    }

    const subjectPayload = {
      sub: user.id,
      clientId: 'original-app-client',
      scope: opts.subjectScope ?? 'read:docs write:docs',
      aud,
      iss: opts.subjectIss === undefined ? ISSUER : opts.subjectIss,
      token_use: 'subjectTokenUse' in opts ? opts.subjectTokenUse : 'access',
      exp: opts.subjectExp ?? Math.floor(Date.now() / 1000) + 600,
      ...(opts.subjectAct ? { act: opts.subjectAct } : {}),
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    // The issuer is enforced INSIDE verifyOwnAccessToken (RFC 9700): the plugin
    // pins the issuer of the realm it verifies in (#491). Model that: when the
    // token's `iss` is not the realm's issuer, the mock rejects exactly as
    // jose would, instead of the route doing a manual post-verification
    // issuer comparison.
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockImplementation(
      (realm: { id: string; issuer: string }, _token: string) => {
        if (subjectPayload.iss !== realm.issuer) {
          return Promise.reject(
            new JWTInvalidError(
              'Invalid JWT token: unexpected "iss" claim value'
            )
          );
        }
        return Promise.resolve(subjectPayload);
      }
    );
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue(
      opts.userFound === false ? null : user
    );
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'delegated.jwt'
    );

    return { fastify, ctx, client, user, subjectPayload };
  }

  function exchangeRequest(overrides: Record<string, unknown> = {}) {
    return {
      body: {
        grant_type: GRANT,
        client_id: AGENT_CLIENT_ID,
        client_secret: 'secret',
        subject_token: 'subject.jwt.token',
        subject_token_type: ACCESS_TOKEN_TYPE,
        ...overrides,
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };
  }

  async function invoke(
    fastify: FastifyInstance,
    ctx: TestContext,
    req: unknown
  ) {
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');
    return handler(req, createReply());
  }

  describe('the Authority Tree of a delegated token (ADR-014 §1, #1679)', () => {
    const SUBJECT_JTI = '0b7c1d2e-3f40-4a51-8b62-9c73ad84be95';

    function treeStub(treeId?: string) {
      mockEnv['AUTHORITY_TREE_ENABLED'] = true;
      const stub = setupExchangeStub();
      // Registered for what the subject token carries: GATE 4d (#753).
      stub.client.scopes = ['read:docs', 'write:docs'];
      Object.assign(stub.subjectPayload, {
        jti: SUBJECT_JTI,
        ...(treeId === undefined ? {} : { treeId }),
      });
      return stub;
    }

    it.each([
      [
        'of a tree, as made from it',
        TREE_ID,
        { kind: 'exchange', parentJti: SUBJECT_JTI },
      ],
      [
        'of none, as the root it is the origin of',
        undefined,
        {
          kind: 'root',
          origin: { jti: SUBJECT_JTI, clientId: 'original-app-client' },
        },
      ],
    ])(
      'records what comes of a subject token %s, with its event (#1686)',
      async (_case, subjectTree, mint) => {
        const { fastify, ctx } = treeStub(subjectTree);

        await invoke(fastify, ctx, withProof(fastify, exchangeRequest()));

        const [signed] = signedAccessTokens(fastify);
        expect(ledgerTokens()).toEqual([
          {
            token: 'delegated.jwt',
            realmId: REALM.id,
            userId: 'user-uuid-subject',
            treeId: signed?.['treeId'],
            proofKey: PROOF_KEY,
            mint,
          },
        ]);
        expect(signed?.['treeId']).toEqual(subjectTree ?? RANDOM_UUID);
        expect(recordTreeTokenMock.mock.calls[0]?.[2]).toBe(
          issuedEventTransaction()
        );
      }
    );

    it('gives the delegated token no authorization_details where the exchange names none (#1710)', async () => {
      const { fastify, ctx, subjectPayload } = treeStub(TREE_ID);
      Object.assign(subjectPayload, { authorizationDetails: [AGENT_TASK] });

      for (const without of [{}, { authorization_details: '' }])
        expect(
          await invoke(fastify, ctx, exchangeRequest(without))
        ).not.toHaveProperty('authorization_details');

      expect(signedAccessTokens(fastify)).toHaveLength(2);
      for (const signed of signedAccessTokens(fastify))
        expect(signed).not.toHaveProperty('authorizationDetails');
    });

    it('takes no authorization_details in a request for an ID-JAG, which has none (#1710)', async () => {
      const { fastify, ctx } = treeStub(TREE_ID);
      mockEnv['ID_JAG_ENABLED'] = true;

      await expect(
        invoke(
          fastify,
          ctx,
          exchangeRequest({
            requested_token_type: 'urn:ietf:params:oauth:token-type:id-jag',
            authorization_details: JSON.stringify([AGENT_TASK]),
          })
        )
      ).rejects.toThrow(InvalidRequestError);

      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: GRANT,
          error: 'invalid_request',
          reason: 'authorization_details_not_taken',
        },
      ]);
    });

    it('records no origin of a subject token without a jti, which an old release signed (#1686)', async () => {
      const { fastify, ctx, subjectPayload } = treeStub();
      Object.assign(subjectPayload, { jti: undefined });

      await invoke(fastify, ctx, exchangeRequest());

      expect(ledgerTokens()).toEqual([
        expect.objectContaining({
          proofKey: undefined,
          mint: { kind: 'root' },
        }),
      ]);
    });

    it.each([
      [
        'refuses a subject token whose tree has ended',
        new TreeEndedError(),
        InvalidRequestError,
        {
          error: 'invalid_request',
          reason: 'subject_token_authority_tree_ended',
        },
      ],
      [
        'answers no token whose row cannot be written',
        new Error('no row'),
        'no row',
        { error: 'server_error' },
      ],
    ])('%s (#1686)', async (_case, failure, thrown, event) => {
      const { fastify, ctx } = treeStub(TREE_ID);
      recordTreeTokenMock.mockRejectedValueOnce(failure);

      await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
        thrown
      );

      expect(recordDelegatedAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_ISSUED)).toEqual([]);
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        { grantType: GRANT, ...event },
      ]);
    });

    it('still refuses a subject token revoked while its row was written (#1686)', async () => {
      const { fastify, ctx } = treeStub(TREE_ID);
      recordTreeTokenMock.mockImplementationOnce(async () => {
        await fastify.redis.set(`revoked-access-token:${SUBJECT_JTI}`, '1');
      });

      await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
        InvalidRequestError
      );

      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: GRANT,
          error: 'invalid_request',
          reason: 'subject_token_revoked',
        },
      ]);
    });

    it("goes on with the subject token's", async () => {
      const { fastify, ctx } = treeStub(TREE_ID);

      await invoke(fastify, ctx, exchangeRequest());

      expect(signedAccessTokens(fastify)).toEqual([
        expect.objectContaining({ treeId: TREE_ID }),
      ]);
    });

    describe('how long it lives (§6, #1703)', () => {
      const LISTED = 'https://r.example';
      const OTHER = 'https://api.example.com';
      const HOUR = 3_600;

      /** The stub of an agent in development, and a subject token for both resources with `left` seconds. */
      function lifetimeStub(
        treeId: string | undefined,
        left = HOUR,
        environment = 'development'
      ) {
        const stub = treeStub(treeId);
        Object.assign(stub.client, { environment });
        Object.assign(stub.subjectPayload, {
          aud: [LISTED, OTHER, AGENT_CLIENT_ID],
          exp: Math.floor(Date.now() / 1000) + left,
        });
        return stub;
      }

      const exchangedLifetime = async (
        { fastify, ctx }: ReturnType<typeof treeStub>,
        body: Record<string, unknown> = {}
      ) =>
        issuedLifetime(
          fastify,
          await invoke(fastify, ctx, atLaxRealm(exchangeRequest(body)))
        );

      it.each(
        TREE_LIFETIMES.flatMap(([environment, seconds]) => [
          [environment, seconds, 'of a tree', TREE_ID] as const,
          [environment, seconds, 'that starts one', undefined] as const,
        ])
      )(
        'is at most what a tree allows in %s, %i seconds, from a subject token %s',
        async (environment, seconds, _from, treeId) => {
          expect(
            await exchangedLifetime(lifetimeStub(treeId, HOUR, environment))
          ).toBe(seconds);
        }
      );

      it('is at most the window of a listed resource, and as it was for another one', async () => {
        withRevocationWindows({ [LISTED]: 60 });

        expect(
          await exchangedLifetime(lifetimeStub(TREE_ID), { resource: [LISTED] })
        ).toBe(60);
        // A node's own token names the listed resource too.
        expect(await exchangedLifetime(lifetimeStub(TREE_ID))).toBe(60);
        expect(
          await exchangedLifetime(lifetimeStub(TREE_ID), { resource: [OTHER] })
        ).toBe(900);
      });

      it('is no longer for a window that is longer', async () => {
        withRevocationWindows({ [LISTED]: 900, [`${OTHER}/`]: 10 });

        expect(
          await exchangedLifetime(lifetimeStub(TREE_ID, HOUR, 'production'))
        ).toBe(300);
      });

      it('is never more than the subject token has left', async () => {
        withRevocationWindows({ [LISTED]: 60 });

        const seconds = await exchangedLifetime(lifetimeStub(TREE_ID, 40));
        expect(seconds).toBeLessThanOrEqual(40);
        expect(seconds).toBeGreaterThan(30);
      });

      it('is what it was while the tree is off, for a listed resource too', async () => {
        const stub = lifetimeStub(undefined, HOUR, 'production');
        mockEnv['AUTHORITY_TREE_ENABLED'] = false;
        withRevocationWindows({ [LISTED]: 60 });

        expect(await exchangedLifetime(stub, { resource: [LISTED] })).toBe(900);
      });
    });

    describe('and its actors (ADR-014 §4, #1700)', () => {
      const actor = (sub: string) => ({
        iss: ISSUER,
        sub,
        sub_profile: 'ai_agent',
      });

      /** The `act` of what the agent gets for a subject token with `act`. */
      async function actorsAfter(act: unknown, treeId?: string) {
        const { fastify, ctx, subjectPayload } = treeStub(treeId);
        Object.assign(subjectPayload, act === undefined ? {} : { act });
        await invoke(fastify, ctx, exchangeRequest());
        return defined(signedAccessTokens(fastify)[0])['act'];
      }

      it('copies the chain of a token whose newest actor is the agent, as it is', async () => {
        for (const own of [
          actor(AGENT_CLIENT_ID),
          { ...actor(AGENT_CLIENT_ID), act: actor('lead') },
          // From before the switch, and one with a member QAuth does not know.
          { sub: AGENT_CLIENT_ID, act: { sub: 'lead' } },
          { later: 1, ...actor(AGENT_CLIENT_ID) },
        ])
          expect(JSON.stringify(await actorsAfter(own, TREE_ID))).toBe(
            JSON.stringify(own)
          );
      });

      it('adds the agent to any other, and to a token that names none', async () => {
        expect(await actorsAfter(undefined)).toEqual(actor(AGENT_CLIENT_ID));
        for (const before of [actor('lead'), { sub: 'lead' }])
          expect(await actorsAfter(before, TREE_ID)).toEqual({
            ...actor(AGENT_CLIENT_ID),
            act: before,
          });
      });

      it('counts the actors of the new token: four stay four, and a fifth is refused', async () => {
        const four = (newest: string) => ({
          ...actor(newest),
          act: {
            ...actor('c'),
            act: { ...actor('b'), act: actor('a') },
          },
        });
        expect(await actorsAfter(four(AGENT_CLIENT_ID), TREE_ID)).toEqual(
          four(AGENT_CLIENT_ID)
        );
        expect(emittedData(TOKEN_ISSUED)).toEqual([
          expect.objectContaining({ delegationDepth: 4 }),
        ]);

        await expect(actorsAfter(four('d'), TREE_ID)).rejects.toThrow(
          InvalidRequestError
        );
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: GRANT,
            error: 'invalid_request',
            reason: 'delegation_too_deep',
          },
        ]);
      });

      it('never passes a may_act on', async () => {
        const { fastify, ctx, subjectPayload } = treeStub(TREE_ID);
        Object.assign(subjectPayload, { may_act: { sub: 'someone' } });
        await invoke(fastify, ctx, exchangeRequest());
        expect(
          JSON.stringify(
            (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
          )
        ).not.toContain('may_act');
      });

      describe('with an actor token that has a chain of its own', () => {
        async function withActorToken(act: unknown, on = true) {
          const stub = treeStub(on ? TREE_ID : undefined);
          mockEnv['AUTHORITY_TREE_ENABLED'] = on;
          (
            stub.fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
          ).mockImplementation(async (_realm: unknown, token: string) =>
            token === 'actor.jwt.token'
              ? { ...stub.subjectPayload, jti: 'actor-jti', act }
              : stub.subjectPayload
          );
          return {
            fastify: stub.fastify,
            answer: invoke(
              stub.fastify,
              stub.ctx,
              exchangeRequest({
                actor_token: 'actor.jwt.token',
                actor_token_type: ACCESS_TOKEN_TYPE,
              })
            ),
          };
        }

        it('is refused, and takes one without', async () => {
          const { fastify, answer } = await withActorToken({ sub: 'x' });
          await expect(answer).rejects.toThrow(InvalidRequestError);
          expect(signedAccessTokens(fastify)).toEqual([]);
          expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
            {
              grantType: GRANT,
              error: 'invalid_request',
              reason: 'actor_token_delegated',
            },
          ]);

          const without = await withActorToken(undefined);
          await without.answer;
          // The actor is the client all the same, never what the token says.
          expect(signedAccessTokens(without.fastify)[0]?.['act']).toEqual(
            actor(AGENT_CLIENT_ID)
          );
        });

        it('is taken while the tree is off, as it was', async () => {
          const { fastify, answer } = await withActorToken({ sub: 'x' }, false);
          await answer;
          expect(signedAccessTokens(fastify)[0]?.['act']).toEqual({
            sub: AGENT_CLIENT_ID,
          });
        });
      });
    });

    it('starts a new one at each exchange of a subject token in none', async () => {
      const { fastify, ctx } = treeStub();

      await invoke(fastify, ctx, exchangeRequest());
      await invoke(fastify, ctx, exchangeRequest());

      const [first, second] = signedAccessTokens(fastify);
      expect(first).toMatchObject({ treeId: RANDOM_UUID });
      expect(second).toMatchObject({ treeId: RANDOM_UUID });
      expect(second?.['treeId']).not.toBe(first?.['treeId']);
    });

    describe('once its user ended every agent session (ADR-014 §1, ADR-015 question 12, #1727)', () => {
      const ENDED_AT = Date.now() - 30_000;
      const REFUSED = {
        grantType: GRANT,
        error: 'invalid_request',
        reason: 'issued_before_agent_sessions_ended',
      };

      /** The stub of a subject token issued `after` the end, by so many milliseconds. */
      function endedStub(after: number, treeId?: string) {
        const stub = treeStub(treeId);
        Object.assign(stub.subjectPayload, {
          iat: Math.floor((ENDED_AT + after) / 1000),
        });
        (
          stub.fastify.repositories.users.findById as unknown as Mock
        ).mockResolvedValue({ ...stub.user, agentSessionsRevokedAt: ENDED_AT });
        return stub;
      }

      it.each([
        ['a delegated token', {}],
        [
          'an ID-JAG',
          { requested_token_type: 'urn:ietf:params:oauth:token-type:id-jag' },
        ],
      ])(
        'refuses an older token in no tree before it signs, for %s',
        async (_case, body) => {
          const { fastify, ctx } = endedStub(-1000);
          mockEnv['ID_JAG_ENABLED'] = true;

          await expect(
            invoke(fastify, ctx, exchangeRequest(body))
          ).rejects.toMatchObject({
            errorDescription:
              'subject_token was issued before its user ended every agent session',
          });

          expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
          expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([REFUSED]);
        }
      );

      it('refuses one whose user ends them while it is exchanged, and writes nothing', async () => {
        const { fastify, ctx, user } = endedStub(-1000);
        const { users, refreshTokens } = fastify.repositories;
        (users.findById as unknown as Mock).mockImplementation(
          async (_realm: string, _id: string, tx?: unknown) => ({
            ...user,
            agentSessionsRevokedAt: tx === undefined ? null : ENDED_AT,
          })
        );

        await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
          InvalidRequestError
        );

        expect(refreshTokens.lockForIssue).toHaveBeenCalledWith(
          user.id,
          expect.anything()
        );
        expect(ledgerTokens()).toEqual([]);
        expect(recordDelegatedAccessToken).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_ISSUED)).toEqual([]);
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([REFUSED]);
      });

      it('takes one from after it, and leaves an older one of a tree to its tree', async () => {
        const later = endedStub(5000);
        await invoke(later.fastify, later.ctx, exchangeRequest());
        expect(ledgerTokens()).toHaveLength(1);

        const ofTree = endedStub(-1000, TREE_ID);
        await invoke(ofTree.fastify, ofTree.ctx, exchangeRequest());
        expect(ledgerTokens()).toHaveLength(2);
        expect(
          ofTree.fastify.repositories.refreshTokens.lockForIssue
        ).not.toHaveBeenCalled();
      });

      it('takes an older one while the tree is off', async () => {
        const { fastify, ctx } = endedStub(-1000);
        mockEnv['AUTHORITY_TREE_ENABLED'] = false;

        await invoke(fastify, ctx, exchangeRequest());

        expect(signedAccessTokens(fastify)).toHaveLength(1);
      });
    });

    it('starts none while the tree is off', async () => {
      const { fastify, ctx } = treeStub();
      mockEnv['AUTHORITY_TREE_ENABLED'] = false;

      await invoke(fastify, ctx, exchangeRequest());

      expect(signedAccessTokens(fastify)[0]).not.toHaveProperty('treeId');
      expect(ledgerTokens()).toEqual([]);
      expect(issuedEventTransaction()).toBeUndefined();
    });

    it.each([
      ['a delegated token', {}],
      [
        'an ID-JAG',
        { requested_token_type: 'urn:ietf:params:oauth:token-type:id-jag' },
      ],
    ])(
      'refuses a subject token of a tree while the tree is off, for %s',
      async (_case, body) => {
        const { fastify, ctx } = treeStub(TREE_ID);
        mockEnv['AUTHORITY_TREE_ENABLED'] = false;
        mockEnv['ID_JAG_ENABLED'] = true;

        await expect(
          invoke(fastify, ctx, exchangeRequest(body))
        ).rejects.toThrow(InvalidRequestError);

        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          {
            grantType: GRANT,
            error: 'invalid_request',
            reason: 'subject_token_authority_tree_off',
          },
        ]);
      }
    );
  });

  describe('the key an agent type’s token is bound to (ADR-014 §3, #1691)', () => {
    const LISTED = 'https://mcp.example.com/notes';
    const OTHER = 'https://api.example.com';
    const BOUND = { cnf: { jkt: PROOF_KEY } };
    const ANOTHER_CLIENT = 'urn:example:reviewer';

    /** An agent type and a token of a tree that is its own and bound to {@link PROOF_KEY}, with the resource listed. */
    function agentTypeStub(
      subject: Record<string, unknown> = {},
      client: Record<string, unknown> = {}
    ) {
      mockEnv['AUTHORITY_TREE_ENABLED'] = true;
      mockEnv['AGENT_BEARER_LEAF_RESOURCES'] = [LISTED];
      const stub = setupExchangeStub({
        maxAgentMode: 'readonly',
        subjectAud: [LISTED, OTHER],
      });
      const agent = {
        ...keyedClient(stub.client),
        scopes: ['read:docs', 'write:docs'],
        ...client,
      };
      withAgentTypes(stub.fastify);
      // No client of the realm has a URL for its client_id.
      (
        stub.fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockImplementation(async (_realmId: string, id: string) =>
        id.startsWith('https:') ? undefined : agent
      );
      Object.assign(stub.subjectPayload, {
        jti: '0b7c1d2e-3f40-4a51-8b62-9c73ad84be95',
        treeId: TREE_ID,
        clientId: AGENT_CLIENT_ID,
        ...BOUND,
        ...subject,
      });
      return stub;
    }

    /** What the exchange for `body` under {@link PROOF_KEY} answers, and the claims it signed. */
    async function exchange(
      { fastify, ctx }: ReturnType<typeof agentTypeStub>,
      body: Record<string, unknown>
    ) {
      const answer = await invoke(
        fastify,
        ctx,
        withProof(
          fastify,
          exchangeRequest({
            ...(await assertionOf(AGENT_CLIENT_ID, {
              typ: 'client-authentication+jwt',
            })),
            ...body,
          })
        )
      );
      return { answer, claims: defined(signedAccessTokens(fastify)[0]) };
    }

    it('gives a narrow to one listed resource as Bearer, with no cnf, and its row the key', async () => {
      const { answer, claims } = await exchange(agentTypeStub(), {
        resource: [LISTED],
      });

      expect(answer).toMatchObject({ token_type: 'Bearer' });
      expect(claims).toMatchObject({ aud: LISTED, treeId: TREE_ID });
      expect(claims).not.toHaveProperty('cnf');
      expect(ledgerTokens()).toEqual([
        expect.objectContaining({
          proofKey: PROOF_KEY,
          mint: {
            kind: 'exchange',
            parentJti: '0b7c1d2e-3f40-4a51-8b62-9c73ad84be95',
          },
        }),
      ]);
    });

    it.each<
      [
        string,
        Record<string, unknown>,
        Record<string, unknown>,
        Record<string, unknown>,
      ]
    >([
      [
        'one more audience beside the listed resource',
        { resource: [LISTED, OTHER] },
        {},
        {},
      ],
      ['the whole audience of the subject token', {}, {}, {}],
      ['a resource that is not listed', { resource: [OTHER] }, {}, {}],
      [
        'a listed resource written another way',
        { resource: [`${LISTED}/`] },
        { aud: [`${LISTED}/`, AGENT_CLIENT_ID] },
        {},
      ],
      [
        "a listed resource from another client's token",
        { resource: [LISTED] },
        { clientId: 'another-agent' },
        {},
      ],
      [
        'a listed resource from a token that is bound to no key',
        { resource: [LISTED] },
        { cnf: undefined },
        {},
      ],
      [
        'a listed resource from a token in no tree',
        { resource: [LISTED] },
        { treeId: undefined },
        {},
      ],
      [
        'a listed resource for an agent client without a mode',
        { resource: [LISTED] },
        {},
        { maxAgentMode: null },
      ],
    ])(
      'binds the token of %s (RFC 9449 §5)',
      async (_what, body, subject, client) => {
        const { answer, claims } = await exchange(
          agentTypeStub(subject, client),
          body
        );
        expect(answer).toMatchObject({ token_type: 'DPoP' });
        expect(claims).toMatchObject(BOUND);
      }
    );

    // A client may exchange a token that is for it, and userinfo takes one that
    // is for it: neither may get a token that a copy is enough for.
    it.each([
      ['the client_id of another client', ANOTHER_CLIENT],
      ['the issuer of the realm', REALM.issuer as string],
      ['an endpoint of the realm', `${REALM.issuer}/oauth/userinfo`],
    ])('binds a token for %s, though it is listed', async (_what, listed) => {
      const stub = agentTypeStub({ aud: [listed, AGENT_CLIENT_ID] });
      mockEnv['AGENT_BEARER_LEAF_RESOURCES'] = [listed];
      const { answer, claims } = await exchange(stub, { resource: [listed] });
      expect(answer).toMatchObject({ token_type: 'DPoP' });
      expect(claims).toMatchObject({ aud: listed, ...BOUND });
    });

    it('binds every token while the switch is off, whatever is listed', async () => {
      const stub = agentTypeStub({ treeId: undefined });
      mockEnv['AUTHORITY_TREE_ENABLED'] = false;
      const { answer, claims } = await exchange(stub, { resource: [LISTED] });
      expect(answer).toMatchObject({ token_type: 'DPoP' });
      expect(claims).toMatchObject(BOUND);
    });
  });

  // GATE 3a — a subject or actor token that was revoked through /oauth/revoke
  // (RFC 7009 jti denylist) must not be exchangeable for a fresh delegated
  // token with a new, non-revoked jti.
  it('rejects a subject_token whose jti is on the revocation denylist (RFC 8693 §2.1, §2.2.2)', async () => {
    const { fastify, ctx, subjectPayload } = setupExchangeStub();
    (subjectPayload as { jti?: string }).jti = 'revoked-subject-jti';
    await fastify.redis.set('revoked-access-token:revoked-subject-jti', '1');

    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      InvalidRequestError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: GRANT,
        error: 'invalid_request',
        reason: 'subject_token_revoked',
      },
      expect.objectContaining({ clientId: AGENT_CLIENT_ID, actor: 'client' })
    );
  });

  it('hands out no delegated token when its subject token was revoked meanwhile', async () => {
    const { fastify, ctx, subjectPayload } = setupExchangeStub();
    (subjectPayload as { jti?: string }).jti = 'replayed-jti';
    vi.mocked(recordDelegatedAccessToken).mockImplementationOnce(async () => {
      await fastify.redis.set('revoked-access-token:replayed-jti', '1');
    });

    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      InvalidRequestError
    );
    expect(recordDelegatedAccessToken).toHaveBeenCalledWith(
      expect.anything(),
      'delegated.jwt',
      'replayed-jti'
    );
    expect(emitUserEventMock).not.toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_ISSUED,
      expect.anything(),
      expect.anything()
    );
  });

  it('rejects an actor_token whose jti is on the revocation denylist (RFC 8693 §2.1, §2.2.2)', async () => {
    const { fastify, ctx, subjectPayload } = setupExchangeStub();
    const actorPayload = { ...subjectPayload, jti: 'revoked-actor-jti' };
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockImplementation((_realm: unknown, token: string) =>
      Promise.resolve(
        token === 'actor.jwt.token' ? actorPayload : subjectPayload
      )
    );
    await fastify.redis.set('revoked-access-token:revoked-actor-jti', '1');

    await expect(
      invoke(
        fastify,
        ctx,
        exchangeRequest({
          actor_token: 'actor.jwt.token',
          actor_token_type: ACCESS_TOKEN_TYPE,
        })
      )
    ).rejects.toThrow(InvalidRequestError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('fails the exchange closed when the revocation denylist cannot be read', async () => {
    const { fastify, ctx, subjectPayload } = setupExchangeStub();
    (subjectPayload as { jti?: string }).jti = 'some-jti';
    const redisDown = new Error('redis down');
    (fastify.redis.exists as unknown as Mock).mockRejectedValueOnce(redisDown);

    // The store's own failure propagates, to be answered as a server error.
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toBe(
      redisDown
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    // The catch-all records the OAuth code the error stands for, never its message.
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      { grantType: GRANT, error: 'server_error' },
      expect.objectContaining({
        realmId: 'realm-1',
        clientId: AGENT_CLIENT_ID,
        actor: 'client',
      })
    );
  });

  describe('a CIMD agent whose client_id a request may name as its resource', () => {
    const CIMD_AGENT = 'https://mcp.example.com/client.json';

    /** The exchange by the CIMD agent of a token `issuedTo` got, whose stored audience is `audience`. */
    async function exchangeBy(issuedTo: string, audience: string[] | null) {
      const { fastify, ctx, client, subjectPayload } = setupExchangeStub({
        subjectAud: [CIMD_AGENT],
        bindAgentInAud: false,
      });
      const agent = {
        ...client,
        clientId: CIMD_AGENT,
        metadata: { registrationType: 'cimd' },
      };
      const app = {
        ...client,
        id: 'app-row',
        clientId: 'original-app-client',
        audience,
      };
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockImplementation(async (_realm: string, clientId: string) =>
        clientId === CIMD_AGENT ? agent : app
      );
      subjectPayload.clientId = issuedTo;
      return {
        fastify,
        answer: invoke(
          fastify,
          ctx,
          exchangeRequest({ client_id: CIMD_AGENT })
        ),
      };
    }

    it('may not exchange a token another client asked for that resource', async () => {
      const { fastify, answer } = await exchangeBy('original-app-client', null);
      await expect(answer).rejects.toThrow(InvalidRequestError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        TOKEN_REQUEST_FAILED,
        {
          grantType: GRANT,
          error: 'invalid_request',
          reason: 'subject_token_audience_requested',
        },
        expect.objectContaining({ clientId: CIMD_AGENT })
      );
    });

    it('may exchange one of a client whose stored audience names it, and one of its own', async () => {
      await (
        await exchangeBy('original-app-client', [CIMD_AGENT])
      ).answer;
      await (
        await exchangeBy(CIMD_AGENT, null)
      ).answer;
    });
  });

  it('mints a delegated token: sub=user, act.sub=agent, preserved scope+aud (RFC 8693 §2.1, §2.2.1)', async () => {
    // Subject token minted for both a resource and the agent (so GATE 3c binds);
    // with no narrowing requested the delegated aud is preserved verbatim.
    const { fastify, ctx, client, user } = setupExchangeStub({
      subjectAud: ['https://api.example.com', AGENT_CLIENT_ID],
    });
    const result = await invoke(fastify, ctx, exchangeRequest());

    // The subject token verifies in the request realm, with its issuer pinned (#491).
    expect(fastify.jwtUtils.verifyOwnAccessToken).toHaveBeenCalledWith(
      { id: REALM.id, issuer: ISSUER },
      'subject.jwt.token'
    );
    // sub is the end-user; act identifies the acting agent (RFC 8693 §4.1).
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        sub: user.id,
        clientId: client.clientId,
        scope: 'read:docs write:docs',
        aud: ['https://api.example.com', AGENT_CLIENT_ID],
        act: { sub: AGENT_CLIENT_ID },
      })
    );
    // ANT-2026-2O0T72HY: the delegated scope has no `email`, so the agent gets
    // no email claim although the user has a verified address.
    const claims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in claims).toBe(false);
    expect('email_verified' in claims).toBe(false);
    expect(result).toMatchObject({
      access_token: 'delegated.jwt',
      issued_token_type: ACCESS_TOKEN_TYPE,
      token_type: 'Bearer',
      scope: 'read:docs write:docs',
    });
    // RFC 8693: no refresh token issued on delegation.
    expect(result).not.toHaveProperty('refresh_token');
  });

  it('carries the email claims on the delegated token only under the email scope (RFC 8693 §6, ANT-2026-2O0T72HY)', async () => {
    const { fastify, ctx } = setupExchangeStub({
      subjectAud: ['https://api.example.com', AGENT_CLIENT_ID],
      subjectScope: 'read:docs email',
    });

    await invoke(fastify, ctx, exchangeRequest());

    // #229 sourcing-decisive: the default attribute fixture resolves
    // user@example.com while the subject users row carries
    // subject@example.com — a users-row revert emits the wrong value.
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        email: 'user@example.com',
        email_verified: true,
        scope: 'read:docs email',
      })
    );

    // Narrowing `email` out of the delegated scope drops the claims again.
    const narrowed = setupExchangeStub({
      subjectAud: ['https://api.example.com', AGENT_CLIENT_ID],
      subjectScope: 'read:docs email',
    });
    await invoke(
      narrowed.fastify,
      narrowed.ctx,
      exchangeRequest({ scope: 'read:docs' })
    );
    const claims = defined(
      (narrowed.fastify.jwtUtils.signAccessToken as unknown as Mock).mock
        .calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in claims).toBe(false);
    expect('email_verified' in claims).toBe(false);
  });

  it('omits BOTH email claims from the delegated token when no verified attribute exists — BREAKING #229', async () => {
    const { fastify, ctx } = setupExchangeStub({
      subjectAud: ['https://api.example.com', AGENT_CLIENT_ID],
      // The `email` scope is granted, so only the missing attribute explains it.
      subjectScope: 'read:docs email',
    });
    (
      fastify.repositories.userAttributes
        .findVerifiedByUserIdAndKey as unknown as Mock
    ).mockResolvedValue([]);

    await invoke(fastify, ctx, exchangeRequest());

    const claims = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in claims).toBe(false);
    expect('email_verified' in claims).toBe(false);
  });

  it('nests the prior act chain for chained delegation', async () => {
    // Subject token already carries an act (a previous agent delegation).
    const { fastify, ctx } = setupExchangeStub({
      subjectAct: { sub: 'prior-agent' },
    });
    await invoke(fastify, ctx, exchangeRequest());

    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        act: { sub: 'agent-client', act: { sub: 'prior-agent' } },
      })
    );
  });

  it('rejects an over-deep delegation chain (invalid_request)', async () => {
    // Subject token already carries 4 nested actors; this exchange would make 5,
    // exceeding MAX_DELEGATION_DEPTH (4) → invalid_request, no token minted.
    const deepAct = {
      sub: 'a3',
      act: { sub: 'a2', act: { sub: 'a1', act: { sub: 'a0' } } },
    };
    const { fastify, ctx } = setupExchangeStub({ subjectAct: deepAct });
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      InvalidRequestError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('per-agent audit (#186): the event carries actor + subject + act chain + scope mode', async () => {
    // Agent capped at exec, subject token grants agent:exec; on-behalf-of of the
    // end-user with a prior actor already in the chain.
    const { fastify, ctx, client, user } = setupExchangeStub({
      maxAgentMode: 'exec',
      subjectScope: 'read:docs agent:exec',
      subjectAct: { sub: 'prior-agent' },
    });

    await invoke(fastify, ctx, exchangeRequest());

    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_ISSUED,
      expect.objectContaining({
        grantType: GRANT,
        scopes: ['read:docs', 'agent:exec'],
        issuedTokenType: ACCESS_TOKEN_TYPE,
        delegationDepth: 2,
        // Highest agent scope mode present in the granted set.
        scopeMode: 'exec',
      }),
      expect.objectContaining({
        // Subject = the end-user the agent acted on behalf of.
        userId: user.id,
        clientId: client.clientId,
        // The minted token's RFC 8693 `act` claim.
        act: { sub: client.clientId, act: { sub: 'prior-agent' } },
      })
    );
    // Actor = the authenticated agent, with the flattened `act` chain:
    // outermost (this agent) first.
    const call = emitUserEventMock.mock.calls.find(
      ([, type]) => type === TOKEN_ISSUED
    );
    if (!call) throw new Error('no token.issued event');
    expect(
      userEventFor(call[0], call[1], call[2], call[3] ?? {}, 'realm-1').actor
    ).toEqual({
      type: 'client',
      id: client.clientId,
      delegationChain: [client.clientId, 'prior-agent'],
    });
  });

  it('per-agent audit (#186): never records token/secret material in its event', async () => {
    const { fastify, ctx } = setupExchangeStub({ subjectScope: 'read:docs' });

    await invoke(
      fastify,
      ctx,
      exchangeRequest({ client_secret: 'super-secret' })
    );

    const successCall = emitUserEventMock.mock.calls.find(
      ([, type]) => type === TOKEN_ISSUED
    );
    expect(successCall).toBeDefined();
    const serialized = JSON.stringify(successCall?.slice(2));
    // No subject/actor token, no client secret, no raw delegated token.
    expect(serialized).not.toContain('subject.jwt.token');
    expect(serialized).not.toContain('super-secret');
    expect(serialized).not.toContain('delegated.jwt');
  });

  it('narrows scope to a subset of the subject token scope (RFC 8693 §2.1)', async () => {
    const { fastify, ctx } = setupExchangeStub({
      subjectScope: 'read:docs write:docs',
    });
    await invoke(fastify, ctx, exchangeRequest({ scope: 'read:docs' }));

    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ scope: 'read:docs' })
    );
  });

  it('rejects scope widening beyond the subject token (invalid_scope)', async () => {
    const { fastify, ctx } = setupExchangeStub({ subjectScope: 'read:docs' });
    await expect(
      invoke(fastify, ctx, exchangeRequest({ scope: 'read:docs admin:all' }))
    ).rejects.toThrow(InvalidScopeError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it.each(['resource', 'audience'])(
    'narrows aud to a requested %s within the subject token audience (RFC 8693 §2.1)',
    async (parameter) => {
      const { fastify, ctx } = setupExchangeStub({
        subjectAud: [
          'https://api.example.com/v1',
          'https://api2.example.com/v1',
        ],
      });
      await invoke(
        fastify,
        ctx,
        exchangeRequest({ [parameter]: ['https://api.example.com/v1'] })
      );
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: 'https://api.example.com/v1' })
      );
    }
  );

  describe('a QAuth API audience (#509)', () => {
    const ACCOUNT_AUDIENCE = 'urn:qauth:aud:account:v1-rc.1';

    it('is not passed on to an agent that does not list it', async () => {
      const { fastify, ctx } = setupExchangeStub({
        subjectAud: ACCOUNT_AUDIENCE,
      });
      for (const request of [
        exchangeRequest({ audience: [ACCOUNT_AUDIENCE] }),
        // Kept verbatim from the subject token when the request names none.
        exchangeRequest(),
      ]) {
        await expect(invoke(fastify, ctx, request)).rejects.toThrow(
          InvalidTargetError
        );
      }
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    });

    it('is passed on to an agent that lists it', async () => {
      const { fastify, ctx, client } = setupExchangeStub({
        subjectAud: ACCOUNT_AUDIENCE,
      });
      client.audience = [ACCOUNT_AUDIENCE] as never;
      await invoke(
        fastify,
        ctx,
        exchangeRequest({ audience: [ACCOUNT_AUDIENCE] })
      );
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: ACCOUNT_AUDIENCE })
      );
    });

    describe('with an account scope the subject token carried (#933)', () => {
      const SCOPE = 'read:docs qauth:account:write';

      it('keeps it for an agent that lists the audience and the scope', async () => {
        const { fastify, ctx, client } = setupExchangeStub({
          subjectAud: ACCOUNT_AUDIENCE,
          subjectScope: SCOPE,
        });
        client.audience = [ACCOUNT_AUDIENCE] as never;
        client.scopes = ['read:docs', 'qauth:account:write'];

        const result = (await invoke(
          fastify,
          ctx,
          exchangeRequest({ audience: [ACCOUNT_AUDIENCE] })
        )) as Record<string, unknown>;

        expect(result['scope']).toBe(SCOPE);
        expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
          IN_REQUEST_REALM,
          expect.objectContaining({
            aud: ACCOUNT_AUDIENCE,
            scope: SCOPE,
            act: { sub: AGENT_CLIENT_ID },
          })
        );
        // A family scope reads no admin grant.
        expect(
          fastify.repositories.adminGrants.listLive
        ).not.toHaveBeenCalled();
      });

      it('withholds it from an agent whose registration does not list the scope, and says so in the answer (RFC 8693 §2.2.1)', async () => {
        const { fastify, ctx, client } = setupExchangeStub({
          subjectAud: ACCOUNT_AUDIENCE,
          subjectScope: SCOPE,
        });
        client.audience = [ACCOUNT_AUDIENCE] as never;
        client.scopes = ['read:docs', 'qauth:account:read'];

        const result = (await invoke(
          fastify,
          ctx,
          exchangeRequest({ audience: [ACCOUNT_AUDIENCE] })
        )) as Record<string, unknown>;

        expect(result['scope']).toBe('read:docs');
        expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
          IN_REQUEST_REALM,
          expect.objectContaining({ scope: 'read:docs' })
        );
      });

      it('refuses the exchange when it is all the agent would get', async () => {
        const { fastify, ctx, client } = setupExchangeStub({
          subjectAud: ACCOUNT_AUDIENCE,
          subjectScope: SCOPE,
        });
        client.audience = [ACCOUNT_AUDIENCE] as never;
        client.scopes = ['read:docs'];

        await expect(
          invoke(
            fastify,
            ctx,
            exchangeRequest({
              audience: [ACCOUNT_AUDIENCE],
              scope: 'qauth:account:write',
            })
          )
        ).rejects.toThrow(InvalidScopeError);
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          TOKEN_REQUEST_FAILED,
          expect.objectContaining({
            error: 'invalid_scope',
            reason: 'reserved_scope_not_issued',
          }),
          expect.anything()
        );
      });

      it('withholds it from an agent that lists the scope but not the audience', async () => {
        const { fastify, ctx, client } = setupExchangeStub({
          subjectAud: ['https://api.example.com', ACCOUNT_AUDIENCE],
          subjectScope: SCOPE,
        });
        client.scopes = ['read:docs', 'qauth:account:write'];

        const result = (await invoke(
          fastify,
          ctx,
          exchangeRequest({ audience: ['https://api.example.com'] })
        )) as Record<string, unknown>;

        expect(result['scope']).toBe('read:docs');
      });
    });
  });

  // #510: an admin acts as itself, never through an exchanged token. The
  // delegated token gets no admin scope and no admin audience, whatever grants
  // the user holds, whatever the agent lists and whatever the subject token
  // carried: decided as for a token that names no account, as jwt-bearer does.
  describe('admin scopes and the admin audience (#510)', () => {
    const SUBJECT_SCOPE = 'read:docs qauth:admin:read qauth:admin:write';

    function grants(fastify: FastifyInstance, ...roles: string[]) {
      (
        fastify.repositories.adminGrants.listLive as unknown as Mock
      ).mockResolvedValue(roles.map(liveBuiltInGrant));
    }

    it.each([
      [
        'a viewer grant, an agent that lists the admin audience',
        ['viewer'],
        true,
      ],
      ['an editor grant, an agent that lists it', ['editor'], true],
      ['an editor grant, an agent that does not list it', ['editor'], false],
      ['no grant', [], true],
    ] as const)(
      'with %s, issues no admin scope',
      async (_label, roles, listsAdmin) => {
        const { fastify, ctx, client } = setupExchangeStub({
          subjectScope: SUBJECT_SCOPE,
        });
        if (listsAdmin) client.audience = [ADMIN_API_AUDIENCE] as never;
        grants(fastify, ...roles);
        const result = (await invoke(
          fastify,
          ctx,
          exchangeRequest()
        )) as Record<string, unknown>;
        expect(result['scope']).toBe('read:docs');
        expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
          IN_REQUEST_REALM,
          expect.objectContaining({ scope: 'read:docs' })
        );
        expect(
          fastify.repositories.adminGrants.listLive
        ).not.toHaveBeenCalled();
      }
    );

    it('refuses the admin audience, with a live grant too', async () => {
      for (const roles of [[], ['viewer']]) {
        emitUserEventMock.mockClear();
        const { fastify, ctx, client } = setupExchangeStub({
          subjectAud: ADMIN_API_AUDIENCE,
          subjectScope: SUBJECT_SCOPE,
        });
        // An agent that may hold the admin audience: it authenticates with
        // private_key_jwt (#522). The exchange still decides for no account.
        Object.assign(client, keyedClient({ audience: [ADMIN_API_AUDIENCE] }));
        grants(fastify, ...roles);
        await expect(
          invoke(
            fastify,
            ctx,
            exchangeRequest({
              audience: [ADMIN_API_AUDIENCE],
              ...(await assertionOf(AGENT_CLIENT_ID)),
            })
          )
        ).rejects.toThrow(InvalidTargetError);
        expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
        expect(
          fastify.repositories.adminGrants.listLive
        ).not.toHaveBeenCalled();
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
          expect.objectContaining({
            error: 'invalid_target',
            reason: 'admin_audience_without_grant',
          }),
        ]);
      }
    });
  });

  it.each(['resource', 'audience'])(
    'rejects a target outside the subject token audience, named by %s (invalid_target, RFC 8693 §2.2.2)',
    async (parameter) => {
      const { fastify, ctx } = setupExchangeStub({
        subjectAud: 'https://api.example.com/v1',
      });
      await expect(
        invoke(
          fastify,
          ctx,
          exchangeRequest({ [parameter]: ['https://evil.example.com/v1'] })
        )
      ).rejects.toThrow(InvalidTargetError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    }
  );

  it('rejects a non-agent client (unauthorized_client, default-deny)', async () => {
    // Self-asserted is_agent omitted/false → fail-closed rejection (epic #181).
    const { fastify, ctx } = setupExchangeStub({ isAgent: false });
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      UnauthorizedClientError
    );
    expect(fastify.jwtUtils.verifyOwnAccessToken).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects an agent client not allowed the token-exchange grant', async () => {
    const { fastify, ctx } = setupExchangeStub({
      grantTypes: ['authorization_code'],
    });
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      UnauthorizedClientError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects an unsupported subject_token_type (invalid_request, RFC 8693 §2.1)', async () => {
    const { fastify, ctx } = setupExchangeStub();
    await expect(
      invoke(
        fastify,
        ctx,
        exchangeRequest({
          subject_token_type: 'urn:ietf:params:oauth:token-type:saml2',
        })
      )
    ).rejects.toThrow(InvalidRequestError);
    expect(fastify.jwtUtils.verifyOwnAccessToken).not.toHaveBeenCalled();
  });

  it('rejects an unsupported requested_token_type (invalid_request, RFC 8693 §2.1)', async () => {
    const { fastify, ctx } = setupExchangeStub();
    await expect(
      invoke(
        fastify,
        ctx,
        exchangeRequest({
          requested_token_type:
            'urn:ietf:params:oauth:token-type:refresh_token',
        })
      )
    ).rejects.toThrow(InvalidRequestError);
  });

  it('rejects an unverifiable subject_token (invalid_request, RFC 8693 §2.1, §2.2.2)', async () => {
    const { fastify, ctx } = setupExchangeStub();
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(
      new JWTInvalidError('Invalid JWT token: signature verification failed')
    );
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      InvalidRequestError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('fails closed, not as invalid_request, when the subject token could not be checked (#491)', async () => {
    const { fastify, ctx } = setupExchangeStub();
    // Verification reads the realm's keys from the key store; it is down.
    const outage = new Error('connection refused');
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(outage);
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toBe(outage);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('fails closed, not as invalid_request, when the ML-DSA-65 signature store cannot be read (#1187)', async () => {
    const { fastify, ctx } = setupExchangeStub();
    const outage = new PqcSignatureUnavailableError({
      cause: new Error('ECONNREFUSED'),
    });
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(outage);
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toBe(outage);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects when actor_token is present without actor_token_type (invalid_request, RFC 8693 §2.1)', async () => {
    const { fastify, ctx } = setupExchangeStub();
    await expect(
      invoke(fastify, ctx, exchangeRequest({ actor_token: 'actor.jwt' }))
    ).rejects.toThrow(InvalidRequestError);
  });

  it('rejects an actor_token of another type than an access token (invalid_request)', async () => {
    const { fastify, ctx } = setupExchangeStub();
    await expect(
      invoke(
        fastify,
        ctx,
        exchangeRequest({
          actor_token: 'actor.jwt',
          actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
        })
      )
    ).rejects.toThrow(InvalidRequestError);
    expect(fastify.jwtUtils.verifyOwnAccessToken).not.toHaveBeenCalled();
  });

  it('rejects an unverifiable actor_token (invalid_request, RFC 8693 §2.1, §2.2.2)', async () => {
    const { fastify, ctx, subjectPayload } = setupExchangeStub();
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockImplementation((_realm: unknown, token: string) =>
      token === 'actor.jwt'
        ? Promise.reject(
            new JWTInvalidError(
              'Invalid JWT token: signature verification failed'
            )
          )
        : Promise.resolve(subjectPayload)
    );
    await expect(
      invoke(
        fastify,
        ctx,
        exchangeRequest({
          actor_token: 'actor.jwt',
          actor_token_type: ACCESS_TOKEN_TYPE,
        })
      )
    ).rejects.toThrow(InvalidRequestError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects when the subject user is disabled (invalid_request, RFC 8693 §2.1)', async () => {
    const { fastify, ctx } = setupExchangeStub({ userEnabled: false });
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      InvalidRequestError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  // A subject token minted before the account was last disabled stays refused
  // after it is enabled again, and the agent cannot tell it from a disabled
  // user's.
  it('rejects a subject_token issued before the subject user was last disabled, as for a disabled user (invalid_request, #748)', async () => {
    const notValidBefore = Date.now() - 60_000;
    const exchange = async (enabled: boolean) => {
      const { fastify, ctx, user, subjectPayload } = setupExchangeStub();
      Object.assign(subjectPayload, {
        iat: Math.floor((notValidBefore - 60_000) / 1000),
      });
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        ...user,
        enabled,
        notValidBefore,
      });
      const refused = await invoke(fastify, ctx, exchangeRequest()).catch(
        (error: unknown) => error
      );
      return { fastify, user, refused };
    };

    const disabled = await exchange(false);
    emitUserEventMock.mockClear();
    const { fastify, user, refused } = await exchange(true);

    expect(refused).toBeInstanceOf(InvalidRequestError);
    expect(wireAnswer(refused)).toEqual(wireAnswer(disabled.refused));
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: GRANT,
        error: 'invalid_request',
        reason: 'issued_before_disablement',
      },
      expect.objectContaining({ userId: user.id, clientId: AGENT_CLIENT_ID })
    );
  });

  // A subject token another client was issued before that client was last
  // suspended stays refused once the suspension lifts (#1111), as one of a
  // disabled user's is.
  it('rejects a subject_token issued before its client was last suspended (invalid_request, RFC 8693 §2.1, #1111)', async () => {
    const suspendedAt = Date.now() - 60_000;
    const exchange = async (iatMs: number) => {
      const { fastify, ctx, client, user, subjectPayload } =
        setupExchangeStub();
      Object.assign(subjectPayload, { iat: Math.floor(iatMs / 1000) });
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockImplementation(async (_realmId: string, clientId: string) =>
        clientId === 'original-app-client'
          ? { clientId, notValidBefore: suspendedAt }
          : client
      );
      emitUserEventMock.mockClear();
      const outcome = await invoke(fastify, ctx, exchangeRequest()).catch(
        (error: unknown) => error
      );
      return { fastify, user, outcome };
    };

    const { fastify, user, outcome } = await exchange(suspendedAt - 60_000);
    expect(outcome).toBeInstanceOf(InvalidRequestError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledWith(expect.any(String), 'original-app-client');
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: GRANT,
        error: 'invalid_request',
        reason: 'issued_before_client_suspension',
      },
      expect.objectContaining({ userId: user.id, clientId: AGENT_CLIENT_ID })
    );

    // Issued after the lift: exchanged.
    const after = await exchange(suspendedAt + 60_000);
    expect(after.outcome).toMatchObject({ access_token: 'delegated.jwt' });
  });

  it('mints for a subject_token issued after the subject user was last disabled and enabled again (#748)', async () => {
    const notValidBefore = Date.now() - 600_000;
    const { fastify, ctx, user, subjectPayload } = setupExchangeStub();
    Object.assign(subjectPayload, { iat: Math.floor(Date.now() / 1000) });
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      ...user,
      notValidBefore,
    });

    await expect(
      invoke(fastify, ctx, exchangeRequest())
    ).resolves.toMatchObject({
      access_token: 'delegated.jwt',
      issued_token_type: ACCESS_TOKEN_TYPE,
    });
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([]);
  });

  it("rejects the agent's own client_credentials token as subject_token without a user lookup (#754)", async () => {
    const { fastify, ctx, subjectPayload } = setupExchangeStub();
    // What `handleClientCredentials` mints with no `resource` and no client
    // audience: `sub` and `aud` are the agent's own client_id, so GATE 3c binds.
    Object.assign(subjectPayload, {
      sub: AGENT_CLIENT_ID,
      clientId: AGENT_CLIENT_ID,
      aud: AGENT_CLIENT_ID,
    });

    const refusal = invoke(fastify, ctx, exchangeRequest());
    await expect(refusal).rejects.toBeInstanceOf(InvalidRequestError);
    await expect(refusal).rejects.toMatchObject({ message: 'invalid_request' });

    expect(fastify.repositories.users.findById).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: GRANT,
        error: 'invalid_request',
        reason: 'subject_not_a_user',
      },
      expect.objectContaining({ userId: null })
    );
  });

  it('accepts and verifies an actor_token; the event names the agent as the actor (RFC 8693 §2.1)', async () => {
    const { fastify, ctx } = setupExchangeStub();
    // Subject + actor tokens both verify; actor identity in `act` is still the
    // authenticated agent's client_id, not the actor token's self-declaration.
    (fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock)
      .mockResolvedValueOnce({
        sub: 'user-uuid-subject',
        clientId: 'original-app-client',
        scope: 'read:docs',
        aud: ['https://api.example.com', AGENT_CLIENT_ID],
        iss: ISSUER,
        token_use: 'access',
        exp: Math.floor(Date.now() / 1000) + 600,
      })
      .mockResolvedValueOnce({
        sub: 'actor-service',
        clientId: 'actor-service',
        aud: 'x',
        iss: ISSUER,
        token_use: 'access',
        exp: Math.floor(Date.now() / 1000) + 600,
      });

    await invoke(
      fastify,
      ctx,
      exchangeRequest({
        actor_token: 'actor.jwt',
        actor_token_type: ACCESS_TOKEN_TYPE,
      })
    );

    // Both tokens verify in the request realm, its issuer pinned (#491).
    expect(fastify.jwtUtils.verifyOwnAccessToken).toHaveBeenNthCalledWith(
      1,
      { id: REALM.id, issuer: ISSUER },
      'subject.jwt.token'
    );
    expect(fastify.jwtUtils.verifyOwnAccessToken).toHaveBeenNthCalledWith(
      2,
      { id: REALM.id, issuer: ISSUER },
      'actor.jwt'
    );
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ act: { sub: 'agent-client' } })
    );
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_ISSUED,
      expect.objectContaining({ grantType: GRANT, delegationDepth: 1 }),
      expect.objectContaining({ act: { sub: 'agent-client' } })
    );
    // The actor token's self-declared subject is not recorded: the actor is
    // the authenticated agent.
    expect(
      JSON.stringify(emitUserEventMock.mock.calls.map((call) => call.slice(2)))
    ).not.toContain('actor-service');
  });

  it('rejects when the subject_token was not minted for this agent (binding, invalid_request, RFC 8693 §2.1)', async () => {
    // Subject token aud does NOT contain the requesting agent's client_id.
    // Closes "any user's token + any agent client_id mints delegation".
    const { fastify, ctx } = setupExchangeStub({
      subjectAud: 'https://api.example.com',
      bindAgentInAud: false,
    });
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      InvalidRequestError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects a PUBLIC agent client — token-exchange requires confidential auth (invalid_client)', async () => {
    // Public client (token_endpoint_auth_method=none) presents no secret; the
    // confidential auth path rejects it before any exchange logic runs.
    const { fastify, ctx } = setupExchangeStub({ confidential: false });
    const req = exchangeRequest();
    delete (req.body as Record<string, unknown>)['client_secret']; // public: no secret
    await expect(invoke(fastify, ctx, req)).rejects.toThrow(InvalidClientError);
    expect(fastify.jwtUtils.verifyOwnAccessToken).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects a QAuth-signed JWT that is not an access token (token confusion, invalid_request)', async () => {
    // An ID-token-shaped JWT (no token_use marker, no client_id) verifies by
    // signature but must NOT be accepted as a subject token.
    const { fastify, ctx } = setupExchangeStub();
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: 'user-uuid-subject',
      aud: ['https://api.example.com', AGENT_CLIENT_ID],
      iss: ISSUER,
      token_use: 'id', // positively NOT an access token
      exp: Math.floor(Date.now() / 1000) + 600,
    });
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      InvalidRequestError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects a subject_token from a foreign issuer (invalid_request)', async () => {
    const { fastify, ctx } = setupExchangeStub({
      subjectIss: 'https://evil.example.com',
    });
    await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
      InvalidRequestError
    );
    // Refused because the route verifies in the request realm, whose issuer
    // the plugin pins (#491).
    expect(fastify.jwtUtils.verifyOwnAccessToken).toHaveBeenCalledWith(
      { id: REALM.id, issuer: ISSUER },
      'subject.jwt.token'
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('clamps the delegated token lifespan to the subject token remaining lifetime, and answers it as expires_in (RFC 8693 §2.2.1)', async () => {
    // Subject token expires in 120s; configured lifespan is 900s → clamp to 120.
    const exp = Math.floor(Date.now() / 1000) + 120;
    const { fastify, ctx } = setupExchangeStub({ subjectExp: exp });
    const result = await invoke(fastify, ctx, exchangeRequest());

    const signArg = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1];
    expect(signArg.expiresInOverride).toBeGreaterThan(110);
    expect(signArg.expiresInOverride).toBeLessThanOrEqual(120);
    expect((result as { expires_in: number }).expires_in).toBe(
      signArg.expiresInOverride
    );
    // The signer caps `exp` at the subject's own, with the clock it reads at
    // signing, after the awaits since the clamp above.
    expect(signArg.expiresNotAfter).toBe(exp);
  });

  it('does NOT extend lifespan beyond the configured default when the subject lives longer', async () => {
    // Subject token expires in 10000s; configured lifespan is 900s → cap at 900.
    const exp = Math.floor(Date.now() / 1000) + 10000;
    const { fastify, ctx } = setupExchangeStub({ subjectExp: exp });
    await invoke(fastify, ctx, exchangeRequest());
    const signArg = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1];
    expect(signArg.expiresInOverride).toBe(900);
  });

  it("caps the delegated token at the realm's access lifetime, from the row it already has (#527)", async () => {
    // The subject lives far longer than the realm's 300 s, and the JWT
    // plugin's 900 s is only the fallback of a realm with no policies.
    const exp = Math.floor(Date.now() / 1000) + 10000;
    const { fastify, ctx } = setupExchangeStub({ subjectExp: exp });
    const realmReads = withRealmLifetimes(fastify);

    const result = await invoke(fastify, ctx, {
      ...exchangeRequest(),
      realm: REALM_WITH_POLICIES,
    });

    const signArg = defined(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls[0]
    )[1];
    expect(signArg.expiresInOverride).toBe(300);
    expect((result as { expires_in: number }).expires_in).toBe(300);
    expect(fastify.policyStore.ofRealm).toHaveBeenCalledExactlyOnceWith(
      REALM_WITH_POLICIES
    );
    expect(realmReads).toEqual([]);
    expect(fastify.jwtUtils.getAccessTokenLifespan).not.toHaveBeenCalled();
  });

  it('emits the bare `invalid_request` error code via InvalidRequestError, with an error_description (RFC 6749 §5.2, RFC 8693 §2.2.2)', async () => {
    // The wire `error` field must be the bare token; detail goes in
    // error_description. InvalidRequestError.message is exactly "invalid_request".
    const { fastify, ctx } = setupExchangeStub();
    try {
      await invoke(
        fastify,
        ctx,
        exchangeRequest({
          subject_token_type: 'urn:ietf:params:oauth:token-type:saml2',
        })
      );
      throw new Error('expected rejection');
    } catch (err) {
      expect(err).toBeInstanceOf(InvalidRequestError);
      expect((err as InvalidRequestError).message).toBe('invalid_request');
      expect((err as InvalidRequestError).errorDescription).toBeTruthy();
    }
  });

  // ADR-007 §2 (#184): GATE 4c — the (narrowed) delegated scope is additionally
  // clamped to the agent's server-side max_agent_mode. A capped agent must not
  // be able to launder a higher-mode reserved scope through delegation even
  // when the subject token (issued under a broader prior grant) still carries
  // it. Fail-closed via toAgentScopeContext.
  describe('agent scope-mode cap (#184 wiring)', () => {
    it('mints a delegated agent-mode scope within the cap (readonly ⊆ exec)', async () => {
      const { fastify, ctx } = setupExchangeStub({
        maxAgentMode: 'exec',
        subjectScope: 'read:docs agent:readonly',
      });
      const result = await invoke(fastify, ctx, exchangeRequest());
      expect(result).toMatchObject({ scope: 'read:docs agent:readonly' });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ scope: 'read:docs agent:readonly' })
      );
    });

    it('rejects a delegated agent-mode scope above the cap (subject has exec, agent capped readonly)', async () => {
      // The subject token legitimately carries agent:exec (minted under a broader
      // grant), but THIS agent is capped at readonly — the clamp must reject it
      // rather than mint an exec delegated token.
      const { fastify, ctx } = setupExchangeStub({
        maxAgentMode: 'readonly',
        subjectScope: 'read:docs agent:exec',
      });
      await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
        InvalidScopeError
      );
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    });

    it('rejects a delegated agent-mode scope when the agent has no cap (null = deny)', async () => {
      const { fastify, ctx } = setupExchangeStub({
        maxAgentMode: null,
        subjectScope: 'agent:readonly',
      });
      await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
        InvalidScopeError
      );
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    });

    it('still rejects when the request narrows to an over-cap agent-mode scope', async () => {
      // Subject carries both readonly+exec; the request explicitly narrows to
      // exec, which exceeds the readonly cap → invalid_scope.
      const { fastify, ctx } = setupExchangeStub({
        maxAgentMode: 'readonly',
        subjectScope: 'agent:readonly agent:exec',
      });
      await expect(
        invoke(fastify, ctx, exchangeRequest({ scope: 'agent:exec' }))
      ).rejects.toThrow(InvalidScopeError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    });
  });

  // GATE 4d (ADR-014 §4(d), #753): with the Authority Tree on, the agent's
  // registered scopes bound the delegated token, whatever the subject token
  // carries. A scope outside them refuses the exchange; none is dropped.
  describe("GATE 4d — the agent's registered scopes bound the delegated token (#753)", () => {
    const ACCOUNT_AUDIENCE = 'urn:qauth:aud:account:v1-rc.1';
    const FILES = 'https://files.example.com/mcp';
    const MAIL = 'https://mail.example.com/mcp';

    beforeEach(() => {
      mockEnv['AUTHORITY_TREE_ENABLED'] = true;
    });

    /** A realm whose scope catalog holds `photos:read`, open to another client alone. */
    function closePhotos(fastify: FastifyInstance) {
      Object.assign(fastify.repositories, {
        realmScopes: {
          listByRealm: async () => [
            {
              scope: 'photos:read',
              text: { en: 'See your photos' },
              sensitive: false,
              anyClient: false,
              clientIds: ['another-client'],
            },
          ],
        },
      });
    }

    /** A registration of `resource` that defines `scopes`, in force and open to every client. */
    const registration = (
      resource: string,
      scopes: string[],
      settings: Record<string, unknown> = {}
    ) => ({
      resource,
      scopes: scopes.map((scope) => ({
        scope,
        text: { en: scope },
        sensitive: false,
      })),
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: null,
      status: 'approved',
      vouched: true,
      ...settings,
    });

    function registerResources(
      fastify: FastifyInstance,
      ...rows: ReturnType<typeof registration>[]
    ) {
      Object.assign(fastify.repositories, {
        protectedResources: { listForRequest: async () => rows },
      });
    }

    async function expectRefused(
      fastify: FastifyInstance,
      exchange: Promise<unknown>
    ) {
      await expect(exchange).rejects.toMatchObject({
        name: 'InvalidScopeError',
        message: 'invalid_scope',
      });
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: GRANT,
          error: 'invalid_scope',
          reason: 'scope_not_allowed_for_client',
        },
      ]);
      expect(emittedData(TOKEN_ISSUED)).toEqual([]);
    }

    async function scopeOf(exchange: Promise<unknown>): Promise<unknown> {
      return ((await exchange) as Record<string, unknown>)['scope'];
    }

    it('refuses a scope of the subject token the agent is not registered for, with one event', async () => {
      const { fastify, ctx, client } = setupExchangeStub({
        subjectScope: 'a b',
      });
      client.scopes = ['a'];
      await expectRefused(fastify, invoke(fastify, ctx, exchangeRequest()));
      expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
        expect.anything(),
        TOKEN_REQUEST_FAILED,
        expect.anything(),
        expect.objectContaining({
          userId: 'user-uuid-subject',
          clientId: AGENT_CLIENT_ID,
        })
      );
    });

    it('delegates once the request narrows the scope to the registered ones', async () => {
      const { fastify, ctx, client } = setupExchangeStub({
        subjectScope: 'a b',
      });
      client.scopes = ['a'];
      expect(
        await scopeOf(invoke(fastify, ctx, exchangeRequest({ scope: 'a' })))
      ).toBe('a');
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ scope: 'a' })
      );
    });

    it('gives an agent registered with no scopes a token without a scope alone', async () => {
      const scoped = setupExchangeStub({ subjectScope: 'a' });
      await expectRefused(
        scoped.fastify,
        invoke(scoped.fastify, scoped.ctx, exchangeRequest())
      );

      const bare = setupExchangeStub({ subjectScope: '' });
      expect(
        await invoke(bare.fastify, bare.ctx, exchangeRequest())
      ).not.toHaveProperty('scope');
      expect(bare.fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ scope: undefined })
      );
    });

    // The two rules that drop such a scope while the switch is off.
    describe.each([
      {
        closed: 'a scope the catalog closes to the agent',
        subjectScope: 'read:docs photos:read',
        registered: ['read:docs', 'photos:read'],
      },
      {
        closed: 'an account API scope the agent does not list',
        subjectScope: 'read:docs qauth:account:write',
        registered: ['read:docs', 'qauth:account:read'],
      },
    ])('$closed', ({ subjectScope, registered }) => {
      function setup() {
        const stub = setupExchangeStub({
          subjectAud: ACCOUNT_AUDIENCE,
          subjectScope,
        });
        stub.client.audience = [ACCOUNT_AUDIENCE] as never;
        stub.client.scopes = registered;
        closePhotos(stub.fastify);
        return stub;
      }

      it('is refused, not dropped', async () => {
        const { fastify, ctx } = setup();
        await expectRefused(fastify, invoke(fastify, ctx, exchangeRequest()));
      });

      it('is dropped as before while the switch is off', async () => {
        mockEnv['AUTHORITY_TREE_ENABLED'] = false;
        const { fastify, ctx } = setup();
        expect(await scopeOf(invoke(fastify, ctx, exchangeRequest()))).toBe(
          'read:docs'
        );
        expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([]);
      });
    });

    describe('a scope a registered resource defines (#1087)', () => {
      const setup = (...rows: ReturnType<typeof registration>[]) => {
        const stub = setupExchangeStub({
          subjectAud: [FILES, MAIL],
          subjectScope: 'files:read',
        });
        registerResources(stub.fastify, ...rows);
        return stub;
      };

      it('is delegated to an agent the resource is open to, whose own list does not name it', async () => {
        const { fastify, ctx } = setup(registration(FILES, ['files:read']));
        // The audience holds the agent's client_id and a resource nobody registered too.
        expect(await scopeOf(invoke(fastify, ctx, exchangeRequest()))).toBe(
          'files:read'
        );
      });

      it('is refused to an agent the resource is closed to, whose own list names it', async () => {
        const { fastify, ctx, client } = setup(
          registration(FILES, ['files:read'], {
            anyClient: false,
            clientIds: ['another-client'],
          })
        );
        client.scopes = ['files:read'];
        await expectRefused(fastify, invoke(fastify, ctx, exchangeRequest()));
      });

      it('is refused in a token that does not name the resource, or names another one beside it', async () => {
        for (const [request, rows] of [
          [
            { resource: [MAIL] },
            [registration(FILES, ['files:read']), registration(MAIL, [])],
          ],
          [
            { audience: [AGENT_CLIENT_ID] },
            [registration(FILES, ['files:read'])],
          ],
          [
            { resource: [FILES, MAIL] },
            [
              registration(FILES, ['files:read']),
              registration(MAIL, ['mail:read']),
            ],
          ],
        ] as const) {
          emitUserEventMock.mockClear();
          const { fastify, ctx, client } = setup(...rows);
          client.scopes = ['files:read'];
          await expectRefused(
            fastify,
            invoke(fastify, ctx, exchangeRequest(request))
          );
        }
      });

      it('is not taken away by a registration beside it that no admin approved', async () => {
        const { fastify, ctx } = setup(
          registration(FILES, ['files:read']),
          registration(MAIL, ['mail:read'], {
            status: 'pending',
            vouched: false,
          })
        );
        expect(await scopeOf(invoke(fastify, ctx, exchangeRequest()))).toBe(
          'files:read'
        );
      });
    });

    it('reads no registered resource while the switch is off, but for the algorithm', async () => {
      mockEnv['AUTHORITY_TREE_ENABLED'] = false;
      const { fastify, ctx } = setupExchangeStub();
      const listForRequest = vi.fn(async () => []);
      Object.assign(fastify.repositories, {
        protectedResources: { listForRequest },
      });
      // An agent registered with no scopes, whose exchange works as it did.
      expect(await scopeOf(invoke(fastify, ctx, exchangeRequest()))).toBe(
        'read:docs write:docs'
      );
      expect(listForRequest).toHaveBeenCalledExactlyOnceWith(
        REALM.id,
        expect.objectContaining({ scopes: [] }),
        undefined
      );
    });
  });

  describe('a registered resource that asks for RS256 (#1177)', () => {
    it('signs the delegated token for it with RS256 when the exchange narrows to it', async () => {
      const { fastify, ctx } = setupExchangeStub({
        subjectAud: [RSA_RESOURCE],
      });
      withRsaResource(fastify);
      listingResources(fastify);
      await invoke(fastify, ctx, exchangeRequest({ resource: [RSA_RESOURCE] }));
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledExactlyOnceWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: RSA_RESOURCE, act: expect.anything() }),
        { algorithm: 'RS256' }
      );
    });

    it("refuses to keep the agent's own audience beside it: different algorithms", async () => {
      const { fastify, ctx } = setupExchangeStub({
        subjectAud: [RSA_RESOURCE],
      });
      withRsaResource(fastify);
      await expect(invoke(fastify, ctx, exchangeRequest())).rejects.toThrow(
        InvalidTargetError
      );
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([conflictEvent(GRANT)]);
    });

    it('refuses an agent whose audience does not list the resource', async () => {
      const { fastify, ctx } = setupExchangeStub({
        subjectAud: [RSA_RESOURCE],
      });
      withRsaResource(fastify);
      await expect(
        invoke(fastify, ctx, exchangeRequest({ resource: [RSA_RESOURCE] }))
      ).rejects.toThrow(InvalidTargetError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        notListedEvent(GRANT),
      ]);
    });

    it('refuses the token with server_error while the realm holds no active RS256 key', async () => {
      const { fastify, ctx } = setupExchangeStub({
        subjectAud: [RSA_RESOURCE],
      });
      withRsaResource(fastify, false);
      listingResources(fastify);
      await expect(
        invoke(fastify, ctx, exchangeRequest({ resource: [RSA_RESOURCE] }))
      ).rejects.toThrow(/no active RS256 token_signing key/);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        missingKeyEvent(GRANT),
      ]);
    });
  });
});

/* -------------------------------------------------------------------------- */
/*      ADR-011 — MCP Enterprise-Managed Authorization (ID-JAG), both sides     */
/* -------------------------------------------------------------------------- */

const ID_JAG_TYP = 'oauth-id-jag+jwt';
const JWT_BEARER_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ID_JAG_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id-jag';
const ACCESS_TOKEN_URN = 'urn:ietf:params:oauth:token-type:access_token';

const AS_ISSUER = 'https://auth.example.com';
const IDP_ISSUER = 'https://idp.example.com';
const MCP_SERVER = 'https://mcp.example.com/';
const TARGET_AS = 'https://auth.chat.example';
const EMA_CLIENT_ID = 'mcp-client-1';

/**
 * The realm the ID-JAG MINT requests reach the route in. An ID-JAG is signed
 * through the signer with the realm's EdDSA token key (#491), and the real
 * signer takes only a UUID realm id.
 */
const MINT_REALM = testRealm({
  id: '7d1e2c4a-9b3f-4e6d-8a2c-5f0b1e3d7c94',
  name: 'default',
  issuer: AS_ISSUER,
});

/** The real in-memory signer (#491), holding {@link MINT_REALM}'s keys. */
async function createMintRealmSigner(): Promise<TestSigner> {
  const signer = createTestSigner();
  await signer.addRealm({ id: MINT_REALM.id, issuer: AS_ISSUER });
  return signer;
}

/**
 * Serve the trusted IdP's OIDC discovery document and JWK Set through the
 * SSRF-guarded fetcher, so the ID-JAG consume tests exercise the REAL key
 * resolution chain (allowlist → discovery → jwks_uri → JWK import) rather than
 * a mocked-out resolver.
 */
async function wireTrustedIdp(): Promise<CryptoKey> {
  const { exportJWK, importSPKI } = await import('jose');
  const publicKey = await importSPKI(IDP_KEYS.publicKeyPem, 'EdDSA');
  const jwk = await exportJWK(publicKey);

  egressGet.mockImplementation(async (_fastify: unknown, url: string) => {
    if (url === `${IDP_ISSUER}/.well-known/openid-configuration`) {
      return {
        status: 200,
        body: JSON.stringify({
          issuer: IDP_ISSUER,
          jwks_uri: `${IDP_ISSUER}/jwks.json`,
        }),
        headers: {},
      };
    }
    if (url === `${IDP_ISSUER}/jwks.json`) {
      return {
        status: 200,
        body: JSON.stringify({ keys: [{ ...jwk, kid: 'idp-1' }] }),
        headers: {},
      };
    }
    throw new Error(`unexpected fetch: ${url}`);
  });

  return (await importPKCS8(IDP_KEYS.privateKeyPem, 'EdDSA')) as CryptoKey;
}

let idJagJtiCounter = 0;

async function signIdJag(
  privateKey: CryptoKey,
  overrides: Record<string, unknown> = {},
  header: Record<string, unknown> = {}
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const payload: Record<string, unknown> = {
    jti: `route-jti-${++idJagJtiCounter}`,
    iss: IDP_ISSUER,
    sub: 'U019488227',
    aud: AS_ISSUER,
    resource: MCP_SERVER,
    client_id: EMA_CLIENT_ID,
    iat: now,
    exp: now + 120,
    ...overrides,
  };
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) delete payload[key];
  }
  return new SignJWT(payload)
    .setProtectedHeader({
      alg: 'EdDSA',
      typ: ID_JAG_TYP,
      kid: 'idp-1',
      ...header,
    })
    .sign(privateKey);
}

describe('POST /oauth/token — ID-JAG CONSUME (jwt-bearer grant, ADR-011)', () => {
  /**
   * A confidential client provisioned for the jwt-bearer grant, with the MCP
   * server among its operator-set ID-JAG targets (#434) and a linked enterprise
   * subject. Every ID-JAG deny-path test starts from this and removes one thing.
   * Its `audience` is empty by default, so the happy path proves the targets
   * alone suffice.
   */
  function setupConsumeStub(
    opts: {
      grantTypes?: string[];
      audience?: string[] | null;
      idJagTargets?: string[];
      scopes?: string[];
      confidential?: boolean;
      linked?: boolean;
      userEnabled?: boolean;
      maxAgentMode?: string | null;
      isAgent?: boolean;
    } = {}
  ) {
    const { fastify, ctx, redisStore } = createFastifyStub();

    const client = {
      id: 'client-uuid-ema-1',
      clientId: EMA_CLIENT_ID,
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: opts.grantTypes ?? [JWT_BEARER_GRANT],
      scopes: opts.scopes ?? ['chat.read', 'chat.history'],
      audience: opts.audience === undefined ? null : opts.audience,
      idJagTargets:
        opts.idJagTargets === undefined ? [MCP_SERVER] : opts.idJagTargets,
      isAgent: opts.isAgent ?? true,
      maxAgentMode: opts.maxAgentMode ?? null,
      tokenEndpointAuthMethod:
        opts.confidential === false ? 'none' : 'client_secret_post',
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (
      fastify.repositories.userCredentials
        .findByRealmProviderSub as unknown as Mock
    ).mockResolvedValue(
      opts.linked === false
        ? undefined
        : {
            id: 'cred-ema-1',
            userId: 'user-uuid-enterprise',
            realmId: 'realm-1',
            providerType: `oidc_${IDP_ISSUER}`,
            externalSub: 'U019488227',
            credentialData: {},
          }
    );
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-uuid-enterprise',
      enabled: opts.userEnabled ?? true,
    });
    (
      fastify.repositories.userAttributes
        .findVerifiedByUserIdAndKey as unknown as Mock
    ).mockResolvedValue([]);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'ema.access.jwt'
    );

    return { fastify, ctx, client, redisStore };
  }

  function bearerRequest(
    assertion: string,
    overrides: Record<string, unknown> = {}
  ) {
    return {
      body: {
        grant_type: JWT_BEARER_GRANT,
        assertion,
        client_id: EMA_CLIENT_ID,
        client_secret: 'secret',
        ...overrides,
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };
  }

  async function invoke(
    fastify: FastifyInstance,
    ctx: TestContext,
    req: unknown
  ) {
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');
    return handler(req, createReply());
  }

  function enableIdJag() {
    mockEnv['ID_JAG_ENABLED'] = true;
    mockEnv['ID_JAG_TRUSTED_ISSUERS'] = [IDP_ISSUER];
  }

  it('issues an access token audience-restricted to the assertion `resource` (EMA §5.1)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    const result = (await invoke(
      fastify,
      ctx,
      bearerRequest(
        await signIdJag(idpKey, { scope: 'chat.read chat.history' })
      )
    )) as Record<string, unknown>;

    expect(result['token_type']).toBe('Bearer');
    expect(result['access_token']).toBe('ema.access.jwt');
    expect(result['scope']).toBe('chat.read chat.history');
    // THE central MUST: `aud` is the MCP server the assertion names — a single
    // value, not the client's default audience and not an array.
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ sub: 'user-uuid-enterprise', aud: MCP_SERVER })
    );
    // EMA §5.2 is a plain access-token response: no refresh token, no
    // `issued_token_type`.
    expect(result).not.toHaveProperty('refresh_token');
    expect(result).not.toHaveProperty('issued_token_type');
  });

  it('carries a hybrid access token signature beside it (ADR-022 §3, #1233)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    const signature = signHybrid(fastify, 'ema.hybrid.jwt');

    const result = (await invoke(
      fastify,
      ctx,
      bearerRequest(
        await signIdJag(idpKey, { scope: 'chat.read chat.history' })
      )
    )) as Record<string, unknown>;

    expect(result['access_token']).toBe('ema.hybrid.jwt');
    expect(result['access_token_pqc_signature']).toBe(signature);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(fastify.redis.setex).toHaveBeenCalledOnce();
  });

  it("signs with the realm's access lifetime and answers it as expires_in, without a realm query (#527)", async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    const realmReads = withRealmLifetimes(fastify);

    const result = (await invoke(fastify, ctx, {
      ...bearerRequest(
        await signIdJag(idpKey, { scope: 'chat.read chat.history' })
      ),
      realm: REALM_WITH_POLICIES,
    })) as Record<string, unknown>;

    expect(result['expires_in']).toBe(300);
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ expiresInOverride: 300 })
    );
    expect(fastify.policyStore.ofRealm).toHaveBeenCalledExactlyOnceWith(
      REALM_WITH_POLICIES
    );
    expect(realmReads).toEqual([]);
    expect(fastify.jwtUtils.getAccessTokenLifespan).not.toHaveBeenCalled();
  });

  // #510: an admin token comes only from a sign-in at QAuth itself, never
  // from another identity provider's assertion, whatever grants the user holds.
  it('never issues an admin scope, whatever the grants (#510)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({
      scopes: ['chat.read', 'qauth:admin:read', 'qauth:admin:write'],
      audience: [ADMIN_API_AUDIENCE],
    });
    (
      fastify.repositories.adminGrants.listLive as unknown as Mock
    ).mockResolvedValue([liveBuiltInGrant('viewer')]);

    const result = (await invoke(
      fastify,
      ctx,
      bearerRequest(
        await signIdJag(idpKey, {
          scope: 'chat.read qauth:admin:read qauth:admin:write',
        })
      )
    )) as Record<string, unknown>;
    expect(result['scope']).toBe('chat.read');
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ scope: 'chat.read', aud: MCP_SERVER })
    );
    expect(fastify.repositories.adminGrants.listLive).not.toHaveBeenCalled();
  });

  it('refuses the admin audience, whatever the grants (#510)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx, client } = setupConsumeStub({
      idJagTargets: [ADMIN_API_AUDIENCE],
      audience: [ADMIN_API_AUDIENCE],
    });
    // A client that may hold the admin audience: it authenticates with
    // private_key_jwt (#522). The grant still decides for no account.
    Object.assign(client, keyedClient({}));

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(
          await signIdJag(idpKey, {
            scope: 'chat.read',
            resource: ADMIN_API_AUDIENCE,
          }),
          await assertionOf(EMA_CLIENT_ID)
        )
      )
    ).rejects.toThrow(InvalidTargetError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toContainEqual(
      expect.objectContaining({
        error: 'invalid_target',
        reason: 'admin_audience_without_grant',
      })
    );
  });

  it('carries the email claims only under the email scope (ANT-2026-2O0T72HY)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const verifiedEmail = [
      {
        id: 'attr-ema',
        userId: 'user-uuid-enterprise',
        source: 'self_reported',
        attrKey: 'email',
        attrValue: 'enterprise@example.com',
        verified: true,
        expiresAt: null,
        createdAt: 1,
        updatedAt: 1,
      },
    ];

    // The assertion grants no `email`: the user has a verified address, and
    // the access token carries none of it.
    const without = setupConsumeStub();
    (
      without.fastify.repositories.userAttributes
        .findVerifiedByUserIdAndKey as unknown as Mock
    ).mockResolvedValue(verifiedEmail);
    await invoke(
      without.fastify,
      without.ctx,
      bearerRequest(await signIdJag(idpKey, { scope: 'chat.read' }))
    );
    const claims = defined(
      (without.fastify.jwtUtils.signAccessToken as unknown as Mock).mock
        .calls[0]
    )[1] as Record<string, unknown>;
    expect('email' in claims).toBe(false);
    expect('email_verified' in claims).toBe(false);

    // Granted by the assertion and allowed by the client: released.
    const withEmail = setupConsumeStub({ scopes: ['chat.read', 'email'] });
    (
      withEmail.fastify.repositories.userAttributes
        .findVerifiedByUserIdAndKey as unknown as Mock
    ).mockResolvedValue(verifiedEmail);
    await invoke(
      withEmail.fastify,
      withEmail.ctx,
      bearerRequest(await signIdJag(idpKey, { scope: 'chat.read email' }))
    );
    expect(withEmail.fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        email: 'enterprise@example.com',
        email_verified: true,
        scope: 'chat.read email',
      })
    );
  });

  it('resolves the subject through (realm, oidc_<issuer>, sub)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    await invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)));

    expect(
      fastify.repositories.userCredentials.findByRealmProviderSub
    ).toHaveBeenCalledWith('realm-1', `oidc_${IDP_ISSUER}`, 'U019488227');
  });

  it('rejects the grant entirely when ID_JAG_ENABLED is false', async () => {
    // Flag left at its default (false) — no allowlist, no IdP wired.
    const { fastify, ctx } = setupConsumeStub();
    const idpKey = (await importPKCS8(
      IDP_KEYS.privateKeyPem,
      'EdDSA'
    )) as CryptoKey;

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).rejects.toBeInstanceOf(UnsupportedGrantTypeError);
    // Refused BEFORE client authentication, so nothing was looked up.
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).not.toHaveBeenCalled();
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    // No client is authenticated yet, so the event names none.
    expect(emitUserEventMock).toHaveBeenCalledTimes(1);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: JWT_BEARER_GRANT,
        error: 'unsupported_grant_type',
        reason: 'id_jag_disabled',
      },
      { actor: 'client' }
    );
  });

  it('rejects every assertion when the trusted-issuer allowlist is EMPTY', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    mockEnv['ID_JAG_TRUSTED_ISSUERS'] = [];
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).rejects.toBeInstanceOf(InvalidGrantError);
    // Fail-closed BEFORE any network call.
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('rejects an issuer that is not on the allowlist, without fetching anything', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(await signIdJag(idpKey, { iss: 'https://evil.example' }))
      )
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('rejects an `aud` that is not this authorization server', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(await signIdJag(idpKey, { aud: 'https://other.example' }))
      )
    ).rejects.toBeInstanceOf(InvalidGrantError);
  });

  it('rejects an expired assertion', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    const now = Math.floor(Date.now() / 1000);

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(
          await signIdJag(idpKey, { iat: now - 900, exp: now - 800 })
        )
      )
    ).rejects.toBeInstanceOf(InvalidGrantError);
  });

  it('rejects `alg: none`', async () => {
    enableIdJag();
    await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(
      JSON.stringify({ alg: 'none', typ: ID_JAG_TYP })
    ).toString('base64url');
    const payload = Buffer.from(
      JSON.stringify({
        jti: 'none-1',
        iss: IDP_ISSUER,
        sub: 'U019488227',
        aud: AS_ISSUER,
        resource: MCP_SERVER,
        client_id: EMA_CLIENT_ID,
        iat: now,
        exp: now + 120,
      })
    ).toString('base64url');

    await expect(
      invoke(fastify, ctx, bearerRequest(`${header}.${payload}.`))
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('rejects a MAC-algorithm assertion', async () => {
    enableIdJag();
    await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    const now = Math.floor(Date.now() / 1000);
    const macAssertion = await new SignJWT({
      jti: 'hs-1',
      iss: IDP_ISSUER,
      sub: 'U019488227',
      aud: AS_ISSUER,
      resource: MCP_SERVER,
      client_id: EMA_CLIENT_ID,
      iat: now,
      exp: now + 120,
    })
      .setProtectedHeader({ alg: 'HS256', typ: ID_JAG_TYP })
      .sign(new Uint8Array(32).fill(9));

    await expect(
      invoke(fastify, ctx, bearerRequest(macAssertion))
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('rejects a REPLAYED assertion (same jti twice)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    const assertion = await signIdJag(idpKey, { jti: 'replay-me' });

    await expect(
      invoke(fastify, ctx, bearerRequest(assertion))
    ).resolves.toBeDefined();
    await expect(
      invoke(fastify, ctx, bearerRequest(assertion))
    ).rejects.toBeInstanceOf(InvalidGrantError);
    // The token was issued exactly once.
    expect(
      (fastify.jwtUtils.signAccessToken as unknown as Mock).mock.calls
    ).toHaveLength(1);
    expect(emittedData(TOKEN_ISSUED)).toHaveLength(1);
    // The validator's own reason code, behind the one opaque `invalid_grant`.
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: JWT_BEARER_GRANT,
        error: 'invalid_grant',
        reason: 'replayed',
      },
    ]);
    // The validator's message stays in the operator's log, never in the event.
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        reason: 'replayed',
        detail: expect.any(String),
      }),
      'token endpoint: identity assertion refused'
    );
  });

  it('rejects an assertion with NO `resource` claim', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(await signIdJag(idpKey, { resource: undefined }))
      )
    ).rejects.toBeInstanceOf(InvalidGrantError);
  });

  it('rejects a `resource` the client is not configured to reach', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({
      idJagTargets: ['https://other-mcp.example/'],
    });

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).rejects.toBeInstanceOf(InvalidTargetError);
  });

  it('rejects every resource when the client has NO ID-JAG target (deny by default)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({ idJagTargets: [] });

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).rejects.toBeInstanceOf(InvalidTargetError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects a `resource` listed only in the client `audience` (#434)', async () => {
    // `audience` bounds the QAuth tokens `client_credentials` issues; it is not
    // an ID-JAG target list, so it lets no assertion be redeemed.
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({
      audience: [MCP_SERVER],
      idJagTargets: [],
    });

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).rejects.toBeInstanceOf(InvalidTargetError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: JWT_BEARER_GRANT,
        error: 'invalid_target',
        reason: 'id_jag_target_not_allowed',
      },
      expect.objectContaining({ clientId: EMA_CLIENT_ID, actor: 'client' })
    );
  });

  it('redeems an assertion for a QAuth API audience only for a client that lists it (#509)', async () => {
    // The ID-JAG targets name what an assertion may be redeemed for; a QAuth
    // API audience is issued only to a client whose `audience` lists it too.
    const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const unlisted = setupConsumeStub({ idJagTargets: [DEVELOPER_AUDIENCE] });
    await expect(
      invoke(
        unlisted.fastify,
        unlisted.ctx,
        bearerRequest(await signIdJag(idpKey, { resource: DEVELOPER_AUDIENCE }))
      )
    ).rejects.toBeInstanceOf(InvalidTargetError);
    expect(unlisted.fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: JWT_BEARER_GRANT,
        error: 'invalid_target',
        reason: 'reserved_audience_not_listed',
      },
      expect.objectContaining({ clientId: EMA_CLIENT_ID })
    );

    const listed = setupConsumeStub({
      idJagTargets: [DEVELOPER_AUDIENCE],
      audience: [DEVELOPER_AUDIENCE],
    });
    await invoke(
      listed.fastify,
      listed.ctx,
      bearerRequest(await signIdJag(idpKey, { resource: DEVELOPER_AUDIENCE }))
    );
    expect(listed.fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({ aud: DEVELOPER_AUDIENCE })
    );
  });

  it('denies when the stored targets are not a list, rather than matching a substring', async () => {
    // Beside the DB CHECK: a string would make `includes` a substring test.
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({
      idJagTargets:
        `${MCP_SERVER} https://other-mcp.example/` as unknown as string[],
    });

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).rejects.toBeInstanceOf(InvalidTargetError);
  });

  it('rejects a `resource` PARAMETER that disagrees with the assertion claim', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(await signIdJag(idpKey), {
          resource: ['https://elsewhere.example/'],
        })
      )
    ).rejects.toBeInstanceOf(InvalidTargetError);
  });

  it('rejects an assertion whose `client_id` names a different client', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(await signIdJag(idpKey, { client_id: 'someone-else' }))
      )
    ).rejects.toBeInstanceOf(InvalidGrantError);
  });

  it('rejects a client not registered for the jwt-bearer grant', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({
      grantTypes: ['authorization_code'],
    });

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).rejects.toBeInstanceOf(UnauthorizedClientError);
  });

  it('rejects a PUBLIC client (no secret presented)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({ confidential: false });

    await expect(
      invoke(fastify, ctx, {
        body: {
          grant_type: JWT_BEARER_GRANT,
          assertion: await signIdJag(idpKey),
          client_id: EMA_CLIENT_ID,
        },
        ip: '127.0.0.1',
        headers: {},
      })
    ).rejects.toBeInstanceOf(InvalidClientError);
  });

  it('rejects an UNLINKED subject rather than provisioning one', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({ linked: false });

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects a linked-but-DISABLED user', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({ userEnabled: false });

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).rejects.toBeInstanceOf(InvalidGrantError);
  });

  it('rejects an assertion issued before its user was last disabled, as for a disabled user (#748)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    // Issued two minutes ago, still within its lifetime; the account was
    // disabled a minute ago and is enabled again.
    const now = Math.floor(Date.now() / 1000);
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-uuid-enterprise',
      enabled: true,
      notValidBefore: (now - 60) * 1000,
    });

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(
          await signIdJag(idpKey, { iat: now - 120, exp: now + 60 })
        )
      )
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_grant',
        reason: 'issued_before_disablement',
      }),
    ]);
  });

  it('rejects an assertion issued to its client before the client was last suspended, once lifted (#1111)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    // Issued two minutes ago, still within its lifetime; the client was
    // suspended a minute ago and the suspension is lifted since.
    const now = Math.floor(Date.now() / 1000);
    const findClient = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const client = (await findClient()) as Record<string, unknown>;
    findClient.mockResolvedValue({
      ...client,
      notValidBefore: (now - 60) * 1000,
    });

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(
          await signIdJag(idpKey, { iat: now - 120, exp: now + 60 })
        )
      )
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_grant',
        reason: 'issued_before_client_suspension',
      }),
    ]);
  });

  it('counts an assertion as issued the clock-skew leeway earlier than its iat (#748)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    // Disabled 100 s ago and enabled again since. The identity provider's
    // clock may run ID_JAG_CLOCK_SKEW_LEEWAY (60 s) ahead of ours, so an `iat`
    // half that past the disablement may have been issued before it.
    const now = Math.floor(Date.now() / 1000);
    const disabledAt = now - 100;
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-uuid-enterprise',
      enabled: true,
      notValidBefore: disabledAt * 1000,
    });

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(
          await signIdJag(idpKey, { iat: disabledAt + 30, exp: now + 60 })
        )
      )
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_grant',
        reason: 'issued_before_disablement',
      }),
    ]);
  });

  it('redeems an assertion issued more than the clock-skew leeway after the disablement (#748)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    const now = Math.floor(Date.now() / 1000);
    const disabledAt = now - 100;
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-uuid-enterprise',
      enabled: true,
      notValidBefore: disabledAt * 1000,
    });

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(
          await signIdJag(idpKey, { iat: disabledAt + 62, exp: now + 60 })
        )
      )
    ).resolves.toMatchObject({ access_token: 'ema.access.jwt' });
  });

  it('redeems an assertion issued after its user was enabled again (#748)', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-uuid-enterprise',
      enabled: true,
      notValidBefore: Date.now() - 600_000,
    });

    await expect(
      invoke(fastify, ctx, bearerRequest(await signIdJag(idpKey)))
    ).resolves.toMatchObject({ access_token: 'ema.access.jwt' });
  });

  it('rejects a requested scope wider than the assertion authorized', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(await signIdJag(idpKey, { scope: 'chat.read' }), {
          scope: 'chat.read chat.history',
        })
      )
    ).rejects.toBeInstanceOf(InvalidScopeError);
  });

  it('rejects an assertion scope the CLIENT may not hold, even when the IdP authorized it', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub({ scopes: ['chat.read'] });

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(await signIdJag(idpKey, { scope: 'chat.read admin.all' }))
      )
    ).rejects.toBeInstanceOf(InvalidScopeError);
  });

  it('applies the agent scope-mode cap to an assertion-granted agent scope', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    // The client is allowed `agent:exec` in its raw allowlist but is capped at
    // `readonly` — the cap wins (fail-closed), exactly as on every other grant.
    const { fastify, ctx } = setupConsumeStub({
      scopes: ['agent:exec'],
      maxAgentMode: 'readonly',
    });

    await expect(
      invoke(
        fastify,
        ctx,
        bearerRequest(await signIdJag(idpKey, { scope: 'agent:exec' }))
      )
    ).rejects.toBeInstanceOf(InvalidScopeError);
  });

  it('narrows the granted scope when the request asks for a subset', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();
    const { fastify, ctx } = setupConsumeStub();

    const result = (await invoke(
      fastify,
      ctx,
      bearerRequest(
        await signIdJag(idpKey, { scope: 'chat.read chat.history' }),
        {
          scope: 'chat.read',
        }
      )
    )) as Record<string, unknown>;

    expect(result['scope']).toBe('chat.read');
  });

  it('records both the accept and the reject as events', async () => {
    enableIdJag();
    const idpKey = await wireTrustedIdp();

    const accepted = setupConsumeStub();
    await invoke(
      accepted.fastify,
      accepted.ctx,
      bearerRequest(await signIdJag(idpKey))
    );
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_ISSUED,
      expect.objectContaining({
        grantType: JWT_BEARER_GRANT,
        resources: [MCP_SERVER],
        idJagIssuer: IDP_ISSUER,
        idJagId: expect.any(String),
      }),
      expect.objectContaining({
        userId: 'user-uuid-enterprise',
        clientId: EMA_CLIENT_ID,
      })
    );

    emitUserEventMock.mockClear();
    const rejected = setupConsumeStub({ linked: false });
    await expect(
      invoke(
        rejected.fastify,
        rejected.ctx,
        bearerRequest(await signIdJag(idpKey))
      )
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: JWT_BEARER_GRANT,
        error: 'invalid_grant',
        reason: 'subject_not_linked',
      },
      expect.objectContaining({ userId: null, clientId: EMA_CLIENT_ID })
    );
    expect(emittedData(TOKEN_ISSUED)).toEqual([]);
  });

  // draft -04 §9.8.1.2 (#927): an assertion bound to a DPoP key with `cnf.jkt`
  // is redeemed only with a proof under that key (ADR-011 gate 16).
  describe('an assertion bound to a DPoP key (cnf.jkt, draft -04 §9.8.1.2, #927)', () => {
    /** The thumbprint the stub DPoP verifier gives every proof. */
    const PROOF_KEY = 'p'.repeat(43);
    /** Another key's thumbprint. */
    const OTHER_KEY = 'q'.repeat(43);

    /** Turn DPoP on in the stub, with a verifier that accepts every proof under {@link PROOF_KEY}. */
    function withDpopOn(fastify: FastifyInstance) {
      const verifyRequest = vi.fn(async () => ({ thumbprint: PROOF_KEY }));
      Object.assign(fastify, {
        dpop: { algorithms: ['ES256'], verifyRequest },
      });
      return verifyRequest;
    }

    /** {@link bearerRequest} with a `DPoP` header. */
    function withProof(request: ReturnType<typeof bearerRequest>) {
      return {
        ...request,
        headers: { ...request.headers, dpop: 'proof.header.signature' },
      };
    }

    async function refusalOf(promise: Promise<unknown>): Promise<unknown> {
      return promise.then(
        () => undefined,
        (thrown: unknown) => thrown
      );
    }

    it('issues a DPoP-bound access token for a proof under the bound key', async () => {
      enableIdJag();
      const idpKey = await wireTrustedIdp();
      const { fastify, ctx } = setupConsumeStub();
      withDpopOn(fastify);

      const result = (await invoke(
        fastify,
        ctx,
        withProof(
          bearerRequest(await signIdJag(idpKey, { cnf: { jkt: PROOF_KEY } }))
        )
      )) as Record<string, unknown>;

      expect(result).toMatchObject({
        access_token: 'ema.access.jwt',
        token_type: 'DPoP',
      });
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: MCP_SERVER, cnf: { jkt: PROOF_KEY } })
      );
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([]);
    });

    it('refuses it without a DPoP proof with invalid_grant, saying a proof is required, and leaves it unspent', async () => {
      enableIdJag();
      const idpKey = await wireTrustedIdp();
      const { fastify, ctx } = setupConsumeStub();
      withDpopOn(fastify);
      const assertion = await signIdJag(idpKey, { cnf: { jkt: PROOF_KEY } });

      const refused = await refusalOf(
        invoke(fastify, ctx, bearerRequest(assertion))
      );

      expect(refused).toBeInstanceOf(InvalidGrantError);
      expect(wireAnswer(refused)).toMatchObject({
        statusCode: 400,
        message: 'invalid_grant',
        errorDescription:
          'proof of possession is required for this assertion: send a DPoP proof',
      });
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: JWT_BEARER_GRANT,
          error: 'invalid_grant',
          reason: 'dpop_missing_proof',
        },
      ]);

      // The `jti` was not burned: the same assertion, now with its proof, is redeemed.
      await expect(
        invoke(fastify, ctx, withProof(bearerRequest(assertion)))
      ).resolves.toMatchObject({ token_type: 'DPoP' });
    });

    it('refuses it with a proof under another key with the bare invalid_grant', async () => {
      enableIdJag();
      const idpKey = await wireTrustedIdp();
      const { fastify, ctx } = setupConsumeStub();
      withDpopOn(fastify);

      const refused = await refusalOf(
        invoke(
          fastify,
          ctx,
          withProof(
            bearerRequest(await signIdJag(idpKey, { cnf: { jkt: OTHER_KEY } }))
          )
        )
      );

      expect(refused).toBeInstanceOf(InvalidGrantError);
      expect(wireAnswer(refused)).toMatchObject({
        statusCode: 400,
        message: 'invalid_grant',
        errorDescription: 'the presented assertion is not acceptable',
      });
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: JWT_BEARER_GRANT,
          error: 'invalid_grant',
          reason: 'dpop_key_mismatch',
        },
      ]);
    });

    it('refuses it while DPoP is off, whatever the request sends: no proof can be checked', async () => {
      enableIdJag();
      const idpKey = await wireTrustedIdp();
      const { fastify, ctx } = setupConsumeStub();

      const refused = await refusalOf(
        invoke(
          fastify,
          ctx,
          withProof(
            bearerRequest(await signIdJag(idpKey, { cnf: { jkt: PROOF_KEY } }))
          )
        )
      );

      expect(refused).toBeInstanceOf(InvalidGrantError);
      expect(wireAnswer(refused)).toMatchObject({
        errorDescription: 'the presented assertion is not acceptable',
      });
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: JWT_BEARER_GRANT,
          error: 'invalid_grant',
          reason: 'dpop_disabled',
        },
      ]);
    });

    it('refuses a cnf of a confirmation method other than jkt, even with a proof', async () => {
      enableIdJag();
      const idpKey = await wireTrustedIdp();
      const { fastify, ctx } = setupConsumeStub();
      withDpopOn(fastify);

      await expect(
        invoke(
          fastify,
          ctx,
          withProof(
            bearerRequest(
              await signIdJag(idpKey, {
                cnf: { jkt: PROOF_KEY, 'x5t#S256': 'c'.repeat(43) },
              })
            )
          )
        )
      ).rejects.toBeInstanceOf(InvalidGrantError);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        {
          grantType: JWT_BEARER_GRANT,
          error: 'invalid_grant',
          reason: 'unsupported_confirmation',
        },
      ]);
    });

    it('leaves an unbound assertion as it was: Bearer without a proof, bound to the proof key with one', async () => {
      enableIdJag();
      const idpKey = await wireTrustedIdp();

      const bare = setupConsumeStub();
      withDpopOn(bare.fastify);
      await expect(
        invoke(bare.fastify, bare.ctx, bearerRequest(await signIdJag(idpKey)))
      ).resolves.toMatchObject({ token_type: 'Bearer' });
      expect(bare.fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.not.objectContaining({ cnf: expect.anything() })
      );

      const proved = setupConsumeStub();
      withDpopOn(proved.fastify);
      await expect(
        invoke(
          proved.fastify,
          proved.ctx,
          withProof(bearerRequest(await signIdJag(idpKey)))
        )
      ).resolves.toMatchObject({ token_type: 'DPoP' });
      expect(proved.fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ cnf: { jkt: PROOF_KEY } })
      );
    });
  });
  describe('a registered resource that asks for RS256 (#1177)', () => {
    it("signs the token for the assertion's resource with RS256", async () => {
      enableIdJag();
      const idpKey = await wireTrustedIdp();
      const { fastify, ctx } = setupConsumeStub();
      withRsaResource(fastify, true, MCP_SERVER);

      await invoke(
        fastify,
        ctx,
        bearerRequest(await signIdJag(idpKey, { scope: 'chat.read' }))
      );
      expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledExactlyOnceWith(
        IN_REQUEST_REALM,
        expect.objectContaining({ aud: MCP_SERVER }),
        { algorithm: 'RS256' }
      );
    });

    it('refuses the token with server_error while the realm holds no active RS256 key', async () => {
      enableIdJag();
      const idpKey = await wireTrustedIdp();
      const { fastify, ctx } = setupConsumeStub();
      withRsaResource(fastify, false, MCP_SERVER);

      await expect(
        invoke(
          fastify,
          ctx,
          bearerRequest(await signIdJag(idpKey, { scope: 'chat.read' }))
        )
      ).rejects.toThrow(/no active RS256 token_signing key/);
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        missingKeyEvent(JWT_BEARER_GRANT),
      ]);
    });
  });
});

describe('POST /oauth/token — ID-JAG MINT (token exchange, ADR-011)', () => {
  const AGENT_CLIENT_ID = 'agent-client';

  let mintSigner: TestSigner;
  beforeAll(async () => {
    mintSigner = await createMintRealmSigner();
  });

  /**
   * An agent client provisioned to mint for {@link TARGET_AS} and
   * {@link MCP_SERVER} through its ID-JAG targets (#434). Its `audience` is
   * empty by default, so the happy path proves the targets alone suffice.
   */
  function setupMintStub(
    opts: {
      audience?: string[] | null;
      idJagTargets?: string[];
      isAgent?: boolean;
      grantTypes?: string[];
      subjectScope?: string;
      subjectAct?: unknown;
      subjectExp?: number;
      /**
       * The agent's registered `scopes`. Defaults to the default subject
       * token's scope, so the cases that test something else mint; GATE 4d
       * (ADR-011 §3, amended 2026-10-19) has its own cases below.
       */
      scopes?: string[];
    } = {}
  ) {
    const { fastify, ctx } = createFastifyStub();
    // The ID-JAG is signed through the signer, in the request realm (#491).
    fastify.signer = mintSigner.signer;

    const client = {
      id: 'client-uuid-agent-1',
      clientId: AGENT_CLIENT_ID,
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: opts.grantTypes ?? [TOKEN_EXCHANGE_GRANT],
      scopes: opts.scopes ?? ['chat.read', 'chat.history'],
      audience: opts.audience === undefined ? null : opts.audience,
      idJagTargets:
        opts.idJagTargets === undefined
          ? [TARGET_AS, MCP_SERVER]
          : opts.idJagTargets,
      isAgent: opts.isAgent ?? true,
      maxAgentMode: null,
      tokenEndpointAuthMethod: 'client_secret_post',
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: 'user-uuid-subject',
      clientId: 'original-app-client',
      scope: opts.subjectScope ?? 'chat.read chat.history',
      aud: [AGENT_CLIENT_ID],
      iss: AS_ISSUER,
      token_use: 'access',
      exp: opts.subjectExp ?? Math.floor(Date.now() / 1000) + 600,
      ...(opts.subjectAct ? { act: opts.subjectAct } : {}),
    });
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-uuid-subject',
      enabled: true,
    });

    return { fastify, ctx, client };
  }

  function mintRequest(overrides: Record<string, unknown> = {}) {
    return {
      realm: MINT_REALM,
      body: {
        grant_type: TOKEN_EXCHANGE_GRANT,
        client_id: AGENT_CLIENT_ID,
        client_secret: 'secret',
        subject_token: 'subject.jwt.token',
        subject_token_type: ACCESS_TOKEN_URN,
        requested_token_type: ID_JAG_TOKEN_TYPE,
        // Arrays, because the Zod body schema coerces both parameters to arrays
        // before the handler ever sees them; these tests call the handler
        // directly, so they supply the post-parse shape.
        audience: [TARGET_AS],
        resource: [MCP_SERVER],
        ...overrides,
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };
  }

  async function invoke(
    fastify: FastifyInstance,
    ctx: TestContext,
    req: unknown
  ) {
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');
    return handler(req, createReply());
  }

  const SUBJECT_JTI = '0b7c1d2e-3f40-4a51-8b62-9c73ad84be95';

  /** The stub of a subject token in `treeId`, or in no tree, with the Authority Tree on. */
  async function setupTreeMintStub(treeId?: string) {
    mockEnv['ID_JAG_ENABLED'] = true;
    mockEnv['AUTHORITY_TREE_ENABLED'] = true;
    const stub = setupMintStub();
    const verify = stub.fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;
    verify.mockResolvedValue({
      ...(await verify()),
      jti: SUBJECT_JTI,
      ...(treeId === undefined ? {} : { treeId }),
    });
    return stub;
  }

  it('records an ID-JAG made from a token of a tree with its event (ADR-014 §2, #1686)', async () => {
    const { fastify, ctx } = await setupTreeMintStub(TREE_ID);

    const { access_token: assertion } = (await invoke(
      fastify,
      ctx,
      withProof(fastify, mintRequest())
    )) as { access_token: string };

    expect(ledgerTokens()).toEqual([
      {
        token: assertion,
        realmId: MINT_REALM.id,
        userId: 'user-uuid-subject',
        treeId: TREE_ID,
        proofKey: PROOF_KEY,
        mint: { kind: 'id-jag', parentJti: SUBJECT_JTI },
      },
    ]);
    expect(recordTreeTokenMock.mock.calls[0]?.[2]).toBe(
      issuedEventTransaction()
    );
  });

  it('records no row for an ID-JAG made from a token in no tree (#1686)', async () => {
    const { fastify, ctx } = await setupTreeMintStub();

    await invoke(fastify, ctx, mintRequest());

    expect(ledgerTokens()).toEqual([]);
    expect(issuedEventTransaction()).toBeUndefined();
  });

  it('gives no ID-JAG for a token whose tree has ended, nor one whose row cannot be written (#1686)', async () => {
    const { fastify, ctx } = await setupTreeMintStub(TREE_ID);
    recordTreeTokenMock.mockRejectedValueOnce(new TreeEndedError());
    await expect(invoke(fastify, ctx, mintRequest())).rejects.toThrow(
      InvalidRequestError
    );
    recordTreeTokenMock.mockRejectedValueOnce(new Error('no row'));
    await expect(invoke(fastify, ctx, mintRequest())).rejects.toThrow('no row');

    expect(emittedData(TOKEN_ISSUED)).toEqual([]);
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: TOKEN_EXCHANGE_GRANT,
        error: 'invalid_request',
        reason: 'subject_token_authority_tree_ended',
      },
      { grantType: TOKEN_EXCHANGE_GRANT, error: 'server_error' },
    ]);
  });

  it('gives no ID-JAG for a token of a tree revoked while its row was written (#1686)', async () => {
    const { fastify, ctx } = await setupTreeMintStub(TREE_ID);
    recordTreeTokenMock.mockImplementationOnce(async () => {
      await fastify.redis.set(`revoked-access-token:${SUBJECT_JTI}`, '1');
    });

    await expect(invoke(fastify, ctx, mintRequest())).rejects.toThrow(
      InvalidRequestError
    );

    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      {
        grantType: TOKEN_EXCHANGE_GRANT,
        error: 'invalid_request',
        reason: 'subject_token_revoked',
      },
    ]);
  });

  it('leaves the Authority Tree of the subject token out of the ID-JAG (ADR-014 §1, #1679)', async () => {
    const { fastify, ctx } = await setupTreeMintStub(TREE_ID);

    const { access_token: assertion } = (await invoke(
      fastify,
      ctx,
      mintRequest()
    )) as { access_token: string };

    const claims = decodeJwt(assertion);
    expect(claims.sub).toBe('user-uuid-subject');
    expect(claims).not.toHaveProperty('tree_id');
    expect(JSON.stringify(claims)).not.toContain(TREE_ID);
  });

  it('mints an ID-JAG with the exact spec claim set and `token_type: "N_A"` (RFC 8693 §2.2.1, §3)', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    // The subject token's scope is inside the agent's registered scopes, so
    // the assertion carries all of it (GATE 4a and GATE 4d both hold).
    const { fastify, ctx } = setupMintStub({
      subjectScope: 'chat.read chat.history',
      scopes: ['chat.read', 'chat.history'],
    });

    const result = (await invoke(fastify, ctx, mintRequest())) as Record<
      string,
      unknown
    >;

    expect(result['token_type']).toBe('N_A');
    expect(result['issued_token_type']).toBe(ID_JAG_TOKEN_TYPE);
    expect(result['expires_in']).toBe(300);
    expect(result['scope']).toBe('chat.read chat.history');
    expect(result).not.toHaveProperty('refresh_token');

    // The subject token verified in the request realm, its issuer pinned (#491).
    expect(fastify.jwtUtils.verifyOwnAccessToken).toHaveBeenCalledWith(
      { id: MINT_REALM.id, issuer: AS_ISSUER },
      'subject.jwt.token'
    );

    // Signed with the realm's active EdDSA token key, which the header names,
    // so the target AS verifies it from the realm's JWKS (#491).
    const assertion = result['access_token'] as string;
    const tokenKeys = await mintSigner.signer.getVerificationKeys(
      'local',
      MINT_REALM.id,
      'token_signing'
    );
    const eddsaKey = tokenKeys.find(
      (key) => key.algorithm === 'EdDSA' && key.status === 'active'
    );
    expect(eddsaKey).toBeDefined();
    expect(decodeProtectedHeader(assertion)).toEqual({
      alg: 'EdDSA',
      typ: ID_JAG_TYP,
      kid: eddsaKey?.kid,
    });
    const realmJwks = await mintSigner.signer.getJwks('local', MINT_REALM.id);
    await expect(
      jwtVerify(assertion, createLocalJWKSet(realmJwks as JSONWebKeySet), {
        issuer: AS_ISSUER,
        audience: TARGET_AS,
        typ: ID_JAG_TYP,
      })
    ).resolves.toBeDefined();

    const claims = decodeJwt(assertion) as Record<string, unknown>;
    expect(Object.keys(claims).sort()).toEqual(
      [
        'aud',
        'client_id',
        'exp',
        'iat',
        'iss',
        'jti',
        'resource',
        'scope',
        'sub',
      ].sort()
    );
    expect(claims['iss']).toBe(AS_ISSUER);
    expect(claims['sub']).toBe('user-uuid-subject');
    expect(claims['aud']).toBe(TARGET_AS);
    expect(claims['resource']).toBe(MCP_SERVER);
    expect(claims['client_id']).toBe(AGENT_CLIENT_ID);
    // No `act`, and no identity claims crossing the trust boundary.
    expect(claims).not.toHaveProperty('act');
    expect(claims).not.toHaveProperty('email');
    // An ID-JAG is NOT an access token: no access token was signed on this path.
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  // #510: QAuth's own `qauth:` scopes never go to another authorization
  // server, whatever grants the user holds.
  it('never puts a qauth: scope in an assertion, whatever the grants (#510)', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub({
      subjectScope: 'chat.read qauth:admin:read qauth:admin:security',
      scopes: ['chat.read', 'qauth:admin:read', 'qauth:admin:security'],
      audience: [ADMIN_API_AUDIENCE],
    });
    (
      fastify.repositories.adminGrants.listLive as unknown as Mock
    ).mockResolvedValue([liveBuiltInGrant('security-admin')]);

    const result = (await invoke(fastify, ctx, mintRequest())) as Record<
      string,
      unknown
    >;
    expect(result['scope']).toBe('chat.read');
    expect(decodeJwt(result['access_token'] as string)['scope']).toBe(
      'chat.read'
    );
    expect(fastify.repositories.adminGrants.listLive).not.toHaveBeenCalled();
  });

  it('refuses an assertion that would carry only qauth: scopes (#510)', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub({
      subjectScope: 'qauth:admin:read',
      scopes: ['qauth:admin:read'],
      audience: [ADMIN_API_AUDIENCE],
    });
    await expect(invoke(fastify, ctx, mintRequest())).rejects.toThrow(
      InvalidScopeError
    );
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_scope',
        reason: 'admin_scope_without_grant',
      }),
    ]);
  });

  it('names a refused assertion that would carry only family scopes for what was withheld (#933)', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub({
      subjectScope: 'qauth:account:read',
      scopes: ['qauth:account:read'],
      audience: ['urn:qauth:aud:account:v1-rc.1'],
    });
    await expect(invoke(fastify, ctx, mintRequest())).rejects.toThrow(
      InvalidScopeError
    );
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_scope',
        reason: 'reserved_scope_not_issued',
      }),
    ]);
  });

  it('refuses an assertion for the admin audience to a user with no live grant (#510)', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub({
      idJagTargets: [ADMIN_API_AUDIENCE, MCP_SERVER],
      audience: [ADMIN_API_AUDIENCE],
    });

    await expect(
      invoke(fastify, ctx, mintRequest({ audience: [ADMIN_API_AUDIENCE] }))
    ).rejects.toThrow(InvalidTargetError);
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_target',
        reason: 'admin_audience_without_grant',
      }),
    ]);
  });

  it("caps the assertion at the subject token's remaining lifetime (never outlives its authority)", async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    // The subject token has 60 s left; ID_JAG_ISSUED_LIFETIME is 300 s.
    const subjectExp = Math.floor(Date.now() / 1000) + 60;
    const { fastify, ctx } = setupMintStub({ subjectExp });

    const result = (await invoke(fastify, ctx, mintRequest())) as Record<
      string,
      unknown
    >;

    expect(result['expires_in']).toBeLessThanOrEqual(60);
    const claims = decodeJwt(result['access_token'] as string);
    expect(claims.exp as number).toBeLessThanOrEqual(subjectExp);
  });

  it('rejects the ID-JAG token type when ID_JAG_ENABLED is false', async () => {
    // Flag at its default — the pre-ADR-011 access_token-only gate must stand.
    const { fastify, ctx } = setupMintStub();

    await expect(invoke(fastify, ctx, mintRequest())).rejects.toBeInstanceOf(
      InvalidRequestError
    );
  });

  it('rejects a MISSING audience', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub();

    await expect(
      invoke(fastify, ctx, mintRequest({ audience: undefined }))
    ).rejects.toBeInstanceOf(InvalidRequestError);
  });

  it.each([AS_ISSUER, `${AS_ISSUER}/`])(
    'refuses to mint for THIS server (%s), even when the client allowlist lists it (gate 5)',
    async (selfAudience) => {
      mockEnv['ID_JAG_ENABLED'] = true;
      // The misconfiguration the gate exists for: the operator put QAuth's own
      // issuer among the client's targets. The mint must still refuse it.
      const { fastify, ctx } = setupMintStub({
        idJagTargets: [AS_ISSUER, `${AS_ISSUER}/`, MCP_SERVER],
      });

      await expect(
        invoke(fastify, ctx, mintRequest({ audience: [selfAudience] }))
      ).rejects.toBeInstanceOf(InvalidTargetError);
    }
  );

  it('rejects a MULTI-VALUED audience rather than picking the first', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub();

    await expect(
      invoke(
        fastify,
        ctx,
        mintRequest({ audience: [TARGET_AS, 'https://other-as.example'] })
      )
    ).rejects.toBeInstanceOf(InvalidRequestError);
  });

  it('rejects a missing or multi-valued resource', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;

    const missing = setupMintStub();
    await expect(
      invoke(missing.fastify, missing.ctx, mintRequest({ resource: undefined }))
    ).rejects.toBeInstanceOf(InvalidRequestError);

    const multiple = setupMintStub({
      idJagTargets: [TARGET_AS, MCP_SERVER, 'https://mcp2.example/'],
    });
    await expect(
      invoke(
        multiple.fastify,
        multiple.ctx,
        mintRequest({ resource: [MCP_SERVER, 'https://mcp2.example/'] })
      )
    ).rejects.toBeInstanceOf(InvalidRequestError);
  });

  it('rejects an audience outside the client ID-JAG targets', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub({ idJagTargets: [MCP_SERVER] });

    await expect(invoke(fastify, ctx, mintRequest())).rejects.toBeInstanceOf(
      InvalidTargetError
    );
  });

  it('rejects everything when the client has NO ID-JAG target (deny by default)', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub({ idJagTargets: [] });

    await expect(invoke(fastify, ctx, mintRequest())).rejects.toBeInstanceOf(
      InvalidTargetError
    );
    expect(emittedData(TOKEN_ISSUED)).toEqual([]);
  });

  it('refuses targets listed only in the client `audience` (#434)', async () => {
    // `audience` bounds the QAuth tokens `client_credentials` issues; it is not
    // an ID-JAG target list, so it lets the agent mint for nothing.
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub({
      audience: [TARGET_AS, MCP_SERVER],
      idJagTargets: [],
    });

    await expect(invoke(fastify, ctx, mintRequest())).rejects.toBeInstanceOf(
      InvalidTargetError
    );
    expect(emittedData(TOKEN_ISSUED)).toEqual([]);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: TOKEN_EXCHANGE_GRANT,
        error: 'invalid_target',
        reason: 'id_jag_target_not_allowed',
      },
      expect.objectContaining({
        userId: 'user-uuid-subject',
        clientId: AGENT_CLIENT_ID,
      })
    );
  });

  it('keeps the agent gate in force on the mint path', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const nonAgent = setupMintStub({ isAgent: false });
    await expect(
      invoke(nonAgent.fastify, nonAgent.ctx, mintRequest())
    ).rejects.toBeInstanceOf(UnauthorizedClientError);

    const notGranted = setupMintStub({ grantTypes: ['authorization_code'] });
    await expect(
      invoke(notGranted.fastify, notGranted.ctx, mintRequest())
    ).rejects.toBeInstanceOf(UnauthorizedClientError);
  });

  it('rejects a PUBLIC client attempting to mint', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub();

    await expect(
      invoke(fastify, ctx, {
        body: {
          grant_type: TOKEN_EXCHANGE_GRANT,
          client_id: AGENT_CLIENT_ID,
          subject_token: 'subject.jwt.token',
          subject_token_type: ACCESS_TOKEN_URN,
          requested_token_type: ID_JAG_TOKEN_TYPE,
          audience: [TARGET_AS],
          resource: [MCP_SERVER],
        },
        ip: '127.0.0.1',
        headers: {},
      })
    ).rejects.toBeInstanceOf(InvalidClientError);
  });

  it('rejects an up-scoped mint (scope wider than the subject token)', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub({ subjectScope: 'chat.read' });

    await expect(
      invoke(fastify, ctx, mintRequest({ scope: 'chat.read chat.history' }))
    ).rejects.toBeInstanceOf(InvalidScopeError);
  });

  // GATE 4d (ADR-011 §3, amended 2026-10-19). The assertion's target comes from
  // the agent's registration (`audience`), so its scope is bounded by the
  // agent's registration (`scopes`) as well — the same pair of columns
  // `client_credentials` applies. Before the amendment the mint copied the
  // subject token's scope unchecked, so an agent registered for `chat.read`
  // got a QAuth-signed `chat.read chat.history` at a foreign server.
  // It never waited for the Authority Tree's switch, so it answers alike with
  // the switch on.
  describe.each([false, true])(
    'GATE 4d — the agent registered scopes bound the assertion, with AUTHORITY_TREE_ENABLED=%s',
    (tree) => {
      beforeEach(() => {
        mockEnv['AUTHORITY_TREE_ENABLED'] = tree;
      });

      function expectRefusedWithEvent() {
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          TOKEN_REQUEST_FAILED,
          {
            grantType: TOKEN_EXCHANGE_GRANT,
            error: 'invalid_scope',
            reason: 'scope_not_allowed_for_client',
          },
          expect.objectContaining({
            userId: 'user-uuid-subject',
            clientId: AGENT_CLIENT_ID,
          })
        );
        expect(emittedData(TOKEN_ISSUED)).toEqual([]);
      }

      it('refuses a scope inherited from the subject token that the agent is not registered for', async () => {
        mockEnv['ID_JAG_ENABLED'] = true;
        const { fastify, ctx } = setupMintStub({
          scopes: ['chat.read'],
          subjectScope: 'chat.read chat.history',
        });

        const refusal = invoke(fastify, ctx, mintRequest());
        await expect(refusal).rejects.toBeInstanceOf(InvalidScopeError);
        await expect(refusal).rejects.toMatchObject({
          message: 'invalid_scope',
        });
        expectRefusedWithEvent();
      });

      it('refuses an explicitly requested scope outside the registered scopes', async () => {
        mockEnv['ID_JAG_ENABLED'] = true;
        const { fastify, ctx } = setupMintStub({
          scopes: ['chat.read'],
          subjectScope: 'chat.read chat.history',
        });

        await expect(
          invoke(fastify, ctx, mintRequest({ scope: 'chat.history' }))
        ).rejects.toBeInstanceOf(InvalidScopeError);
        expectRefusedWithEvent();
      });

      it('denies a scoped assertion to an agent registered with no scopes', async () => {
        mockEnv['ID_JAG_ENABLED'] = true;
        // This is the case the pre-amendment suite minted: an agent stub with
        // `scopes: []` received the subject token's `chat.read chat.history`.
        const { fastify, ctx } = setupMintStub({ scopes: [] });

        await expect(
          invoke(fastify, ctx, mintRequest())
        ).rejects.toBeInstanceOf(InvalidScopeError);
      });

      it('mints when the request narrows the scope into the registered scopes', async () => {
        mockEnv['ID_JAG_ENABLED'] = true;
        const { fastify, ctx } = setupMintStub({
          scopes: ['chat.read'],
          subjectScope: 'chat.read chat.history',
        });

        const result = (await invoke(
          fastify,
          ctx,
          mintRequest({ scope: 'chat.read' })
        )) as Record<string, unknown>;

        expect(result['issued_token_type']).toBe(ID_JAG_TOKEN_TYPE);
        expect(result['scope']).toBe('chat.read');
        expect(decodeJwt(result['access_token'] as string)['scope']).toBe(
          'chat.read'
        );
      });

      it("counts a scope by the agent's own list alone, whatever resource defines it", async () => {
        mockEnv['ID_JAG_ENABLED'] = true;
        const { fastify, ctx } = setupMintStub();
        // The target is a foreign server, so no resource of this realm decides.
        Object.assign(fastify.repositories, {
          protectedResources: {
            listForRequest: async () => [
              {
                resource: 'https://chat.example.com/mcp',
                scopes: [{ scope: 'chat.read', text: {}, sensitive: false }],
                anyClient: false,
                clientIds: [],
                accessTokenSigningAlg: null,
              },
            ],
          },
        });

        const result = (await invoke(fastify, ctx, mintRequest())) as Record<
          string,
          unknown
        >;
        expect(result['scope']).toBe('chat.read chat.history');
      });
    }
  );

  it('leaves the delegation branch as it was while AUTHORITY_TREE_ENABLED is off', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    // The same agent with no registered scopes still receives a delegated
    // access token inside QAuth's trust domain: there the target stays
    // inside the subject token's audience (GATE 4b), and GATE 4d runs on
    // this branch only with the switch on (ADR-014 §4(d), #753).
    const { fastify, ctx } = setupMintStub({ scopes: [] });
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'delegated.jwt'
    );

    const result = (await invoke(
      fastify,
      ctx,
      mintRequest({
        requested_token_type: ACCESS_TOKEN_URN,
        audience: undefined,
        resource: undefined,
      })
    )) as Record<string, unknown>;

    expect(result['issued_token_type']).toBe(ACCESS_TOKEN_URN);
    expect(result['scope']).toBe('chat.read chat.history');
  });

  it('keeps the delegation-depth bound in force', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    // A chain already at the maximum depth; adding this agent exceeds it.
    const deepChain = {
      sub: 'a1',
      act: { sub: 'a2', act: { sub: 'a3', act: { sub: 'a4' } } },
    };
    const { fastify, ctx } = setupMintStub({ subjectAct: deepChain });

    await expect(invoke(fastify, ctx, mintRequest())).rejects.toBeInstanceOf(
      InvalidRequestError
    );
  });

  it('does NOT regress the ordinary access_token exchange when ID-JAG is enabled', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub();
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'delegated.jwt'
    );

    const result = (await invoke(
      fastify,
      ctx,
      mintRequest({
        requested_token_type: ACCESS_TOKEN_URN,
        audience: undefined,
        resource: undefined,
      })
    )) as Record<string, unknown>;

    expect(result['token_type']).toBe('Bearer');
    expect(result['issued_token_type']).toBe(ACCESS_TOKEN_URN);
    expect(result['access_token']).toBe('delegated.jwt');
  });

  it('records the mint with the assertion id, never the assertion itself', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const { fastify, ctx } = setupMintStub();

    const result = (await invoke(fastify, ctx, mintRequest())) as Record<
      string,
      unknown
    >;
    const claims = decodeJwt(result['access_token'] as string);

    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_ISSUED,
      expect.objectContaining({
        grantType: TOKEN_EXCHANGE_GRANT,
        issuedTokenType: ID_JAG_TOKEN_TYPE,
        delegationDepth: 1,
        idJagId: claims.jti,
        audience: [TARGET_AS],
        resources: [MCP_SERVER],
      }),
      // The agent is the actor, through the chain the assertion derives from.
      expect.objectContaining({
        userId: 'user-uuid-subject',
        clientId: AGENT_CLIENT_ID,
        act: { sub: AGENT_CLIENT_ID },
      })
    );
    const logged = emitUserEventMock.mock.calls
      .map((call) => JSON.stringify(call.slice(2)))
      .join('');
    expect(logged).not.toContain(result['access_token']);
  });
});

describe('POST /oauth/token — response serialization (union schema, ADR-011)', () => {
  const AGENT_CLIENT_ID = 'agent-client';

  let mintSigner: TestSigner;
  beforeAll(async () => {
    mintSigner = await createMintRealmSigner();
  });

  /**
   * Boot the REAL route on a REAL Fastify instance with the Zod type provider,
   * so the `response: { 200: ... }` schema is actually applied.
   *
   * This is the one thing the handler-level tests above cannot check: they call
   * the route handler directly and never touch the serializer. Before ADR-011
   * the response schema pinned `token_type: z.literal('Bearer')`, which would
   * reject an ID-JAG's mandatory `N_A` at serialization time — a failure that
   * only appears once a response is actually written.
   */
  async function buildApp(
    overrides: (fastify: FastifyInstance) => void,
    realm: ReturnType<typeof testRealm> = REALM
  ) {
    const { serializerCompiler, validatorCompiler } =
      await import('fastify-type-provider-zod');
    const Fastify = (await import('fastify')).default;

    const app = Fastify({ logger: false });
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    supplyRequestRealm(app, realm);
    await app.register(async (instance) => {
      const { fastify: stub } = createFastifyStub();
      for (const [key, value] of Object.entries(stub)) {
        if (key === 'withTypeProvider') continue;
        instance.decorate(key as never, value as never);
      }
      overrides(instance as unknown as FastifyInstance);
      await instance.register(tokenRoute);
    });
    await app.ready();
    return app;
  }

  /** An app whose requests reach the route in {@link MINT_REALM}, with its signer (#491). */
  function mintingApp() {
    return buildApp((instance) => {
      instance.decorate('signer', mintSigner.signer);
      const client = {
        id: 'client-uuid-agent-1',
        clientId: AGENT_CLIENT_ID,
        clientSecretHash: 'hash',
        enabled: true,
        grantTypes: [TOKEN_EXCHANGE_GRANT],
        // Covers the subject token's scope, or GATE 4d refuses the mint.
        scopes: ['chat.read'],
        audience: null,
        idJagTargets: [TARGET_AS, MCP_SERVER],
        isAgent: true,
        maxAgentMode: null,
        tokenEndpointAuthMethod: 'client_secret_post',
      };
      (
        instance.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(client);
      (
        instance.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (
        instance.jwtUtils.verifyOwnAccessToken as unknown as Mock
      ).mockResolvedValue({
        sub: 'user-uuid-subject',
        clientId: 'original-app-client',
        scope: 'chat.read',
        aud: [AGENT_CLIENT_ID],
        iss: AS_ISSUER,
        token_use: 'access',
        exp: Math.floor(Date.now() / 1000) + 600,
      });
      (
        instance.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        id: 'user-uuid-subject',
        enabled: true,
      });
      (instance.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'delegated.jwt'
      );
      (
        instance.repositories.userAttributes
          .findVerifiedByUserIdAndKey as unknown as Mock
      ).mockResolvedValue([]);
    }, MINT_REALM);
  }

  it('serializes an ID-JAG response with token_type "N_A" intact', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const app = await mintingApp();

    const response = await app.inject({
      method: 'POST',
      url: '/token',
      payload: {
        grant_type: TOKEN_EXCHANGE_GRANT,
        client_id: AGENT_CLIENT_ID,
        client_secret: 'secret',
        subject_token: 'subject.jwt.token',
        subject_token_type: ACCESS_TOKEN_URN,
        requested_token_type: ID_JAG_TOKEN_TYPE,
        audience: TARGET_AS,
        resource: MCP_SERVER,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json() as Record<string, unknown>;
    expect(body['token_type']).toBe('N_A');
    expect(body['issued_token_type']).toBe(ID_JAG_TOKEN_TYPE);
    expect(decodeProtectedHeader(body['access_token'] as string).typ).toBe(
      ID_JAG_TYP
    );

    await app.close();
  });

  it('still serializes an authorization_code response with refresh_token + id_token', async () => {
    // The 200 schema changed shape in ADR-011; the richest existing response
    // must survive it unchanged, including the members the ID-JAG variant does
    // not declare (`refresh_token`, `id_token`).
    const app = await buildApp((instance) => {
      const client = {
        id: 'client-uuid-1',
        clientId: 'web-app',
        clientSecretHash: 'hash',
        enabled: true,
        grantTypes: ['authorization_code', 'refresh_token'],
        scopes: ['openid', 'email'],
        audience: null,
        tokenEndpointAuthMethod: 'client_secret_post',
      };
      (
        instance.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(client);
      (
        instance.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (
        instance.repositories.authorizationCodes
          .findByCodeIncludingUsed as unknown as Mock
      ).mockResolvedValue({
        id: 'code-1',
        oauthClientId: 'client-uuid-1',
        userId: 'user-1',
        redirectUri: 'https://app.example.com/cb',
        codeChallenge: 'challenge',
        scopes: ['openid', 'email'],
        resource: [],
        nonce: null,
        authTime: null,
        assuranceLevel: null,
      });
      (
        instance.pkceUtils.verifyCodeChallenge as unknown as Mock
      ).mockReturnValue(true);
      (
        instance.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        id: 'user-1',
        enabled: true,
        firstName: 'Ada',
        lastName: 'Lovelace',
      });
      (
        instance.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        id: 'consent-1',
        scopes: ['email', 'openid'],
        revokedAt: null,
      });
      (instance.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
        'access.jwt'
      );
      (instance.jwtUtils.signIdToken as unknown as Mock).mockResolvedValue(
        'id.jwt'
      );
      (
        instance.jwtUtils.generateRefreshToken as unknown as Mock
      ).mockReturnValue({
        token: 'a'.repeat(64),
        tokenHash: 'hash',
      });
    });

    const response = await app.inject({
      method: 'POST',
      url: '/token',
      payload: {
        grant_type: 'authorization_code',
        client_id: 'web-app',
        client_secret: 'secret',
        code: 'the-code',
        redirect_uri: 'https://app.example.com/cb',
        code_verifier: 'v'.repeat(43),
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json() as Record<string, unknown>;
    expect(body['token_type']).toBe('Bearer');
    expect(body['access_token']).toBe('access.jwt');
    expect(body['refresh_token']).toBe('a'.repeat(64));
    expect(body['id_token']).toBe('id.jwt');
    expect(body['scope']).toBe('openid email');

    await app.close();
  });

  it('still serializes an ordinary Bearer exchange response unchanged', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    const app = await mintingApp();

    const response = await app.inject({
      method: 'POST',
      url: '/token',
      payload: {
        grant_type: TOKEN_EXCHANGE_GRANT,
        client_id: AGENT_CLIENT_ID,
        client_secret: 'secret',
        subject_token: 'subject.jwt.token',
        subject_token_type: ACCESS_TOKEN_URN,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json() as Record<string, unknown>;
    expect(body['token_type']).toBe('Bearer');
    expect(body['access_token']).toBe('delegated.jwt');
    expect(body['issued_token_type']).toBe(ACCESS_TOKEN_URN);

    await app.close();
  });
});

/**
 * ROUTE-LEVEL wiring for `private_key_jwt` (#384, RFC 7523 §2.2).
 *
 * The helper-level suite in `client-assertion.test.ts` proves the VERIFIER is
 * correct. These tests prove the token endpoint actually CALLS it — a distinction
 * that matters, because the feature originally shipped with a complete, correct,
 * fully-tested verifier that no route ever invoked, leaving every assertion
 * rejected as `invalid_client` while discovery advertised the method as supported.
 * Nothing below reaches into a helper: each case drives the real route handler.
 */
describe('POST /oauth/token — private_key_jwt client authentication (#384 wiring)', () => {
  const PKJWT_CLIENT_ID = 'pkjwt-route-client';
  const AS_ISSUER_URL = 'https://auth.example.com';
  const CLIENT_ASSERTION_TYPE =
    'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

  let clientKeys: { publicKey: CryptoKey; privateKey: CryptoKey };
  let clientPublicJwk: JWK;

  beforeAll(async () => {
    clientKeys = await generateKeyPair('ES256', { extractable: true });
    clientPublicJwk = {
      ...(await exportJWK(clientKeys.publicKey)),
      kid: 'client-key-1',
    };
  });

  /** A client row provisioned for `private_key_jwt` with an inline key set. */
  function pkjwtClient(overrides: Record<string, unknown> = {}) {
    return {
      id: 'client-uuid-pkjwt',
      clientId: PKJWT_CLIENT_ID,
      // A REAL-looking secret hash, exactly as the seed script writes for every
      // client regardless of method. The `private_key_jwt` client must not be
      // authenticable with it.
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: { keys: [clientPublicJwk as unknown as Record<string, unknown>] },
      jwksUri: null,
      ...overrides,
    };
  }

  async function signAssertion(
    overrides: { aud?: string; jti?: string; iss?: string; sub?: string } = {}
  ): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({})
      .setProtectedHeader({ alg: 'ES256', kid: 'client-key-1' })
      .setIssuer(overrides.iss ?? PKJWT_CLIENT_ID)
      .setSubject(overrides.sub ?? PKJWT_CLIENT_ID)
      .setAudience(overrides.aud ?? AS_ISSUER_URL)
      .setJti(overrides.jti ?? `jti-${Math.random().toString(36).slice(2)}`)
      .setIssuedAt(now)
      .setExpirationTime(now + 120)
      .sign(clientKeys.privateKey);
  }

  async function runToken(
    handler: (request: unknown, reply: unknown) => Promise<unknown>,
    body: Record<string, unknown>,
    headers: Record<string, string> = {}
  ) {
    const request = {
      body,
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest', ...headers },
    };
    return handler(request, createReply());
  }

  it('authenticates a private_key_jwt client and issues a token (the wiring itself)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(pkjwtClient());
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );

    const result = await runToken(handler, {
      grant_type: 'client_credentials',
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: await signAssertion(),
      scope: 'read:foo',
    });

    expect(result).toMatchObject({
      access_token: 'signed.jwt.token',
      token_type: 'Bearer',
      scope: 'read:foo',
    });
    // The shared secret was never consulted — the assertion is what authenticated.
    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
  });

  it('accepts the issuer identifier as `aud` as well as the token endpoint URL', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(pkjwtClient());
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );

    const result = await runToken(handler, {
      grant_type: 'client_credentials',
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: await signAssertion({ aud: AS_ISSUER_URL }),
      scope: 'read:foo',
    });

    expect(result).toMatchObject({ access_token: 'signed.jwt.token' });
  });

  it('rejects an assertion whose `aud` names a different authorization server', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(pkjwtClient());

    await expect(
      runToken(handler, {
        grant_type: 'client_credentials',
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await signAssertion({
          aud: 'https://evil.example.com/oauth/token',
        }),
      })
    ).rejects.toThrow(InvalidClientError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects a replayed assertion — the `jti` is burned at the route', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(pkjwtClient());
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );

    const assertion = await signAssertion({ jti: 'replay-me-once' });
    const body = {
      grant_type: 'client_credentials',
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: assertion,
      scope: 'read:foo',
    };

    await expect(runToken(handler, body)).resolves.toMatchObject({
      access_token: 'signed.jwt.token',
    });
    // Byte-identical second presentation.
    await expect(runToken(handler, body)).rejects.toThrow(InvalidClientError);
  });

  it('rejects a private_key_jwt client that falls back to its shared secret', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(pkjwtClient());
    // The hasher would say YES — the registered-method gate is what must refuse.
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);

    await expect(
      runToken(handler, {
        grant_type: 'client_credentials',
        client_id: PKJWT_CLIENT_ID,
        client_secret: 'secret',
      })
    ).rejects.toThrow(InvalidClientError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('rejects a client_secret_post client that presents an assertion', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(
      pkjwtClient({ tokenEndpointAuthMethod: 'client_secret_post' })
    );

    await expect(
      runToken(handler, {
        grant_type: 'client_credentials',
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await signAssertion(),
      })
    ).rejects.toThrow(InvalidClientError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  // Regression (ANT-2026-MW7I4DS4): the verifier's refusal reason, meant for
  // the server side only, was rethrown with the error and rendered as
  // `error_description` — telling an unauthenticated caller which client_ids
  // are registered and how they authenticate, what a `jwks_uri` fetch found,
  // and the address an internal name resolves to when the SSRF guard blocks it.
  // The event records the refusal as a code, without that prose.
  it('keeps the reason an assertion was refused off the wire and out of the event', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    // A registered client must answer exactly as an unregistered one does.
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(
      pkjwtClient({ tokenEndpointAuthMethod: 'client_secret_post' })
    );

    const error = await runToken(handler, {
      grant_type: 'client_credentials',
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: await signAssertion(),
    }).catch((err: unknown) => err);

    expect(error).toBeInstanceOf(InvalidClientError);
    expect((error as InvalidClientError).errorDescription).toBeUndefined();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      {
        grantType: 'client_credentials',
        error: 'invalid_client',
        reason: 'client_authentication_failed',
      },
      expect.objectContaining({ realmId: 'realm-1', actor: 'client' })
    );
    expect(
      JSON.stringify(emitUserEventMock.mock.calls.map((call) => call.slice(2)))
    ).not.toContain('private_key_jwt');
  });

  it('keeps a blocked jwks_uri target, and the address it resolved to, off the wire', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(
      pkjwtClient({ jwks: null, jwksUri: 'https://internal.example/jwks.json' })
    );
    egressGet.mockRejectedValue(
      blockedEgress('CIMD host resolves to a non-public address (10.9.8.7)')
    );

    const error = await runToken(handler, {
      grant_type: 'client_credentials',
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: await signAssertion(),
    }).catch((err: unknown) => err);

    expect(error).toBeInstanceOf(InvalidClientError);
    expect((error as InvalidClientError).errorDescription).toBeUndefined();
    expect(JSON.stringify(error)).not.toContain('10.9.8.7');
    // Nor in the event, which is exported beyond the operator's logs.
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      TOKEN_REQUEST_FAILED,
      expect.objectContaining({
        error: 'invalid_client',
        reason: 'client_authentication_failed',
      }),
      expect.anything()
    );
    expect(
      JSON.stringify(emitUserEventMock.mock.calls.map((call) => call.slice(2)))
    ).not.toContain('10.9.8.7');
    // The operator's log keeps why, as the audit row did.
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        grantType: 'client_credentials',
        reason: expect.stringContaining('10.9.8.7'),
      }),
      'token endpoint: client authentication refused'
    );
  });

  it('rejects a request presenting BOTH a secret and an assertion (RFC 6749 §2.3)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(pkjwtClient());
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);

    await expect(
      runToken(handler, {
        grant_type: 'client_credentials',
        client_id: PKJWT_CLIENT_ID,
        client_secret: 'secret',
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await signAssertion(),
      })
    ).rejects.toThrow(InvalidClientError);
    // Refused BEFORE any lookup — never "try each until one passes".
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).not.toHaveBeenCalled();
  });

  it('rejects an assertion presented with a Basic authorization header', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(pkjwtClient());
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);

    const basic = Buffer.from(`${PKJWT_CLIENT_ID}:secret`).toString('base64');
    await expect(
      runToken(
        handler,
        {
          grant_type: 'client_credentials',
          client_assertion_type: CLIENT_ASSERTION_TYPE,
          client_assertion: await signAssertion(),
        },
        { authorization: `Basic ${basic}` }
      )
    ).rejects.toThrow(InvalidClientError);
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).not.toHaveBeenCalled();
  });

  it('rejects half an assertion pair rather than downgrading to the public path', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(
      pkjwtClient({
        tokenEndpointAuthMethod: 'none',
        grantTypes: ['authorization_code'],
      })
    );

    await expect(
      runToken(handler, {
        grant_type: 'authorization_code',
        client_id: PKJWT_CLIENT_ID,
        code: 'some-code',
        redirect_uri: 'https://app.example.com/cb',
        code_verifier: 'a'.repeat(64),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
      })
    ).rejects.toThrow(InvalidClientError);
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).not.toHaveBeenCalled();
  });

  it('rejects an assertion signed by a key outside the registered JWK Set', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    const attacker = await generateKeyPair('ES256', { extractable: true });
    const now = Math.floor(Date.now() / 1000);
    const forged = await new SignJWT({})
      .setProtectedHeader({ alg: 'ES256', kid: 'client-key-1' })
      .setIssuer(PKJWT_CLIENT_ID)
      .setSubject(PKJWT_CLIENT_ID)
      .setAudience(AS_ISSUER_URL)
      .setJti('forged-1')
      .setIssuedAt(now)
      .setExpirationTime(now + 120)
      .sign(attacker.privateKey);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(pkjwtClient());

    await expect(
      runToken(handler, {
        grant_type: 'client_credentials',
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: forged,
      })
    ).rejects.toThrow(InvalidClientError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('keeps the pre-#384 client_secret_post path byte-identical', async () => {
    const { fastify, ctx } = createFastifyStub();
    await tokenRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');

    // A row with NO `token_endpoint_auth_method` at all — the pre-#384 shape.
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      id: 'client-uuid-legacy',
      clientId: 'legacy-client',
      clientSecretHash: 'hash',
      enabled: true,
      grantTypes: ['client_credentials'],
      scopes: ['read:foo'],
      audience: null,
    });
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );

    const result = await runToken(handler, {
      grant_type: 'client_credentials',
      client_id: 'legacy-client',
      client_secret: 'secret',
      scope: 'read:foo',
    });

    expect(result).toMatchObject({
      access_token: 'signed.jwt.token',
      scope: 'read:foo',
    });
    expect(fastify.passwordHasher.verifyPassword).toHaveBeenCalled();
  });
});

/**
 * SERVICE ACCOUNTS (#522, ADR-019 Decision 7). A service account's client
 * authenticates with `private_key_jwt`, and `client_credentials` with a DPoP
 * proof gives it an admin token: its `sub` is the service account's user id,
 * not the `client_id`, its lifetime the realm's admin token lifetime, and its
 * admin scopes those the account's grants reach. One that may not act now
 * gets no token at all.
 */
describe('POST /oauth/token — a service account (#522)', () => {
  const SA_CLIENT_ID = 'ci-realm-import';
  const SA_USER = '01900000-0000-7000-8000-00000000ab01';
  const OPERATOR_REALM = testRealm({
    id: REALM.id,
    name: 'default',
    isOperator: true,
    policiesVersion: 3,
  });
  /** The thumbprint the stub DPoP verifier gives every proof. */
  const PROOF_JKT = 'p'.repeat(43);

  /** The service account's client, as the service accounts repository writes it. */
  function serviceAccountClient(overrides: Record<string, unknown> = {}) {
    return keyedClient({
      id: 'client-uuid-sa-1',
      clientId: SA_CLIENT_ID,
      clientSecretHash: 'unusable',
      enabled: true,
      suspended: false,
      grantTypes: ['client_credentials'],
      scopes: ['qauth:admin:read', 'qauth:admin:write', 'qauth:admin:security'],
      audience: [ADMIN_API_AUDIENCE],
      dpopBoundAccessTokens: true,
      ...overrides,
    });
  }

  function stub(
    options: {
      client?: Record<string, unknown>;
      serviceAccount?: Record<string, unknown> | null;
      user?: Record<string, unknown> | null;
      grants?: string[];
    } = {}
  ) {
    const { fastify, ctx } = createFastifyStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(serviceAccountClient(options.client));
    (
      fastify.repositories.serviceAccounts.findByClient as unknown as Mock
    ).mockResolvedValue(
      options.serviceAccount === null
        ? undefined
        : {
            id: 'sa-1',
            realmId: REALM.id,
            name: 'ci',
            userId: SA_USER,
            clientId: 'client-uuid-sa-1',
            enabled: true,
            ...options.serviceAccount,
          }
    );
    (fastify.repositories.users.findById as unknown as Mock).mockImplementation(
      async (realmId: string, id: string) =>
        options.user === null || realmId !== REALM.id || id !== SA_USER
          ? undefined
          : {
              id: SA_USER,
              realmId: REALM.id,
              enabled: true,
              notValidBefore: null,
              isServiceAccount: true,
              ...options.user,
            }
    );
    (
      fastify.repositories.adminGrants.listLive as unknown as Mock
    ).mockResolvedValue((options.grants ?? ['viewer']).map(liveBuiltInGrant));
    (fastify as unknown as { policyStore: unknown }).policyStore =
      testPolicyStore({
        ...REALM_LIFETIMES,
        adminAccessTokenLifespanSeconds: 120,
      });
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.admin.jwt'
    );
    Object.assign(fastify, {
      dpop: {
        algorithms: ['ES256'],
        verifyRequest: vi.fn(async () => ({ thumbprint: PROOF_JKT })),
      },
    });
    return { fastify, ctx };
  }

  async function request(
    options: {
      realm?: typeof OPERATOR_REALM;
      proof?: boolean;
      body?: Record<string, unknown>;
    } = {}
  ) {
    return {
      body: {
        grant_type: 'client_credentials',
        client_id: SA_CLIENT_ID,
        scope: 'qauth:admin:read qauth:admin:security',
        ...(await assertionOf(SA_CLIENT_ID)),
        ...options.body,
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
        ...(options.proof === false ? {} : { dpop: 'proof.header.signature' }),
      },
      realm: options.realm ?? OPERATOR_REALM,
    };
  }

  async function run(fastify: FastifyInstance, ctx: TestContext, req: unknown) {
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');
    return ctx.handler(req, createReply());
  }

  // Acceptance criterion: the token's `sub` is the service account's user id.
  it("issues an admin token whose sub is the service account's user id, not the client_id", async () => {
    const { fastify, ctx } = stub();
    const result = await run(fastify, ctx, await request());

    // The viewer grant reaches the read class only; the realm's admin
    // lifetime, 120 seconds, is the token's; no refresh token.
    expect(result).toEqual({
      access_token: 'signed.admin.jwt',
      expires_in: 120,
      token_type: 'DPoP',
      scope: 'qauth:admin:read',
    });
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        sub: SA_USER,
        clientId: SA_CLIENT_ID,
        aud: ADMIN_API_AUDIENCE,
        scope: 'qauth:admin:read',
        cnf: { jkt: PROOF_JKT },
        expiresInOverride: 120,
      })
    );
    // Its token is an admin token: no role of the client is read for it (#1511).
    expect(fastify.repositories.roles.listOfClient).not.toHaveBeenCalled();
    expect(
      fastify.repositories.serviceAccounts.findByClient
    ).toHaveBeenCalledWith(REALM.id, 'client-uuid-sa-1');
    // The grants are read for the account, in the request's realm (#489).
    expect(fastify.repositories.adminGrants.listLive).toHaveBeenCalledWith(
      REALM.id,
      SA_USER
    );
    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    const issued = emitUserEventMock.mock.calls.find(
      ([, type]) => type === TOKEN_ISSUED
    );
    expect(issued?.[3]).toMatchObject({
      userId: SA_USER,
      clientId: SA_CLIENT_ID,
      actor: 'client',
    });
  });

  it('gives it the admin scopes its grants reach, as for a person', async () => {
    const { fastify, ctx } = stub({ grants: ['security-admin'] });
    await expect(run(fastify, ctx, await request())).resolves.toMatchObject({
      scope: 'qauth:admin:read qauth:admin:security',
    });
  });

  it('refuses the admin audience to a service account that holds no admin grant', async () => {
    const { fastify, ctx } = stub({ grants: [] });
    await expect(run(fastify, ctx, await request())).rejects.toThrow(
      InvalidTargetError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_target',
        reason: 'admin_audience_without_grant',
      }),
    ]);
  });

  // The client the repository writes is marked DPoP-bound, so its token
  // request without a proof never reaches the grant; one whose mark an
  // operator lifted is refused by the admin token rule all the same (#520).
  it('refuses a request without a DPoP proof: an admin token is bound to a key', async () => {
    const { fastify, ctx } = stub({ client: { dpopBoundAccessTokens: false } });
    await expect(
      run(fastify, ctx, await request({ proof: false }))
    ).rejects.toThrow(InvalidDpopProofError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_dpop_proof',
        reason: 'admin_token_without_dpop',
      }),
    ]);
  });

  // Acceptance criterion: a disabled service account gets no token.
  it.each([
    [
      'a disabled service account',
      { serviceAccount: { enabled: false } },
      'disabled',
    ],
    [
      'a service account whose account is disabled',
      { user: { enabled: false } },
      'account_inactive',
    ],
    [
      'a service account whose account is gone',
      { user: null },
      'account_inactive',
    ],
    // A row that binds an account not marked a service account's was written
    // some other way: its token would act as that account.
    [
      'a binding to an account not marked a service account',
      { user: { isServiceAccount: false } },
      'account_not_marked',
    ],
  ] as const)(
    'gives %s no token, as a disabled client',
    async (_label, options, reason) => {
      const { fastify, ctx } = stub(options);
      const refused = run(fastify, ctx, await request());
      await expect(refused).rejects.toThrow(InvalidClientError);
      await expect(refused).rejects.toMatchObject({
        errorDescription: undefined,
      });
      expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
      expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
        expect.objectContaining({
          error: 'invalid_client',
          reason: `service_account_${reason}`,
        }),
      ]);
    }
  );

  it('gives no token to a service account of a realm that is no longer the operator realm', async () => {
    const { fastify, ctx } = stub();
    await expect(
      run(
        fastify,
        ctx,
        await request({ realm: { ...OPERATOR_REALM, isOperator: false } })
      )
    ).rejects.toThrow(InvalidClientError);
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({ reason: 'service_account_realm_not_operator' }),
    ]);
  });

  it("issues a service account's token for the admin audience alone", async () => {
    const { fastify, ctx } = stub({
      client: { audience: [ADMIN_API_AUDIENCE, 'https://api.example.com'] },
    });
    await expect(run(fastify, ctx, await request())).rejects.toThrow(
      InvalidTargetError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        reason: 'service_account_admin_audience_only',
      }),
    ]);
  });

  it('names no account for a private_key_jwt client that is no service account: no admin audience', async () => {
    const { fastify, ctx } = stub({ serviceAccount: null });
    await expect(run(fastify, ctx, await request())).rejects.toThrow(
      InvalidTargetError
    );
    expect(fastify.repositories.adminGrants.listLive).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({ reason: 'admin_audience_without_grant' }),
    ]);
  });
});

/**
 * THE CI WORKLOAD TOKEN EXCHANGE (#526, ADR-019 Decision 7). At the operator
 * realm, a token exchange of a JWT subject token is a CI job's workload
 * token: no client authenticates, the realm policy `admin.workloadIssuers`
 * maps the token to a service account, and the job gets that account's
 * DPoP-bound admin token. Keys come through the egress client (mocked), from
 * the issuer's discovery document and JWK Set.
 */
describe('POST /oauth/token — the CI workload token exchange (#526)', () => {
  const SA_CLIENT_ID = 'ci-realm-import';
  const SA_USER = '01900000-0000-7000-8000-00000000ab02';
  const WORKLOAD_ISSUER = 'https://ci.example.com';
  const WORKLOAD_AUDIENCE = 'https://auth.example.com';
  const WORKLOAD_SUBJECT = 'repo:acme/infra:ref:refs/heads/main';
  const PROOF_JKT = 'w'.repeat(43);
  const JWT_TYPE = 'urn:ietf:params:oauth:token-type:jwt';
  const OPERATOR_REALM = testRealm({
    id: REALM.id,
    name: 'default',
    isOperator: true,
    policiesVersion: 3,
  });

  let workloadKey: { privateKey: CryptoKey; jwk: JWK } | undefined;

  beforeAll(async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    workloadKey = {
      privateKey,
      jwk: { ...(await exportJWK(publicKey)), kid: 'ci-key' },
    };
  });

  /** A workload token of the CI issuer, with `claims` over the defaults. */
  async function workloadToken(
    claims: Record<string, unknown> = {}
  ): Promise<string> {
    if (workloadKey === undefined)
      throw new Error('the workload key is made before the tests');
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({
      iss: WORKLOAD_ISSUER,
      sub: WORKLOAD_SUBJECT,
      aud: WORKLOAD_AUDIENCE,
      iat: now,
      exp: now + 300,
      jti: `run-${Math.random().toString(36).slice(2)}`,
      ref: 'refs/heads/main',
      ...claims,
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid: 'ci-key' })
      .sign(workloadKey.privateKey);
  }

  function stub(
    options: {
      serviceAccount?: Record<string, unknown> | null;
      client?: Record<string, unknown> | null;
      user?: Record<string, unknown> | null;
      grants?: string[];
      entries?: Record<string, unknown>[];
      dpop?: boolean;
    } = {}
  ) {
    const { fastify, ctx, redisStore } = createFastifyStub();
    const repositories = fastify.repositories as unknown as Record<
      string,
      Record<string, Mock>
    >;
    defined(repositories['serviceAccounts'])['findByName'] = vi.fn(
      async (realmId: string, name: string) =>
        options.serviceAccount === null ||
        realmId !== REALM.id ||
        name !== 'ci-realm-import'
          ? undefined
          : {
              id: 'sa-1',
              realmId: REALM.id,
              name: 'ci-realm-import',
              userId: SA_USER,
              clientId: 'client-uuid-sa-1',
              enabled: true,
              ...options.serviceAccount,
            }
    );
    defined(repositories['oauthClients'])['findById'] = vi.fn(async () =>
      options.client === null
        ? undefined
        : keyedClient({
            id: 'client-uuid-sa-1',
            clientId: SA_CLIENT_ID,
            clientSecretHash: 'unusable',
            enabled: true,
            suspended: false,
            grantTypes: ['client_credentials'],
            scopes: [
              'qauth:admin:read',
              'qauth:admin:write',
              'qauth:admin:security',
            ],
            audience: [ADMIN_API_AUDIENCE],
            dpopBoundAccessTokens: true,
            ...options.client,
          })
    );
    (fastify.repositories.users.findById as unknown as Mock).mockImplementation(
      async (realmId: string, id: string) =>
        options.user === null || realmId !== REALM.id || id !== SA_USER
          ? undefined
          : {
              id: SA_USER,
              realmId: REALM.id,
              enabled: true,
              notValidBefore: null,
              isServiceAccount: true,
              ...options.user,
            }
    );
    (
      fastify.repositories.adminGrants.listLive as unknown as Mock
    ).mockResolvedValue((options.grants ?? ['editor']).map(liveBuiltInGrant));
    (fastify as unknown as { policyStore: unknown }).policyStore =
      testPolicyStore(
        { ...REALM_LIFETIMES, adminAccessTokenLifespanSeconds: 120 },
        {
          admin: {
            workloadIssuers: (options.entries ?? [
              {
                issuer: WORKLOAD_ISSUER,
                audience: WORKLOAD_AUDIENCE,
                subject: 'repo:acme/infra:*',
                serviceAccount: 'ci-realm-import',
              },
            ]) as never,
          },
        }
      );
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.workload.jwt'
    );
    if (options.dpop !== false) {
      Object.assign(fastify, {
        dpop: {
          algorithms: ['ES256'],
          verifyRequest: vi.fn(
            async (request: { headers: Record<string, unknown> }) => {
              if (request.headers['dpop'] === undefined)
                throw new DpopProofError('missing-proof');
              return { thumbprint: PROOF_JKT };
            }
          ),
        },
      });
    }
    egressGet.mockImplementation(async (_fastify: unknown, url: string) => {
      if (url === `${WORKLOAD_ISSUER}/.well-known/openid-configuration`) {
        return {
          status: 200,
          headers: {},
          body: JSON.stringify({
            issuer: WORKLOAD_ISSUER,
            jwks_uri: `${WORKLOAD_ISSUER}/jwks`,
          }),
        };
      }
      if (url === `${WORKLOAD_ISSUER}/jwks`) {
        return {
          status: 200,
          headers: {},
          body: JSON.stringify({ keys: [workloadKey?.jwk] }),
        };
      }
      throw new Error(`unexpected fetch: ${url}`);
    });
    return { fastify, ctx, redisStore };
  }

  async function request(
    options: {
      realm?: typeof OPERATOR_REALM;
      proof?: boolean;
      token?: string;
      body?: Record<string, unknown>;
      headers?: Record<string, string>;
    } = {}
  ) {
    return {
      id: 'req-1',
      body: {
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: options.token ?? (await workloadToken()),
        subject_token_type: JWT_TYPE,
        resource: [ADMIN_API_AUDIENCE],
        scope: 'qauth:admin:read qauth:admin:write',
        ...options.body,
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
        ...(options.proof === false ? {} : { dpop: 'proof.header.signature' }),
        ...options.headers,
      },
      realm: options.realm ?? OPERATOR_REALM,
    };
  }

  async function run(fastify: FastifyInstance, ctx: TestContext, req: unknown) {
    await tokenRoute(fastify);
    if (!ctx.handler) throw new Error('Handler missing');
    return ctx.handler(req, createReply());
  }

  /** Whether a workload `jti` was burned in the stub's Redis. */
  function burnedJtis(redisStore: Map<string, string>): string[] {
    return [...redisStore.keys()].filter((key) =>
      key.startsWith('workload:jti:')
    );
  }

  it("exchanges an allowlisted workload token for the service account's DPoP-bound admin token", async () => {
    const { fastify, ctx, redisStore } = stub();
    const result = await run(fastify, ctx, await request());

    // The editor grant reaches read and write; the realm's admin lifetime.
    expect(result).toEqual({
      access_token: 'signed.workload.jwt',
      issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      expires_in: 120,
      token_type: 'DPoP',
      scope: 'qauth:admin:read qauth:admin:write',
    });
    expect(fastify.jwtUtils.signAccessToken).toHaveBeenCalledWith(
      IN_REQUEST_REALM,
      expect.objectContaining({
        sub: SA_USER,
        clientId: SA_CLIENT_ID,
        aud: ADMIN_API_AUDIENCE,
        cnf: { jkt: PROOF_JKT },
        expiresInOverride: 120,
      })
    );
    // No client authenticated: the workload token was the credential.
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).not.toHaveBeenCalled();
    expect(
      fastify.repositories.serviceAccounts.findByName
    ).toHaveBeenCalledWith(REALM.id, 'ci-realm-import');
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(burnedJtis(redisStore)).toHaveLength(1);
    const issued = emitUserEventMock.mock.calls.find(
      ([, type]) => type === TOKEN_ISSUED
    );
    expect(issued?.[2]).toMatchObject({
      audience: [ADMIN_API_AUDIENCE],
      issuedTokenType: 'urn:ietf:params:oauth:token-type:access_token',
    });
    expect(issued?.[3]).toMatchObject({
      userId: SA_USER,
      clientId: SA_CLIENT_ID,
      actor: 'client',
    });
    // The discovery fetch is an admin destination: a realm admin wrote the URL.
    expect(egressGet).toHaveBeenCalledWith(
      fastify,
      `${WORKLOAD_ISSUER}/.well-known/openid-configuration`,
      expect.objectContaining({ source: 'admin', realm: 'default' })
    );
  });

  it('carries a hybrid access token signature beside it (ADR-022 §3, #1233)', async () => {
    const { fastify, ctx } = stub();
    const signature = signHybrid(fastify, 'signed.hybrid.jwt');

    const result = await run(fastify, ctx, await request());

    expect(result).toEqual({
      access_token: 'signed.hybrid.jwt',
      access_token_pqc_signature: signature,
      issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      expires_in: 120,
      token_type: 'DPoP',
      scope: 'qauth:admin:read qauth:admin:write',
    });
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(fastify.redis.setex).toHaveBeenCalledOnce();
  });

  it('refuses the exchange without a DPoP proof, before the workload token is read', async () => {
    const { fastify, ctx, redisStore } = stub();
    await expect(
      run(fastify, ctx, await request({ proof: false }))
    ).rejects.toThrow(InvalidDpopProofError);
    expect(egressGet).not.toHaveBeenCalled();
    expect(burnedJtis(redisStore)).toEqual([]);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_dpop_proof',
        reason: 'dpop_missing_proof',
      }),
    ]);
  });

  it('refuses the exchange while DPoP is off', async () => {
    const { fastify, ctx } = stub({ dpop: false });
    await expect(run(fastify, ctx, await request())).rejects.toThrow(
      InvalidRequestError
    );
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({ reason: 'workload_dpop_disabled' }),
    ]);
  });

  it.each([
    [
      'a disabled service account',
      { serviceAccount: { enabled: false } },
      'disabled',
    ],
    [
      'a service account whose account is disabled',
      { user: { enabled: false } },
      'account_inactive',
    ],
    [
      'a service account whose client is disabled',
      { client: { enabled: false } },
      'client_unusable',
    ],
    [
      'a service account the realm does not have',
      { serviceAccount: null },
      'unknown',
    ],
    [
      'a binding to an account not marked a service account',
      { user: { isServiceAccount: false } },
      'account_not_marked',
    ],
  ] as const)('gives %s no token', async (_label, options, reason) => {
    const { fastify, ctx } = stub(options);
    await expect(run(fastify, ctx, await request())).rejects.toThrow(
      InvalidRequestError
    );
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({
        error: 'invalid_request',
        reason: `workload_service_account_${reason}`,
      }),
    ]);
  });

  it('answers a refused workload token and a disabled service account alike', async () => {
    const unlisted = stub();
    const tokenRefused = await run(
      unlisted.fastify,
      unlisted.ctx,
      await request({
        token: await workloadToken({ sub: 'repo:acme/other:ref:main' }),
      })
    ).catch((err: unknown) => err);
    const disabled = stub({ serviceAccount: { enabled: false } });
    const accountRefused = await run(
      disabled.fastify,
      disabled.ctx,
      await request()
    ).catch((err: unknown) => err);
    expect(wireAnswer(tokenRefused)).toEqual(wireAnswer(accountRefused));
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({ reason: 'workload_subject_not_listed' }),
      expect.objectContaining({ reason: 'workload_service_account_disabled' }),
    ]);
  });

  it("honours a token's cnf.jkt binding only under the request's DPoP proof key", async () => {
    const bound = stub();
    await expect(
      run(
        bound.fastify,
        bound.ctx,
        await request({
          token: await workloadToken({ cnf: { jkt: PROOF_JKT } }),
        })
      )
    ).resolves.toMatchObject({ token_type: 'DPoP' });

    const other = stub();
    await expect(
      run(
        other.fastify,
        other.ctx,
        await request({
          token: await workloadToken({ cnf: { jkt: 'x'.repeat(43) } }),
        })
      )
    ).rejects.toThrow(InvalidRequestError);
    expect(burnedJtis(other.redisStore)).toEqual([]);
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({ reason: 'workload_dpop_key_mismatch' }),
    ]);
  });

  it('refuses a replayed workload token', async () => {
    const { fastify, ctx } = stub();
    const token = await workloadToken();
    await run(fastify, ctx, await request({ token }));
    await expect(run(fastify, ctx, await request({ token }))).rejects.toThrow(
      InvalidRequestError
    );
    expect(emittedData(TOKEN_REQUEST_FAILED)).toEqual([
      expect.objectContaining({ reason: 'workload_replayed' }),
    ]);
  });

  it('refuses a request that also authenticates a client', async () => {
    const { fastify, ctx, redisStore } = stub();
    for (const extra of [
      { body: { client_secret: 'secret' } },
      { body: await assertionOf(SA_CLIENT_ID) },
      { headers: { authorization: 'Basic Y2k6c2VjcmV0' } },
    ]) {
      await expect(run(fastify, ctx, await request(extra))).rejects.toThrow(
        InvalidRequestError
      );
    }
    expect(burnedJtis(redisStore)).toEqual([]);
  });

  it("refuses a client_id that is not the service account's client", async () => {
    const { fastify, ctx } = stub();
    await expect(
      run(
        fastify,
        ctx,
        await request({ body: { client_id: 'another-client' } })
      )
    ).rejects.toThrow(InvalidRequestError);
    await expect(
      run(fastify, ctx, await request({ body: { client_id: SA_CLIENT_ID } }))
    ).resolves.toMatchObject({ token_type: 'DPoP' });
  });

  it.each([
    ['no resource', { resource: undefined }, InvalidTargetError],
    [
      'another resource',
      { resource: ['https://api.example.com'] },
      InvalidTargetError,
    ],
    [
      'a second resource',
      { resource: [ADMIN_API_AUDIENCE, 'https://api.example.com'] },
      InvalidTargetError,
    ],
    [
      'an actor token',
      { actor_token: 'a.b.c', actor_token_type: JWT_TYPE },
      InvalidRequestError,
    ],
    [
      'another requested token type',
      { requested_token_type: 'urn:ietf:params:oauth:token-type:id_token' },
      InvalidRequestError,
    ],
  ] as const)('refuses a request with %s', async (_label, body, error) => {
    const { fastify, ctx, redisStore } = stub();
    await expect(run(fastify, ctx, await request({ body }))).rejects.toThrow(
      error
    );
    expect(burnedJtis(redisStore)).toEqual([]);
  });

  it('issues only the admin scopes the live grants allow, and refuses with none', async () => {
    const viewer = stub({ grants: ['viewer'] });
    await expect(
      run(viewer.fastify, viewer.ctx, await request())
    ).resolves.toMatchObject({
      scope: 'qauth:admin:read',
    });
    const none = stub({ grants: [] });
    await expect(run(none.fastify, none.ctx, await request())).rejects.toThrow(
      InvalidTargetError
    );
  });

  // The agent exchange keeps its behaviour: a JWT subject token outside the
  // operator realm, and an access-token subject token in it, take its path.
  it('leaves every other realm on the agent exchange, which refuses a JWT subject token', async () => {
    const { fastify, ctx } = stub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(undefined);
    await expect(
      run(
        fastify,
        ctx,
        await request({ realm: { ...OPERATOR_REALM, isOperator: false } })
      )
    ).rejects.toThrow(InvalidClientError);
    expect(
      fastify.repositories.serviceAccounts.findByName
    ).not.toHaveBeenCalled();
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('takes an access-token subject token at the operator realm to the agent exchange', async () => {
    const { fastify, ctx } = stub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(undefined);
    await expect(
      run(
        fastify,
        ctx,
        await request({
          body: {
            subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
            client_id: 'agent',
            client_secret: 'secret',
          },
        })
      )
    ).rejects.toThrow(InvalidClientError);
    expect(fastify.repositories.oauthClients.findByClientId).toHaveBeenCalled();
    expect(
      fastify.repositories.serviceAccounts.findByName
    ).not.toHaveBeenCalled();
  });
});

describe('POST /oauth/token route — device_code grant (RFC 8628, #659)', () => {
  const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
  const DEVICE_GRANT_ID = '0199a000-0000-7000-8000-0000000000d1';

  function deviceClient(overrides: Record<string, unknown> = {}) {
    return {
      id: 'client-uuid-device',
      clientId: 'tv-app',
      clientSecretHash: '',
      enabled: true,
      grantTypes: [DEVICE_GRANT, 'refresh_token'],
      scopes: ['read:foo', 'agent:readonly', 'agent:exec'],
      audience: null,
      redirectUris: [],
      tokenEndpointAuthMethod: 'none',
      ...overrides,
    };
  }

  const user = {
    id: 'user-uuid-device',
    email: 'tv@example.com',
    emailVerified: true,
    enabled: true,
  };

  /** The stub server, its Redis the in-memory double the device store runs on, and a started authorization. */
  async function deviceStub(
    options: {
      client?: Record<string, unknown>;
      scopes?: string[];
      startedAt?: number;
    } = {}
  ) {
    const stub = createFastifyStub();
    const { fastify } = stub;
    const redis = createMemoryInteractionRedis();
    Object.assign(fastify, { redis });
    const client = deviceClient(options.client);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue(
      user
    );
    (fastify.jwtUtils.signAccessToken as unknown as Mock).mockResolvedValue(
      'signed.jwt.token'
    );
    (fastify.jwtUtils.generateRefreshToken as unknown as Mock).mockReturnValue({
      token: 'refresh-token-plain',
      tokenHash: 'refresh-token-hash',
    });
    const started = await startDeviceAuthorization(
      redis as never,
      {
        realmId: REALM.id,
        clientRowId: 'client-uuid-device',
        clientId: 'tv-app',
        scopes: options.scopes ?? ['read:foo'],
        resources: [],
        lifetimeSeconds: 300,
        intervalSeconds: 5,
        ipAddress: '192.0.2.1',
        userAgent: 'TV',
      },
      options.startedAt
    );
    await tokenRoute(fastify);
    const handler = stub.ctx.handler;
    if (!handler) throw new Error('Handler missing');
    const poll = () =>
      handler(
        {
          body: {
            grant_type: DEVICE_GRANT,
            device_code: started.deviceCode,
            client_id: 'tv-app',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        createReply()
      );
    const decide = (
      decision: Parameters<typeof decideDeviceAuthorization>[3]
    ) =>
      decideDeviceAuthorization(
        redis as never,
        REALM.id,
        deviceCodeHash(started.deviceCode),
        decision
      );
    const approve = () =>
      decide({
        kind: 'approved',
        approval: {
          grantId: DEVICE_GRANT_ID,
          userId: user.id,
          authTime: Date.now(),
          amr: ['pwd'],
          upstream: null,
          assuranceLevel: null,
          sessionExpiresAt: null,
          remembered: true,
          agentClient: false,
        },
      });
    return { fastify, client, poll, decide, approve };
  }

  function reasons(): unknown[] {
    return emittedData(TOKEN_REQUEST_FAILED).map(
      (data) => (data as Record<string, unknown>)['reason']
    );
  }

  it('refuses a client that does not hold the grant with unauthorized_client', async () => {
    const { poll } = await deviceStub({
      client: { grantTypes: ['refresh_token'] },
    });

    await expect(poll()).rejects.toThrow(UnauthorizedClientError);
  });

  it('refuses a device code issued to another client like an unknown one', async () => {
    const { fastify, poll } = await deviceStub();
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(deviceClient({ id: 'another-client-row' }));

    await expect(poll()).rejects.toThrow(InvalidGrantError);
    expect(revokeGrantAccessTokensMock).not.toHaveBeenCalled();
  });

  it('answers access_denied after a denial (RFC 8628 §3.5)', async () => {
    const { poll, decide } = await deviceStub();
    await decide({ kind: 'denied' });

    await expect(poll()).rejects.toMatchObject({
      message: 'access_denied',
      statusCode: 400,
    });
    expect(reasons()).toEqual(['user_denied']);
  });

  it('answers expired_token once the codes expired, decided or not (RFC 8628 §3.5)', async () => {
    const { poll } = await deviceStub({ startedAt: Date.now() - 301_000 });

    await expect(poll()).rejects.toMatchObject({
      message: 'expired_token',
      statusCode: 400,
    });
    expect(reasons()).toEqual(['device_code_expired']);
  });

  it('issues the tokens of an approval once, and revokes them when the code comes again', async () => {
    const { fastify, poll, approve } = await deviceStub();
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-device',
      scopes: ['read:foo'],
      resourceScopes: {},
      revokedAt: null,
    });
    await approve();

    const issued = await poll();
    expect(issued).toMatchObject({
      access_token: 'signed.jwt.token',
      refresh_token: 'refresh-token-plain',
      scope: 'read:foo',
    });
    const familyId = (
      defined(
        (fastify.repositories.refreshTokens.create as unknown as Mock).mock
          .calls[0]
      )[0] as {
        familyId: string;
      }
    ).familyId;

    await expect(poll()).rejects.toThrow(InvalidGrantError);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).toHaveBeenCalledWith(familyId, 'device_code_replay', expect.anything());
    expect(revokeGrantAccessTokensMock).toHaveBeenCalledWith(
      fastify,
      {
        deviceAuthorizationId: expect.any(String),
        refreshFamilyId: familyId,
      },
      DENYLIST_OWNER
    );
    expect(reasons()).toEqual(['device_code_replay']);
  });

  it('spends the approval’s row in the transaction that issues, and refuses one spent already', async () => {
    const { fastify, poll, approve } = await deviceStub();
    const markUsed = fastify.repositories.authorizationCodes
      .markUsed as unknown as Mock;
    markUsed.mockRejectedValue(
      new NotFoundError('AuthorizationCode', DEVICE_GRANT_ID)
    );
    await approve();

    await expect(poll()).rejects.toThrow(InvalidGrantError);
    expect(markUsed).toHaveBeenCalledWith(DEVICE_GRANT_ID, expect.anything());
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(reasons()).toEqual(['device_approval_ended']);
    // The device code is spent with it.
    await expect(poll()).rejects.toThrow(InvalidGrantError);
  });

  it.each([
    ['refuses an agent', true, true, ['device_approval_ended']],
    ['issues an app its tokens', false, true, []],
    ['issues an agent its tokens with the tree off', true, false, []],
  ])(
    '%s for an approval from before the person ended every agent session (#1727)',
    async (_case, isAgent, on, refusals) => {
      mockEnv['AUTHORITY_TREE_ENABLED'] = on;
      const { fastify, poll, approve } = await deviceStub({
        client: { isAgent },
      });
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        ...user,
        agentSessionsRevokedAt: Date.now() + 1000,
      });
      await approve();

      const answer = await poll().catch((error: unknown) => error);

      if (refusals.length === 0)
        expect(answer).toMatchObject({ access_token: 'signed.jwt.token' });
      else expect(answer).toBeInstanceOf(InvalidGrantError);
      expect(emittedData(TOKEN_ISSUED)).toHaveLength(1 - refusals.length);
      expect(reasons()).toEqual(refusals);
    }
  );

  it('refuses a scope taken off the client since the approval, and spends its code', async () => {
    const { fastify, client, poll, approve } = await deviceStub();
    await approve();
    client.scopes = ['agent:readonly'];

    await expect(poll()).rejects.toThrow(InvalidScopeError);
    expect(fastify.repositories.refreshTokens.create).not.toHaveBeenCalled();
    expect(reasons()).toEqual(['scope_not_allowed_for_client']);
  });

  it('refuses the approval of a sign-in a realm-wide sign-out ended, and spends its code (#1510)', async () => {
    const { fastify, poll, approve } = await deviceStub();
    const covers = fastify.repositories.realmSessionRevocations
      .coversSignIn as unknown as Mock;
    covers.mockResolvedValue(true);
    const before = Date.now();
    await approve();

    await expect(poll()).rejects.toThrow(InvalidGrantError);
    const [realmId, approval, skew] = defined(covers.mock.calls[0]);
    expect(realmId).toBe(REALM.id);
    expect(approval.signedInAt).toBeGreaterThanOrEqual(before);
    expect(approval.signedInAt).toBeLessThanOrEqual(approval.usedAt);
    expect(skew).toBe(5_000);
    expect(reasons()).toEqual(['realm_signed_out']);
    // Spent: it stays refused, whatever the sign-outs say now.
    covers.mockResolvedValue(false);
    await expect(poll()).rejects.toThrow(InvalidGrantError);
    expect(fastify.jwtUtils.signAccessToken).not.toHaveBeenCalled();
  });

  it('issues no token when the realm was signed out while they were being signed (#1510)', async () => {
    const { fastify, poll, approve } = await deviceStub();
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-device',
      scopes: ['read:foo'],
      resourceScopes: {},
      revokedAt: null,
    });
    // Not yet at the first read; committed by the read under the token lock.
    (
      fastify.repositories.realmSessionRevocations
        .coversSignIn as unknown as Mock
    )
      .mockResolvedValueOnce(false)
      .mockResolvedValueOnce(true);
    await approve();

    await expect(poll()).rejects.toThrow(InvalidGrantError);
    expect(emittedData(TOKEN_ISSUED)).toEqual([]);
  });

  it('spends the code of an account disabled since: the next request is refused as spent, not as a replay', async () => {
    const { fastify, poll, approve } = await deviceStub();
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      ...user,
      enabled: false,
    });
    await approve();

    await expect(poll()).rejects.toThrow(InvalidGrantError);
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue(
      user
    );
    await expect(poll()).rejects.toThrow(InvalidGrantError);

    expect(reasons()).toEqual(['user_disabled', 'device_code_spent']);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
    expect(revokeGrantAccessTokensMock).not.toHaveBeenCalled();
  });

  it('spends the code of an agent whose mode was lowered, answering invalid_scope', async () => {
    const { poll, approve } = await deviceStub({
      client: { isAgent: true, maxAgentMode: 'readonly' },
      scopes: ['agent:exec'],
    });
    await approve();

    await expect(poll()).rejects.toThrow(InvalidScopeError);
    await expect(poll()).rejects.toThrow(InvalidGrantError);
    expect(reasons()).toEqual([
      'scope_exceeds_agent_mode',
      'device_code_spent',
    ]);
  });

  it('leaves the code spent, not redeemed, when issuing its tokens fails', async () => {
    const { fastify, poll, approve } = await deviceStub();
    await approve();
    (fastify.db.transaction as unknown as Mock).mockRejectedValueOnce(
      new Error('db down')
    );

    await expect(poll()).rejects.toThrow('db down');
    await expect(poll()).rejects.toThrow(InvalidGrantError);
    // The failure itself is recorded as a server error, with no reason.
    expect(reasons()).toEqual([undefined, 'device_code_spent']);
    expect(revokeGrantAccessTokensMock).not.toHaveBeenCalled();
  });
});
