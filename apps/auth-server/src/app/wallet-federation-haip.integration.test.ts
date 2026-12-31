import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import { protectEphemeralKey } from '@qauth-labs/fastify-plugin-federation';
import { OID4VP_RESPONSE_KEY_CONTEXT_PREFIX } from '@qauth-labs/fastify-plugin-signer';
import {
  ceremonyPagePath,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import {
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  type JWK,
} from 'jose';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  advanceWallet,
  answerInteractionStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  decodeHtmlEntities,
  type E2eInfrastructure,
  followRedirect,
  generateJwtPem,
  linkWalletToNewAccount,
  type PemKeyPair,
  pkcePair,
  readInteractionStep,
  readWalletFlowRecord,
  REQUIRED_TEST_ENVIRONMENT,
  resetE2eState,
  startE2eInfrastructure,
  type StartedWalletLogin,
  startWalletLogin,
  type StartWalletLoginOptions,
  withoutNonces,
} from '../testing/e2e-harness';
import {
  createMockStatusList,
  serveMockStatusLists,
} from '../testing/mock-status-list';
import {
  createMockVerifierPki,
  verifierIdentityEnvironment,
} from '../testing/mock-verifier-pki';
import {
  createMockIssuer,
  createMockWallet,
  DEFAULT_VCT,
  encryptAuthorizationResponse,
  issuerJwksConfig,
  type MockCredentialIssuer,
  type MockWallet,
  type Oid4vpRequestView,
  parseOid4vpRequestReference,
  parseOid4vpResponseAck,
  verifyOid4vpRequestObject,
  type WalletAuthorizationResponse,
} from '../testing/mock-wallet';

/**
 * WALLET FEDERATION under `haip-1.0` — the second E2E suite issue #240 asks for
 * (HAIP 1.0, #377 Phases A–C, #379).
 *
 * ## What is asserted, and in what order
 *
 * `createConfiguredProviders` refused `haip-1.0` on four independent counts.
 * #377 cleared the first three and #379 gave the fourth an operator surface:
 *
 *  1. ~~no WRPAC / X.509 verifier material is provisioned~~ — **CLEARED**
 *     (Phase A). The chain and anchor variables provision it, and this suite
 *     configures them. The ES256 key the chain names is in the key store
 *     (#546): every deployment here boots with no `OID4VP_VERIFIER_SIGNING_KEY`
 *     set, after an earlier boot imported it (`oid4vpRequestSigningKey`).
 *  2. ~~`signingAlgs: ['ES256']` unmet~~ — **CLEARED** (Phase A).
 *     `deriveCryptoCapabilities` claims ES256 for a deployment that provisioned
 *     both halves.
 *  3. ~~`responseEncryption: 'required'` unmet~~ — **CLEARED** (Phase C). The
 *     response mode, the per-request key in `client_metadata` and the
 *     decrypting intake ship together, and the capability is a property of the
 *     build — no operator material.
 *  4. `keyStorageAssurance: 'required'` (#308) — provisionable through
 *     `OID4VP_ATTESTING_ISSUERS` (#379), and `requireCredentialStatus` through
 *     the `OID4VP_STATUS_LIST_*` pair (#297).
 *
 * So the first block below holds the boot gate to the NEW truth: a deployment
 * that provisioned the verifier identity and nothing else refuses on count 4
 * SPECIFICALLY — not on any count #377 cleared — and the same deployment with
 * count 4 provisioned BOOTS. A test matching any `/haip-1\.0/` message would
 * keep passing for the cleared counts, which is exactly the false green this
 * ordering discipline exists to prevent.
 *
 * The second block is the E2E itself, against real containers: a signed JAR
 * fetched by `request_uri`, verified by an independent wallet against an
 * out-of-band anchor, answered with a `direct_post.jwt` response encrypted to
 * the per-request key the JAR published, decrypted at the intake by the private
 * half the request-state row carried, and carried through to a session. And
 * the property the encrypted mode adds: a replayed `response` is refused,
 * because the row it names was consumed by the first one.
 *
 * ## What is covered elsewhere
 *
 * The signed-request half of #377 is proven without containers in
 * `helpers/wallet-login-request.test.ts`, which hands the app's own JAR to
 * `testing/mock-wallet.ts` for chain validation; the encrypted intake's refusal
 * matrix — unknown kid, wrong key, tampered ciphertext, mismatched state,
 * downgrade to cleartext — is `routes/oid4vp/response.test.ts`. What only this
 * suite can prove is that the pieces agree with each other across the seams:
 * the key the JAR publishes is the key the row stores, and the row the wallet's
 * `kid` finds is the row the browser's flow record is waiting on.
 *
 * The same-device return leg (#405) is asserted here as well as in the base
 * suite, on purpose: HAIP 1.0 §5.1 is where the `redirect_uri` MUST lives, and
 * under this profile the Response Code is minted for a row the intake found by
 * a JWE `kid` and consumed BEFORE decrypting — a different redemption path from
 * the cleartext `state` one, and the one that has to carry `same_device`
 * through for the acknowledgement to be right.
 *
 * ## Docker
 *
 * The boot-gate block needs no containers — registration throws or completes
 * before anything opens a connection. The E2E block skips locally when no
 * daemon is reachable and FAILS on CI (`requireDockerOrSkip`).
 *
 * @see https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html
 */

const network = vi.hoisted(() => ({
  current: undefined as EgressTransport | undefined,
}));

// The production egress client's network edges (#1860): the fixture network
// while a test sets one, the real ones otherwise. As in
// `egress-allowlist.integration.test.ts`.
vi.mock(
  '../../../../libs/server/egress/src/lib/transport',
  async (importOriginal) => {
    const actual = await importOriginal<Record<string, unknown>>();
    const real = actual['NODE_TRANSPORT'] as EgressTransport;
    const current = (): EgressTransport => network.current ?? real;
    return {
      ...actual,
      NODE_TRANSPORT: {
        resolveHost: (...args: Parameters<EgressTransport['resolveHost']>) =>
          current().resolveHost(...args),
        exchange: (...args: Parameters<EgressTransport['exchange']>) =>
          current().exchange(...args),
      },
    };
  }
);

const REALM = 'master';
const TRUSTED_ISSUER = 'https://issuer.example.com';

const CLIENT_ID = 'e2e-haip-client';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email', 'profile'];
/** The same client, as a wallet sign-in's authorization request names it. */
const CLIENT = {
  clientId: CLIENT_ID,
  redirectUri: REDIRECT_URI,
  scopes: SCOPES,
};

/**
 * The port a spoofed `x-forwarded-port` names, as a URL carries it: after a
 * host and a colon, encoded inside a query. The bare digits would also match
 * the ids, nonces and codes of the same text, which are random and now and
 * then hold `8443`; none of them holds a colon or a percent sign.
 */
const FORGED_PORT = /[a-z0-9](?::|%3A)8443/i;

const CREDENTIAL_CLAIMS = {
  given_name: 'Alice',
  family_name: 'Doe',
  email: 'alice@example.com',
} as const;

const BINDING_CLAIMS = 'given_name,family_name';

/**
 * The verifier-identity half of a HAIP deployment, plus what every enabled
 * deployment needs. Shared by both blocks so the boot-gate refusal and the E2E
 * boot differ only in what count 4 needs.
 */
function haipVerifierEnvironment(
  pki: ReturnType<typeof createMockVerifierPki>
) {
  return {
    WALLET_FEDERATION_ENABLED: 'true',
    OID4VP_VERIFIER_PROFILE: 'haip-1.0',
    OID4VP_REQUESTED_VCT: DEFAULT_VCT,
    // Subject resolution, stated because #379 made it a BOOT gate: an enabled
    // deployment that names no binding claims refuses to start (ADR-010 §6).
    OID4VP_SUBJECT_RESOLUTION: 'asserted-lookup',
    OID4VP_SUBJECT_BINDING_CLAIMS: BINDING_CLAIMS,
    // The verifier identity #377 made provisionable. Without it every refusal
    // below would fire on the CERTIFICATE count, and the assertions would pass
    // for the state that existed before any of this work. The chain alone: the
    // key it names is in the key store (#546).
    ...verifierIdentityEnvironment(pki),
  };
}

/**
 * The boot-gate block points at a database it never dials, so the default
 * realm's boot step (#484), which needs one, stays off there.
 */
const NO_DATABASE = { defaultRealmBoot: false } as const;

describe('wallet federation — haip-1.0 boot gate after #377 Phase C', () => {
  it('refuses on the key-storage assurance count, NOT on any count #377 cleared', async () => {
    const jwt = await generateJwtPem();
    const pki = createMockVerifierPki();

    const environment = {
      ...REQUIRED_TEST_ENVIRONMENT,
      // Syntactically valid and never dialled: registration decides first.
      DATABASE_URL: 'postgresql://unused:unused@127.0.0.1:1/unused',
      REDIS_URL: 'redis://127.0.0.1:1/0',
      JWT_PRIVATE_KEY: jwt.privateKey,
      JWT_PUBLIC_KEY: jwt.publicKey,
      ...haipVerifierEnvironment(pki),
    };

    // The control: the same deployment on the BASE profile boots. Without it
    // the assertion below would pass for any configuration mistake at all. It
    // is also what proves the provisioned chain VALIDATED: an unusable one
    // would take this boot down too, since the material is checked whatever
    // profile is selected.
    const base = await bootAuthServer(
      { ...environment, OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base' },
      NO_DATABASE
    );
    await base.close();

    const refusal = await bootAuthServer(environment, NO_DATABASE).then(
      async (server) => {
        await server.close();
        return undefined;
      },
      (error: unknown) =>
        error instanceof Error ? error.message : String(error)
    );

    expect(refusal).toBeDefined();
    expect(refusal).toContain('haip-1.0');
    // Count 4, named: the next refusal after Phase C.
    expect(refusal).toMatch(
      /requires key-storage assurance for every presentation/
    );
    // NOT count 3: the encrypted-response path ships now (Phase C).
    expect(refusal).not.toMatch(/requires encrypted Authorization Responses/);
    // NOT count 2: ES256 is producible (Phase A).
    expect(refusal).not.toMatch(
      /for request signing, but this deployment's crypto layer/
    );
    // NOT count 1: the certificate material is provisioned (Phase A).
    expect(refusal).not.toMatch(/X\.509 material that is not configured/);
  }, 60_000);

  it('BOOTS once key-storage assurance and credential status are provisioned too', async () => {
    // The end state: every count cleared by real configuration, nothing forced.
    // `haip-1.0` also mandates credential status (#297), so a deployment that
    // clears count 4 alone would refuse on that next; both are provisioned here
    // and the boot completes.
    const jwt = await generateJwtPem();
    const pki = createMockVerifierPki();
    const statusList = createMockStatusList();

    const server = await bootAuthServer(
      {
        ...REQUIRED_TEST_ENVIRONMENT,
        DATABASE_URL: 'postgresql://unused:unused@127.0.0.1:1/unused',
        REDIS_URL: 'redis://127.0.0.1:1/0',
        JWT_PRIVATE_KEY: jwt.privateKey,
        JWT_PUBLIC_KEY: jwt.publicKey,
        ...haipVerifierEnvironment(pki),
        OID4VP_ATTESTING_ISSUERS: JSON.stringify({
          [TRUSTED_ISSUER]: 'iso_18045_high',
        }),
        OID4VP_STATUS_LIST_TRUST_ANCHORS: statusList.anchorPem,
        OID4VP_STATUS_LIST_URI_ALLOWLIST: statusList.uriAllowlistPrefix,
      },
      NO_DATABASE
    );

    try {
      expect(server.app.providerRegistry.has('wallet')).toBe(true);
    } finally {
      await server.close();
    }
  }, 60_000);

  it('refuses to boot on a misconfigured OID4VP_RESPONSE_KEY_SECRET, whatever the profile', async () => {
    // The one operator knob Phase C added is OPTIONAL — but a value that is set
    // and is not a 32-byte key must fail the boot rather than the first
    // sign-in. Asserted on the BASE profile on purpose: the secret is checked
    // whether or not the selected profile would ever use it, like every other
    // OID4VP_* boot gate.
    const jwt = await generateJwtPem();

    await expect(
      bootAuthServer(
        {
          ...REQUIRED_TEST_ENVIRONMENT,
          DATABASE_URL: 'postgresql://unused:unused@127.0.0.1:1/unused',
          REDIS_URL: 'redis://127.0.0.1:1/0',
          JWT_PRIVATE_KEY: jwt.privateKey,
          JWT_PUBLIC_KEY: jwt.publicKey,
          WALLET_FEDERATION_ENABLED: 'false',
          OID4VP_RESPONSE_KEY_SECRET: 'dG9vLXNob3J0',
        },
        NO_DATABASE
      )
    ).rejects.toThrow(
      /OID4VP_RESPONSE_KEY_SECRET must decode to exactly 32 bytes/
    );
  }, 60_000);
});

describe('wallet federation E2E — haip-1.0 with direct_post.jwt (real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;

  /** One verifier PKI per file; the wallet holds its anchor out of band. */
  const pki = createMockVerifierPki();

  let statusList = createMockStatusList();
  /** The network the status list is served on; re-created per test. */
  let net: FixtureNetwork | undefined;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp) ctx.skip();
    // A fresh status list per test: `haip-1.0` requires credential status, and
    // the checker caches a verified list per process.
    statusList = createMockStatusList();
    net = await createFixtureNetwork();
    network.current = net.transport;
    await serveMockStatusLists(net, [statusList]);
  });

  afterEach(async () => {
    network.current = undefined;
    await net?.close();
    net = undefined;
  });

  /** A HAIP deployment that can serve wallet flows end to end. */
  function haipEnv(
    issuers: readonly MockCredentialIssuer[],
    overrides: Record<string, string> = {}
  ): Record<string, string> {
    if (infra === undefined || jwt === undefined)
      throw new Error('infrastructure not started');
    return {
      ...baseEnvironment(infra, jwt),
      ...haipVerifierEnvironment(pki),
      OID4VP_ISSUER_JWKS: issuerJwksConfig(issuers),
      OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
      // Count 4 (#308/#379): the transitive path, at the profile's floor.
      OID4VP_ATTESTING_ISSUERS: JSON.stringify({
        [TRUSTED_ISSUER]: 'iso_18045_high',
      }),
      // Credential status (#297): the two things a checker cannot be built
      // without.
      OID4VP_STATUS_LIST_TRUST_ANCHORS: statusList.anchorPem,
      OID4VP_STATUS_LIST_URI_ALLOWLIST: statusList.uriAllowlistPrefix,
      ...overrides,
    };
  }

  // ---------------------------------------------------------------- helpers

  async function seedClient(
    app: FastifyInstance
  ): Promise<{ realmId: string; clientId: string }> {
    const realm =
      (await app.repositories.realms.findByName(REALM)) ??
      (await app.repositories.realms.create({ name: REALM, enabled: true }));

    const client = await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'E2E HAIP client',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      enabled: true,
      requirePkce: true,
    });

    return { realmId: realm.id, clientId: client.id };
  }

  /** A started wallet sign-in — the harness's shape, named for the reader. */
  type StartedFlow = StartedWalletLogin;

  /**
   * The session cookie's name — `SESSION_COOKIE_NAME` in
   * `helpers/session-cookie.ts`, which reads `env` at load and so cannot be
   * imported by a file that boots deployments with different environments.
   */
  const SESSION_COOKIE = '__Host-qauth_session';

  /** The one refusal page the return leg renders, by its title. */
  const RETURN_REFUSAL_TITLE = 'Finish signing in where you started';

  /**
   * Whether a browser holding this jar can obtain an authorization code — the
   * strongest available statement of "no session was created".
   */
  async function canMintAuthorizationCode(
    app: FastifyInstance,
    jar: CookieJar
  ): Promise<boolean> {
    const pkce = pkcePair();
    const authorize = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'e2e-state',
      }).toString()}`,
      headers: {
        ...(jar.header() === undefined
          ? {}
          : { cookie: jar.header() as string }),
      },
    });

    const location = authorize.headers['location'];
    if (typeof location !== 'string') return false;
    if (!location.startsWith(REDIRECT_URI)) return false;
    return new URL(location).searchParams.get('code') !== null;
  }

  /**
   * Do what a HAIP wallet does with the invocation URI: follow the
   * `request_uri` reference, fetch the JAR from the running server, and verify
   * it against the anchor the wallet holds out of band. The request the wallet
   * acts on is the one INSIDE the signature — nothing off the URI.
   */
  async function fetchAndVerifyRequest(
    app: FastifyInstance,
    invocationUri: string
  ): Promise<Oid4vpRequestView> {
    const reference = parseOid4vpRequestReference(invocationUri);
    const fetched = await app.inject({
      method: 'GET',
      url: new URL(reference.requestUri).pathname,
    });
    expect(fetched.statusCode).toBe(200);

    const verified = await verifyOid4vpRequestObject(fetched.body, {
      trustAnchorPem: pki.walletTrustAnchorPem,
    });
    expect(verified.request.clientId).toBe(reference.clientId);
    return verified.request;
  }

  /**
   * POST a wallet response to the `direct_post` endpoint.
   *
   * @returns the status code AND the parsed JSON body — since #405 the body
   * tells the wallet whether to bring the user agent back (OID4VP 1.0 §8.2).
   */
  async function postWalletResponse(
    app: FastifyInstance,
    formBody: Record<string, string>
  ): Promise<{ statusCode: number; body: unknown }> {
    const response = await app.inject({
      method: 'POST',
      url: '/oid4vp/response',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams(formBody).toString(),
    });
    return {
      statusCode: response.statusCode,
      body: JSON.parse(response.body) as unknown,
    };
  }

  /**
   * One request-state row's encryption columns, as the TABLE holds them —
   * the row of the flow whose `state` digest is `stateHash`. Addressed by
   * digest because a scenario that links a wallet first has a second row, the
   * link flow's.
   */
  async function storedEncryptionColumns(
    app: FastifyInstance,
    stateHash: string
  ): Promise<{
    redeemed: boolean;
    response_encryption_kid: string | null;
    response_encryption_private_jwk: string | null;
    response_encryption_key_protection: string | null;
    response_encryption_sealing_kid: string | null;
  }> {
    const { rows } = await app.dbPool.query<{
      redeemed_at: string | null;
      response_encryption_kid: string | null;
      response_encryption_private_jwk: string | null;
      response_encryption_key_protection: string | null;
      response_encryption_sealing_kid: string | null;
    }>(
      'select redeemed_at, response_encryption_kid, response_encryption_private_jwk, response_encryption_key_protection, response_encryption_sealing_kid from oid4vp_request_states where state_hash = $1',
      [stateHash]
    );
    expect(rows).toHaveLength(1);
    const { redeemed_at, ...columns } = rows[0] as NonNullable<
      (typeof rows)[0]
    >;
    return { redeemed: redeemed_at !== null, ...columns };
  }

  /**
   * Every E2E deployment boots with the verifier key in the default realm's
   * key store, imported by an earlier boot, and no key variable (#546).
   */
  const STORED_REQUEST_KEY = {
    oid4vpRequestSigningKey: pki.signingKeyPem,
  } as const;

  /**
   * Rewrite a request-state row's response key the way the release before
   * #546 wrote it: the private JWK under the `plain` marker, or under
   * `aes-256-gcm` with `OID4VP_RESPONSE_KEY_SECRET`, and no sealing key. The
   * JWK is read back through the signer, the only holder of the key that
   * sealed it.
   */
  async function rewriteAsPreviousRelease(
    app: FastifyInstance,
    stateHash: string,
    secret?: string
  ): Promise<void> {
    const { rows } = await app.dbPool.query<{
      realm_id: string;
      response_encryption_kid: string;
      response_encryption_private_jwk: string;
    }>(
      'select realm_id, response_encryption_kid, response_encryption_private_jwk from oid4vp_request_states where state_hash = $1',
      [stateHash]
    );
    const row = rows[0];
    if (row === undefined)
      throw new Error('rewriteAsPreviousRelease: no request state');
    const plaintext = await app.signer.decrypt('api', {
      realmId: row.realm_id,
      ciphertext: row.response_encryption_private_jwk,
      context: `${OID4VP_RESPONSE_KEY_CONTEXT_PREFIX}${row.response_encryption_kid}`,
    });
    const legacy = protectEphemeralKey(
      JSON.parse(plaintext.toString('utf8')) as JWK,
      {
        kid: row.response_encryption_kid,
        ...(secret === undefined
          ? {}
          : { secret: Buffer.from(secret, 'base64') }),
      }
    );
    await app.dbPool.query(
      'update oid4vp_request_states set response_encryption_private_jwk = $2, response_encryption_key_protection = $3, response_encryption_sealing_kid = null where state_hash = $1',
      [stateHash, legacy.value, legacy.protection]
    );
  }

  /** Boot a deployment, seed it, and hand it to the body — then close it. */
  async function withDeployment<T>(
    environment: Record<string, string>,
    body: (context: {
      app: FastifyInstance;
      ids: { realmId: string; clientId: string };
    }) => Promise<T>
  ): Promise<T> {
    let booted: BootedAuthServer | undefined;
    try {
      booted = await bootAuthServer(environment, STORED_REQUEST_KEY);
      await resetE2eState(booted.app);
      const ids = await seedClient(booted.app);
      return await body({ app: booted.app, ids });
    } finally {
      await booted?.close();
    }
  }

  /** A wallet holding one live, status-bearing credential from `issuer`. */
  async function walletHolding(
    issuer: MockCredentialIssuer
  ): Promise<MockWallet> {
    const credential = await issuer.issue({
      claims: { ...CREDENTIAL_CLAIMS },
      status: statusList.statusClaimFor(0),
    });
    return createMockWallet([credential]);
  }

  /**
   * Start a flow, let the wallet read the JAR and build its (encrypted) answer.
   *
   * `options.device` is the wallet step's choice (#405); omitted, the flow is
   * cross-device, as every scenario written before #405 expects. `stateHash`
   * addresses the flow's request-state row (see {@link storedEncryptionColumns}).
   */
  async function walletAnswers(
    app: FastifyInstance,
    wallet: MockWallet,
    identifier: string,
    options: Pick<StartWalletLoginOptions, 'device'> = {}
  ): Promise<{
    flow: StartedFlow;
    request: Oid4vpRequestView;
    answer: WalletAuthorizationResponse;
    stateHash: string;
  }> {
    const flow = await startWalletLogin(app, identifier, {
      client: CLIENT,
      ...options,
    });
    const { stateHash } = await readWalletFlowRecord(app, flow.handle);
    const request = await fetchAndVerifyRequest(app, flow.invocationUri);
    const answer = await wallet.buildResponseForRequest(request);
    return { flow, request, answer, stateHash };
  }

  /**
   * Give `wallet`'s credential an account the only way QAuth allows since
   * ADR-009 §1's 2026-10-19 amendment: register `email` with a password, sign
   * in, and link the wallet from that session (#238) — under THIS profile, so
   * the link too is a signed JAR answered with an encrypted response.
   *
   * @returns the account's `users.id`.
   */
  async function linkedAccount(
    app: FastifyInstance,
    wallet: MockWallet,
    email: string
  ): Promise<string> {
    const { userId } = await linkWalletToNewAccount(
      app,
      email,
      async (invocationUri) => {
        const request = await fetchAndVerifyRequest(app, invocationUri);
        return (await wallet.buildResponseForRequest(request)).formBody;
      }
    );
    return userId;
  }

  /** The `provider_type` of every credential row on `email`, sorted. */
  async function providerTypesOn(
    app: FastifyInstance,
    realmId: string,
    email: string
  ): Promise<string[]> {
    const rows =
      await app.repositories.userCredentials.findAllByRealmAndExternalSub(
        realmId,
        email
      );
    return rows.map((row) => row.providerType).sort();
  }

  /**
   * Post an answer and read the acknowledgement as the wallet does: a 200 with
   * a body the wallet's own parser accepts (OID4VP 1.0 §8.2).
   */
  async function acknowledged(
    app: FastifyInstance,
    formBody: Record<string, string>
  ): Promise<{ redirectUri?: string; responseCode?: string }> {
    const posted = await postWalletResponse(app, formBody);
    expect(posted.statusCode).toBe(200);
    return parseOid4vpResponseAck(posted.body);
  }

  // ------------------------------------------------------- the scenarios

  it('completes a wallet login end to end over a signed JAR and an encrypted direct_post.jwt response', async () => {
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app, ids }) => {
      // The key in the store, and no key variable (#546): the JAR below is
      // signed by the signer with the stored key the chain names.
      expect(process.env['OID4VP_VERIFIER_SIGNING_KEY']).toBeUndefined();
      expect(process.env['OID4VP_VERIFIER_SIGNING_KEY_PATH']).toBeUndefined();
      const leaf = pki.leaf.publicKey.export({ format: 'jwk' });
      const requestKeys = await app.signer.getVerificationKeys(
        'local',
        ids.realmId,
        'oid4vp_request_signing'
      );
      expect(
        requestKeys.map((key) => [
          key.status,
          key.algorithm,
          key.publicJwk.x,
          key.publicJwk.y,
        ])
      ).toEqual([['active', 'ES256', leaf.x, leaf.y]]);

      const asserted = 'haip-newcomer@example.com';
      await linkedAccount(app, wallet, asserted);
      const { flow, request, answer, stateHash } = await walletAnswers(
        app,
        wallet,
        asserted
      );

      // The row holds the private half sealed by the signer, with the realm's
      // data_at_rest key, and no marker of the release before (#546).
      const sealed = await storedEncryptionColumns(app, stateHash);
      expect(sealed.response_encryption_key_protection).toBeNull();
      expect(sealed.response_encryption_sealing_kid).toMatch(
        /^[A-Za-z0-9_-]+$/
      );
      expect(
        sealed.response_encryption_private_jwk?.startsWith(
          `v1.${sealed.response_encryption_sealing_kid as string}.`
        )
      ).toBe(true);
      expect(sealed.response_encryption_private_jwk).not.toContain('"d"');

      // What the JAR asked for: the whole HAIP shape at once.
      expect(request.clientId.startsWith('x509_hash:')).toBe(true);
      expect(request.responseMode).toBe('direct_post.jwt');
      const published = (
        request.clientMetadata['jwks'] as { keys: { kid?: string }[] }
      ).keys;
      expect(published).toHaveLength(1);
      expect(
        request.clientMetadata['encrypted_response_enc_values_supported']
      ).toContain('A128GCM');

      // What the wallet sent: one JWE, its header naming the published key —
      // under the `enc` HAIP §5 has a wallet prefer when both are advertised.
      expect(Object.keys(answer.formBody)).toEqual(['response']);
      const header = decodeProtectedHeader(
        answer.formBody['response'] as string
      );
      expect(header.alg).toBe('ECDH-ES');
      expect(header.enc).toBe('A256GCM');
      expect(header.kid).toBe(published[0]?.kid);

      // Cross-device (no device choice): acknowledged with exactly `{}` —
      // OID4VP 1.0 §14.2, the Response Code technique "is not applicable to
      // cross-device scenarios" — and completed by the page's next answer.
      const posted = await postWalletResponse(app, answer.formBody);
      expect(posted.statusCode).toBe(200);
      expect(posted.body).toEqual({});
      expect((await advanceWallet(app, flow)).status).toBe('complete');

      // The row was consumed — and its key went with it. The private half's
      // only job ended with the response it opened; a key that outlived it
      // would decrypt this login again from a later dump of the table plus a
      // retained copy of the POST body.
      expect(await storedEncryptionColumns(app, stateHash)).toEqual({
        redeemed: true,
        response_encryption_kid: null,
        response_encryption_private_jwk: null,
        response_encryption_key_protection: null,
        response_encryption_sealing_kid: null,
      });

      // The login is real, and created nothing: the account is the one the
      // wallet was linked to, keyed on its identifier (ADR-009 §1).
      expect(await providerTypesOn(app, ids.realmId, asserted)).toEqual([
        'password',
        'wallet',
      ]);
    });
  }, 180_000);

  it('refuses a REPLAYED response — the row its kid names was consumed by the first', async () => {
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app }) => {
      await linkedAccount(app, wallet, 'haip-replay@example.com');
      const { flow, answer } = await walletAnswers(
        app,
        wallet,
        'haip-replay@example.com'
      );

      expect((await postWalletResponse(app, answer.formBody)).statusCode).toBe(
        200
      );
      expect((await advanceWallet(app, flow)).status).toBe('complete');

      // The identical ciphertext, again. The kid finds no live row — the
      // single guarded UPDATE consumed it — and the refusal is the uniform one.
      const replay = await app.inject({
        method: 'POST',
        url: '/oid4vp/response',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams(answer.formBody).toString(),
      });
      expect(replay.statusCode).toBe(400);
      expect(replay.json()).toMatchObject({ error: 'invalid_request' });
    });
  }, 180_000);

  it('refuses a response encrypted to a key it never published — after consuming the row', async () => {
    // The attack §14.5 warns about, at the wire: anyone can name a live kid in
    // a JWE header, so a wrong-key ciphertext must find the row, SPEND it, and
    // fail — never leave it live for a second try, and never decrypt.
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app }) => {
      // An account the genuine response WOULD sign in to, so "not complete"
      // below is about the spent row alone.
      await linkedAccount(app, wallet, 'haip-wrongkey@example.com');
      const { flow, request, answer } = await walletAnswers(
        app,
        wallet,
        'haip-wrongkey@example.com'
      );
      const published = (
        request.clientMetadata['jwks'] as { keys: { kid: string }[] }
      ).keys[0];

      // A JWE to a key the Verifier never published, echoing the real kid.
      const rogue = await generateKeyPair('ECDH-ES', { crv: 'P-256' });
      const forged = await encryptAuthorizationResponse(
        request,
        { state: request.state, vp_token: answer.vpToken },
        {
          recipient: {
            ...(await exportJWK(rogue.publicKey)),
            kid: published?.kid,
          },
        }
      );

      expect(
        (await postWalletResponse(app, { response: forged })).statusCode
      ).toBe(400);

      // The row is spent: the GENUINE response now fails too. That is the
      // price of "consume before decrypt", and it is the right price — the
      // alternative is a retry oracle against a key QAuth itself published.
      expect((await postWalletResponse(app, answer.formBody)).statusCode).toBe(
        400
      );
      expect((await advanceWallet(app, flow)).status).not.toBe('complete');
    });
  }, 180_000);

  it('refuses the same response posted in the CLEAR — required encryption is not preferred encryption', async () => {
    // Whoever fetched the JAR holds its `state`. Under haip-1.0 the plaintext
    // form must not consume the request as a success.
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app }) => {
      // An account the encrypted response WOULD sign in to, so "not complete"
      // below is about the downgrade alone.
      await linkedAccount(app, wallet, 'haip-downgrade@example.com');
      const { flow, request, answer } = await walletAnswers(
        app,
        wallet,
        'haip-downgrade@example.com'
      );

      const plaintext = await postWalletResponse(app, {
        state: request.state,
        vp_token: JSON.stringify(answer.vpToken),
      });

      expect(plaintext.statusCode).toBe(400);
      expect((await advanceWallet(app, flow)).status).not.toBe('complete');
    });
  }, 180_000);

  it('completes the login when the JWE arrives with a stray cleartext state beside it', async () => {
    // OID4VP 1.0 is silent on whether `state` may ride beside `response`, so a
    // conformant wallet MAY send both. The body has to be routed by the JWE —
    // a cleartext-first parse stripped the `response`, consumed the row by the
    // stray `state`, and refused the login as a mode downgrade.
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app, ids }) => {
      const asserted = 'haip-stray-state@example.com';
      await linkedAccount(app, wallet, asserted);
      const { flow, request, answer } = await walletAnswers(
        app,
        wallet,
        asserted
      );

      expect(
        (
          await postWalletResponse(app, {
            ...answer.formBody,
            state: request.state,
          })
        ).statusCode
      ).toBe(200);
      expect((await advanceWallet(app, flow)).status).toBe('complete');

      expect(await providerTypesOn(app, ids.realmId, asserted)).toEqual([
        'password',
        'wallet',
      ]);
    });
  }, 180_000);

  it('tells the browser the wallet declined when the refusal arrives unencrypted (§8.3.1)', async () => {
    // OID4VP 1.0 §8.3.1: a wallet unable to encrypt MAY send its error
    // response in the clear. Refusing that refusal left the browser polling
    // until the request expired, never learning the wallet said no.
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app, ids }) => {
      const asserted = 'haip-declined-clear@example.com';
      const { flow, request, stateHash } = await walletAnswers(
        app,
        wallet,
        asserted
      );

      const declined = await postWalletResponse(app, {
        state: request.state,
        error: 'access_denied',
      });
      expect(declined.statusCode).toBe(200);
      // Cross-device: nothing to follow, even for an error (§14.2).
      expect(declined.body).toEqual({});
      expect((await advanceWallet(app, flow)).status).toBe('rejected');

      // Consumed, key erased, and nobody was created.
      expect(
        (await storedEncryptionColumns(app, stateHash))
          .response_encryption_private_jwk
      ).toBeNull();
      expect(
        await app.repositories.userCredentials.findAllByRealmAndExternalSub(
          ids.realmId,
          asserted
        )
      ).toHaveLength(0);

      // A replay of the same unencrypted refusal finds nothing.
      expect(
        (
          await postWalletResponse(app, {
            state: request.state,
            error: 'access_denied',
          })
        ).statusCode
      ).toBe(400);
    });
  }, 180_000);

  it('still refuses an untrusted issuer under the encrypted mode, creating nothing', async () => {
    // Decryption establishes nothing about the credential: the trust gate
    // (#236) runs on the decrypted presentation exactly as on a cleartext one.
    // (Sign-in creates no accounts, so the identifier's being unknown would
    // refuse this too. The base suite isolates the trust gate itself, on an
    // account the credential was linked to before its issuer lost trust.)
    const trusted = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const rogue = await createMockIssuer(
      'https://rogue-issuer.example.net',
      'r1'
    );
    const wallet = await walletHolding(rogue);

    await withDeployment(
      haipEnv([trusted, rogue], {
        OID4VP_ATTESTING_ISSUERS: JSON.stringify({
          [TRUSTED_ISSUER]: 'iso_18045_high',
          'https://rogue-issuer.example.net': 'iso_18045_high',
        }),
      }),
      async ({ app, ids }) => {
        const asserted = 'haip-nobody@example.com';
        const { flow, answer } = await walletAnswers(app, wallet, asserted);

        // The transport accepts it — it is well-formed and correlated — and
        // the verification seam refuses it.
        expect(
          (await postWalletResponse(app, answer.formBody)).statusCode
        ).toBe(200);
        expect((await advanceWallet(app, flow)).status).toBe('rejected');
        expect(
          await app.repositories.userCredentials.findAllByRealmAndExternalSub(
            ids.realmId,
            asserted
          )
        ).toEqual([]);
      }
    );
  }, 180_000);

  it('opens a row the previous release wrote under OID4VP_RESPONSE_KEY_SECRET (#546)', async () => {
    // The upgrade path: a sign-in started on a node of the release before
    // #546, whose row holds the key under the opt-in envelope and its marker,
    // completes on this release while the secret is still set.
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);
    const secret = Buffer.alloc(32, 7).toString('base64');

    await withDeployment(
      haipEnv([issuer], { OID4VP_RESPONSE_KEY_SECRET: secret }),
      async ({ app }) => {
        await linkedAccount(app, wallet, 'haip-wrapped@example.com');
        const { flow, answer, stateHash } = await walletAnswers(
          app,
          wallet,
          'haip-wrapped@example.com'
        );

        // This release sealed it through the signer, the secret set or not...
        expect(
          (await storedEncryptionColumns(app, stateHash))
            .response_encryption_sealing_kid
        ).not.toBeNull();
        // ...and the previous release would have written this.
        await rewriteAsPreviousRelease(app, stateHash, secret);
        const legacy = await storedEncryptionColumns(app, stateHash);
        expect(legacy.response_encryption_key_protection).toBe('aes-256-gcm');
        expect(legacy.response_encryption_sealing_kid).toBeNull();
        expect(legacy.response_encryption_private_jwk?.startsWith('1.')).toBe(
          true
        );

        expect(
          (await postWalletResponse(app, answer.formBody)).statusCode
        ).toBe(200);
        expect((await advanceWallet(app, flow)).status).toBe('complete');
      }
    );
  }, 240_000);

  it('opens a plain row of the previous release until it expires, and refuses it after (#546)', async () => {
    // The default posture before #546 stored the key in the clear under the
    // `plain` marker, with no secret: such a row needs nothing to open. It
    // lives as long as its request, at most 15 minutes, like every row.
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app }) => {
      await linkedAccount(app, wallet, 'haip-plain@example.com');

      const live = await walletAnswers(app, wallet, 'haip-plain@example.com');
      await rewriteAsPreviousRelease(app, live.stateHash);
      expect(
        (await storedEncryptionColumns(app, live.stateHash))
          .response_encryption_key_protection
      ).toBe('plain');
      expect(
        (await postWalletResponse(app, live.answer.formBody)).statusCode
      ).toBe(200);
      expect((await advanceWallet(app, live.flow)).status).toBe('complete');

      const expired = await walletAnswers(
        app,
        wallet,
        'haip-plain@example.com'
      );
      await rewriteAsPreviousRelease(app, expired.stateHash);
      await app.dbPool.query(
        'update oid4vp_request_states set expires_at = $2 where state_hash = $1',
        [expired.stateHash, Date.now() - 1_000]
      );
      expect(
        (await postWalletResponse(app, expired.answer.formBody)).statusCode
      ).toBe(400);
      expect((await advanceWallet(app, expired.flow)).status).not.toBe(
        'complete'
      );
    });
  }, 240_000);

  it("keeps a sealed key unreadable without the signer's key — and a signer without it refuses and still consumes the row (#546)", async () => {
    // The private scalar is nowhere in the database: not in the row, and not
    // in the key store, which holds the realm's data_at_rest key wrapped under
    // the KEK. Only the signer opens it. A store that no longer holds the key
    // the row names — the key lost, or a copy of the rows without it — opens
    // nothing: the sign-in is refused with the uniform refusal, and the row is
    // spent before the open is tried.
    if (infra === undefined) throw new Error('infrastructure not started');
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    const first = await bootAuthServer(haipEnv([issuer]), STORED_REQUEST_KEY);
    let flow: StartedFlow;
    let answer: WalletAuthorizationResponse;
    let stateHash: string;
    try {
      await resetE2eState(first.app);
      await seedClient(first.app);
      // An account the response WOULD sign in to, so "not complete" below is
      // about the key alone.
      await linkedAccount(first.app, wallet, 'haip-sealed@example.com');
      ({ flow, answer, stateHash } = await walletAnswers(
        first.app,
        wallet,
        'haip-sealed@example.com'
      ));

      const sealed = await storedEncryptionColumns(first.app, stateHash);
      const sealingKid = sealed.response_encryption_sealing_kid as string;
      const { rows: sealingKeys } = await first.app.dbPool.query<{
        purpose: string;
        status: string;
      }>('select purpose, status from realm_keys where kid = $1', [sealingKid]);
      expect(sealingKeys).toEqual([
        { purpose: 'data_at_rest', status: 'active' },
      ]);

      // The scalar, read through the signer, appears in no row of either table.
      const { rows } = await first.app.dbPool.query<{ realm_id: string }>(
        'select realm_id from oid4vp_request_states where state_hash = $1',
        [stateHash]
      );
      const plaintext = await first.app.signer.decrypt('api', {
        realmId: (rows[0] as { realm_id: string }).realm_id,
        ciphertext: sealed.response_encryption_private_jwk as string,
        context: `${OID4VP_RESPONSE_KEY_CONTEXT_PREFIX}${sealed.response_encryption_kid as string}`,
      });
      const scalar = (JSON.parse(plaintext.toString('utf8')) as JWK)
        .d as string;
      expect(scalar.length).toBeGreaterThan(20);
      for (const table of ['oid4vp_request_states', 'realm_keys']) {
        const { rows: dump } = await first.app.dbPool.query<{ row: string }>(
          `select row_to_json(t)::text as row from ${table} t`
        );
        expect(dump.length, table).toBeGreaterThan(0);
        for (const { row } of dump) expect(row, table).not.toContain(scalar);
      }

      // The store loses the key the row names; the next boot creates another.
      await first.app.dbPool.query('delete from realm_keys where kid = $1', [
        sealingKid,
      ]);
    } finally {
      await first.close();
    }

    const second = await bootAuthServer(haipEnv([issuer]), STORED_REQUEST_KEY);
    try {
      const refused = await second.app.inject({
        method: 'POST',
        url: '/oid4vp/response',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams(answer.formBody).toString(),
      });
      expect(refused.statusCode).toBe(400);
      expect(refused.json()).toMatchObject({ error: 'invalid_request' });

      // Consumed, and the ciphertext erased by the redemption itself.
      expect(await storedEncryptionColumns(second.app, stateHash)).toEqual({
        redeemed: true,
        response_encryption_kid: null,
        response_encryption_private_jwk: null,
        response_encryption_key_protection: null,
        response_encryption_sealing_kid: null,
      });
      expect((await advanceWallet(second.app, flow)).status).not.toBe(
        'complete'
      );
    } finally {
      await second.close();
    }
  }, 300_000);

  // ------------------------------------ the same-device return leg (#405)

  it('(HAIP 1.0 §5.1) completes a same-device login on the return leg — the redirect_uri rides in the acknowledgement of the ENCRYPTED response, never in the poll', async () => {
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app, ids }) => {
      const asserted = 'haip-same-device@example.com';
      const userId = await linkedAccount(app, wallet, asserted);
      const { flow, request, answer, stateHash } = await walletAnswers(
        app,
        wallet,
        asserted,
        {
          device: 'this',
        }
      );

      // The same JAR, the same JWE — the device choice changes nothing the
      // wallet sees on the request side.
      expect(request.responseMode).toBe('direct_post.jwt');
      expect(Object.keys(answer.formBody)).toEqual(['response']);
      // And exactly one affordance: the deep link, and no QR code (the harness
      // refuses a step that has both).
      expect(flow.invocationUri).toMatch(/^openid4vp:/);

      // The acknowledgement of the JWE carries the return leg: an absolute
      // URI under the issuer with a fresh Response Code (OID4VP 1.0 §8.2).
      const ack = await acknowledged(app, answer.formBody);
      if (ack.redirectUri === undefined)
        throw new Error('no redirect_uri in the ack');
      const target = new URL(ack.redirectUri);
      expect(target.origin).toBe(
        new URL(REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER'] as string).origin
      );
      expect(target.pathname).toBe('/interaction/v1-rc.0/wallet/return');
      expect(ack.responseCode).toMatch(/^[A-Za-z0-9_-]{43}$/);

      // The row was consumed by the kid path — the key erased — and the
      // digest of the code is what remains to be spent by the return route.
      expect(await storedEncryptionColumns(app, stateHash)).toEqual({
        redeemed: true,
        response_encryption_kid: null,
        response_encryption_private_jwk: null,
        response_encryption_key_protection: null,
        response_encryption_sealing_kid: null,
      });

      // §14.2: the waiting tab never completes a same-device flow.
      expect((await advanceWallet(app, flow)).status).toBe('pending');
      expect(await canMintAuthorizationCode(app, flow.jar)).toBe(false);

      // The wallet brings the same browser back; the landing signs it in and
      // the original tab goes on from the interaction once.
      const landed = await followRedirect(app, flow.jar, ack.redirectUri);
      expect(landed.statusCode).toBe(200);
      expect(decodeHtmlEntities(landed.body)).toContain("You're signed in");
      expect(landed.body).toContain('history.replaceState');
      expect(landed.headers['cache-control']).toBe('no-store');
      expect(landed.headers['referrer-policy']).toBe('no-referrer');
      expect(flow.jar.get(SESSION_COOKIE)).toBeDefined();

      // No consent is stored yet, so the sign-in goes on at the consent page.
      const done = await advanceWallet(app, flow);
      expect(done.status).toBe('complete');
      expect(done.location).toMatch(/\/ui\/interaction\/[A-Za-z0-9_-]{43}$/);
      expect(await advanceWallet(app, flow)).toEqual({ status: 'gone' });

      // A real login to the linked account, which it left as it was, with a
      // session that the authorization endpoint honours. Consent is
      // pre-granted so this drives the code-mint path rather than the consent
      // screen.
      expect(await providerTypesOn(app, ids.realmId, asserted)).toEqual([
        'password',
        'wallet',
      ]);
      await app.repositories.oauthConsents.upsertGrant(
        ids.realmId,
        userId,
        ids.clientId,
        SCOPES
      );
      expect(await canMintAuthorizationCode(app, flow.jar)).toBe(true);
    });
  }, 180_000);

  it('builds the request_uri, response_uri and same-device redirect_uri on the issuer, whatever an untrusted peer forwards (ADR-019 Decision 1, #490)', async () => {
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);
    const proxy = '10.0.4.12';
    const issuerUrl = REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER'] as string;

    await withDeployment(
      haipEnv([issuer], { TRUST_PROXY: proxy }),
      async ({ app }) => {
        const asserted = 'haip-spoofed@example.com';
        await linkedAccount(app, wallet, asserted);

        // Every wallet-facing request of the flow comes from a peer TRUST_PROXY
        // does not list, naming another host, scheme, port and prefix.
        const spoofed = {
          'x-forwarded-host': 'evil.example.net',
          'x-forwarded-proto': 'http',
          'x-forwarded-port': '8443',
          'x-forwarded-prefix': '/evil',
          forwarded: 'host=evil.example.net;proto=http',
        };
        const from = { headers: spoofed, remoteAddress: '192.0.2.7' };
        const send = (options: {
          method: 'GET' | 'POST';
          url: string;
          headers?: Record<string, string>;
          payload?: string;
        }) =>
          app.inject({
            ...options,
            headers: { ...from.headers, ...options.headers },
            remoteAddress: from.remoteAddress,
          });

        const flow = await startWalletLogin(app, asserted, {
          client: CLIENT,
          device: 'this',
          from,
        });

        // The request_uri the wallet is handed.
        const reference = parseOid4vpRequestReference(flow.invocationUri);
        expect(reference.requestUri.startsWith(`${issuerUrl}/`)).toBe(true);

        // The response_uri inside the signed JAR.
        const fetched = await send({
          method: 'GET',
          url: new URL(reference.requestUri).pathname,
        });
        expect(fetched.statusCode).toBe(200);
        const { request } = await verifyOid4vpRequestObject(fetched.body, {
          trustAnchorPem: pki.walletTrustAnchorPem,
        });
        expect(request.responseUri).toBe(`${issuerUrl}/oid4vp/response`);

        // The same-device redirect_uri in the acknowledgement.
        const answer = await wallet.buildResponseForRequest(request);
        const posted = await send({
          method: 'POST',
          url: '/oid4vp/response',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          payload: new URLSearchParams(answer.formBody).toString(),
        });
        expect(posted.statusCode).toBe(200);
        const ack = parseOid4vpResponseAck(JSON.parse(posted.body) as unknown);
        if (ack.redirectUri === undefined)
          throw new Error('no redirect_uri in the ack');
        const target = new URL(ack.redirectUri);
        expect(`${target.origin}${target.pathname}`).toBe(
          `${issuerUrl}/interaction/v1-rc.0/wallet/return`
        );

        for (const response of [...flow.responses, fetched, posted]) {
          for (const text of [
            response.body,
            JSON.stringify(response.headers),
          ]) {
            expect(text).not.toContain('evil.example.net');
            expect(text).not.toMatch(FORGED_PORT);
          }
        }
      }
    );
  }, 180_000);

  it('(HAIP 1.0 §5.1) rejects an encrypted presentation whose redirect back arrives in a different user session', async () => {
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app, ids }) => {
      const asserted = 'haip-foreign@example.com';
      // An account this presentation WOULD sign in to, with consent granted,
      // so "neither browser can mint" below is about the return leg alone.
      const userId = await linkedAccount(app, wallet, asserted);
      await app.repositories.oauthConsents.upsertGrant(
        ids.realmId,
        userId,
        ids.clientId,
        SCOPES
      );
      const { flow, answer } = await walletAnswers(app, wallet, asserted, {
        device: 'this',
      });
      const ack = await acknowledged(app, answer.formBody);
      if (ack.redirectUri === undefined)
        throw new Error('no redirect_uri in the ack');

      // A browser holding none of the flow's cookies: the refusal page, no
      // session, and the code is now spent.
      const elsewhere = new CookieJar();
      const landed = await followRedirect(app, elsewhere, ack.redirectUri);
      expect(landed.statusCode).toBe(200);
      expect(landed.body).toContain(RETURN_REFUSAL_TITLE);
      expect(elsewhere.get(SESSION_COOKIE)).toBeUndefined();

      // The initiating tab is told; the presentation was discarded, so
      // neither browser can mint a code and the account is as linking left it.
      expect((await advanceWallet(app, flow)).status).toBe('rejected');
      expect(await canMintAuthorizationCode(app, elsewhere)).toBe(false);
      expect(await canMintAuthorizationCode(app, flow.jar)).toBe(false);
      expect(await providerTypesOn(app, ids.realmId, asserted)).toEqual([
        'password',
        'wallet',
      ]);

      // The right browser, too late: the same page, byte for byte.
      const late = await followRedirect(app, flow.jar, ack.redirectUri);
      expect(withoutNonces(late.body)).toBe(withoutNonces(landed.body));
      expect(flow.jar.get(SESSION_COOKIE)).toBeUndefined();
    });
  }, 180_000);

  it('(OID4VP 1.0 §8.2) hands a same-device wallet a redirect_uri even for an UNENCRYPTED refusal, and a cross-device one nothing', async () => {
    // §8.2 permits the redirect_uri "in response to […] Error Responses" and
    // HAIP §5.1's MUST carries no success qualifier, so a wallet that declined
    // is still brought back — and what it is brought back to is the existing
    // refusal, never a session. The cross-device twin of this case is the
    // §8.3.1 scenario above, which asserts the empty acknowledgement.
    const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
    const wallet = await walletHolding(issuer);

    await withDeployment(haipEnv([issuer]), async ({ app, ids }) => {
      // (a) The original tab asks first: a wallet error reaches it ungated,
      // and the redirect arriving afterwards finds no flow to advance.
      const polledFirst = await walletAnswers(
        app,
        wallet,
        'haip-declined-poll@example.com',
        {
          device: 'this',
        }
      );
      const ackA = await acknowledged(app, {
        state: polledFirst.request.state,
        error: 'access_denied',
      });
      expect(ackA.redirectUri).toBeDefined();
      expect(ackA.responseCode).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect((await advanceWallet(app, polledFirst.flow)).status).toBe(
        'rejected'
      );

      const lateLanding = await followRedirect(
        app,
        polledFirst.flow.jar,
        ackA.redirectUri as string
      );
      expect(lateLanding.statusCode).toBe(200);
      expect(lateLanding.body).toContain(RETURN_REFUSAL_TITLE);
      expect(polledFirst.flow.jar.get(SESSION_COOKIE)).toBeUndefined();

      // (b) The wallet brings the browser back first: the landing leads to the
      // interaction's page, which says the sign-in was not completed, in the
      // returning tab and in the original one.
      const returnedFirst = await walletAnswers(
        app,
        wallet,
        'haip-declined-return@example.com',
        {
          device: 'this',
        }
      );
      const ackB = await acknowledged(app, {
        state: returnedFirst.request.state,
        error: 'access_denied',
      });
      if (ackB.redirectUri === undefined)
        throw new Error('no redirect_uri for a same-device error');

      const landed = await followRedirect(
        app,
        returnedFirst.flow.jar,
        ackB.redirectUri
      );
      expect(landed.statusCode).toBe(303);
      expect(String(landed.headers['location'])).toMatch(
        new RegExp(`${ceremonyPagePath(returnedFirst.flow.interactionId)}$`)
      );
      expect(landed.headers['cache-control']).toBe('no-store');
      expect(landed.headers['referrer-policy']).toBe('no-referrer');
      expect(returnedFirst.flow.jar.get(SESSION_COOKIE)).toBeUndefined();
      // The user reads "not completed" in the tab they started in, never
      // "expired", and "Try again" leads back to the wallet step.
      expect((await advanceWallet(app, returnedFirst.flow)).status).toBe(
        'rejected'
      );
      await answerInteractionStep(app, returnedFirst.flow, {
        type: stepUrn('wallet_result'),
      });
      expect(
        (await readInteractionStep(app, returnedFirst.flow.interactionId)).step
      ).toBe(stepUrn('wallet'));

      // Nobody was created, nobody can mint, on either path.
      for (const asserted of [
        'haip-declined-poll@example.com',
        'haip-declined-return@example.com',
      ]) {
        expect(
          await app.repositories.userCredentials.findAllByRealmAndExternalSub(
            ids.realmId,
            asserted
          )
        ).toEqual([]);
      }
      expect(await canMintAuthorizationCode(app, polledFirst.flow.jar)).toBe(
        false
      );
      expect(await canMintAuthorizationCode(app, returnedFirst.flow.jar)).toBe(
        false
      );
    });
  }, 180_000);
});
