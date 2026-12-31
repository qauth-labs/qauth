import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import {
  stepUrn,
  walletStatusPath,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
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

import type { CookieJar } from '../testing/e2e-harness';
import {
  answerInteractionStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  linkWalletToNewAccount,
  type PemKeyPair,
  pkcePair,
  resetE2eState,
  startE2eInfrastructure,
  startWalletLogin,
} from '../testing/e2e-harness';
import {
  createMockStatusList,
  MOCK_STATUS,
  type MockStatusEndpointBehaviour,
  type MockStatusList,
  serveMockStatusLists,
} from '../testing/mock-status-list';
import {
  createMockIssuer,
  createMockWallet,
  DEFAULT_VCT,
  issuerJwksConfig,
  type MockCredentialIssuer,
  type MockWallet,
} from '../testing/mock-wallet';

/**
 * CREDENTIAL REVOCATION, END TO END (issues #297, #378).
 *
 * The defect #378 reports, closed at the only layer that can prove it is closed.
 * The Token Status List checker shipped complete and tested in #297 and had ZERO
 * production call sites: `validateSdJwtVcPresentation` hardcoded
 * `statusChecked: false`, `VerifierProfile.requireCredentialStatus` was read by
 * nothing, and a revoked verifiable credential authenticated a user exactly like
 * a live one.
 *
 * Every assertion below therefore runs through the REAL flow — the interaction's
 * wallet steps (#620), the wallet invocation URI, an OID4VP `direct_post`, the
 * page's answer, and the account store behind it — against a real Postgres and a real
 * Redis. A unit test cannot distinguish "the gate is wired" from "the gate
 * exists"; that is the whole lesson of #378.
 *
 * ## What is faked, and what is not
 *
 * Only the socket. The status list issuer (`src/testing/mock-status-list.ts`) is
 * an independent implementation: it mints its own X.509 CA, signs a real Status
 * List Token with a real ES256 signature, and publishes a real deflate-packed
 * 2-bit list. QAuth verifies that chain against the anchor the deployment was
 * configured with, exactly as it would in production. The fetch goes through the
 * production egress client (#1860); only its two network edges are replaced, by a
 * DNS table and a dialler to a local HTTPS server. So each test says which address
 * the list's host resolves to, and the address checks and the deployment's egress
 * allowlist decide as they do in production.
 *
 * ## Fail-CLOSED, asserted by omission as well as by assertion
 *
 * There is deliberately no test here in which a status endpoint that is down, or
 * 500ing, or serving the wrong media type, lets a login through. Each of those
 * is a REJECTION. `status-endpoint-breaker.ts`, verbatim: *"an open circuit is
 * an immediate REJECTION … It makes the failure cheaper, never more
 * permissive."*
 *
 * ## One deployment per scenario
 *
 * A verified status list is cached for up to 300 s inside the checker INSTANCE,
 * and that instance is a per-process singleton (it owns the cache, the in-flight
 * coalescing map and the endpoint breaker). Mutating the list or the endpoint's
 * behaviour inside a running deployment would be answered from that cache, so
 * each scenario boots its own — which is also the honest shape, since a
 * revocation state is a property of the world the deployment runs in.
 *
 * ## Every refusal is on an account the credential would otherwise sign in to
 *
 * Wallet sign-in creates no accounts (ADR-009 §1, amended 2026-10-19), so a
 * credential presented on an identifier with no account is refused whatever
 * its status bit says — a test built that way would pass with the status gate
 * removed. So each scenario first links a credential WITHOUT a `status` claim
 * to the account (#238; linking it dials nothing), and then presents one that
 * differs from it only in its `status` claim. The binding covers the issuer,
 * the type and the binding claims, not the status, so the status gate is the
 * only thing left that can refuse it.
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

/** The realm every deployment in this suite uses. `OID4VP_*` maps key on it. */
const REALM = 'master';

const TRUSTED_ISSUER = 'https://issuer.example.com';
const UNTRUSTED_ISSUER = 'https://rogue-issuer.example.net';

const CLIENT_ID = 'e2e-status-client';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email', 'profile'];

const CREDENTIAL_CLAIMS = {
  given_name: 'Alice',
  family_name: 'Doe',
  email: 'alice@example.com',
} as const;

const BINDING_CLAIMS = 'given_name,family_name';

/** Indices into the published list, named so the tests read as intent. */
const IDX = Object.freeze({
  live: 0,
  revoked: 1,
  suspended: 2,
  unspecified: 3,
});

describe('credential revocation E2E (Token Status List, #297/#378)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;

  /** The status list this suite publishes; re-created per test. */
  let statusList: MockStatusList;
  /** The network the status lists are served on; re-created per test. */
  let net: FixtureNetwork | undefined;
  /** Where a test writes its egress allowlist. */
  let dir: string;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    dir = mkdtempSync(join(tmpdir(), 'qauth-status-list-'));
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  beforeEach(async (ctx) => {
    if (!dockerUp) ctx.skip();
    // A fresh issuer, CA and list per test: nothing leaks between scenarios,
    // and no anchor outlives the deployment it was configured into.
    statusList = createMockStatusList();
    statusList.setStatus(IDX.revoked, MOCK_STATUS.INVALID);
    statusList.setStatus(IDX.suspended, MOCK_STATUS.SUSPENDED);
    statusList.setStatus(IDX.unspecified, MOCK_STATUS.UNSPECIFIED);
    net = await createFixtureNetwork();
    network.current = net.transport;
    await serveMockStatusLists(net, [statusList]);
  });

  afterEach(async () => {
    network.current = undefined;
    await net?.close();
    net = undefined;
  });

  /** The network of the running test. */
  function currentNetwork(): FixtureNetwork {
    if (net === undefined) throw new Error('no fixture network');
    return net;
  }

  // ------------------------------------------------------------ environment

  /** A deployment that serves wallet flows AND checks revocation. */
  function statusCheckingEnv(
    issuers: readonly MockCredentialIssuer[],
    overrides: Record<string, string> = {}
  ): Record<string, string> {
    if (infra === undefined || jwt === undefined)
      throw new Error('infrastructure not started');
    return {
      ...baseEnvironment(infra, jwt),
      WALLET_FEDERATION_ENABLED: 'true',
      OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base',
      OID4VP_REQUESTED_VCT: DEFAULT_VCT,
      OID4VP_SUBJECT_RESOLUTION: 'asserted-lookup',
      OID4VP_SUBJECT_BINDING_CLAIMS: BINDING_CLAIMS,
      OID4VP_ISSUER_JWKS: issuerJwksConfig(issuers),
      OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
      // The two things a `CredentialStatusChecker` cannot be built without.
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
      name: 'E2E status client',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      enabled: true,
      requirePkce: true,
    });

    return { realmId: realm.id, clientId: client.id };
  }

  /** Everything a caller could observe about one sign-in attempt. */
  interface SignInObservation {
    /** HTTP status of the `direct_post` response endpoint. */
    readonly directPostStatus: number;
    /** What the page read while it waited: the body of the wallet status. */
    readonly waited: string;
    /** HTTP status of the page's answer, once the wallet had responded. */
    readonly answerStatus: number;
    /**
     * The answer's body — this is the whole client-visible outcome — but for
     * the two values that name this one interaction's state.
     */
    readonly answerBody: string;
    readonly jar: CookieJar;
  }

  /**
   * Run a complete wallet sign-in and record everything a caller sees.
   *
   * Cross-device throughout: the QR code, and the page that waits beside it.
   */
  async function signInWithWallet(
    app: FastifyInstance,
    wallet: MockWallet,
    identifier: string
  ): Promise<SignInObservation> {
    const flow = await startWalletLogin(app, identifier, {
      client: {
        clientId: CLIENT_ID,
        redirectUri: REDIRECT_URI,
        scopes: SCOPES,
      },
    });
    const response = await wallet.buildResponse(flow.invocationUri);

    const posted = await app.inject({
      method: 'POST',
      url: '/oid4vp/response',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams(response.formBody).toString(),
    });

    const waited = await app.inject({
      method: 'GET',
      url: walletStatusPath(flow.interactionId),
      headers: { cookie: flow.jar.header() as string },
    });
    const answered = await answerInteractionStep(app, flow, {
      type: stepUrn('wallet_presentation'),
    });

    return {
      directPostStatus: posted.statusCode,
      waited: waited.body,
      answerStatus: answered.statusCode,
      answerBody: answered.body.replace(
        /"(csrf|expiresAt)":"[^"]*"/g,
        '"$1":""'
      ),
      jar: flow.jar,
    };
  }

  /** How the sign-in ended: `complete` once it went on, or the result step's own word. */
  function statusOf(observation: SignInObservation): string {
    const answer = JSON.parse(observation.answerBody) as
      | { result: 'redirect' }
      | {
          result: 'step';
          interaction: { params: Record<string, { outcome?: string }> };
        };
    if (answer.result === 'redirect') return 'complete';
    return String(answer.interaction.params[stepUrn('wallet_result')]?.outcome);
  }

  /**
   * Whether a browser holding this jar can obtain an authorization code.
   *
   * The strongest available statement of "no session was created": not that a
   * cookie is absent, but that the OAuth authorization endpoint will not mint a
   * code for whatever the browser is holding.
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

  /** Boot a deployment, seed it, hand it to the body — then close it. */
  async function withDeployment<T>(
    environment: Record<string, string>,
    body: (context: {
      app: FastifyInstance;
      ids: { realmId: string; clientId: string };
    }) => Promise<T>
  ): Promise<T> {
    let booted: BootedAuthServer | undefined;
    try {
      booted = await bootAuthServer(environment);
      await resetE2eState(booted.app);
      const ids = await seedClient(booted.app);
      return await body({ app: booted.app, ids });
    } finally {
      await booted?.close();
    }
  }

  /**
   * Link `wallet`'s credential to a new password account on `email` (#238):
   * since ADR-009 §1's 2026-10-19 amendment the only way a wallet gets an
   * account. See the module JSDoc for why the linked credential carries no
   * `status` claim in the refusal scenarios.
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
      async (invocationUri) =>
        (await wallet.buildResponse(invocationUri)).formBody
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

  /** A wallet holding one credential from `issuer`, at a given list index. */
  async function walletHolding(
    issuer: MockCredentialIssuer,
    idx?: number
  ): Promise<MockWallet> {
    const credential = await issuer.issue({
      claims: { ...CREDENTIAL_CLAIMS },
      ...(idx === undefined ? {} : { status: statusList.statusClaimFor(idx) }),
    });
    return createMockWallet([credential]);
  }

  // ------------------------------------------------------- the acceptance

  describe('a revoked credential does not authenticate anybody', () => {
    it('refuses a REVOKED credential identically to an untrusted issuer, creating nothing', async () => {
      // #378's headline acceptance criterion, on the wire. The control matters
      // as much as the assertion: the SAME wallet, issuer and deployment sign in
      // successfully when the bit says VALID, so the refusal is about the bit
      // and about nothing else.
      const trusted = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const rogue = await createMockIssuer(UNTRUSTED_ISSUER, 'r1');

      const live = await walletHolding(trusted, IDX.live);
      const revoked = await walletHolding(trusted, IDX.revoked);
      const untrusted = await walletHolding(rogue, IDX.live);
      const unchecked = await walletHolding(trusted);

      await withDeployment(
        statusCheckingEnv([trusted, rogue]),
        async ({ app, ids }) => {
          // The account both trusted credentials would sign in to, with consent
          // granted so the code-mint checks below drive the real path.
          const holder = 'holder@example.com';
          const userId = await linkedAccount(app, unchecked, holder);
          await app.repositories.oauthConsents.upsertGrant(
            ids.realmId,
            userId,
            ids.clientId,
            SCOPES
          );

          // (1) The control: a live bit authenticates.
          const good = await signInWithWallet(app, live, holder);
          expect(statusOf(good)).toBe('complete');

          // (2) The revoked credential on the SAME account — it differs from the
          // live one only in its status index — and (3) a credential from an
          // issuer this realm does not trust: the refusal #236 already produced.
          const refusedForStatus = await signInWithWallet(app, revoked, holder);
          const refusedForTrust = await signInWithWallet(
            app,
            untrusted,
            'rogue@example.com'
          );

          expect(statusOf(refusedForStatus)).toBe('rejected');

          // BYTE-IDENTICAL, not merely "both rejected". "Is my credential revoked
          // yet?" must be unanswerable from the outside, and a difference in
          // status code, body or shape would answer it.
          expect(refusedForStatus.answerBody).toBe(refusedForTrust.answerBody);
          expect(refusedForStatus.answerStatus).toBe(
            refusedForTrust.answerStatus
          );
          expect(refusedForStatus.waited).toBe(refusedForTrust.waited);
          expect(refusedForStatus.directPostStatus).toBe(
            refusedForTrust.directPostStatus
          );

          // Neither refusal wrote a credential row.
          expect(await providerTypesOn(app, ids.realmId, holder)).toEqual([
            'password',
            'wallet',
          ]);
          expect(
            await app.repositories.userCredentials.findAllByRealmAndExternalSub(
              ids.realmId,
              'rogue@example.com'
            )
          ).toEqual([]);

          // NO session: the browser that presented the revoked credential cannot
          // obtain an authorization code, while the one that presented the live
          // credential can.
          expect(
            await canMintAuthorizationCode(app, refusedForStatus.jar)
          ).toBe(false);
          expect(await canMintAuthorizationCode(app, good.jar)).toBe(true);

          // The status endpoint really was dialled — otherwise "rejected" could be
          // any of a dozen unrelated refusals and this suite would prove nothing.
          expect(statusList.requestCount).toBeGreaterThan(0);
        }
      );
    }, 180_000);

    it.each([
      ['SUSPENDED', IDX.suspended],
      [
        'an application-specific value this deployment has no meaning for',
        IDX.unspecified,
      ],
    ])(
      'refuses a credential whose bit is %s',
      async (_label, idx) => {
        const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
        const wallet = await walletHolding(issuer, idx);
        const unchecked = await walletHolding(issuer);

        await withDeployment(
          statusCheckingEnv([issuer]),
          async ({ app, ids }) => {
            await linkedAccount(app, unchecked, 'suspended@example.com');
            const outcome = await signInWithWallet(
              app,
              wallet,
              'suspended@example.com'
            );

            expect(statusOf(outcome)).toBe('rejected');
            expect(
              await providerTypesOn(app, ids.realmId, 'suspended@example.com')
            ).toEqual(['password', 'wallet']);
            expect(statusList.requestCount).toBeGreaterThan(0);
          }
        );
      },
      180_000
    );

    it('refuses a credential whose `status` is present but not a usable status_list', async () => {
      // HAIP §6.1: a credential carrying `status` MUST carry `status_list`. A
      // mechanism this verifier cannot evaluate is a status it has not
      // established — refused even though the base profile requires none.
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const credential = await issuer.issue({
        claims: { ...CREDENTIAL_CLAIMS },
        status: {
          some_other_mechanism: {
            list: 'https://elsewhere.example/crl',
            index: 4,
          },
        },
      });
      const wallet = createMockWallet([credential]);
      const unchecked = await walletHolding(issuer);

      await withDeployment(
        statusCheckingEnv([issuer]),
        async ({ app, ids }) => {
          await linkedAccount(app, unchecked, 'unusable@example.com');
          const outcome = await signInWithWallet(
            app,
            wallet,
            'unusable@example.com'
          );

          expect(statusOf(outcome)).toBe('rejected');
          expect(
            await providerTypesOn(app, ids.realmId, 'unusable@example.com')
          ).toEqual(['password', 'wallet']);
          // Nothing was dialled: the claim is unusable before any URI exists.
          expect(statusList.requestCount).toBe(0);
        }
      );
    }, 180_000);

    it('refuses a status list URI outside the operator allowlist, without dialling it', async () => {
      // The SSRF boundary, from configuration. The URI is bytes the credential
      // ISSUER chose; the allowlist is the only thing between it and whatever
      // host it names.
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const elsewhere = createMockStatusList({
        host: 'elsewhere.egress.test',
      });
      await serveMockStatusLists(currentNetwork(), [statusList, elsewhere]);

      const credential = await issuer.issue({
        claims: { ...CREDENTIAL_CLAIMS },
        status: elsewhere.statusClaimFor(IDX.live),
      });
      const wallet = createMockWallet([credential]);
      const unchecked = await walletHolding(issuer);

      await withDeployment(
        statusCheckingEnv([issuer]),
        async ({ app, ids }) => {
          await linkedAccount(app, unchecked, 'ssrf@example.com');
          const outcome = await signInWithWallet(
            app,
            wallet,
            'ssrf@example.com'
          );

          expect(statusOf(outcome)).toBe('rejected');
          expect(
            await providerTypesOn(app, ids.realmId, 'ssrf@example.com')
          ).toEqual(['password', 'wallet']);
          // The point: refused BEFORE a socket was opened to the host the
          // credential named.
          expect(elsewhere.requestCount).toBe(0);
          expect(currentNetwork().dialled).toEqual([]);
        }
      );
    }, 180_000);
  });

  // ------------------------------------------------------------ fail-closed

  describe('an endpoint that cannot answer refuses the login (fail-closed)', () => {
    /**
     * Each case is a REJECTION. There is intentionally no companion test
     * asserting a pass-through under any of them: a status endpoint outage
     * blocking logins for that issuer's users is a cost #297 accepts
     * deliberately, because the alternative lets anyone who can degrade a third
     * party's availability un-revoke credentials.
     */
    it.each([
      [
        '500s',
        { kind: 'http-error', status: 500 } as MockStatusEndpointBehaviour,
      ],
      [
        '404s',
        { kind: 'http-error', status: 404 } as MockStatusEndpointBehaviour,
      ],
      [
        'serves the wrong media type',
        { kind: 'wrong-media-type' } as MockStatusEndpointBehaviour,
      ],
      [
        'is unreachable',
        { kind: 'unreachable' } as MockStatusEndpointBehaviour,
      ],
    ])(
      'refuses the login when the status endpoint %s',
      async (_label, behaviour) => {
        const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
        const wallet = await walletHolding(issuer, IDX.live);
        const unchecked = await walletHolding(issuer);
        statusList.setBehaviour(behaviour);

        await withDeployment(
          statusCheckingEnv([issuer]),
          async ({ app, ids }) => {
            const userId = await linkedAccount(
              app,
              unchecked,
              'outage@example.com'
            );
            await app.repositories.oauthConsents.upsertGrant(
              ids.realmId,
              userId,
              ids.clientId,
              SCOPES
            );
            const outcome = await signInWithWallet(
              app,
              wallet,
              'outage@example.com'
            );

            expect(statusOf(outcome)).toBe('rejected');
            expect(
              await providerTypesOn(app, ids.realmId, 'outage@example.com')
            ).toEqual(['password', 'wallet']);
            expect(await canMintAuthorizationCode(app, outcome.jar)).toBe(
              false
            );
            // It was attempted — the refusal is the endpoint's answer, not a
            // configuration mistake that skipped the fetch.
            expect(statusList.requestCount).toBeGreaterThan(0);
          }
        );
      },
      180_000
    );

    it('refuses when the Status List Token chains to an anchor this deployment did not configure', async () => {
      // A genuine-looking status answer from a party the operator never trusted
      // to give one: the token verifies against ITS OWN CA, which is exactly the
      // point — anchoring is what makes that insufficient.
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const wallet = await walletHolding(issuer, IDX.live);
      const unchecked = await walletHolding(issuer);
      const strangerAnchor = createMockStatusList({
        host: 'unrelated.example',
      }).anchorPem;

      await withDeployment(
        statusCheckingEnv([issuer], {
          OID4VP_STATUS_LIST_TRUST_ANCHORS: strangerAnchor,
        }),
        async ({ app, ids }) => {
          await linkedAccount(app, unchecked, 'unanchored@example.com');
          const outcome = await signInWithWallet(
            app,
            wallet,
            'unanchored@example.com'
          );

          expect(statusOf(outcome)).toBe('rejected');
          expect(
            await providerTypesOn(app, ids.realmId, 'unanchored@example.com')
          ).toEqual(['password', 'wallet']);
        }
      );
    }, 180_000);
  });

  // ----------------------------------------------- where the list host resolves to

  describe('the list is fetched through the egress client (#1860)', () => {
    const PRIVATE_ADDRESS = '10.0.0.7';

    /** The deployment's egress allowlist: the list's host, for `realm`. */
    function egressAllowlistFor(realm: string): Record<string, string> {
      const path = join(dir, 'egress-allowlist.json');
      writeFileSync(
        path,
        JSON.stringify({
          entries: [
            { host: new URL(statusList.uri).hostname, realms: [realm] },
          ],
        })
      );
      chmodSync(path, 0o600);
      return { EGRESS_ALLOWLIST_PATH: path };
    }

    /** Sign in with a live credential whose list host is at a private address. */
    async function signInWithPrivateList(
      environment: Record<string, string>
    ): Promise<{ status: string; connections: number }> {
      const host = await serveMockStatusLists(
        currentNetwork(),
        [statusList],
        PRIVATE_ADDRESS
      );
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const wallet = await walletHolding(issuer, IDX.live);
      const unchecked = await walletHolding(issuer);

      return withDeployment(
        statusCheckingEnv([issuer], environment),
        async ({ app }) => {
          await linkedAccount(app, unchecked, 'private@example.com');
          const outcome = await signInWithWallet(
            app,
            wallet,
            'private@example.com'
          );
          return { status: statusOf(outcome), connections: host.connections };
        }
      );
    }

    it('refuses the credential, connecting to nothing, when an allowed host resolves to a private address', async () => {
      expect(await signInWithPrivateList({})).toEqual({
        status: 'rejected',
        connections: 0,
      });
      expect(currentNetwork().dialled).toEqual([]);
    }, 180_000);

    it('fetches the list from the same host when the egress allowlist opens it for the realm', async () => {
      expect(await signInWithPrivateList(egressAllowlistFor(REALM))).toEqual({
        status: 'complete',
        connections: 1,
      });
      expect(currentNetwork().dialled).toEqual([[PRIVATE_ADDRESS]]);
    }, 180_000);

    it('refuses it when the egress allowlist opens the host for another realm only', async () => {
      expect(await signInWithPrivateList(egressAllowlistFor('other'))).toEqual({
        status: 'rejected',
        connections: 0,
      });
    }, 180_000);

    it('accepts a list on a public address served with gzip', async () => {
      statusList.setBehaviour({ kind: 'gzip' });
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const wallet = await walletHolding(issuer, IDX.live);
      const unchecked = await walletHolding(issuer);

      await withDeployment(statusCheckingEnv([issuer]), async ({ app }) => {
        await linkedAccount(app, unchecked, 'gzip@example.com');
        const outcome = await signInWithWallet(app, wallet, 'gzip@example.com');

        expect(statusOf(outcome)).toBe('complete');
        expect(statusList.requestCount).toBe(1);
      });
    }, 180_000);
  });

  // -------------------------------------------------------------- postures

  describe('the base profile still permits a credential naming no status mechanism', () => {
    it('signs in a credential with NO status claim under oid4vp-1.0-base', async () => {
      // Base OID4VP 1.0 mandates no revocation mechanism, so a credential
      // carrying none is accepted unchecked — `requireCredentialStatus` is
      // `false` for this profile. #378's fix must not break every existing
      // base-profile deployment.
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const wallet = await walletHolding(issuer);

      await withDeployment(
        statusCheckingEnv([issuer]),
        async ({ app, ids }) => {
          await linkedAccount(app, wallet, 'no-status@example.com');
          const outcome = await signInWithWallet(
            app,
            wallet,
            'no-status@example.com'
          );

          expect(statusOf(outcome)).toBe('complete');
          expect(
            await providerTypesOn(app, ids.realmId, 'no-status@example.com')
          ).toEqual(['password', 'wallet']);
          // Nothing to consult, so nothing was dialled.
          expect(statusList.requestCount).toBe(0);
        }
      );
    }, 180_000);

    it('signs in twice with a live bit, adding no account and fetching the list once', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const wallet = await walletHolding(issuer, IDX.live);
      // Linked without a status claim, so the count below is the sign-ins' own.
      const unchecked = await walletHolding(issuer);

      await withDeployment(
        statusCheckingEnv([issuer]),
        async ({ app, ids }) => {
          await linkedAccount(app, unchecked, 'live-twice@example.com');
          expect(
            statusOf(
              await signInWithWallet(app, wallet, 'live-twice@example.com')
            )
          ).toBe('complete');
          expect(
            statusOf(
              await signInWithWallet(app, wallet, 'live-twice@example.com')
            )
          ).toBe('complete');

          expect(
            await providerTypesOn(app, ids.realmId, 'live-twice@example.com')
          ).toEqual(['password', 'wallet']);
          // The verified list is cached on the checker INSTANCE, which is a
          // per-process singleton — so two logins cost one outbound request. This
          // is why it is built at bootstrap and never per request.
          expect(statusList.requestCount).toBe(1);
        }
      );
    }, 180_000);
  });

  // ------------------------------------------------------------- boot gate

  describe('a half-configured status path refuses to START (#297)', () => {
    it('refuses anchors with no URI allowlist, naming what is missing', async () => {
      if (infra === undefined || jwt === undefined)
        throw new Error('infrastructure not started');
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');

      // The control: the same deployment with BOTH halves boots. Without it this
      // assertion would pass for any configuration mistake at all.
      const control = await bootAuthServer(statusCheckingEnv([issuer]));
      await control.close();

      const environment = statusCheckingEnv([issuer]);
      delete environment['OID4VP_STATUS_LIST_URI_ALLOWLIST'];

      await expect(bootAuthServer(environment)).rejects.toThrow(
        /OID4VP_STATUS_LIST_URI_ALLOWLIST is not/
      );
    }, 180_000);

    it('refuses a URI allowlist with no anchors, naming what is missing', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const environment = statusCheckingEnv([issuer]);
      delete environment['OID4VP_STATUS_LIST_TRUST_ANCHORS'];

      await expect(bootAuthServer(environment)).rejects.toThrow(
        /OID4VP_STATUS_LIST_TRUST_ANCHORS/
      );
    }, 180_000);

    it('refuses an anchor that will not parse, rather than rejecting every login', async () => {
      // The failure this exists to prevent: a dropped anchor is a trust decision
      // the operator wrote and the server did not apply, and it surfaces as a
      // 100% login-failure rate nobody can explain.
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');

      await expect(
        bootAuthServer(
          statusCheckingEnv([issuer], {
            OID4VP_STATUS_LIST_TRUST_ANCHORS:
              '-----BEGIN CERTIFICATE-----\nnot base64 at all\n-----END CERTIFICATE-----',
          })
        )
      ).rejects.toThrow();
    }, 180_000);

    it('refuses an allowlist entry that is not a usable https prefix', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');

      await expect(
        bootAuthServer(
          statusCheckingEnv([issuer], {
            OID4VP_STATUS_LIST_URI_ALLOWLIST:
              'http://status.issuer.example/lists',
          })
        )
      ).rejects.toThrow();
    }, 180_000);

    it('still boots a deployment that configured neither half', async () => {
      if (infra === undefined || jwt === undefined)
        throw new Error('infrastructure not started');
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');

      const environment = statusCheckingEnv([issuer]);
      delete environment['OID4VP_STATUS_LIST_TRUST_ANCHORS'];
      delete environment['OID4VP_STATUS_LIST_URI_ALLOWLIST'];

      const booted = await bootAuthServer(environment);
      await booted.close();
    }, 180_000);
  });
});
