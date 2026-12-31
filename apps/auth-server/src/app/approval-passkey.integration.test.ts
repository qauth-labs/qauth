import { randomUUID } from 'node:crypto';

import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { type SoftPasskey, softPasskey } from '../testing/soft-passkey';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE PASSKEY FACTOR OF AN APPROVAL (#623; ADR-019 Decision 7, ADR-014 §14),
 * end to end against real Postgres and Redis, the flow graph
 * `graphs/flows/core/approval`.
 *
 * The suite boots the real app with passkeys on (WEBAUTHN_ENABLED) and no
 * test factor, so the approval page uses the deployment's own factor, with
 * the admin listener beside it and a fixture security operation behind the
 * real pipeline, as `approval-page.integration.test.ts` does. Each admin
 * holds a software passkey (`testing/soft-passkey.ts`) registered to its
 * account in the operator realm, whose assertions the server's own WebAuthn
 * verifier checks. It proves the issue's integration criteria: an
 * assertion without user verification is refused; one made for approval A
 * approves no B; one is never taken twice; a passkey of another account or
 * of another realm is refused; and the approval and its audit row name the
 * credential id.
 *
 * Each test acts on realms of its own: the audit log refuses `TRUNCATE`, so
 * its rows stay, and are read per realm.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const ORIGIN = 'https://auth.example.com';
const RP_ID = 'auth.example.com';
const APPROVAL = stepUrn('approval');
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony app's pages send it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const ROTATION = { retireAfterDays: 7 };

/** What the fixture operation ran. */
const runs: string[] = [];

/** The fixture security operation, imported once the boot reset the modules. */
async function fixtureAdminApi() {
  const operations = await import('./helpers/admin-operations');
  const { adminTransaction, recordAdminChange, requestAdminCaller } =
    await import('./admin/pipeline');
  const rotate = operations.defineOperation({
    id: 'fixtureKeys.rotate',
    class: 'security',
    changes: 'fixture_account',
    effects: ['key-custody'],
    permissions: ['realms.policies.security'],
    description: 'Rotate a key of the realm (fixture).',
    render: (request: { params: unknown; body: unknown }) => {
      const { keyId } = request.params as { keyId: string };
      const { retireAfterDays } = request.body as { retireAfterDays: number };
      return {
        title: `Rotate the signing key ${keyId}`,
        fields: [
          {
            label: 'Retire the old key after',
            value: `${retireAfterDays} days`,
          },
        ],
      };
    },
  });
  return {
    registry: operations.createAdminOperationRegistry([rotate], {
      reserved: [],
    }),
    routes: (scope: FastifyInstance) => {
      scope.post(
        '/admin/v1-rc.0/realms/:realmId/fixture-keys/:keyId/rotate',
        {
          config: { operation: rotate.id },
          schema: {
            ...operations.operationSchemaExtensions(rotate),
            'x-qauth-stability': 'experimental',
            'x-qauth-errors': [400, 401, 403, 404],
            security: [{ dpopAuth: [] }],
            params: z.object({
              realmId: z.uuid(),
              keyId: z.string().min(1).max(64),
            }),
            body: z.strictObject({ retireAfterDays: z.int().min(1).max(30) }),
          },
        },
        async (request) => {
          runs.push(rotate.id);
          const realmId = requestAdminCaller(request).targetRealm.id;
          const account = await request.server.repositories.users.create(
            { realmId },
            testPrimaryCredential(),
            adminTransaction(request)
          );
          recordAdminChange(request, account.id, {
            change: { before: null, after: { id: account.id } },
            annotations: {},
          });
          return { rotated: true };
        }
      );
    },
  };
}

/** The step view the ceremony page reads. */
interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly params?: Record<string, Record<string, unknown>>;
  readonly error?: string;
}

/** An approval page in progress: its browser and its interaction id. */
interface Flow {
  readonly jar: CookieJar;
  readonly id: string;
}

/** A signed-in admin of the operator realm, with `security-admin` on a tenant realm. */
interface Admin {
  readonly userId: string;
  readonly email: string;
  readonly token: string;
  readonly approver: { readonly realmId: string; readonly accountId: string };
  readonly jar: CookieJar;
  /** Its passkey, registered to its account in the operator realm, unless it holds none. */
  readonly passkey: SoftPasskey;
}

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let dockerUp = false;

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
});

describe('the passkey factor of an approval (#623, real containers)', () => {
  let booted: BootedAuthServer | undefined;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        WEBAUTHN_ENABLED: 'true',
      },
      { adminListener: fixtureAdminApi }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    runs.length = 0;
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  async function operatorRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  async function tenant(name: string): Promise<string> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    return realm.id;
  }

  /** Register `passkey` to `userId` in `realmId`, as an enrolment stores it. */
  async function register(
    realmId: string,
    userId: string,
    passkey: SoftPasskey
  ): Promise<void> {
    await app().repositories.userCredentials.create({
      userId,
      realmId,
      providerType: 'webauthn',
      externalSub: passkey.credentialId,
      credentialData: passkey.credentialData,
    });
  }

  /**
   * A browser signed in to the operator realm as `userId` with a passkey: the
   * session a passkey sign-in leaves (`amr` `["pop","mfa"]`). A sign-in
   * refuses the password of an account that holds a passkey.
   */
  async function signedInWithPasskey(userId: string): Promise<CookieJar> {
    // Imported after the boot, as the harness imports the app: the module
    // reads the environment the boot sets.
    const { signSessionCookie, SESSION_COOKIE_NAME } =
      await import('./helpers/session-cookie');
    const { id: realmId } = await operatorRealm();
    const session = await app().sessionService.create({
      realmId,
      userId,
      authTime: Date.now() - 60_000,
      amr: ['pop', 'mfa'],
      ipAddress: '192.0.2.10',
      userAgent: 'Browser/1',
    });
    const jar = new CookieJar();
    jar.absorb(
      `${SESSION_COOKIE_NAME}=${await signSessionCookie(app(), { sid: session.sid, realmId })}`
    );
    return jar;
  }

  /**
   * A password account of the operator realm with `security-admin` on
   * `realmId` and a passkey of its realm, signed in with it (with
   * `withPasskey: false`, none, signed in with its password): its admin
   * token, and its browser.
   */
  async function adminOf(
    realmId: string,
    name: string,
    withPasskey = true
  ): Promise<Admin> {
    const operator = await operatorRealm();
    const email = `${name}-${randomUUID().slice(0, 8)}@example.com`;
    const userId = await registerPasswordAccount(app(), email);
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: realmId,
      createdBy: null,
    });
    const passkey = softPasskey(RP_ID);
    if (withPasskey) await register(operator.id, userId, passkey);
    const token = await signBoundAccessToken(app(), operator, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: ALL_ADMIN_SCOPES,
    });
    const jar = withPasskey
      ? await signedInWithPasskey(userId)
      : await signInWithPassword(app(), email);
    return {
      userId,
      email,
      token,
      approver: { realmId: operator.id, accountId: userId },
      jar,
      passkey,
    };
  }

  async function post(
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method: 'POST',
      url,
      headers: { ...(await adminCallHeaders(token, 'POST', url)), ...headers },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  const rotateUrl = (realmId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/fixture-keys/signing-1/rotate`;

  /** File the approval of the fixture rotation, as the requester. */
  async function file(realmId: string, requester: Admin, body = ROTATION) {
    const response = await post(
      `/admin/v1-rc.0/realms/${realmId}/approvals`,
      requester.token,
      {
        operation: 'fixtureKeys.rotate',
        params: { keyId: 'signing-1' },
        body,
      }
    );
    expect(response.statusCode, response.body).toBe(201);
    const filed = response.json<{ id: string; approvalUrl: string }>();
    const url = new URL(filed.approvalUrl);
    expect(url.origin, filed.approvalUrl).toBe(ORIGIN);
    return { id: filed.id, path: `${url.pathname}${url.search}` };
  }

  /** Open an approval's URL in `jar`'s browser. */
  async function open(
    path: string,
    jar: CookieJar
  ): Promise<LightMyRequestResponse> {
    const response = await app().inject({
      method: 'GET',
      url: path,
      headers:
        jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** A start that must lead to the ceremony page of a new interaction. */
  async function start(path: string, who: Admin): Promise<Flow> {
    const response = await open(path, who.jar);
    expect(response.statusCode, response.body).toBe(303);
    const location = new URL(String(response.headers['location']), ORIGIN);
    expect(
      location.pathname.startsWith(CEREMONY_PAGE_PREFIX),
      location.href
    ).toBe(true);
    return {
      jar: who.jar,
      id: location.pathname.slice(CEREMONY_PAGE_PREFIX.length),
    };
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  async function read(id: string): Promise<StepView> {
    const response = await app().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json();
  }

  /** The `approval` step's WebAuthn request options. */
  async function optionsOf(
    flow: Flow
  ): Promise<{ challenge: string; rpId: string }> {
    const view = await read(flow.id);
    expect(view.step).toBe(APPROVAL);
    const params = view.params?.[APPROVAL] ?? {};
    return {
      challenge: String(params['challenge']),
      rpId: String(params['rpId']),
    };
  }

  /** Answer the step with a form post from the ceremony page. */
  async function answer(flow: Flow, fields: Record<string, string>) {
    const { csrf } = await read(flow.id);
    const response = await app().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/answer`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: flow.jar.header() ?? '' },
      payload: new URLSearchParams({
        type: APPROVAL,
        csrf,
        ...fields,
      }).toString(),
    });
    flow.jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Approve on the page with `webauthn_response`. */
  function approveWith(flow: Flow, webauthnResponse: string) {
    return answer(flow, {
      decision: 'approve',
      webauthn_response: webauthnResponse,
    });
  }

  /** The refusal of an assertion: the step again, with a new challenge. */
  async function expectAskedAgain(
    flow: Flow,
    response: LightMyRequestResponse,
    before: string
  ) {
    expect(response.statusCode, response.body).toBe(303);
    const shown = await read(flow.id);
    expect(shown.error).toBe('invalid_credentials');
    expect(shown.params?.[APPROVAL]?.['challenge']).not.toBe(before);
  }

  async function storedApproval(approvalId: string) {
    const { rows } = await app().dbPool.query<{
      status: string;
      approvals: Array<{
        approverId: string;
        credentialId: string;
        factor: string;
      }>;
      op_hash: Buffer;
      /** Epoch milliseconds, as a bigint the driver reads as text. */
      expires_at: string;
      realm_id: string;
    }>(
      'SELECT status, approvals, op_hash, expires_at, realm_id FROM admin_approvals WHERE id = $1',
      [approvalId]
    );
    return rows[0];
  }

  async function auditRows(realmId: string) {
    const { rows } = await app().dbPool.query<{
      actor_id: string;
      operation_id: string;
      outcome: string;
      approvals: Array<{ approverId: string; credentialId: string }>;
    }>(
      `SELECT actor_id, operation_id, outcome, approvals FROM admin_audit_log
        WHERE realm_id = $1 ORDER BY seq`,
      [realmId]
    );
    return rows;
  }

  it('approves with the approver’s passkey, and the approval and its audit row name its credential id', async () => {
    const realmId = await tenant('passkey-alpha');
    const requester = await adminOf(realmId, 'requester');
    const filed = await file(realmId, requester);
    const flow = await start(filed.path, requester);
    const options = await optionsOf(flow);
    expect(options.rpId).toBe(RP_ID);
    expect(Buffer.from(options.challenge, 'base64url')).toHaveLength(32);

    const approved = await approveWith(flow, requester.passkey.assert(options));
    expect(approved.statusCode, approved.body).toBe(303);
    expect(approved.headers['location']).toBe(
      `${ORIGIN}/approvals/status?result=approved`
    );

    const stored = await storedApproval(filed.id);
    expect(stored).toMatchObject({
      status: 'approved',
      approvals: [
        {
          approverId: requester.userId,
          credentialId: requester.passkey.credentialId,
          factor: 'webauthn',
        },
      ],
    });
    const decided = (await auditRows(realmId)).filter(
      (row) => row.operation_id === 'approvals.approve'
    );
    expect(decided).toEqual([
      expect.objectContaining({
        actor_id: requester.userId,
        outcome: 'succeeded',
        approvals: [
          expect.objectContaining({
            approverId: requester.userId,
            credentialId: requester.passkey.credentialId,
          }),
        ],
      }),
    ]);
    // The passkey's counter moved, as a sign-in's does.
    const credential =
      await app().repositories.userCredentials.findByRealmProviderSub(
        requester.approver.realmId,
        'webauthn',
        requester.passkey.credentialId
      );
    expect(credential?.credentialData).toMatchObject({ sign_count: 1 });

    // The operation then runs once with the approval.
    const ran = await post(rotateUrl(realmId), requester.token, ROTATION, {
      'qauth-approval': filed.id,
    });
    expect(ran.statusCode, ran.body).toBe(200);
    expect(runs).toEqual(['fixtureKeys.rotate']);
  });

  it('refuses an assertion without user verification, and writes a denied row', async () => {
    const realmId = await tenant('passkey-beta');
    const requester = await adminOf(realmId, 'requester');
    const filed = await file(realmId, requester);
    const flow = await start(filed.path, requester);
    const options = await optionsOf(flow);

    const refused = await approveWith(
      flow,
      requester.passkey.assert(options, { userVerified: false })
    );
    await expectAskedAgain(flow, refused, options.challenge);
    expect(await storedApproval(filed.id)).toMatchObject({
      status: 'pending',
      approvals: [],
    });
    expect((await auditRows(realmId)).at(-1)).toMatchObject({
      actor_id: requester.userId,
      operation_id: 'approvals.approve',
      outcome: 'denied',
    });

    // The same passkey, the user verified, answers the new challenge.
    const approved = await approveWith(
      flow,
      requester.passkey.assert(await optionsOf(flow))
    );
    expect(approved.headers['location']).toBe(
      `${ORIGIN}/approvals/status?result=approved`
    );
  });

  it('refuses an assertion made for approval A as an approval of B', async () => {
    const realmId = await tenant('passkey-gamma');
    const requester = await adminOf(realmId, 'requester');
    const a = await file(realmId, requester);
    const b = await file(realmId, requester);
    // A's page in a browser of its own, B's in another.
    const otherBrowser = {
      ...requester,
      jar: await signedInWithPasskey(requester.userId),
    };
    const forA = requester.passkey.assert(
      await optionsOf(await start(a.path, otherBrowser))
    );

    const flowB = await start(b.path, requester);
    const { challenge } = await optionsOf(flowB);
    await expectAskedAgain(flowB, await approveWith(flowB, forA), challenge);
    expect(await storedApproval(b.id)).toMatchObject({
      status: 'pending',
      approvals: [],
    });
    expect(await storedApproval(a.id)).toMatchObject({
      status: 'pending',
      approvals: [],
    });
  });

  it('never takes an assertion twice', async () => {
    const realmId = await tenant('passkey-delta');
    const requester = await adminOf(realmId, 'requester');
    const filed = await file(realmId, requester);
    // Two approvals needed: the approval stays pending after the first.
    await app().dbPool.query(
      'UPDATE admin_approvals SET approvals_required = 2 WHERE id = $1',
      [filed.id]
    );
    const flow = await start(filed.path, requester);
    const used = requester.passkey.assert(await optionsOf(flow));
    const approved = await approveWith(flow, used);
    expect(approved.headers['location']).toBe(
      `${ORIGIN}/approvals/status?result=approved`
    );

    // Replayed to the deployment's factor for the same approval and
    // approver, the assertion finds its challenge spent.
    const stored = await storedApproval(filed.id);
    if (stored === undefined) throw new Error('approval missing');
    const factor = app().approvalFactor;
    if (factor === null) throw new Error('no approval factor');
    const replay = await factor
      .verify({
        approval: {
          id: filed.id,
          realmId: stored.realm_id,
          opHash: stored.op_hash,
          expiresAt: Number(stored.expires_at),
        },
        approver: requester.approver,
        response: JSON.parse(used) as unknown,
      })
      .then(
        () => undefined,
        (error: unknown) => error
      );
    expect(replay).toMatchObject({
      name: 'ApprovalFactorError',
      message: expect.stringMatching(/challenge-unavailable/),
    });
    expect((await storedApproval(filed.id))?.approvals).toHaveLength(1);
  });

  it('refuses a passkey of another account, or of another realm', async () => {
    const realmId = await tenant('passkey-epsilon');
    const requester = await adminOf(realmId, 'requester');
    const colleague = await adminOf(realmId, 'colleague');
    // An account of the tenant realm, whose passkey answers for the same RP ID.
    const elsewhere = softPasskey(RP_ID);
    const tenantAccount = await app().repositories.users.create(
      { realmId },
      testPrimaryCredential()
    );
    await register(realmId, tenantAccount.id, elsewhere);

    const filed = await file(realmId, requester);
    const flow = await start(filed.path, requester);
    for (const passkey of [colleague.passkey, elsewhere]) {
      const options = await optionsOf(flow);
      await expectAskedAgain(
        flow,
        await approveWith(flow, passkey.assert(options)),
        options.challenge
      );
    }
    expect(await storedApproval(filed.id)).toMatchObject({
      status: 'pending',
      approvals: [],
    });
    expect(
      (await auditRows(realmId))
        .filter((row) => row.operation_id === 'approvals.approve')
        .map((row) => row.outcome)
    ).toEqual(['denied', 'denied']);
  });

  it('starts no approval for an admin with no passkey', async () => {
    const realmId = await tenant('passkey-zeta');
    const requester = await adminOf(realmId, 'requester', false);
    const filed = await file(realmId, requester);
    const refused = await open(filed.path, requester.jar);
    expect(refused.statusCode).toBe(400);
    expect(refused.body).toContain('This approval link cannot be used');
    expect(await storedApproval(filed.id)).toMatchObject({
      status: 'pending',
      approvals: [],
    });
  });
});
