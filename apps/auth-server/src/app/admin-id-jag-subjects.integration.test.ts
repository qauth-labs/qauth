import { randomUUID } from 'node:crypto';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import type { TestApprovalFactor } from '../testing/approval-factor';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';

/**
 * AN OPERATOR LINKS AN ENTERPRISE ID-JAG SUBJECT TO AN ACCOUNT (#432;
 * ADR-011 gate 14, ADR-019 Decision 7), against a real Postgres and Redis, on
 * the admin listener and the token endpoint:
 *
 * 1. With the pair linked, a valid ID-JAG redeems for a token whose `sub` is
 *    that account.
 * 2. With no link, the grant answers `invalid_grant`.
 * 3. After an unlink, an assertion for the subject is refused.
 * 4. `qauth:admin:write` without `qauth:admin:security` neither links nor
 *    unlinks.
 * 5. The admin audit log records each operation, with the issuer and the
 *    subject, and no assertion content.
 * 6. Many links go in as one import, under one approval of the whole diff.
 *
 * The identity provider is a fixture server the egress client reaches; its
 * JWKS publishes no post-quantum key, so its assertions need none. Approvals
 * are given by calling the approval engine with the test factor, as the
 * approval page will.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** Which transport the egress client sends through: the fixture network, during each test. */
const network = vi.hoisted(() => ({
  current: undefined as EgressTransport | undefined,
}));

vi.mock(
  '../../../../libs/server/egress/src/lib/transport',
  async (importOriginal) => {
    const actual = await importOriginal<Record<string, unknown>>();
    const current = (): EgressTransport => {
      if (network.current === undefined) throw new Error('no fixture network');
      return network.current;
    };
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

const ADMIN = API_FAMILY_AUDIENCES.admin;
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const SECURITY_SCOPES = 'qauth:admin:read qauth:admin:security';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

/** A public address the fixture DNS hands out for the identity provider. */
const IDP_ADDRESS = '104.16.132.229';
const IDP = 'https://idp.egress.test';
const MCP_RESOURCE = 'https://mcp.partner.example.com/';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ID_JAG_TYP = 'oauth-id-jag+jwt';

const LINKED = 'urn:qauth:event:user.id_jag_subject_linked:v1-rc.0';
const UNLINKED = 'urn:qauth:event:user.id_jag_subject_unlinked:v1-rc.0';
const TOKEN_REQUEST_FAILED = 'urn:qauth:event:token.request_failed:v1-rc.0';

const SETTINGS: Readonly<Record<string, string>> = Object.freeze({
  ID_JAG_ENABLED: 'true',
  ID_JAG_TRUSTED_ISSUERS: IDP,
});

const CLIENT = {
  id: 'id-jag-subjects-client',
  secret: 'id-jag-subjects-client-secret-of-sufficient-length',
};

/** The fake identity provider: an EdDSA key, its discovery and its JWKS. */
interface FakeIdp {
  /** An ID-JAG for the realm whose issuer is `audience`, naming `subject`. */
  assertion(audience: string, subject: string): Promise<string>;
}

async function fakeIdp(net: FixtureNetwork): Promise<FakeIdp> {
  const { privateKey, publicKey } = await generateKeyPair('EdDSA', {
    extractable: true,
  });
  const key = {
    ...(await exportJWK(publicKey)),
    kid: 'idp-ed-1',
    alg: 'EdDSA',
    use: 'sig',
  };
  await net.serve(IDP_ADDRESS, (req, _body, res) => {
    const { pathname } = new URL(req.url ?? '/', IDP);
    const body =
      pathname === '/.well-known/openid-configuration'
        ? { issuer: IDP, jwks_uri: `${IDP}/jwks.json` }
        : pathname === '/jwks.json'
          ? { keys: [key] }
          : undefined;
    res.writeHead(body === undefined ? 404 : 200, {
      'content-type': 'application/json',
    });
    res.end(JSON.stringify(body ?? { title: 'Not Found' }));
  });
  return {
    async assertion(audience, subject) {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({
        jti: `id-jag-subjects-${randomUUID()}`,
        iss: IDP,
        sub: subject,
        aud: audience,
        client_id: CLIENT.id,
        resource: MCP_RESOURCE,
        scope: 'notes:read',
        iat: now,
        exp: now + 120,
      })
        .setProtectedHeader({ alg: 'EdDSA', typ: ID_JAG_TYP, kid: 'idp-ed-1' })
        .sign(privateKey);
    },
  };
}

interface AccountView {
  id: string;
  credentials: { id: string; type: string; identifier: string | null }[];
}

describe('linking an enterprise ID-JAG subject to an account (#432, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let net: FixtureNetwork | undefined;
  let idp: FakeIdp;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let test: TestApprovalFactor;
  const mails: { to: string; template: string; change?: unknown }[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    net = await createFixtureNetwork();
    idp = await fakeIdp(net);
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        ...SETTINGS,
      },
      { adminListener: async () => ({}) }
    );
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (realmId, to, mail, context) => {
      mails.push({
        to,
        template: mail.template,
        change: (mail as { change?: unknown }).change,
      });
      return original(realmId, to, mail, context);
    };
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await net?.close();
    await infra?.teardown();
    for (const name of Object.keys(SETTINGS)) delete process.env[name];
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted || !net) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    net.dns.clear();
    net.dns.set('idp.egress.test', [IDP_ADDRESS]);
    network.current = net.transport;
    mails.length = 0;
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  async function defaultRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  async function adminWith(role: 'editor' | 'security-admin', scope: string) {
    const realm = await defaultRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
    return {
      userId,
      token,
      approver: { realmId: realm.id, accountId: userId },
    };
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;
  const subjectsPath = (realmId: string, userId: string) =>
    `${realmPath(realmId)}/users/${userId}/id-jag-subjects`;

  async function send(
    method: 'GET' | 'POST' | 'DELETE',
    url: string,
    token: string,
    payload?: Record<string, unknown>,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, url)), ...headers },
      ...(payload === undefined ? {} : { payload }),
    });
  }

  async function read(realmId: string, userId: string, by: Admin) {
    const response = await send(
      'GET',
      `${realmPath(realmId)}/users/${userId}`,
      by.token
    );
    expect(response.statusCode, response.body).toBe(200);
    return {
      account: response.json<AccountView>(),
      etag: String(response.headers['etag']),
    };
  }

  async function approve(realmId: string, approvalId: string, approver: Admin) {
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver: approver.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    return engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, approver.approver),
    });
  }

  function file(
    realmId: string,
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: Record<string, unknown>
  ) {
    return send('POST', `${realmPath(realmId)}/approvals`, requester.token, {
      operation,
      ...(Object.keys(params).length === 0 ? {} : { params }),
      ...(body === undefined ? {} : { body }),
      reason: 'The enterprise directory names this person, ticket OPS-432.',
    });
  }

  async function fileAndApprove(
    realmId: string,
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: Record<string, unknown>
  ): Promise<string> {
    const filed = await file(realmId, requester, operation, params, body);
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    expect((await approve(realmId, approvalId, requester)).status).toBe(
      'approved'
    );
    return approvalId;
  }

  /** Link `subject` of the identity provider to `userId`, approved by `by`. */
  async function link(
    realmId: string,
    userId: string,
    by: Admin,
    subject: string
  ) {
    const body = { issuer: IDP, subject };
    const { etag } = await read(realmId, userId, by);
    const approvalId = await fileAndApprove(
      realmId,
      by,
      'users.idJagSubjects.create',
      { userId },
      body
    );
    return send('POST', subjectsPath(realmId, userId), by.token, body, {
      'if-match': etag,
      'qauth-approval': approvalId,
    });
  }

  async function unlink(
    realmId: string,
    userId: string,
    by: Admin,
    credentialId: string
  ) {
    const { etag } = await read(realmId, userId, by);
    const approvalId = await fileAndApprove(
      realmId,
      by,
      'users.idJagSubjects.delete',
      {
        userId,
        credentialId,
      }
    );
    return send(
      'DELETE',
      `${subjectsPath(realmId, userId)}/${credentialId}`,
      by.token,
      undefined,
      {
        'if-match': etag,
        'qauth-approval': approvalId,
      }
    );
  }

  async function seedClient(realmId: string): Promise<void> {
    await app().repositories.oauthClients.create({
      realmId,
      clientId: CLIENT.id,
      clientSecretHash: await app().passwordHasher.hashPassword(CLIENT.secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'ID-JAG subjects client',
      redirectUris: [],
      scopes: ['notes:read'],
      grantTypes: [JWT_BEARER],
      idJagTargets: [MCP_RESOURCE],
      enabled: true,
      requirePkce: false,
    });
  }

  /** Present `assertion` at the token endpoint as the client. */
  function present(assertion: string): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: JWT_BEARER,
        assertion,
        client_id: CLIENT.id,
        client_secret: CLIENT.secret,
      }).toString(),
    });
  }

  async function lastRefusal(realmId: string): Promise<string | undefined> {
    const { rows } = await app().dbPool.query<{ reason: string }>(
      `SELECT data->>'reason' AS reason FROM events
        WHERE realm_id = $1 AND type = $2 ORDER BY seq DESC LIMIT 1`,
      [realmId, TOKEN_REQUEST_FAILED]
    );
    return rows[0]?.reason;
  }

  async function auditOf(
    realmId: string,
    actorId: string,
    operationId: string
  ) {
    const { rows } = await app().dbPool.query<{ outcome: string; row: string }>(
      `SELECT outcome, row_to_json(a)::text AS row FROM admin_audit_log a
        WHERE realm_id = $1 AND actor_id = $2 AND operation_id = $3 ORDER BY seq`,
      [realmId, actorId, operationId]
    );
    return rows;
  }

  async function eventsOf(realmId: string, userId: string) {
    const { rows } = await app().dbPool.query<{
      type: string;
      actor_id: string | null;
      data: Record<string, unknown>;
    }>(
      `SELECT type, actor_id, data FROM events
        WHERE realm_id = $1 AND subject_id = $2 AND type = ANY($3::text[]) ORDER BY seq`,
      [realmId, userId, [LINKED, UNLINKED]]
    );
    return rows;
  }

  async function account(): Promise<string> {
    return registerPasswordAccount(
      app(),
      `person-${randomUUID().slice(0, 8)}@example.com`
    );
  }

  // ── Criteria 1, 2, 3 and 5 ─────────────────────────────────────────────

  it('redeems an ID-JAG for the linked account only, and audits each change without the assertion', async () => {
    const realm = await defaultRealm();
    await seedClient(realm.id);
    const userId = await account();
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const subject = `employee-${randomUUID()}`;

    // No link: the grant refuses the subject.
    const unlinked = await present(await idp.assertion(realm.issuer, subject));
    expect(unlinked.statusCode, unlinked.body).toBe(400);
    expect(unlinked.json()).toMatchObject({ error: 'invalid_grant' });
    expect(await lastRefusal(realm.id)).toBe('subject_not_linked');

    // Linked: a fresh assertion redeems for a token whose subject is the account.
    const linked = await link(realm.id, userId, securityAdmin, subject);
    expect(linked.statusCode, linked.body).toBe(200);
    const credential = linked
      .json<AccountView>()
      .credentials.find(({ type }) => type === `oidc_${IDP}`);
    expect(credential).toMatchObject({ identifier: subject });
    if (credential === undefined) throw new Error('no link');
    const assertion = await idp.assertion(realm.issuer, subject);
    const redeemed = await present(assertion);
    expect(redeemed.statusCode, redeemed.body).toBe(200);
    const claims = decodeJwtClaims(
      redeemed.json<{ access_token: string }>().access_token
    );
    expect(claims).toMatchObject({ sub: userId, aud: MCP_RESOURCE });

    // Unlinked: the next assertion for the subject is refused again.
    const removed = await unlink(
      realm.id,
      userId,
      securityAdmin,
      credential.id
    );
    expect(removed.statusCode, removed.body).toBe(200);
    expect(
      removed.json<AccountView>().credentials.map(({ id }) => id)
    ).not.toContain(credential.id);
    const refused = await present(await idp.assertion(realm.issuer, subject));
    expect(refused.statusCode, refused.body).toBe(400);
    expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
    expect(await lastRefusal(realm.id)).toBe('subject_not_linked');

    // Each change is an event of the account, with the admin as actor and no sub.
    expect(await eventsOf(realm.id, userId)).toEqual([
      {
        type: LINKED,
        actor_id: securityAdmin.userId,
        data: { issuer: IDP, credentialId: credential.id },
      },
      {
        type: UNLINKED,
        actor_id: securityAdmin.userId,
        data: { issuer: IDP, credentialId: credential.id },
      },
    ]);

    // The audit log names the account, the issuer and the subject, never the assertion.
    for (const operation of [
      'users.idJagSubjects.create',
      'users.idJagSubjects.delete',
    ]) {
      const rows = await auditOf(realm.id, securityAdmin.userId, operation);
      expect(
        rows.map(({ outcome }) => outcome),
        operation
      ).toContain('succeeded');
      const succeeded = rows.filter(({ outcome }) => outcome === 'succeeded');
      for (const { row } of succeeded) {
        expect(row).toContain(userId);
        expect(row).toContain(IDP);
        expect(row).toContain(subject);
        expect(row).not.toContain(assertion);
        expect(row).not.toContain(assertion.split('.')[2]);
      }
    }

    // The account was told of both.
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(
      mails
        .filter(({ template }) => template === 'admin_account_change')
        .map(({ change }) => change)
    ).toEqual(
      expect.arrayContaining([
        'id_jag_subject_linked',
        'id_jag_subject_unlinked',
      ])
    );
  }, 120_000);

  // ── Criterion 4 ────────────────────────────────────────────────────────

  it('neither links nor unlinks for a caller with qauth:admin:write and not qauth:admin:security', async () => {
    const realm = await defaultRealm();
    const userId = await account();
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const linked = await link(
      realm.id,
      userId,
      securityAdmin,
      `employee-${randomUUID()}`
    );
    expect(linked.statusCode, linked.body).toBe(200);
    const credentialId = linked
      .json<AccountView>()
      .credentials.find(({ type }) => type === `oidc_${IDP}`)?.id;
    if (credentialId === undefined) throw new Error('no link');

    const editor = await adminWith('editor', WRITE_SCOPES);
    // A role that holds users.security, on a token without the security scope.
    const scoped = await adminWith('security-admin', WRITE_SCOPES);
    const { etag } = await read(realm.id, userId, editor);
    const before = (await read(realm.id, userId, editor)).account.credentials;
    const calls = [
      [
        'POST',
        subjectsPath(realm.id, userId),
        { issuer: IDP, subject: 'employee-other' },
      ],
      [
        'DELETE',
        `${subjectsPath(realm.id, userId)}/${credentialId}`,
        undefined,
      ],
      [
        'POST',
        `${realmPath(realm.id)}/id-jag-subjects/imports/apply`,
        {
          mode: 'apply',
          planDigest: 'A'.repeat(43),
          links: [{ userId, issuer: IDP, subject: 'employee-other' }],
        },
      ],
    ] as const;
    for (const [method, path, body] of calls) {
      const refused = await send(method, path, editor.token, body, {
        'if-match': etag,
      });
      expect(refused.statusCode, `${method} ${path}`).toBe(403);
      const unscoped = await send(method, path, scoped.token, body, {
        'if-match': etag,
      });
      expect(unscoped.statusCode, `${method} ${path}`).toBe(403);
      expect(unscoped.headers['www-authenticate']).toContain(
        'error="insufficient_scope"'
      );
      expect(unscoped.headers['www-authenticate']).toContain(
        'qauth:admin:security'
      );
    }
    // Nor may either file an approval for them.
    const filed = await file(
      realm.id,
      scoped,
      'users.idJagSubjects.create',
      { userId },
      { issuer: IDP, subject: 'employee-other' }
    );
    expect(filed.statusCode).toBe(403);

    expect((await read(realm.id, userId, editor)).account.credentials).toEqual(
      before
    );
    expect((await eventsOf(realm.id, userId)).map(({ type }) => type)).toEqual([
      LINKED,
    ]);
  }, 120_000);

  // ── The refusals of a link ─────────────────────────────────────────────

  it('refuses an issuer the allowlist does not hold, and a subject another account holds', async () => {
    const realm = await defaultRealm();
    const ada = await account();
    const grace = await account();
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);

    // Refused when the approval is filed: no approval exists for it.
    const unlisted = await file(
      realm.id,
      securityAdmin,
      'users.idJagSubjects.create',
      { userId: ada },
      { issuer: 'https://idp.elsewhere.example', subject: 'employee-1' }
    );
    expect(unlisted.statusCode, unlisted.body).toBe(422);

    const subject = `employee-${randomUUID()}`;
    expect((await link(realm.id, ada, securityAdmin, subject)).statusCode).toBe(
      200
    );
    const taken = await link(realm.id, grace, securityAdmin, subject);
    expect(taken.statusCode, taken.body).toBe(409);
    expect(taken.json()).toMatchObject({
      code: 'conflict',
      detail: expect.stringContaining('unlink it there first'),
    });
    // The subject stays the first account's.
    const row = await app().repositories.userCredentials.findByRealmProviderSub(
      realm.id,
      `oidc_${IDP}`,
      subject
    );
    expect(row?.userId).toBe(ada);
  }, 120_000);

  // ── Criterion 6 ────────────────────────────────────────────────────────

  it('imports many links as one diff, under one approval bound to it', async () => {
    const realm = await defaultRealm();
    await seedClient(realm.id);
    const ada = await account();
    const grace = await account();
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const links = [
      { userId: ada, issuer: IDP, subject: `employee-${randomUUID()}` },
      { userId: grace, issuer: IDP, subject: `employee-${randomUUID()}` },
    ];
    const importsPath = `${realmPath(realm.id)}/id-jag-subjects/imports`;

    const planned = await send('POST', importsPath, securityAdmin.token, {
      mode: 'dry-run',
      links,
    });
    expect(planned.statusCode, planned.body).toBe(200);
    const plan = planned.json<{
      digest: string;
      changes: unknown[];
      unchanged: unknown[];
    }>();
    expect(plan.changes).toHaveLength(2);
    expect(plan.unchanged).toEqual([]);
    // The dry run changed nothing.
    for (const { subject } of links) {
      expect(
        await app().repositories.userCredentials.findByRealmProviderSub(
          realm.id,
          `oidc_${IDP}`,
          subject
        )
      ).toBeUndefined();
    }

    const body = { mode: 'apply', planDigest: plan.digest, links };
    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'idJagSubjects.imports.apply',
      {},
      body
    );
    const applied = await send(
      'POST',
      `${importsPath}/apply`,
      securityAdmin.token,
      body,
      {
        'if-match': `"${plan.digest}"`,
        'qauth-approval': approvalId,
      }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    expect(applied.json()).toMatchObject({ digest: plan.digest });

    for (const { userId, subject } of links) {
      const redeemed = await present(
        await idp.assertion(realm.issuer, subject)
      );
      expect(redeemed.statusCode, redeemed.body).toBe(200);
      expect(
        decodeJwtClaims(redeemed.json<{ access_token: string }>().access_token)
      ).toMatchObject({ sub: userId });
      expect(
        (await eventsOf(realm.id, userId)).map(({ type }) => type)
      ).toEqual([LINKED]);
    }
    const audit = await auditOf(
      realm.id,
      securityAdmin.userId,
      'idJagSubjects.imports.apply'
    );
    expect(audit.map(({ outcome }) => outcome)).toContain('succeeded');

    // Applied again, the plan no longer holds: the links are in place.
    const again = await send(
      'POST',
      `${importsPath}/apply`,
      securityAdmin.token,
      body,
      {
        'if-match': `"${plan.digest}"`,
        'qauth-approval': approvalId,
      }
    );
    expect(again.statusCode, again.body).not.toBe(200);
  }, 120_000);
});
