import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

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
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  provisionRealmKeys,
  realmKeyProvisioner,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * PROMOTING A SANDBOX'S CONFIGURATION TO ITS LIVE REALM (#555, ADR-019
 * Decision 11), against a real Postgres and Redis: the import routes of the
 * live realm, `POST /admin/v1-rc.0/realms/{liveRealmId}/imports` and
 * `/imports/apply`, with `source: { type: "sandbox" }` for a file. The
 * sandbox's realm file is planned against the live realm, each value that
 * describes the sandbox's environment withheld unless selected. One test per
 * acceptance criterion of #555 that a running server shows, and one of #1851:
 * a promotion is held to the limits of the single operations.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const APPLY = 'realms.imports.apply';

/** A client secret hash the tests store: it must never come back. */
const SECRET_HASH = `$argon2id$v=19$m=19456,t=2,p=1$${'c2FsdC1vZi10aGUtdGVzdA'}$never-promoted-${randomUUID()}`;
/** The stored secret hash of the sandbox's own client, which differs from the live realm's. */
const SANDBOX_SECRET_HASH = `$argon2id$v=19$m=19456,t=2,p=1$${'c2FsdC1vZi10aGUtc2FuZGJveA'}$sandbox-only-${randomUUID()}`;

/** The sandbox's SMTP password: no promotion reads or copies it. */
const SANDBOX_SMTP_PASSWORD = `sandbox-smtp-password-${randomUUID()}`;

const CEILING = '/policies/posture/maxEnvironmentLaxity';
const LOCALHOST_URI = 'http://localhost:3000/callback';
const LOCALHOST_PATH =
  '/clients/portal/redirect_uris/http:~1~1localhost:3000~1callback';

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

interface PlanChange {
  section: string;
  key: string | null;
  path: string;
  op: 'create' | 'update' | 'delete';
  class: 'write' | 'security';
  environmentBound: boolean;
  selected: boolean;
  before: unknown;
  after: unknown;
}

interface PlanBody {
  realmId: string;
  source: {
    type: 'file' | 'sandbox';
    realmId: string | null;
    select: string[];
  };
  baseVersion: number;
  digest: string;
  class: 'write' | 'security';
  approvalRequired: boolean;
  secretsToSet: string[];
  changes: PlanChange[];
  withheld: { path: string; reason: string }[];
}

interface AuditRow {
  operation_id: string;
  operation_class: string;
  outcome: string;
  masked_diff: unknown;
}

type Role = 'viewer' | 'editor' | 'security-admin';

describe("promoting a sandbox's configuration to its live realm (#555, real containers)", () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;
  /** Every line the server logged, at every level. */
  const logged: string[] = [];

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      {
        // The server's own operation registry and admin routes.
        adminListener: async () => ({}),
        logStream: { write: (line) => logged.push(line) },
        logLevel: 'debug',
      }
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
    // Imported once the boot reset the modules, as the engine is.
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

  async function operatorRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** A realm of the test's own, with its keys: the live realm, at the `production` ceiling. */
  async function tenant(name: string): Promise<{ id: string; name: string }> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    expect(realm.maxEnvironmentLaxity).toBe('production');
    return { id: realm.id, name };
  }

  /** `live` and its paired sandbox, created as the server creates one (`staging` ceiling). */
  async function paired(name: string) {
    const live = await tenant(name);
    // Imported after the boot: the harness resets the module registry.
    const { createSandboxRealm } = await import('./helpers/sandbox-realm');
    const created = await createSandboxRealm(
      {
        db: app().db,
        realms: app().repositories.realms,
        policies: app().policyStore,
        provisionKeys: realmKeyProvisioner(app()),
      },
      live.id,
      { name: `${name}-sandbox`, issuer: `https://${name}-sandbox.example.com` }
    );
    return {
      live,
      sandbox: { id: created.realm.id, name: created.realm.name },
    };
  }

  type Admin = Awaited<ReturnType<typeof adminOf>>;

  /** An operator-realm admin with each role on each realm `grants` names. */
  async function adminOf(
    grants: readonly { readonly realmId: string; readonly role: Role }[],
    scope = ALL_ADMIN_SCOPES
  ) {
    const operator = await operatorRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: operator.id },
        testPrimaryCredential()
      )
    ).id;
    for (const grant of grants) {
      await app().repositories.adminGrants.create({
        userId,
        role: { kind: 'built-in', name: grant.role },
        targetRealmId: grant.realmId,
        createdBy: null,
      });
    }
    const token = await signBoundAccessToken(app(), operator, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
    return {
      userId,
      token,
      approver: { realmId: operator.id, accountId: userId },
    };
  }

  /** A client of `realmId` as the seed manifest or the admin API stores it. */
  async function operatorClient(
    realmId: string,
    overrides: Record<string, unknown> = {}
  ) {
    return app().repositories.oauthClients.create({
      realmId,
      clientId: 'portal',
      clientSecretHash: SECRET_HASH,
      name: 'Portal',
      redirectUris: ['https://portal.example.com/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      scopes: ['openid', 'profile'],
      tokenEndpointAuthMethod: 'client_secret_basic',
      provisionedByOperator: true,
      ...overrides,
    } as Parameters<
      FastifyInstance['repositories']['oauthClients']['create']
    >[0]);
  }

  /** Change `realmId`'s policies by `patch`, as the store does. */
  async function setPolicies(realmId: string, patch: Record<string, unknown>) {
    const current = await app().policyStore.get(realmId);
    await app().policyStore.update(realmId, patch, {
      expectedVersion: current?.version ?? 0,
    });
  }

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method,
      url,
      headers: {
        ...(await adminCallHeaders(token, method, url)),
        ...(payload === undefined
          ? {}
          : { 'content-type': 'application/json' }),
        ...headers,
      },
      ...(payload === undefined ? {} : { payload: JSON.stringify(payload) }),
    });
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;

  /** The source of a promotion from `sandboxId`, selecting `select`. */
  const sourceOf = (sandboxId: string, select?: string[]) => ({
    type: 'sandbox',
    realmId: sandboxId,
    ...(select === undefined ? {} : { select }),
  });

  /** The dry run of promoting `sandboxId` into `liveId`, as it answers. */
  function dryRun(
    liveId: string,
    by: Admin,
    sandboxId: string,
    select?: string[]
  ) {
    return send('POST', `${realmPath(liveId)}/imports`, by.token, {
      mode: 'dry-run',
      source: sourceOf(sandboxId, select),
    });
  }

  /** The dry run of promoting `sandboxId` into `liveId`, which must answer a plan. */
  async function plan(
    liveId: string,
    by: Admin,
    sandboxId: string,
    select?: string[]
  ) {
    const response = await dryRun(liveId, by, sandboxId, select);
    expect(response.statusCode, response.body).toBe(200);
    return { plan: response.json<PlanBody>(), body: response.body };
  }

  /** The body of an apply of the promotion whose dry run answered `digest`. */
  const applyBody = (sandboxId: string, digest: string, select?: string[]) => ({
    mode: 'apply',
    source: sourceOf(sandboxId, select),
    planDigest: digest,
  });

  /** The apply of the promotion against `digest`, If-Match naming it, with the approval when given. */
  function apply(
    liveId: string,
    by: Admin,
    sandboxId: string,
    digest: string,
    options: { approvalId?: string; select?: string[] } = {}
  ): Promise<LightMyRequestResponse> {
    return send(
      'POST',
      `${realmPath(liveId)}/imports/apply`,
      by.token,
      applyBody(sandboxId, digest, options.select),
      {
        'if-match': `"${digest}"`,
        ...(options.approvalId === undefined
          ? {}
          : { 'qauth-approval': options.approvalId }),
      }
    );
  }

  /** File the approval of the promotion against `digest`, as `requester`. */
  async function file(
    liveId: string,
    requester: Admin,
    sandboxId: string,
    digest: string,
    select?: string[]
  ) {
    const filed = await send(
      'POST',
      `${realmPath(liveId)}/approvals`,
      requester.token,
      {
        operation: APPLY,
        body: applyBody(sandboxId, digest, select),
        reason: 'Promote the sandbox configuration reviewed in ticket OPS-555.',
      }
    );
    expect(filed.statusCode, filed.body).toBe(201);
    return filed.json<{
      id: string;
      status: string;
      approvalsRequired: number;
    }>();
  }

  /** Give `approvalId` `approver`'s approval with the test factor, as the approval page will. */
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

  async function auditRows(realmId: string): Promise<AuditRow[]> {
    const { rows } = await app().dbPool.query<AuditRow>(
      `SELECT operation_id, operation_class, outcome, masked_diff
         FROM admin_audit_log WHERE realm_id = $1 ORDER BY seq`,
      [realmId]
    );
    return rows;
  }

  /** The audit rows of the realm's imports: the export a test reads to check is audited too. */
  async function applyRows(realmId: string): Promise<AuditRow[]> {
    return (await auditRows(realmId)).filter(
      (row) => row.operation_id === APPLY
    );
  }

  /**
   * The realm's access-token lifetime, as realms.export answers it: a realm
   * the test created has no stored policies until one is written, and reads
   * as the environment's seeds.
   */
  async function accessTokenLifespan(
    realmId: string,
    by: Admin
  ): Promise<number> {
    const lifespan = (await exportedPolicies(realmId, by))['tokens']?.[
      'accessTokenLifespanSeconds'
    ];
    if (typeof lifespan !== 'number')
      throw new Error('the realm file has no access-token lifetime');
    return lifespan;
  }

  /** The realm's policies, as realms.export answers them. */
  async function exportedPolicies(
    realmId: string,
    by: Admin
  ): Promise<Record<string, Record<string, unknown> | undefined>> {
    const response = await send(
      'GET',
      `${realmPath(realmId)}/realm-file`,
      by.token
    );
    expect(response.statusCode, response.body).toBe(200);
    return (
      response.json<{ policies?: Record<string, Record<string, unknown>> }>()
        .policies ?? {}
    );
  }

  // Acceptance criterion 1 of #555.
  it('shows a promoted token-lifetime change as one change, and applies it', async () => {
    const { live, sandbox } = await paired('alpha');
    const editor = await adminOf(
      [
        { realmId: live.id, role: 'editor' },
        { realmId: sandbox.id, role: 'viewer' },
      ],
      'qauth:admin:read qauth:admin:write'
    );
    const lifespan = await accessTokenLifespan(live.id, editor);
    await setPolicies(sandbox.id, {
      tokens: { accessTokenLifespanSeconds: Math.floor(lifespan / 2) },
    });

    const { plan: planned } = await plan(live.id, editor, sandbox.id);
    expect(planned).toMatchObject({
      realmId: live.id,
      source: { type: 'sandbox', realmId: sandbox.id, select: [] },
      class: 'write',
      approvalRequired: false,
    });
    expect(
      planned.changes.map(({ section, path, op, selected }) => [
        section,
        path,
        op,
        selected,
      ])
    ).toEqual([
      ['policies', 'tokens.accessTokenLifespanSeconds', 'update', false],
    ]);
    expect(planned.changes[0]).toMatchObject({
      before: lifespan,
      after: Math.floor(lifespan / 2),
    });

    const applied = await apply(live.id, editor, sandbox.id, planned.digest);
    expect(applied.statusCode, applied.body).toBe(200);
    expect(await accessTokenLifespan(live.id, editor)).toBe(
      Math.floor(lifespan / 2)
    );
    // The sandbox's ceiling stayed in the sandbox.
    const row = await app().repositories.realms.findById(live.id);
    expect(row?.maxEnvironmentLaxity).toBe('production');
    expect((await applyRows(live.id)).at(-1)).toMatchObject({
      operation_id: APPLY,
      operation_class: 'write',
      outcome: 'succeeded',
    });
  });

  // Acceptance criterion 2 of #555.
  it("withholds the sandbox's staging ceiling and a development client, and lists both in withheld", async () => {
    const { live, sandbox } = await paired('bravo');
    await operatorClient(sandbox.id, {
      clientId: 'dev-tool',
      name: 'Developer tool',
      redirectUris: ['https://tool.example.com/callback'],
      environment: 'development',
    });
    const viewer = await adminOf([
      { realmId: live.id, role: 'viewer' },
      { realmId: sandbox.id, role: 'viewer' },
    ]);

    const { plan: planned } = await plan(live.id, viewer, sandbox.id);
    expect(planned.changes).toEqual([]);
    expect(planned.withheld.map((entry) => entry.path)).toEqual([
      CEILING,
      '/clients/dev-tool',
    ]);
    for (const entry of planned.withheld) expect(entry.reason).not.toBe('');
    expect(planned.withheld[1]?.reason).toContain('development');

    // The plan of the same sandbox as a file shows both as changes.
    const exported = await send(
      'GET',
      `${realmPath(sandbox.id)}/realm-file`,
      viewer.token
    );
    expect(exported.statusCode, exported.body).toBe(200);
    const asFile = await send(
      'POST',
      `${realmPath(live.id)}/imports`,
      viewer.token,
      {
        mode: 'dry-run',
        file: exported.json(),
      }
    );
    expect(asFile.statusCode, asFile.body).toBe(200);
    const fileChanges = asFile.json<PlanBody>().changes;
    expect(fileChanges.map(({ key, path, op }) => [key, path, op])).toEqual([
      [null, 'posture.maxEnvironmentLaxity', 'update'],
      ['dev-tool', '', 'create'],
    ]);
    expect(asFile.json<PlanBody>()).toMatchObject({
      source: { type: 'file', realmId: null, select: [] },
      withheld: [],
    });
  });

  // Acceptance criteria 3 and 4 of #555.
  it('withholds an http://localhost redirect URI unless selected, and marks it selected when it is', async () => {
    const { live, sandbox } = await paired('charlie');
    await operatorClient(live.id);
    await operatorClient(sandbox.id, {
      redirectUris: ['https://portal.example.com/callback', LOCALHOST_URI],
    });
    const viewer = await adminOf([
      { realmId: live.id, role: 'viewer' },
      { realmId: sandbox.id, role: 'viewer' },
    ]);

    const { plan: unselected } = await plan(live.id, viewer, sandbox.id);
    expect(unselected.changes).toEqual([]);
    expect(unselected.withheld.map((entry) => entry.path)).toEqual([
      CEILING,
      LOCALHOST_PATH,
    ]);

    const { plan: selected } = await plan(live.id, viewer, sandbox.id, [
      LOCALHOST_PATH,
    ]);
    expect(selected.source).toEqual({
      type: 'sandbox',
      realmId: sandbox.id,
      select: [LOCALHOST_PATH],
    });
    expect(selected.withheld.map((entry) => entry.path)).toEqual([CEILING]);
    expect(selected.changes).toHaveLength(1);
    expect(selected.changes[0]).toMatchObject({
      section: 'clients',
      key: 'portal',
      path: 'redirect_uris',
      op: 'update',
      environmentBound: true,
      selected: true,
      before: ['https://portal.example.com/callback'],
      // A list as the plan shows it: in code unit order.
      after: [LOCALHOST_URI, 'https://portal.example.com/callback'],
    });
    expect(selected.digest).not.toBe(unselected.digest);

    // A path that is no withheld value of this promotion is refused.
    const refused = await dryRun(live.id, viewer, sandbox.id, [
      '/policies/password/minScore',
    ]);
    expect(refused.statusCode, refused.body).toBe(422);
    expect(
      refused
        .json<{ errors: { pointer: string }[] }>()
        .errors.map((e) => e.pointer)
    ).toEqual(['/source/select/0']);
  });

  // Acceptance criterion 6 of #555.
  it("copies no secret value, and names the live realm's missing secrets in secretsToSet", async () => {
    const { live, sandbox } = await paired('delta');
    const store = app().realmSecretStore;
    if (!store) throw new Error('the server holds no realm secret store');
    // The sandbox's own transport and password, which the store writes to
    // the realm's secrets in the same update: a new smtp server needs its
    // password given with it.
    await setPolicies(sandbox.id, {
      mail: {
        provider: 'smtp',
        fromAddress: 'sandbox@example.com',
        smtp: {
          host: 'smtp.sandbox.example.com',
          port: 587,
          user: 'mailer',
          password: SANDBOX_SMTP_PASSWORD,
        },
      },
    });
    expect(await store.isSet(sandbox.id, 'mail.smtp.password')).toBe(true);
    // The same client in both realms, each with its own stored secret: a
    // client's secret is no member of a realm file, so it makes no change.
    await operatorClient(live.id);
    await operatorClient(sandbox.id, { clientSecretHash: SANDBOX_SECRET_HASH });
    const viewer = await adminOf([
      { realmId: live.id, role: 'viewer' },
      { realmId: sandbox.id, role: 'viewer' },
    ]);

    const { plan: withheld, body: withheldBody } = await plan(
      live.id,
      viewer,
      sandbox.id
    );
    const mail = withheld.withheld
      .map((entry) => entry.path)
      .filter((path) => path.startsWith('/policies/mail/'));
    expect(mail).toEqual(
      expect.arrayContaining([
        '/policies/mail/provider',
        '/policies/mail/fromAddress',
        '/policies/mail/smtp/host',
      ])
    );
    expect(mail.join('\n')).not.toContain('password');
    expect(withheld.changes).toEqual([]);
    expect(withheld.secretsToSet).toEqual([]);

    const { plan: promoted, body: promotedBody } = await plan(
      live.id,
      viewer,
      sandbox.id,
      mail
    );
    expect(promoted.secretsToSet).toEqual(['mail.smtp.password']);
    expect(promoted.changes.length).toBeGreaterThan(0);
    expect(promoted.changes.every((change) => change.selected)).toBe(true);
    expect(
      promoted.changes.find((change) => change.path === 'mail.provider')
    ).toMatchObject({
      before: 'mock',
      after: 'smtp',
      needsSecret: true,
    });

    for (const body of [withheldBody, promotedBody]) {
      expect(body).not.toContain(SANDBOX_SMTP_PASSWORD);
      expect(body).not.toContain(SECRET_HASH);
      expect(body).not.toContain(SANDBOX_SECRET_HASH);
    }
    for (const secret of [
      SANDBOX_SMTP_PASSWORD,
      SECRET_HASH,
      SANDBOX_SECRET_HASH,
    ]) {
      expect(logged.join('\n')).not.toContain(secret);
    }
    expect(await store.isSet(live.id, 'mail.smtp.password')).toBe(false);
  });

  // Acceptance criterion 7 of #555.
  it('refuses a realm that is not the paired sandbox as a source, and a caller who may not export the sandbox', async () => {
    const { live, sandbox } = await paired('echo');
    const other = await tenant('foxtrot');
    const unpaired = await tenant('golf');
    const everywhere = await adminOf([
      { realmId: live.id, role: 'security-admin' },
      { realmId: sandbox.id, role: 'security-admin' },
      { realmId: other.id, role: 'security-admin' },
      { realmId: unpaired.id, role: 'security-admin' },
    ]);

    for (const [target, source] of [
      // Another realm, which the caller may export.
      [live.id, other.id],
      // A realm that does not exist.
      [live.id, randomUUID()],
      // The live realm itself.
      [live.id, live.id],
      // The sandbox of another realm.
      [unpaired.id, sandbox.id],
      // A sandbox promoted into itself.
      [sandbox.id, sandbox.id],
    ] as const) {
      const refused = await dryRun(target, everywhere, source);
      expect(refused.statusCode, refused.body).toBe(422);
      expect(refused.json()).toMatchObject({ code: 'unprocessable_content' });
      expect(
        refused
          .json<{ errors: { pointer: string }[] }>()
          .errors.map((e) => e.pointer)
      ).toEqual(['/source/realmId']);
    }

    // The import alone is not enough: the caller exports the sandbox too.
    const liveOnly = await adminOf([
      { realmId: live.id, role: 'security-admin' },
    ]);
    const forbidden = await dryRun(live.id, liveOnly, sandbox.id);
    expect(forbidden.statusCode, forbidden.body).toBe(403);
    expect(forbidden.json()).toMatchObject({ code: 'forbidden' });

    // A body with both a file and a source, or neither, is refused.
    for (const payload of [
      {
        mode: 'dry-run',
        file: { realm: 'echo' },
        source: sourceOf(sandbox.id),
      },
      { mode: 'dry-run' },
    ]) {
      const response = await send(
        'POST',
        `${realmPath(live.id)}/imports`,
        everywhere.token,
        payload
      );
      expect(response.statusCode, response.body).toBe(400);
    }
  });

  // Acceptance criterion 5 of #1851.
  it("refuses a sandbox's client and resource past the limits of the single operations", async () => {
    const { live, sandbox } = await paired('juliet');
    const client = await operatorClient(sandbox.id, {
      scopes: ['openid', 'read files'],
    });
    const register = (accessTokenSigningAlg: 'ML-DSA-65' | 'RS256') =>
      app().repositories.protectedResources.create(
        sandbox.id,
        `https://${accessTokenSigningAlg.toLowerCase()}.example.com`,
        {
          scopes: [
            {
              scope: `${accessTokenSigningAlg.toLowerCase()}:read`,
              text: { en: 'Read' },
              sensitive: false,
            },
          ],
          anyClient: true,
          clientIds: [],
          accessTokenSigningAlg,
        }
      );
    // The live realm holds an RS256 key and none of an ML-DSA set.
    await register('RS256');
    const unsignable = defined(await register('ML-DSA-65'));
    const admin = await adminOf([
      { realmId: live.id, role: 'security-admin' },
      { realmId: sandbox.id, role: 'viewer' },
    ]);

    const refused = await dryRun(live.id, admin, sandbox.id);
    expect(refused.statusCode, refused.body).toBe(422);
    expect(
      refused
        .json<{ errors: { pointer: string }[] }>()
        .errors.map((error) => error.pointer)
    ).toEqual([
      '/source/clients/portal/scopes/1',
      // The export lists the resources by indicator: ml-dsa-65, then rs256.
      '/source/resources/0/access_token_signing_alg',
    ]);

    // Both put right in the sandbox, it is promoted.
    await app().dbPool.query(
      `UPDATE oauth_clients SET scopes = '["openid"]'::jsonb WHERE id = $1`,
      [client.id]
    );
    await app().dbPool.query('DELETE FROM protected_resources WHERE id = $1', [
      unsignable.id,
    ]);
    const { plan: planned } = await plan(live.id, admin, sandbox.id);
    expect(
      planned.changes.map(({ section, key, op }) => [section, key, op])
    ).toEqual([
      ['clients', 'portal', 'create'],
      ['resources', 'https://rs256.example.com', 'create'],
    ]);
  });

  it('answers 409 plan_changed when a selected value no longer differs at the apply', async () => {
    const { live, sandbox } = await paired('kilo');
    await setPolicies(sandbox.id, { mail: { fromName: 'QAuth Sandbox' } });
    const securityAdmin = await adminOf([
      { realmId: live.id, role: 'security-admin' },
      { realmId: sandbox.id, role: 'viewer' },
    ]);
    const select = ['/policies/mail/fromName'];
    const { plan: planned } = await plan(
      live.id,
      securityAdmin,
      sandbox.id,
      select
    );
    expect(
      planned.changes.map(({ path, selected }) => [path, selected])
    ).toEqual([['mail.fromName', true]]);

    // The sandbox takes the live realm's value back: the path is no longer offered.
    const liveName = (await exportedPolicies(live.id, securityAdmin))['mail']?.[
      'fromName'
    ];
    expect(typeof liveName).toBe('string');
    await setPolicies(sandbox.id, { mail: { fromName: liveName } });
    const stale = await apply(
      live.id,
      securityAdmin,
      sandbox.id,
      planned.digest,
      { select }
    );
    expect(stale.statusCode, stale.body).toBe(409);
    expect(stale.json()).toMatchObject({ code: 'plan_changed' });
    // A dry run with the same selection is refused, pointing at the path.
    const refused = await dryRun(live.id, securityAdmin, sandbox.id, select);
    expect(refused.statusCode, refused.body).toBe(422);
    expect(
      refused
        .json<{ errors: { pointer: string }[] }>()
        .errors.map((e) => e.pointer)
    ).toEqual(['/source/select/0']);
  });

  // Acceptance criterion 8 of #555.
  it('needs an approval bound to the plan digest for a promotion with a security change', async () => {
    const { live, sandbox } = await paired('hotel');
    const securityAdmin = await adminOf([
      { realmId: live.id, role: 'security-admin' },
      { realmId: sandbox.id, role: 'viewer' },
    ]);
    const lifespan = await accessTokenLifespan(live.id, securityAdmin);
    // A longer lifetime loosens the realm: a security change.
    await setPolicies(sandbox.id, {
      tokens: { accessTokenLifespanSeconds: lifespan + 60 },
    });

    const { plan: planned } = await plan(live.id, securityAdmin, sandbox.id);
    expect(planned).toMatchObject({
      class: 'security',
      approvalRequired: true,
    });
    expect(planned.changes.map(({ path }) => path)).toEqual([
      'tokens.accessTokenLifespanSeconds',
    ]);

    const unapproved = await apply(
      live.id,
      securityAdmin,
      sandbox.id,
      planned.digest
    );
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    expect(await accessTokenLifespan(live.id, securityAdmin)).toBe(lifespan);

    const filed = await file(
      live.id,
      securityAdmin,
      sandbox.id,
      planned.digest
    );
    expect(filed).toMatchObject({ status: 'pending', approvalsRequired: 1 });
    expect((await approve(live.id, filed.id, securityAdmin)).status).toBe(
      'approved'
    );

    // The sandbox moves after the approval: its plan is another, and the
    // approval of the first applies nothing.
    await setPolicies(sandbox.id, {
      tokens: { accessTokenLifespanSeconds: lifespan + 120 },
    });
    const moved = await apply(
      live.id,
      securityAdmin,
      sandbox.id,
      planned.digest,
      {
        approvalId: filed.id,
      }
    );
    expect(moved.statusCode, moved.body).toBe(409);
    expect(moved.json()).toMatchObject({ code: 'plan_changed' });
    expect(await accessTokenLifespan(live.id, securityAdmin)).toBe(lifespan);

    // Back to the plan that was approved: the approval applies it.
    await setPolicies(sandbox.id, {
      tokens: { accessTokenLifespanSeconds: lifespan + 60 },
    });
    const applied = await apply(
      live.id,
      securityAdmin,
      sandbox.id,
      planned.digest,
      {
        approvalId: filed.id,
      }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    expect(await accessTokenLifespan(live.id, securityAdmin)).toBe(
      lifespan + 60
    );
    expect((await applyRows(live.id)).at(-1)).toMatchObject({
      operation_id: APPLY,
      operation_class: 'security',
      outcome: 'succeeded',
    });
  });

  // Acceptance criterion 9 of #555.
  it('writes an audit row that names both realms and the selected paths', async () => {
    const { live, sandbox } = await paired('india');
    const securityAdmin = await adminOf([
      { realmId: live.id, role: 'security-admin' },
      { realmId: sandbox.id, role: 'viewer' },
    ]);
    const lifespan = await accessTokenLifespan(live.id, securityAdmin);
    await setPolicies(sandbox.id, {
      tokens: { accessTokenLifespanSeconds: Math.floor(lifespan / 2) },
      mail: { fromName: 'QAuth Sandbox' },
    });
    const select = ['/policies/mail/fromName'];

    const { plan: planned } = await plan(
      live.id,
      securityAdmin,
      sandbox.id,
      select
    );
    expect(
      planned.changes.map(({ path, environmentBound, selected }) => [
        path,
        environmentBound,
        selected,
      ])
    ).toEqual([
      ['tokens.accessTokenLifespanSeconds', false, false],
      ['mail.fromName', true, true],
    ]);
    expect(planned.withheld.map((entry) => entry.path)).toEqual([CEILING]);

    const filed = await file(
      live.id,
      securityAdmin,
      sandbox.id,
      planned.digest,
      select
    );
    expect((await approve(live.id, filed.id, securityAdmin)).status).toBe(
      'approved'
    );
    const rowsBefore = (await auditRows(live.id)).length;
    const applied = await apply(
      live.id,
      securityAdmin,
      sandbox.id,
      planned.digest,
      {
        approvalId: filed.id,
        select,
      }
    );
    expect(applied.statusCode, applied.body).toBe(200);

    const rows = (await auditRows(live.id)).slice(rowsBefore);
    expect(rows.map(({ operation_id: id }) => id)).toEqual([APPLY]);
    const diff = defined(rows[0]).masked_diff as {
      after: {
        import: {
          digest: string;
          realmId: string;
          source: { type: string; realmId: string; select: string[] };
          withheldCount: number;
        };
      };
    };
    expect(diff.after.import).toMatchObject({
      digest: planned.digest,
      realmId: live.id,
      source: { type: 'sandbox', realmId: sandbox.id, select },
      withheldCount: 1,
    });
    // How many it withheld, not which: those paths are the sandbox's.
    expect(JSON.stringify(rows[0])).not.toContain(CEILING);
  });
});
