import { randomUUID } from 'node:crypto';

import { createRealmKey } from '@qauth-labs/fastify-plugin-signer';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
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
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  provisionRealmKeys,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { plantTree } from '../testing/planted-trees';
import { ageAdminAccount } from '../testing/two-admin';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * APPLYING A REALM-FILE IMPORT (#531, ADR-019 Decisions 7 and 11), against a
 * real Postgres and Redis: `POST /admin/v1-rc.0/realms/{realmId}/imports/apply`
 * applies the plan the dry run answered, named by its digest, in one
 * transaction, authorized change by change; a plan with a security change
 * needs an approval, a second admin's where the realm makes one mandatory.
 * One test per acceptance criterion of #531, and of #1851: the import is held
 * to the limits of the single operations.
 *
 * The suite boots the real app with the admin listener and the server's own
 * operation registry, and captures every log line the server writes, to show
 * that a client secret the import made reaches none.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const APPLY = 'realms.imports.apply';
/** Enables every ML-DSA set for plain tokens (#1241); hybrid signing stays off, as the harness sets it. */
const MODE = { SIGNING_ALGORITHM_MODE: 'ecdsa-p384+ml-dsa-87' };

/** A client secret hash the tests store: it must never come back. */
const SECRET_HASH = `$argon2id$v=19$m=19456,t=2,p=1$${'c2FsdC1vZi10aGUtdGVzdA'}$never-applied-${randomUUID()}`;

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

type RealmFile = {
  realm: string;
  policies?: Record<string, Record<string, unknown>>;
  clients?: Record<string, unknown>[];
} & Record<string, unknown>;

interface PlanBody {
  realmId: string;
  baseVersion: number;
  digest: string;
  class: 'write' | 'security';
  approvalRequired: boolean;
  changes: {
    section: string;
    key: string | null;
    path: string;
    op: 'create' | 'update' | 'delete';
    class: 'write' | 'security';
  }[];
}

interface ApplyBody extends PlanBody {
  createdClientSecrets: {
    id: string;
    client_id: string;
    clientSecret: string;
  }[];
}

interface AuditRow {
  operation_id: string;
  operation_class: string;
  effects: string[];
  outcome: string;
  masked_diff: unknown;
}

describe('applying a realm-file import (#531, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;
  /** Every line the server logged, at every level. */
  const logged: string[] = [];

  /** Boot on the suite's databases, with the approval factor of the modules this boot loads. */
  async function boot(): Promise<void> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        ...MODE,
      },
      {
        // The server's own operation registry and admin routes.
        adminListener: async () => ({}),
        logStream: { write: (line) => logged.push(line) },
        logLevel: 'debug',
      }
    );
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
  }

  beforeAll(async () => {
    if (!dockerUp) return;
    await boot();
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

  /** A realm of the test's own, with its keys. */
  async function tenant(name: string): Promise<{ id: string; name: string }> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return { id: realm.id, name };
  }

  type Admin = Awaited<ReturnType<typeof adminOf>>;

  /** An operator-realm admin of `realmId` with `role`: its token and its account as an approver. */
  async function adminOf(
    realmId: string,
    role: 'viewer' | 'editor' | 'security-admin',
    scope = ALL_ADMIN_SCOPES
  ) {
    const operator = await operatorRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: operator.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realmId,
      createdBy: null,
    });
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

  /** The realm's own realm file, as realms.export answers it. */
  async function exported(realmId: string, by: Admin): Promise<RealmFile> {
    const response = await send(
      'GET',
      `${realmPath(realmId)}/realm-file`,
      by.token
    );
    expect(response.statusCode, response.body).toBe(200);
    return response.json<RealmFile>();
  }

  /** The dry run of `file`, which must answer a plan. */
  async function plan(
    realmId: string,
    by: Admin,
    file: RealmFile,
    prune = false
  ) {
    const response = await send(
      'POST',
      `${realmPath(realmId)}/imports`,
      by.token,
      {
        mode: 'dry-run',
        prune,
        file,
      }
    );
    expect(response.statusCode, response.body).toBe(200);
    return response.json<PlanBody>();
  }

  /** The body of an apply of `file` whose dry run answered `digest`. */
  const applyBody = (file: RealmFile, digest: string, prune = false) => ({
    mode: 'apply',
    prune,
    file,
    planDigest: digest,
  });

  /** The apply of `file` against `digest`, If-Match naming it, with the approval when given. */
  async function apply(
    realmId: string,
    by: Admin,
    file: RealmFile,
    digest: string,
    options: { approvalId?: string; prune?: boolean } = {}
  ): Promise<LightMyRequestResponse> {
    return send(
      'POST',
      `${realmPath(realmId)}/imports/apply`,
      by.token,
      applyBody(file, digest, options.prune),
      {
        'if-match': `"${digest}"`,
        ...(options.approvalId === undefined
          ? {}
          : { 'qauth-approval': options.approvalId }),
      }
    );
  }

  /** File the approval of the apply of `file` against `digest`, as `requester`. */
  async function file(
    realmId: string,
    requester: Admin,
    realmFile: RealmFile,
    digest: string,
    prune = false
  ) {
    const filed = await send(
      'POST',
      `${realmPath(realmId)}/approvals`,
      requester.token,
      {
        operation: APPLY,
        body: applyBody(realmFile, digest, prune),
        reason: 'Promote the reviewed realm file of ticket OPS-531.',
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
      `SELECT operation_id, operation_class, effects, outcome, masked_diff
         FROM admin_audit_log WHERE realm_id = $1 ORDER BY seq`,
      [realmId]
    );
    return rows;
  }

  /** The text of every row of `table` that belongs to the realm. */
  async function rowsText(table: string, realmId: string): Promise<string> {
    const { rows } = await app().dbPool.query<{ row: string }>(
      `SELECT t::text AS row FROM ${table} t WHERE t.realm_id = $1 ORDER BY t::text`,
      [realmId]
    );
    return rows.map((row) => row.row).join('\n');
  }

  /** What an import would change of the realm: its row, its clients and its events. */
  async function stored(realmId: string) {
    const { rows } = await app().dbPool.query<{ row: string }>(
      'SELECT r::text AS row FROM realms r WHERE r.id = $1',
      [realmId]
    );
    return {
      realm: rows.map((row) => row.row).join('\n'),
      clients: await rowsText('oauth_clients', realmId),
      events: await rowsText('events', realmId),
    };
  }

  /** The file `base` with the client `clientId` edited. */
  const editClient = (
    base: RealmFile,
    clientId: string,
    edit: (entry: Record<string, unknown>) => Record<string, unknown>
  ): RealmFile => ({
    ...base,
    clients: (base.clients ?? []).map((entry) =>
      entry['client_id'] === clientId ? edit(entry) : entry
    ),
  });

  // Acceptance criterion 1 of #531.
  it('applies display-only changes with qauth:admin:write and no approval', async () => {
    const realm = await tenant('alpha');
    await operatorClient(realm.id);
    const editor = await adminOf(
      realm.id,
      'editor',
      'qauth:admin:read qauth:admin:write'
    );
    const renamed = editClient(
      await exported(realm.id, editor),
      'portal',
      (entry) => ({
        ...entry,
        name: 'Customer portal',
        description: 'Where customers sign in',
      })
    );

    const planned = await plan(realm.id, editor, renamed);
    expect(planned).toMatchObject({ class: 'write', approvalRequired: false });
    expect(planned.changes.map(({ key, path, op }) => [key, path, op])).toEqual(
      [
        ['portal', 'name', 'update'],
        ['portal', 'description', 'update'],
      ]
    );

    const applied = await apply(realm.id, editor, renamed, planned.digest);
    expect(applied.statusCode, applied.body).toBe(200);
    expect(applied.headers['cache-control']).toBe('no-store');
    expect(applied.json<ApplyBody>()).toMatchObject({
      digest: planned.digest,
      createdClientSecrets: [],
    });
    const row = await app().repositories.oauthClients.findByClientId(
      realm.id,
      'portal'
    );
    expect(row).toMatchObject({
      name: 'Customer portal',
      description: 'Where customers sign in',
      clientSecretHash: SECRET_HASH,
    });
    expect((await auditRows(realm.id)).at(-1)).toMatchObject({
      operation_id: APPLY,
      operation_class: 'write',
      effects: [],
      outcome: 'succeeded',
    });
  });

  // Acceptance criterion 2 of #531.
  it('answers approval_required for a security change, then applies it once approved', async () => {
    const realm = await tenant('bravo');
    await operatorClient(realm.id);
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const widened = editClient(
      await exported(realm.id, securityAdmin),
      'portal',
      (entry) => ({
        ...entry,
        redirect_uris: [
          'https://portal.example.com/callback',
          'https://portal.example.com/other',
        ],
      })
    );
    const planned = await plan(realm.id, securityAdmin, widened);
    expect(planned).toMatchObject({
      class: 'security',
      approvalRequired: true,
    });
    const before = await stored(realm.id);

    const refused = await apply(
      realm.id,
      securityAdmin,
      widened,
      planned.digest
    );
    expect(refused.statusCode, refused.body).toBe(403);
    expect(refused.json()).toMatchObject({ code: 'approval_required' });
    expect(await stored(realm.id)).toEqual(before);

    const filed = await file(realm.id, securityAdmin, widened, planned.digest);
    expect(filed).toMatchObject({ status: 'pending', approvalsRequired: 1 });
    expect((await approve(realm.id, filed.id, securityAdmin)).status).toBe(
      'approved'
    );
    const applied = await apply(
      realm.id,
      securityAdmin,
      widened,
      planned.digest,
      {
        approvalId: filed.id,
      }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    const row = await app().repositories.oauthClients.findByClientId(
      realm.id,
      'portal'
    );
    expect(row?.redirectUris).toEqual([
      'https://portal.example.com/callback',
      'https://portal.example.com/other',
    ]);
    expect((await auditRows(realm.id)).at(-1)).toMatchObject({
      operation_id: APPLY,
      operation_class: 'security',
      effects: expect.arrayContaining(['import']),
      outcome: 'succeeded',
    });
  });

  it('ends the agent nodes of the clients it deletes and lowers, and its plan says how many (#1725)', async () => {
    const realm = await tenant('alpha');
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    for (const clientId of ['lowered', 'deleted', 'kept'])
      await operatorClient(realm.id, {
        clientId,
        isAgent: true,
        maxAgentMode: 'exec',
      });
    const exec = ['agent:exec'];
    const tree = await plantTree(app(), realm.id, {
      root: { client: 'kept', scope: exec },
      lowered: { client: 'lowered', under: 'root', scope: exec },
      'below lowered': { client: 'kept', under: 'lowered' },
      within: { client: 'lowered', under: 'root' },
      deleted: { client: 'deleted', under: 'root' },
    });
    const own = await plantTree(app(), realm.id, {
      'own root': { client: 'deleted' },
      'its child': { client: 'lowered', under: 'own root', scope: exec },
    });
    const wanted = editClient(
      await exported(realm.id, securityAdmin),
      'lowered',
      (entry) => ({ ...entry, max_agent_mode: 'readonly' })
    );
    wanted.clients = (wanted.clients ?? []).filter(
      (entry) => entry['client_id'] !== 'deleted'
    );

    const planned = await plan(realm.id, securityAdmin, wanted, true);

    // Two below `lowered`, one of `deleted`, and the two of its own tree once.
    expect(planned).toMatchObject({
      warnings: [expect.stringContaining('ends 5 live agent nodes at once')],
    });
    expect(await tree.left()).toHaveLength(5);

    const filed = await file(
      realm.id,
      securityAdmin,
      wanted,
      planned.digest,
      true
    );
    expect((await approve(realm.id, filed.id, securityAdmin)).status).toBe(
      'approved'
    );
    const applied = await apply(
      realm.id,
      securityAdmin,
      wanted,
      planned.digest,
      { approvalId: filed.id, prune: true }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    expect(await tree.left()).toEqual(['root', 'within']);
    expect((await tree.reasons()).sort()).toEqual([
      'agent_mode_lowered',
      'client_deleted',
    ]);
    expect(await own.left()).toEqual([]);
  });

  it('creates no client under the name of a resource, a QAuth audience or an account', async () => {
    const realm = await tenant('bravo');
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const account = await app().repositories.users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    await app().repositories.protectedResources.create(
      realm.id,
      'https://api.example.com',
      {
        scopes: [
          {
            scope: 'notes:read',
            text: { en: 'Read your notes' },
            sensitive: false,
          },
        ],
        anyClient: true,
        clientIds: [],
        accessTokenSigningAlg: null,
      }
    );
    const base = await exported(realm.id, securityAdmin);
    for (const clientId of [
      'https://api.example.com',
      'https://new.example.com',
      'urn:qauth:aud:admin:v1-rc.0',
      'urn:qauth:anything',
      account.id,
      account.id.toUpperCase(),
    ]) {
      const wanted: RealmFile = {
        ...base,
        resources: [
          ...((base['resources'] as Record<string, unknown>[] | undefined) ??
            []),
          {
            resource: 'https://new.example.com',
            scopes: [{ scope: 'files:read', text: { en: 'Read your files' } }],
            clients: 'any_client',
          },
        ],
        clients: [
          {
            client_id: clientId,
            name: 'Named like something else',
            grant_types: ['client_credentials'],
            response_types: [],
            scopes: ['notes:read'],
          },
        ],
      };
      const planned = await plan(realm.id, securityAdmin, wanted);
      const refused = await apply(
        realm.id,
        securityAdmin,
        wanted,
        planned.digest
      );
      expect(refused.statusCode, `${clientId}: ${refused.body}`).toBe(422);
      expect(refused.json()).toMatchObject({
        errors: [{ pointer: '/file/clients/0/client_id' }],
      });
    }
  });

  it('keeps a client suspended in the realm its file is imported into', async () => {
    const source = await tenant('bravo');
    const target = await tenant('charlie');
    const row = await operatorClient(source.id);
    await app().dbPool.query(
      'UPDATE oauth_clients SET suspended = true WHERE id = $1',
      [row.id]
    );
    const reader = await adminOf(source.id, 'security-admin');
    const securityAdmin = await adminOf(target.id, 'security-admin');
    const wanted = {
      ...(await exported(source.id, reader)),
      realm: target.name,
    };

    const planned = await plan(target.id, securityAdmin, wanted);
    const filed = await file(target.id, securityAdmin, wanted, planned.digest);
    expect((await approve(target.id, filed.id, securityAdmin)).status).toBe(
      'approved'
    );
    const applied = await apply(
      target.id,
      securityAdmin,
      wanted,
      planned.digest,
      {
        approvalId: filed.id,
      }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    expect(
      await app().repositories.oauthClients.findByClientId(target.id, 'portal')
    ).toMatchObject({ suspended: true, suspendedAt: expect.any(Number) });
    // And the file, planned again on either realm, changes nothing.
    expect((await plan(target.id, securityAdmin, wanted)).changes).toEqual([]);
  });

  // The identityProviders section (#714), on the database's own rules.
  it('creates, changes and prunes an identity provider with its mappers, and unlinks its accounts', async () => {
    const realm = await tenant('bravo-idp');
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const applyApproved = async (wanted: RealmFile, prune = false) => {
      const planned = await plan(realm.id, securityAdmin, wanted, prune);
      expect(planned).toMatchObject({
        class: 'security',
        approvalRequired: true,
      });
      const filed = await file(
        realm.id,
        securityAdmin,
        wanted,
        planned.digest,
        prune
      );
      expect((await approve(realm.id, filed.id, securityAdmin)).status).toBe(
        'approved'
      );
      const applied = await apply(
        realm.id,
        securityAdmin,
        wanted,
        planned.digest,
        {
          approvalId: filed.id,
          prune,
        }
      );
      expect(applied.statusCode, applied.body).toBe(200);
      return applied.json<
        ApplyBody & { secretsToSet: string[]; warnings: string[] }
      >();
    };
    const base = await exported(realm.id, securityAdmin);
    const field = {
      name: 'department',
      label: 'Department',
      help: null,
      type: 'text',
      required: false,
      editor: 'user',
      validators: [],
    };
    const corp = {
      alias: 'corp',
      display_name: 'Corp',
      // A public address, so the check of it needs no name to resolve.
      issuer: 'https://93.184.215.14',
      client_id: 'qauth',
      token_endpoint_auth_method: 'client_secret_basic',
      mappers: [
        {
          name: 'Second',
          definition: { claim: ['b'], attribute: 'department' },
        },
        {
          name: 'First',
          definition: { claim: ['a'], attribute: 'department' },
        },
      ],
    };
    const wanted = {
      ...base,
      policies: {
        ...base.policies,
        userProfile: { ...base.policies?.['userProfile'], fields: [field] },
      },
      identityProviders: [corp],
    };
    // An address the server may not call is refused before an approval is filed.
    const inside = {
      ...wanted,
      identityProviders: [{ ...corp, issuer: 'https://10.0.0.5' }],
    };
    const insidePlan = await plan(realm.id, securityAdmin, inside);
    const unreachable = await apply(
      realm.id,
      securityAdmin,
      inside,
      insidePlan.digest
    );
    expect(unreachable.statusCode, unreachable.body).toBe(422);
    expect(unreachable.body).toContain('/file/identityProviders/0/issuer');
    expect((await applyApproved(wanted)).secretsToSet).toEqual([
      'identityProviders.corp.client_secret',
    ]);
    const again = await exported(realm.id, securityAdmin);
    expect(again).toMatchObject({ identityProviders: [corp] });
    expect((await plan(realm.id, securityAdmin, wanted)).changes).toEqual([]);

    // The mappers swap places: the realm then applies them in the new order.
    const swapped = {
      ...wanted,
      identityProviders: [
        {
          ...corp,
          display_name: 'Corp SSO',
          mappers: [...corp.mappers].reverse(),
        },
      ],
    };
    await applyApproved(swapped);
    expect(await exported(realm.id, securityAdmin)).toMatchObject({
      identityProviders: swapped.identityProviders,
    });

    // An account links to it: the file may not change its issuer any more, and
    // a pruning import ends the link with the provider.
    const { id: userId } = await app().repositories.users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    await app().repositories.userCredentials.create({
      realmId: realm.id,
      userId,
      providerType: 'oidc_corp',
      externalSub: `import-${randomUUID()}`,
      credentialData: {
        kind: 'upstream',
        iss: 'https://93.184.215.14',
        verified: true,
      },
    });
    const moved = await send(
      'POST',
      `${realmPath(realm.id)}/imports`,
      securityAdmin.token,
      {
        mode: 'dry-run',
        file: {
          ...wanted,
          identityProviders: [{ ...corp, issuer: 'https://93.184.215.15' }],
        },
      }
    );
    expect(moved.statusCode, moved.body).toBe(422);
    expect(moved.body).toContain('/file/identityProviders/0/issuer');

    const pruned = await applyApproved(
      { ...wanted, identityProviders: [] },
      true
    );
    expect(pruned.warnings).toEqual([expect.stringContaining('corp')]);
    expect(await exported(realm.id, securityAdmin)).toMatchObject({
      identityProviders: [],
    });
    expect(await rowsText('events', realm.id)).toContain(
      'user.upstream_unlinked'
    );
    const { rows } = await app().dbPool.query(
      "SELECT 1 FROM user_credentials WHERE realm_id = $1 AND provider_type = 'oidc_corp'",
      [realm.id]
    );
    expect(rows).toEqual([]);
  });

  // Acceptance criterion 3 of #531.
  it('answers 409 plan_changed for a plan that changed between the dry run and the apply, and changes nothing', async () => {
    const realm = await tenant('charlie');
    await operatorClient(realm.id);
    const editor = await adminOf(realm.id, 'editor');
    const renamed = editClient(
      await exported(realm.id, editor),
      'portal',
      (entry) => ({
        ...entry,
        name: 'Customer portal',
      })
    );
    const planned = await plan(realm.id, editor, renamed);

    // Another admin changes the client meanwhile.
    await app().dbPool.query(
      `UPDATE oauth_clients SET description = 'Changed meanwhile' WHERE realm_id = $1 AND client_id = 'portal'`,
      [realm.id]
    );
    const before = await stored(realm.id);
    const refused = await apply(realm.id, editor, renamed, planned.digest);
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json()).toMatchObject({ code: 'plan_changed' });
    expect(await stored(realm.id)).toEqual(before);

    // An If-Match that names another plan than the body is a precondition failure.
    const mismatched = await send(
      'POST',
      `${realmPath(realm.id)}/imports/apply`,
      editor.token,
      applyBody(renamed, (await plan(realm.id, editor, renamed)).digest),
      { 'if-match': `"${planned.digest}"` }
    );
    expect(mismatched.statusCode, mismatched.body).toBe(412);
    expect(await stored(realm.id)).toEqual(before);
  });

  // The client checks read a changed client as it will be stored: its own
  // token lifetime is no realm-file member, and stays the row's.
  it("refuses with 422 an environment change that leaves a client's own token lifetime longer than the realm's, and changes nothing", async () => {
    const realm = await tenant('kilo');
    // Two hours: within development's 8, beyond production's 15 minutes.
    await operatorClient(realm.id, {
      environment: 'development',
      accessTokenLifespanSeconds: 7200,
    });
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const promoted = editClient(
      await exported(realm.id, securityAdmin),
      'portal',
      (entry) => ({
        ...entry,
        environment: 'production',
      })
    );
    const planned = await plan(realm.id, securityAdmin, promoted);
    expect(planned.changes.map((change) => change.path)).toEqual([
      'environment',
    ]);

    const before = await stored(realm.id);
    const refused = await apply(
      realm.id,
      securityAdmin,
      promoted,
      planned.digest
    );
    expect(refused.statusCode, refused.body).toBe(422);
    expect(refused.body).toContain(
      'accessTokenLifespanSeconds is longer than the realm'
    );
    expect(await stored(realm.id)).toEqual(before);
  });

  // Acceptance criterion 4 of #531.
  it('refuses the whole import with 403 when the caller lacks the permission of one change', async () => {
    const realm = await tenant('delta');
    await operatorClient(realm.id);
    // An editor holds clients.write, not clients.security, whatever its scopes.
    const editor = await adminOf(realm.id, 'editor');
    const mixed = editClient(
      await exported(realm.id, editor),
      'portal',
      (entry) => ({
        ...entry,
        name: 'Customer portal',
        redirect_uris: [
          'https://portal.example.com/callback',
          'https://portal.example.com/other',
        ],
      })
    );
    const planned = await plan(realm.id, editor, mixed);
    expect(
      planned.changes.map(({ path, class: kind }) => [path, kind])
    ).toEqual([
      ['name', 'write'],
      ['redirect_uris', 'security'],
    ]);
    const before = await stored(realm.id);

    const refused = await apply(realm.id, editor, mixed, planned.digest);
    expect(refused.statusCode, refused.body).toBe(403);
    expect(refused.json<{ code: string }>().code).not.toBe('approval_required');
    expect(await stored(realm.id)).toEqual(before);
  });

  it('holds a change of a client that obtains admin tokens to the authority over admins', async () => {
    const realm = await operatorRealm();
    await operatorClient(realm.id, {
      clientId: 'console',
      scopes: ['openid', 'qauth:admin:read'],
    });
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const { BUILT_IN_ROLES } = await import('./helpers/admin-roles');
    const customAdmin = async (
      name: string,
      permissionIds: readonly string[]
    ): Promise<Admin> => {
      const role = await app().repositories.adminRoles.create({
        realmId: realm.id,
        name,
        permissionIds: [
          ...BUILT_IN_ROLES['security-admin'].permissionIds.filter(
            (id) => !id.startsWith('admin')
          ),
          ...permissionIds,
        ],
      });
      const userId = (
        await app().repositories.users.create(
          { realmId: realm.id },
          testPrimaryCredential()
        )
      ).id;
      await app().repositories.adminGrants.create({
        userId,
        role: { kind: 'custom', roleId: role.id },
        targetRealmId: realm.id,
        createdBy: null,
      });
      const token = await signBoundAccessToken(app(), realm, {
        sub: userId,
        clientId: 'admin-console',
        aud: ADMIN,
        scope: ALL_ADMIN_SCOPES,
      });
      return {
        userId,
        token,
        approver: { realmId: realm.id, accountId: userId },
      };
    };
    const edited = editClient(
      await exported(realm.id, securityAdmin),
      'console',
      (entry) => ({
        ...entry,
        redirect_uris: [
          'https://portal.example.com/callback',
          'https://other.example.com/callback',
        ],
      })
    );
    const planned = await plan(realm.id, securityAdmin, { ...edited });
    expect(planned.changes.map((change) => change.path)).toEqual([
      'redirect_uris',
    ]);
    const before = await stored(realm.id);

    for (const by of [
      await customAdmin('client-manager', []),
      await customAdmin('lesser-admin', ['admins.security']),
    ]) {
      const filed = await send(
        'POST',
        `${realmPath(realm.id)}/approvals`,
        by.token,
        {
          operation: APPLY,
          body: applyBody(edited, planned.digest),
        }
      );
      expect(filed.statusCode, filed.body).toBe(403);
      const refused = await apply(realm.id, by, edited, planned.digest);
      expect(refused.statusCode, refused.body).toBe(403);
      expect(refused.json<{ code: string }>().code).not.toBe(
        'approval_required'
      );
    }
    expect((await stored(realm.id)).clients).toBe(before.clients);
    // An import that changes no such client is filed without admins.security.
    const importer = await customAdmin('importer', []);
    await operatorClient(realm.id);
    const other = editClient(
      await exported(realm.id, importer),
      'portal',
      (entry) => ({
        ...entry,
        redirect_uris: [
          'https://portal.example.com/callback',
          'https://other.example.com/callback',
        ],
      })
    );
    await file(
      realm.id,
      importer,
      other,
      (await plan(realm.id, importer, other)).digest
    );
    // One that holds what every other admin holds files it.
    await file(realm.id, securityAdmin, edited, planned.digest);
  });

  // Acceptance criterion 5 of #531.
  it('rolls back every earlier change when the last one fails', async () => {
    const realm = await tenant('echo');
    await operatorClient(realm.id);
    await operatorClient(realm.id, { clientId: 'zz-last', name: 'Last' });
    const editor = await adminOf(realm.id, 'editor');
    const base = await exported(realm.id, editor);
    const minLength =
      (base.policies?.['password']?.['minLength'] as number) + 1;
    const changed: RealmFile = {
      ...editClient(
        editClient(base, 'portal', (entry) => ({
          ...entry,
          name: 'Customer portal',
        })),
        'zz-last',
        (entry) => ({ ...entry, name: 'Renamed last' })
      ),
      policies: {
        ...base.policies,
        password: { ...base.policies?.['password'], minLength },
      },
    };
    const planned = await plan(realm.id, editor, changed);
    expect(
      planned.changes.map(({ section, key, path }) => [section, key, path])
    ).toEqual([
      ['policies', null, 'password.minLength'],
      ['clients', 'portal', 'name'],
      ['clients', 'zz-last', 'name'],
    ]);
    const before = await stored(realm.id);

    // The database refuses the last write, after the policies and portal.
    await app().dbPool.query(`
      CREATE FUNCTION e2e_refuse_last_client() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'e2e: last client refused'; END $$;
      CREATE TRIGGER e2e_refuse_last_client BEFORE UPDATE ON oauth_clients
        FOR EACH ROW WHEN (NEW.client_id = 'zz-last')
        EXECUTE FUNCTION e2e_refuse_last_client();
    `);
    try {
      const failed = await apply(realm.id, editor, changed, planned.digest);
      expect(failed.statusCode, failed.body).toBe(500);
    } finally {
      await app().dbPool.query(`
        DROP TRIGGER e2e_refuse_last_client ON oauth_clients;
        DROP FUNCTION e2e_refuse_last_client();
      `);
    }
    expect(await stored(realm.id)).toEqual(before);
    expect((await plan(realm.id, editor, changed)).digest).toBe(planned.digest);
  });

  // Acceptance criterion 6 of #531.
  it("answers a new client's secret once, and no log line, audit row or event holds it", async () => {
    const realm = await tenant('foxtrot');
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const withClient: RealmFile = {
      realm: realm.name,
      clients: [
        {
          client_id: 'billing',
          name: 'Billing',
          grant_types: ['client_credentials'],
          // A file's default is ['code'], which only authorization_code takes.
          response_types: [],
          scopes: ['billing:read'],
        },
      ],
    };
    const planned = await plan(realm.id, securityAdmin, withClient);
    expect(planned.changes.map(({ key, op }) => [key, op])).toEqual([
      ['billing', 'create'],
    ]);
    const filed = await file(
      realm.id,
      securityAdmin,
      withClient,
      planned.digest
    );
    expect((await approve(realm.id, filed.id, securityAdmin)).status).toBe(
      'approved'
    );
    logged.length = 0;

    const applied = await apply(
      realm.id,
      securityAdmin,
      withClient,
      planned.digest,
      {
        approvalId: filed.id,
      }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    const [created] = applied.json<ApplyBody>().createdClientSecrets;
    assert.isDefined(created);
    expect(created).toMatchObject({ client_id: 'billing' });
    expect(created.clientSecret).toMatch(/^[0-9a-f]{64}$/);

    const row = await app().repositories.oauthClients.findByClientId(
      realm.id,
      'billing'
    );
    expect(row).toMatchObject({
      id: created.id,
      developerId: null,
      provisionedByOperator: true,
      enabled: true,
    });
    expect(row?.clientSecretHash).not.toContain(created.clientSecret);
    expect(
      await app().passwordHasher.verifyPassword(
        row?.clientSecretHash ?? '',
        created.clientSecret
      )
    ).toBe(true);

    expect(logged.length).toBeGreaterThan(0);
    expect(logged.join('\n')).not.toContain(created.clientSecret);
    const audit = await rowsText('admin_audit_log', realm.id);
    expect(audit).not.toContain(created.clientSecret);
    expect(await rowsText('events', realm.id)).not.toContain(
      created.clientSecret
    );
    expect(await rowsText('admin_approvals', realm.id)).not.toContain(
      created.clientSecret
    );

    // Never answered again: the dry run plans nothing, and shows no secret.
    const again = await send(
      'POST',
      `${realmPath(realm.id)}/imports`,
      securityAdmin.token,
      {
        mode: 'dry-run',
        file: withClient,
      }
    );
    expect(again.json<PlanBody>().changes).toEqual([]);
    expect(again.body).not.toContain(created.clientSecret);
  });

  // Acceptance criterion 7 of #531.
  it('leaves the second plan of the same file empty, and its apply changes nothing', async () => {
    const realm = await tenant('golf');
    await operatorClient(realm.id);
    const editor = await adminOf(realm.id, 'editor');
    const renamed = editClient(
      await exported(realm.id, editor),
      'portal',
      (entry) => ({
        ...entry,
        name: 'Customer portal',
      })
    );
    const first = await plan(realm.id, editor, renamed);
    expect(
      (await apply(realm.id, editor, renamed, first.digest)).statusCode
    ).toBe(200);

    const second = await plan(realm.id, editor, renamed);
    expect(second.changes).toEqual([]);
    const before = await stored(realm.id);
    const applied = await apply(realm.id, editor, renamed, second.digest);
    expect(applied.statusCode, applied.body).toBe(200);
    expect(applied.json<ApplyBody>()).toMatchObject({
      changes: [],
      createdClientSecrets: [],
    });
    expect(await stored(realm.id)).toEqual(before);
    expect((await auditRows(realm.id)).at(-1)).toMatchObject({
      operation_id: APPLY,
      operation_class: 'read',
      outcome: 'succeeded',
    });
  });

  // Acceptance criterion 8 of #531.
  it('plans nothing for an export imported as a dry run into the same realm', async () => {
    const realm = await tenant('hotel');
    await operatorClient(realm.id);
    await operatorClient(realm.id, {
      clientId: 'reports',
      name: 'Reports',
      redirectUris: [],
      grantTypes: ['client_credentials'],
      responseTypes: [],
      scopes: ['reports:read'],
      environment: 'staging',
    });
    const viewer = await adminOf(realm.id, 'viewer', 'qauth:admin:read');
    const exportedFile = await exported(realm.id, viewer);

    expect((await plan(realm.id, viewer, exportedFile)).changes).toEqual([]);
    expect((await plan(realm.id, viewer, exportedFile, true)).changes).toEqual(
      []
    );
  });

  // Acceptance criterion 9 of #531.
  it('needs both approvals where the realm requires a second admin for any change', async () => {
    const realm = await tenant('india');
    await operatorClient(realm.id);
    const current = await app().policyStore.get(realm.id);
    await app().policyStore.update(
      realm.id,
      { admin: { twoAdminMandatoryOperations: ['clients.delete'] } },
      { expectedVersion: current?.version ?? 0 }
    );
    const requester = await adminOf(realm.id, 'security-admin');
    const second = await adminOf(realm.id, 'security-admin');
    await ageAdminAccount(app().dbPool, second.userId);

    const widened = editClient(
      await exported(realm.id, requester),
      'portal',
      (entry) => ({
        ...entry,
        redirect_uris: [
          'https://portal.example.com/callback',
          'https://portal.example.com/other',
        ],
      })
    );
    const planned = await plan(realm.id, requester, widened);
    const filed = await file(realm.id, requester, widened, planned.digest);
    expect(filed).toMatchObject({ status: 'pending', approvalsRequired: 2 });

    // The requester's own approval is not enough.
    expect((await approve(realm.id, filed.id, requester)).status).toBe(
      'pending'
    );
    const early = await apply(realm.id, requester, widened, planned.digest, {
      approvalId: filed.id,
    });
    expect(early.statusCode, early.body).toBe(403);
    expect(early.json()).toMatchObject({ code: 'approval_required' });

    expect((await approve(realm.id, filed.id, second)).status).toBe('approved');
    const applied = await apply(realm.id, requester, widened, planned.digest, {
      approvalId: filed.id,
    });
    expect(applied.statusCode, applied.body).toBe(200);
  });

  /**
   * The digest of the plan of `wanted`, as a caller that planned it before a
   * limit refused it has it: the dry run answers none.
   */
  async function digestOf(
    realm: { id: string; name: string },
    wanted: RealmFile
  ): Promise<string> {
    // Imported here: each boot resets the modules.
    const [{ parsedFileOf }, { planImport }, { readImportState }] =
      await Promise.all([
        import('./admin/imports/request-plan'),
        import('./admin/imports/plan'),
        import('./admin/imports/state'),
      ]);
    const state = await readImportState(
      app(),
      realm,
      { systemClientId: 'system', isCimdClientId: () => false },
      undefined
    );
    return planImport(state, parsedFileOf({ file: wanted })).digest;
  }

  /** The import of `wanted` is refused at `pointers`, planned or applied, and stores nothing. */
  async function expectRefused(
    realm: { id: string; name: string },
    by: Admin,
    wanted: RealmFile,
    pointers: string[]
  ): Promise<void> {
    const everything = async () => ({
      ...(await stored(realm.id)),
      resources: await rowsText('protected_resources', realm.id),
    });
    const before = await everything();
    const planned = await send(
      'POST',
      `${realmPath(realm.id)}/imports`,
      by.token,
      { mode: 'dry-run', file: wanted }
    );
    const applied = await apply(
      realm.id,
      by,
      wanted,
      await digestOf(realm, wanted)
    );
    for (const refused of [planned, applied]) {
      expect(refused.statusCode, refused.body).toBe(422);
      expect(refused.json()).toMatchObject({
        code: 'unprocessable_content',
        errors: pointers.map((pointer) => ({ pointer })),
      });
    }
    expect(await everything()).toEqual(before);
  }

  // Acceptance criteria 1 and 2 of #1851.
  it('refuses a client with a value clients.create refuses, planned or applied, and stores nothing', async () => {
    const realm = await tenant('lima');
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const client = {
      client_id: 'app',
      name: 'App',
      grant_types: ['authorization_code'],
      redirect_uris: ['https://app.example.com/callback'],
      scopes: ['openid'],
    };
    const many = (prefix: string) =>
      Array.from({ length: 51 }, (_, index) => `${prefix}${index}`);
    for (const [members, pointer] of [
      [{ scopes: many('files:') }, '/file/clients/0/scopes'],
      [{ scopes: ['openid', 'read files'] }, '/file/clients/0/scopes/1'],
      [
        { redirect_uris: many('https://app.example.com/') },
        '/file/clients/0/redirect_uris',
      ],
    ] as const) {
      await expectRefused(
        realm,
        securityAdmin,
        { realm: realm.name, clients: [{ ...client, ...members }] },
        [pointer]
      );
    }
  });

  // Acceptance criterion of #1741: who may report on agents is an operator's word.
  it('plans an event_audiences entry as a security change, and stores it, a spawn_allowlist and registered_rights once approved (#1741)', async () => {
    const realm = await tenant('reporting');
    await operatorClient(realm.id);
    await operatorClient(realm.id, {
      clientId: 'lead',
      name: 'Lead',
      isAgent: true,
      maxAgentMode: 'readonly',
    });
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const from = await exported(realm.id, securityAdmin);
    const event_audiences = ['https://notes.example.com/api'];
    const reporting = editClient(from, 'portal', (entry) => ({
      ...entry,
      event_audiences,
    }));
    expect(await plan(realm.id, securityAdmin, reporting)).toMatchObject({
      class: 'security',
      approvalRequired: true,
      changes: [
        {
          key: 'portal',
          path: 'event_audiences',
          class: 'security',
          effects: ['token-content'],
          permissions: ['clients.security'],
        },
      ],
    });

    const registered_rights = { github: { actions: ['contents:read'] } };
    const wanted = editClient(reporting, 'lead', (entry) => ({
      ...entry,
      spawn_allowlist: ['lead'],
      registered_rights,
    }));
    const planned = await plan(realm.id, securityAdmin, wanted);
    const before = await stored(realm.id);
    const refused = await apply(
      realm.id,
      securityAdmin,
      wanted,
      planned.digest
    );
    expect(refused.statusCode, refused.body).toBe(403);
    expect(await stored(realm.id)).toEqual(before);

    const filed = await file(realm.id, securityAdmin, wanted, planned.digest);
    await approve(realm.id, filed.id, securityAdmin);
    const applied = await apply(
      realm.id,
      securityAdmin,
      wanted,
      planned.digest,
      { approvalId: filed.id }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    const clientOf = (clientId: string) =>
      app().repositories.oauthClients.findByClientId(realm.id, clientId);
    expect(await clientOf('portal')).toMatchObject({
      eventAudiences: event_audiences,
    });
    expect(await clientOf('lead')).toMatchObject({
      spawnAllowlist: ['lead'],
      registeredRights: registered_rights,
    });
    // The file the realm then exports is the one it was given.
    expect((await plan(realm.id, securityAdmin, wanted)).changes).toEqual([]);
  });

  // Acceptance criterion 4 of #1851.
  it('renames a client that holds more scopes than clients.create takes', async () => {
    const realm = await tenant('mike');
    const scopes = Array.from({ length: 60 }, (_, index) => `files:${index}`);
    await operatorClient(realm.id, { scopes });
    const editor = await adminOf(realm.id, 'editor');
    const renamed = editClient(
      await exported(realm.id, editor),
      'portal',
      (entry) => ({ ...entry, name: 'Customer portal' })
    );
    const planned = await plan(realm.id, editor, renamed);
    expect(planned.changes.map(({ path }) => path)).toEqual(['name']);
    const applied = await apply(realm.id, editor, renamed, planned.digest);
    expect(applied.statusCode, applied.body).toBe(200);
    const row = await app().repositories.oauthClients.findByClientId(
      realm.id,
      'portal'
    );
    expect(row?.name).toBe('Customer portal');
    expect(row?.scopes).toHaveLength(60);
  });

  // Acceptance criterion 3 of #1851.
  it('refuses a resource whose algorithm the realm holds no key of, and applies the same file once it does', async () => {
    const realm = await tenant('november');
    const wanted: RealmFile = {
      realm: realm.name,
      resources: [
        {
          resource: 'https://notes.example.com',
          scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' } }],
          clients: 'any_client',
          access_token_signing_alg: 'ML-DSA-65',
        },
      ],
    };
    const before = await adminOf(realm.id, 'security-admin');
    await expectRefused(realm, before, wanted, [
      '/file/resources/0/access_token_signing_alg',
    ]);

    // The key, as `keys:create` makes it. A server reads a realm's key list
    // at most once a minute: one that starts now sees it.
    await createRealmKey(
      {
        db: app().db,
        kekEnv: process.env,
        warn: () => undefined,
        enabledSignatureAlgorithms: ['EdDSA', 'ML-DSA-65'],
        hybridSigning: false,
      },
      {
        realmName: realm.name,
        purpose: 'ml_dsa_token_signing',
        algorithm: 'ML-DSA-65',
      }
    );
    await booted?.close();
    await boot();

    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const planned = await plan(realm.id, securityAdmin, wanted);
    const filed = await file(realm.id, securityAdmin, wanted, planned.digest);
    expect((await approve(realm.id, filed.id, securityAdmin)).status).toBe(
      'approved'
    );
    const applied = await apply(
      realm.id,
      securityAdmin,
      wanted,
      planned.digest,
      { approvalId: filed.id }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    expect(
      await app().repositories.protectedResources.findByResource(
        realm.id,
        'https://notes.example.com'
      )
    ).toMatchObject({ accessTokenSigningAlg: 'ML-DSA-65' });
  }, 240_000);

  // Acceptance criterion 10 of #531.
  it('writes one audit row that lists every change and masks every secret', async () => {
    const realm = await tenant('juliet');
    await operatorClient(realm.id);
    await operatorClient(realm.id, { clientId: 'retired', name: 'Retired' });
    const securityAdmin = await adminOf(realm.id, 'security-admin');
    const base = await exported(realm.id, securityAdmin);
    const minLength =
      (base.policies?.['password']?.['minLength'] as number) + 1;
    const changed: RealmFile = {
      ...base,
      policies: {
        ...base.policies,
        password: { ...base.policies?.['password'], minLength },
      },
      clients: [
        ...(base.clients ?? [])
          .filter((entry) => entry['client_id'] === 'portal')
          .map((entry) => ({ ...entry, name: 'Customer portal' })),
        {
          client_id: 'billing',
          name: 'Billing',
          grant_types: ['client_credentials'],
          // A file's default is ['code'], which only authorization_code takes.
          response_types: [],
          scopes: ['billing:read'],
        },
      ],
    };
    const planned = await plan(realm.id, securityAdmin, changed, true);
    const expected = planned.changes.map(({ section, key, path, op }) => ({
      section,
      key,
      path,
      op,
    }));
    expect(expected).toEqual([
      {
        section: 'policies',
        key: null,
        path: 'password.minLength',
        op: 'update',
      },
      { section: 'clients', key: 'billing', path: '', op: 'create' },
      { section: 'clients', key: 'portal', path: 'name', op: 'update' },
      { section: 'clients', key: 'retired', path: '', op: 'delete' },
    ]);
    const filed = await file(
      realm.id,
      securityAdmin,
      changed,
      planned.digest,
      true
    );
    expect((await approve(realm.id, filed.id, securityAdmin)).status).toBe(
      'approved'
    );
    const rowsBefore = (await auditRows(realm.id)).length;

    const applied = await apply(
      realm.id,
      securityAdmin,
      changed,
      planned.digest,
      {
        approvalId: filed.id,
        prune: true,
      }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    const secret = defined(
      applied.json<ApplyBody>().createdClientSecrets[0]
    ).clientSecret;

    const rows = (await auditRows(realm.id)).slice(rowsBefore);
    expect(rows.map(({ operation_id: id }) => id)).toEqual([APPLY]);
    const [row] = rows;
    assert.isDefined(row);
    const diff = row.masked_diff as {
      after: {
        import: {
          digest: string;
          changes: Record<string, unknown>[];
          clientsGivenASecret: string[];
        };
      };
    };
    expect(diff.after.import.digest).toBe(planned.digest);
    expect(
      diff.after.import.changes.map(({ section, key, path, op }) => ({
        section,
        key,
        path,
        op,
      }))
    ).toEqual(expected);
    expect(diff.after.import.clientsGivenASecret).toEqual(['billing']);
    const text = JSON.stringify(row);
    expect(text).not.toContain(secret);
    expect(text).not.toContain(SECRET_HASH);
    expect(text).not.toMatch(/\$argon2/);
  });
});
