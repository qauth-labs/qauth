import { createServer } from 'node:net';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import {
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  type JWK,
} from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { ADMIN_LISTENER_ENVIRONMENT } from '../testing/admin-dpop';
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
  provisionRealmKeys,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { ageAdminAccount } from '../testing/two-admin';

/**
 * `@qauth-labs/admin` AGAINST A RUNNING SERVER (#669, ADR-018 §6, ADR-019
 * Decision 7), with a real Postgres and Redis: the auth server listens on a
 * port of its own for its token endpoint, and its admin listener on another,
 * at the URL ADMIN_API_BASE_URL names. The SDK is loaded by its path
 * (`libs/sdk/admin/src/index.ts`), since an app may not depend on an SDK,
 * and reaches both over real HTTP with `fetch`, as a CI job does. One test per
 * acceptance criterion of #669 that needs a server; the SDK's unit tests cover
 * the rest against a fake.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..');
/** A client secret hash the seeded client stores. */
const SECRET_HASH = `$argon2id$v=19$m=19456,t=2,p=1$${'c2FsdC1vZi10aGUtdGVzdA'}$seeded`;

/** The part of an admin call's outcome the suite reads. */
interface Outcome {
  readonly kind: 'done' | 'pendingApproval';
  readonly status?: number;
  readonly data?: unknown;
  readonly approval?: {
    readonly id: string;
    readonly status: string;
    readonly approvalUrl: string;
  };
  retry?(): Promise<Outcome>;
}

type Operation = (
  request: Record<string, unknown>,
  init?: Record<string, unknown>
) => Promise<Outcome>;

/** The part of the SDK's client the suite calls. */
interface AdminClient {
  readonly realms: {
    readonly list: Operation;
    readonly export: Operation;
    readonly imports: { readonly plan: Operation; readonly apply: Operation };
  };
  waitForApproval(
    approvalId: string,
    options: { realmId: string; timeoutMs?: number; intervalMs?: number }
  ): Promise<{ readonly id: string; readonly status: string }>;
}

/** The SDK's root entry (`exports["."]` of its package.json). */
interface AdminSdkModule {
  createAdminClient(options: {
    baseUrl: string;
    auth: Record<string, unknown>;
    fetch?: (url: string, init: RequestInit) => Promise<Response>;
  }): AdminClient;
}

async function loadAdminSdk(): Promise<AdminSdkModule> {
  const entry = pathToFileURL(
    join(REPO_ROOT, 'libs', 'sdk', 'admin', 'src', 'index.ts')
  ).href;
  return (await import(/* @vite-ignore */ entry)) as AdminSdkModule;
}

/** A free TCP port on this host. */
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  if (address === null || typeof address === 'string')
    throw new Error('no port');
  return address.port;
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

describe('@qauth-labs/admin against a running server (#669, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let sdk: AdminSdkModule;
  let factor: TestApprovalFactor;
  /** The operator realm's issuer: the auth server's public listener. */
  let issuer = '';
  /** The admin listener's URL, as ADMIN_API_BASE_URL names it. */
  let adminUrl = '';

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    const [port, adminPort] = [await freePort(), await freePort()];
    issuer = `http://localhost:${port}`;
    adminUrl = `http://127.0.0.1:${adminPort}`;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        JWT_ISSUER: issuer,
        ADMIN_API_BASE_URL: adminUrl,
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
    await booted.app.listen({ host: 'localhost', port });
    await booted.admin?.listen({ host: '127.0.0.1', port: adminPort });
    sdk = await loadAdminSdk();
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
    factor = createTestApprovalFactor();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function operatorRealm(): Promise<{ id: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.isOperator) throw new Error('operator realm missing');
    return { id: realm.id };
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

  /** A client of `realmId` as the seed manifest or the admin API stores it. */
  async function operatorClient(realmId: string) {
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
    } as Parameters<
      FastifyInstance['repositories']['oauthClients']['create']
    >[0]);
  }

  /**
   * A service account of the operator realm with `role` on `realmId` (every
   * realm when `null`), as the host's `service-accounts create` makes one, and
   * its private key: the public half is in its client's key set.
   */
  async function serviceAccount(
    realmId: string | null,
    role: 'viewer' | 'security-admin',
    name = 'ci-admin-sdk'
  ): Promise<{ clientId: string; privateKey: JWK }> {
    const operator = await operatorRealm();
    const { privateKey, publicKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    const created = await app().repositories.serviceAccounts.create({
      realmId: operator.id,
      name,
      clientId: name,
      jwks: { keys: [{ ...(await exportJWK(publicKey)), kid: 'sa-1' }] },
      createdBy: null,
    });
    await app().repositories.adminGrants.create({
      userId: created.userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realmId,
      createdBy: null,
    });
    return {
      clientId: name,
      privateKey: {
        ...(await exportJWK(privateKey)),
        alg: 'ES256',
        kid: 'sa-1',
      },
    };
  }

  /** A human admin of the operator realm who may approve on `realmId`. */
  async function humanApprover(realmId: string) {
    const operator = await operatorRealm();
    const accountId = (
      await app().repositories.users.create(
        { realmId: operator.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId: accountId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: realmId,
      createdBy: null,
    });
    // Held long before the request, as the two-admin rule asks of an approver.
    await ageAdminAccount(app().dbPool, accountId);
    return { realmId: operator.id, accountId };
  }

  /** Give `approvalId` the approver's approval with the test factor, as the approval page does. */
  async function approve(
    realmId: string,
    approvalId: string,
    approver: { realmId: string; accountId: string }
  ) {
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      factor.factor,
      decision
    );
    return engine.completeApproval(app(), factor.factor, {
      ...decision,
      response: factor.answer(challenge, approver),
    });
  }

  /** A client of the SDK for the service account, and every request it sends. */
  function adminClient(
    account: { clientId: string; privateKey: JWK },
    scopes: string[]
  ) {
    const sent: {
      url: string;
      headers: Headers;
      status: number;
      body: string;
    }[] = [];
    const client = sdk.createAdminClient({
      baseUrl: adminUrl,
      auth: {
        method: 'private_key_jwt',
        issuer,
        clientId: account.clientId,
        privateKey: account.privateKey,
        scopes,
      },
      fetch: async (url, init) => {
        const response = await fetch(url, init);
        sent.push({
          url,
          headers: new Headers(init.headers),
          status: response.status,
          body: await response.clone().text(),
        });
        return response;
      },
    });
    return { client, sent };
  }

  async function approvalsOf(realmId: string) {
    const { rows } = await app().dbPool.query<{ id: string; status: string }>(
      'SELECT id, status::text AS status FROM admin_approvals WHERE realm_id = $1 ORDER BY created_at',
      [realmId]
    );
    return rows;
  }

  // Acceptance criterion 3 of #669.
  it('lists realms as a service account, with a DPoP-bound token and a proof of its key', async () => {
    const operator = await operatorRealm();
    const realm = await tenant('alpha');
    const account = await serviceAccount(null, 'viewer');
    const { client, sent } = adminClient(account, ['qauth:admin:read']);

    const listed = await client.realms.list({
      path: { realmId: operator.id },
      query: { limit: 50 },
    });
    expect(listed).toMatchObject({ kind: 'done', status: 200 });
    const items = (listed.data as { items: { id: string }[] }).items;
    expect(items.map((item) => item.id)).toEqual(
      expect.arrayContaining([operator.id, realm.id])
    );

    // The token endpoint answered a DPoP token, bound to the key that signs the proofs.
    const tokenCall = sent.find(
      (call) =>
        call.url.startsWith(issuer) && !call.url.includes('/.well-known/')
    );
    expect(tokenCall?.status).toBe(200);
    const answer = JSON.parse(tokenCall?.body ?? '{}') as {
      access_token: string;
      token_type: string;
    };
    expect(answer.token_type).toBe('DPoP');
    const adminCall = sent.find((call) => call.url.startsWith(adminUrl));
    expect(adminCall?.status).toBe(200);
    expect(adminCall?.headers.get('authorization')).toBe(
      `DPoP ${answer.access_token}`
    );
    const proofHeader = JSON.parse(
      Buffer.from(
        (adminCall?.headers.get('dpop') ?? '').split('.')[0] ?? '',
        'base64url'
      ).toString()
    ) as { jwk: JWK };
    const claims = decodeJwtClaims(answer.access_token) as {
      cnf?: { jkt?: string };
    };
    expect(claims.cnf?.jkt).toBe(await calculateJwkThumbprint(proofHeader.jwk));
  });

  // Acceptance criterion 4 of #669.
  it('answers pendingApproval for a security operation, and once a human approves, waitForApproval resolves and the retry applies it', async () => {
    const realm = await tenant('bravo');
    await operatorClient(realm.id);
    const account = await serviceAccount(realm.id, 'security-admin');
    const approver = await humanApprover(realm.id);
    const { client } = adminClient(account, [
      'qauth:admin:read',
      'qauth:admin:write',
      'qauth:admin:security',
    ]);
    const path = { realmId: realm.id };

    // A wider redirect URI for the client: a change to a credential path.
    const exported = (await client.realms.export({ path })).data as {
      clients?: Record<string, unknown>[];
    };
    const file = {
      ...exported,
      clients: (exported.clients ?? []).map((entry) =>
        entry['client_id'] === 'portal'
          ? {
              ...entry,
              redirect_uris: [
                'https://portal.example.com/callback',
                'https://portal.example.com/other',
              ],
            }
          : entry
      ),
    };
    const plan = (
      await client.realms.imports.plan({
        path,
        body: { mode: 'dry-run', file },
      })
    ).data as { digest: string; approvalRequired: boolean };
    expect(plan.approvalRequired).toBe(true);

    const outcome = await client.realms.imports.apply(
      {
        path,
        headers: { 'if-match': `"${plan.digest}"` },
        body: { mode: 'apply', planDigest: plan.digest, file },
      },
      { reason: 'The admin SDK suite widens the portal' }
    );
    expect(outcome.kind).toBe('pendingApproval');
    const approvalId = outcome.approval?.id as string;
    expect(outcome.approval).toMatchObject({
      status: 'pending',
      approvalUrl: expect.stringContaining(approvalId),
    });
    expect(await approvalsOf(realm.id)).toEqual([
      { id: approvalId, status: 'pending' },
    ]);
    const before = await app().repositories.oauthClients.findByClientId(
      realm.id,
      'portal'
    );
    expect(before?.redirectUris).toEqual([
      'https://portal.example.com/callback',
    ]);

    const waiting = client.waitForApproval(approvalId, {
      realmId: realm.id,
      intervalMs: 50,
      timeoutMs: 60_000,
    });
    expect((await approve(realm.id, approvalId, approver)).status).toBe(
      'approved'
    );
    expect(await waiting).toMatchObject({ id: approvalId, status: 'approved' });

    const applied = await outcome.retry?.();
    expect(applied).toMatchObject({ kind: 'done', status: 200 });
    const after = await app().repositories.oauthClients.findByClientId(
      realm.id,
      'portal'
    );
    expect(after?.redirectUris).toEqual([
      'https://portal.example.com/callback',
      'https://portal.example.com/other',
    ]);
    expect(await approvalsOf(realm.id)).toEqual([
      { id: approvalId, status: 'consumed' },
    ]);
  });
});
