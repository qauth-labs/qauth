import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { decodeProtectedHeader, type JSONWebKeySet } from 'jose';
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
import { auditedApprovals } from '../testing/audited-approvals';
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
import { ageAdminAccount } from '../testing/two-admin';
import { KEY_RETIREMENTS_PER_HOUR } from './admin/keys/retirement-limit';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * A REALM'S KEYS THROUGH THE ADMIN API (#1510, ADR-019 Decisions 7 and 9),
 * against a real Postgres and Redis, one case per acceptance criterion:
 *
 * - `keys.rotate` publishes the next key, which signs only after the
 *   pre-publication window, and a second call answers the same next key;
 * - `keys.retire` takes the key out of the JWKS at once, and a token it
 *   signed is refused;
 * - `qauth:admin:write` reaches neither, and a realm that asks for two admins
 *   gets two;
 * - a realm-local admin reaches no key of another realm.
 *
 * Every realm here is a tenant whose keys the store alone holds: a key
 * variable that holds a compromised key refuses the next boot. That the admin
 * role of a split deployment holds no private key is in
 * `database-users.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const MERGE_PATCH = 'application/merge-patch+json';
const MACHINE_ID = 'keys-machine';
const MACHINE_SECRET = 'keys-machine-secret-of-sufficient-length-42';
const NEXT_CREATED = 'urn:qauth:event:key.next_created:v1-rc.0';
const EMERGENCY_RETIRED = 'urn:qauth:event:key.emergency_retired:v1-rc.0';
const CHANGE_APPLIED = 'urn:qauth:event:admin.change_applied:v1-rc.0';
const DAY_MS = 86_400_000;
/** With hybrid signing off, as the harness has it, a new realm's token key is P-384 alone. */
const TOKEN_ALGORITHM = 'ES384';
/** Longer than a node keeps a realm's key list, a minute, before it reads it again. */
const KEY_LIST_REFRESH = { timeout: 90_000, interval: 1_000 };

interface KeyBody {
  readonly kid: string;
  readonly algorithm: string;
  readonly status: string;
}

interface KeyDetailBody extends KeyBody {
  readonly purpose: string;
  readonly rotatable: boolean;
  readonly retirement: {
    readonly kids: string[];
    readonly sessions: number;
  } | null;
}

interface KeysBody {
  readonly purposes: ReadonlyArray<{
    readonly purpose: string;
    readonly keys: readonly KeyBody[];
    readonly rotations: ReadonlyArray<{
      readonly activeKids: string[];
      readonly nextKids: string[];
      readonly publishAt: string;
      readonly signsAt: string;
    }>;
  }>;
  readonly jwks: JSONWebKeySet;
}

interface RotationBody {
  readonly purpose: string;
  readonly rotations: ReadonlyArray<{
    readonly keys: ReadonlyArray<{
      readonly kid: string;
      readonly algorithm: string;
    }>;
    readonly created: boolean;
    readonly signsAt: string;
  }>;
}

interface Filed {
  readonly id: string;
  readonly approvalsRequired: number;
}

interface Tenant {
  readonly id: string;
  readonly host: string;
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

describe("a realm's keys through the admin API (#1510, real containers)", () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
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

  async function operatorRealm(): Promise<{ id: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    return { id: realm.id };
  }

  /** A realm of the test's own, with its keys and a client that asks for tokens as itself. */
  async function tenant(name: string): Promise<Tenant> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    await app().repositories.oauthClients.create({
      realmId: realm.id,
      clientId: MACHINE_ID,
      clientSecretHash: await app().passwordHasher.hashPassword(MACHINE_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Keys test machine',
      redirectUris: [],
      scopes: ['reports:read'],
      grantTypes: ['client_credentials'],
      enabled: true,
    });
    return { id: realm.id, host };
  }

  type Admin = Awaited<ReturnType<typeof adminOf>>;

  /**
   * An admin with `role` on `realmId`, its token carrying `scope`: an account
   * of the operator realm, or of `realmId` itself for a realm-local admin.
   */
  async function adminOf(
    realmId: string,
    options: {
      role?: 'viewer' | 'editor' | 'security-admin';
      scope?: string;
      realmLocal?: boolean;
    } = {}
  ) {
    const home = options.realmLocal ? { id: realmId } : await operatorRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: home.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: options.role ?? 'security-admin' },
      targetRealmId: realmId,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), home, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: options.scope ?? ALL_ADMIN_SCOPES,
    });
    return { userId, token, approver: { realmId: home.id, accountId: userId } };
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;
  const keyPath = (realmId: string, kid: string, verb = '') =>
    `${realmPath(realmId)}/keys/${encodeURIComponent(kid)}${verb}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PATCH',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, url)), ...headers },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  function file(
    realmId: string,
    requester: Admin,
    operation: string,
    kid: string
  ) {
    return send('POST', `${realmPath(realmId)}/approvals`, requester.token, {
      operation,
      params: { kid },
      body: {},
      reason: 'The test asked for it.',
    });
  }

  /** Give `approvalId` `approver`'s approval with the test factor, as the approval page does. */
  async function approve(
    realmId: string,
    approvalId: string,
    { approver }: Admin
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
      test.factor,
      decision
    );
    return engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, approver),
    });
  }

  async function keysOf(realmId: string, token: string): Promise<KeysBody> {
    const response = await send('GET', `${realmPath(realmId)}/keys`, token);
    expect(response.statusCode, response.body).toBe(200);
    return response.json<KeysBody>();
  }

  /** The token keys of the realm in `status`, as `keys.list` answers them. */
  async function tokenKeys(
    realmId: string,
    token: string,
    status: string
  ): Promise<KeyBody[]> {
    const { purposes } = await keysOf(realmId, token);
    const tokens = purposes.find(({ purpose }) => purpose === 'token_signing');
    return (tokens?.keys ?? []).filter((key) => key.status === status);
  }

  /** The key that signs the realm's access tokens; it may hold one of another algorithm too. */
  async function activeKid(realmId: string, token: string): Promise<string> {
    const keys = await tokenKeys(realmId, token, 'active');
    const key = keys.find(({ algorithm }) => algorithm === TOKEN_ALGORITHM);
    if (key === undefined)
      throw new Error(`the realm has no active ${TOKEN_ALGORITHM} key`);
    return key.kid;
  }

  async function readKey(realmId: string, token: string, kid: string) {
    const response = await send('GET', keyPath(realmId, kid), token);
    expect(response.statusCode, response.body).toBe(200);
    return {
      etag: String(response.headers['etag']),
      key: response.json<KeyDetailBody>(),
    };
  }

  /** Read the key, file `verb` for it, approve it as its requester and send it. */
  async function change(
    realmId: string,
    requester: Admin,
    verb: 'rotate' | 'retire',
    kid: string
  ): Promise<{
    response: LightMyRequestResponse;
    filed: LightMyRequestResponse;
  }> {
    const { etag } = await readKey(realmId, requester.token, kid);
    const filed = await file(realmId, requester, `keys.${verb}`, kid);
    expect(filed.statusCode, filed.body).toBe(201);
    const { id } = filed.json<Filed>();
    expect((await approve(realmId, id, requester)).status).toBe('approved');
    const response = await send(
      'POST',
      keyPath(realmId, kid, `/${verb}`),
      requester.token,
      {},
      { 'if-match': etag, 'qauth-approval': id }
    );
    return { response, filed };
  }

  async function machineToken({ host }: Tenant): Promise<string> {
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { ...FORM, host },
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: MACHINE_ID,
        client_secret: MACHINE_SECRET,
        scope: 'reports:read',
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<{ access_token: string }>().access_token;
  }

  const kidOf = (token: string) => decodeProtectedHeader(token)['kid'];

  async function introspect(
    { host }: Tenant,
    token: string
  ): Promise<Record<string, unknown>> {
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: { ...FORM, host },
      payload: new URLSearchParams({
        token,
        client_id: MACHINE_ID,
        client_secret: MACHINE_SECRET,
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<Record<string, unknown>>();
  }

  /** The kids the realm's `jwks_uri` serves. */
  async function servedKids({ host }: Tenant): Promise<unknown[]> {
    const response = await app().inject({
      method: 'GET',
      url: '/.well-known/jwks.json',
      headers: { host },
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<JSONWebKeySet>().keys.map(({ kid }) => kid);
  }

  async function storedStatus(
    realmId: string
  ): Promise<Record<string, string>> {
    const { rows } = await app().dbPool.query<{ kid: string; status: string }>(
      `SELECT kid, status FROM realm_keys WHERE realm_id = $1 AND purpose = 'token_signing'`,
      [realmId]
    );
    return Object.fromEntries(rows.map(({ kid, status }) => [kid, status]));
  }

  async function eventsOf(realmId: string, type: string) {
    const { rows } = await app().dbPool.query<{
      actor_type: string;
      actor_id: string;
      data: Record<string, unknown>;
    }>(
      `SELECT actor_type, actor_id, data FROM events
        WHERE realm_id = $1 AND type = $2 ORDER BY seq`,
      [realmId, type]
    );
    return rows;
  }

  async function auditedOutcomes(
    realmId: string,
    operation: string
  ): Promise<string[]> {
    const { rows } = await app().dbPool.query<{ outcome: string }>(
      `SELECT outcome FROM admin_audit_log WHERE realm_id = $1 AND operation_id = $2 ORDER BY seq`,
      [realmId, operation]
    );
    return rows.map(({ outcome }) => outcome);
  }

  // The first task: the keys by purpose, and never private material.
  it('lists the keys by purpose with the JWKS the realm serves, and no private member', async () => {
    const realm = await tenant('keys-list');
    const viewer = await adminOf(realm.id, {
      role: 'viewer',
      scope: 'qauth:admin:read',
    });

    const answer = await keysOf(realm.id, viewer.token);
    const active = await activeKid(realm.id, viewer.token);
    const tokens = answer.purposes.find(
      ({ purpose }) => purpose === 'token_signing'
    );
    expect(tokens?.rotations.flatMap(({ activeKids }) => activeKids)).toContain(
      active
    );
    for (const { publishAt, signsAt } of tokens?.rotations ?? []) {
      expect(Date.parse(signsAt)).toBeGreaterThan(Date.parse(publishAt));
    }
    expect(answer.jwks.keys.map(({ kid }) => kid).sort()).toEqual(
      (await servedKids(realm)).sort()
    );

    // Nothing of the stored material, sealed or not, and no private JWK member.
    const { rows } = await app().dbPool.query<{ row: Record<string, unknown> }>(
      `SELECT to_jsonb(k) AS row FROM realm_keys k WHERE realm_id = $1`,
      [realm.id]
    );
    const shown = JSON.stringify(answer);
    const publicColumns = new Set([
      'id',
      'realm_id',
      'kid',
      'purpose',
      'algorithm',
      'status',
      'scope_id',
      'pair_id',
      'public_jwk',
    ]);
    expect(rows.length).toBeGreaterThan(0);
    for (const { row } of rows) {
      for (const [column, value] of Object.entries(row)) {
        if (
          publicColumns.has(column) ||
          typeof value !== 'string' ||
          value.length < 16
        )
          continue;
        expect(shown, column).not.toContain(value);
      }
    }
    for (const member of ['"d":', '"priv":', '"k":', '"p":', '"q":']) {
      expect(shown).not.toContain(member);
    }
  }, 120_000);

  /** The sign-out a retirement started, once it ran to its end behind the answer. */
  async function signedOut(
    realmId: string,
    retirement: LightMyRequestResponse,
    by: Admin
  ): Promise<unknown> {
    const { id } = retirement.json<{ sessionRevocation: { id: string } }>()
      .sessionRevocation;
    return vi.waitFor(
      async () => {
        const read = await send(
          'GET',
          `${realmPath(realmId)}/session-revocations/${id}`,
          by.token
        );
        expect(read.json()).toMatchObject({ state: 'completed' });
        return read.json<unknown>();
      },
      { timeout: 20_000, interval: 200 }
    );
  }

  // Acceptance criterion: a rotation publishes the next key and signs with it
  // only after the pre-publication window; a second call returns the same
  // next key.
  it('publishes the next key of a rotation, signs with it only after the window, and answers the same one again', async () => {
    const realm = await tenant('keys-rotate');
    const requester = await adminOf(realm.id);
    const old = await activeKid(realm.id, requester.token);
    expect(kidOf(await machineToken(realm))).toBe(old);

    const calledAt = Date.now();
    const { response, filed } = await change(
      realm.id,
      requester,
      'rotate',
      old
    );
    expect(response.statusCode, response.body).toBe(200);
    // The approver was shown the exact key.
    expect(filed.body).toContain(old);
    const rotationOf = (answer: LightMyRequestResponse) =>
      answer
        .json<RotationBody>()
        .rotations.find(({ keys }) => keys[0]?.algorithm === TOKEN_ALGORITHM);
    const rotation = rotationOf(response);
    expect(rotation?.created).toBe(true);
    const next = rotation?.keys[0]?.kid as string;
    expect(next).not.toBe(old);
    // KEY_PREPUBLISH_DAYS is 7 by default.
    expect(Date.parse(rotation?.signsAt as string)).toBeGreaterThanOrEqual(
      calledAt + 7 * DAY_MS
    );

    // Published at once; it signs nothing.
    const listed = await keysOf(realm.id, requester.token);
    expect(listed.jwks.keys.map(({ kid }) => kid)).toEqual(
      expect.arrayContaining([old, next])
    );
    expect(await storedStatus(realm.id)).toMatchObject({
      [old]: 'active',
      [next]: 'next',
    });
    await vi.waitFor(
      async () => expect(await servedKids(realm)).toContain(next),
      KEY_LIST_REFRESH
    );
    expect(kidOf(await machineToken(realm))).toBe(old);
    const created = await eventsOf(realm.id, NEXT_CREATED);
    expect(created.length).toBeGreaterThan(0);
    // Who approved it, as the audit row names them, and no second event of the
    // change (#1890).
    const approvals = await auditedApprovals(
      app().dbPool,
      realm.id,
      'keys.rotate'
    );
    expect(approvals).toHaveLength(1);
    for (const event of created) {
      expect(event).toMatchObject({
        actor_type: 'user',
        actor_id: requester.userId,
      });
      expect(event.data['approvals']).toEqual(approvals);
    }
    expect(await eventsOf(realm.id, CHANGE_APPLIED)).toEqual([]);
    const waiting = await tokenKeys(realm.id, requester.token, 'next');

    // A second call, under an approval of its own, makes no second key.
    const again = await change(realm.id, requester, 'rotate', old);
    expect(again.response.statusCode, again.response.body).toBe(200);
    const repeated = rotationOf(again.response);
    expect(repeated).toMatchObject({ keys: rotation?.keys, created: false });
    // The first answer was planned a moment before the key was stored, and the
    // second reads the stored key: the same window, some milliseconds apart.
    const apart =
      Date.parse(repeated?.signsAt as string) -
      Date.parse(rotation?.signsAt as string);
    expect(apart).toBeGreaterThanOrEqual(0);
    expect(apart).toBeLessThan(60_000);
    expect(await tokenKeys(realm.id, requester.token, 'next')).toEqual(waiting);
    expect(await eventsOf(realm.id, NEXT_CREATED)).toEqual(created);

    // The scheduled run does not switch while the window runs, and does once
    // it has: the keys' times moved back past it, and a clock one activation
    // delay behind, so the switch it writes is in effect at once.
    const { keyRotation } = app();
    if (keyRotation === null)
      throw new Error('the server holds no key rotation');
    const lifetimeOf = async () => DAY_MS;
    await keyRotation.run({ now: () => Date.now(), lifetimeOf });
    expect(await storedStatus(realm.id)).toMatchObject({
      [old]: 'active',
      [next]: 'next',
    });
    await app().dbPool.query(
      `UPDATE realm_keys
          SET created_at = created_at - $2,
              publish_at = publish_at - $2,
              activate_at = activate_at - $2
        WHERE realm_id = $1 AND purpose = 'token_signing'`,
      [realm.id, keyRotation.settings.prepublishMs + DAY_MS]
    );
    const rotatedAt =
      Date.now() - keyRotation.settings.activationDelayMs - 1_000;
    const report = await keyRotation.run({ now: () => rotatedAt, lifetimeOf });
    expect(report.failures).toEqual([]);
    expect(await storedStatus(realm.id)).toMatchObject({
      [old]: 'retired',
      [next]: 'active',
    });
    await vi.waitFor(
      async () => expect(kidOf(await machineToken(realm))).toBe(next),
      KEY_LIST_REFRESH
    );
  }, 300_000);

  // Acceptance criterion: a retired key leaves the JWKS at once, and a token
  // it signed is refused.
  it('retires a key at once: out of the JWKS, its tokens refused, a new key signing, the sessions ended', async () => {
    const realm = await tenant('keys-retire');
    const requester = await adminOf(realm.id);
    const kid = await activeKid(realm.id, requester.token);
    const token = await machineToken(realm);
    expect(kidOf(token)).toBe(kid);
    expect(await introspect(realm, token)).toMatchObject({ active: true });
    expect(await servedKids(realm)).toContain(kid);
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    const session = await app().repositories.sessions.create({
      realmId: realm.id,
      userId,
      authTime: Date.now(),
      amr: ['pwd'],
      assuranceLevel: null,
      ipAddress: '192.0.2.44',
      userAgent: 'Browser/1',
      expiresAt: Date.now() + 3_600_000,
    });

    // What it ends is said before: the session above is among it.
    const { key } = await readKey(realm.id, requester.token, kid);
    expect(key.retirement).toMatchObject({ kids: [kid], sessions: 1 });

    const { response, filed } = await change(
      realm.id,
      requester,
      'retire',
      kid
    );
    expect(response.statusCode, response.body).toBe(200);
    expect(filed.body).toContain(kid);
    const retired = response.json<{
      retired: { kid: string }[];
      replacements: { kid: string }[];
      sessionRevocation: { id: string; reason: string; retiredKid: string };
    }>();
    expect(retired.retired.map((each) => each.kid)).toEqual([kid]);
    const [replacement] = retired.replacements;

    // On the node that answered, by its answer.
    expect(await servedKids(realm)).not.toContain(kid);
    expect(await introspect(realm, token)).toEqual({ active: false });
    const fresh = await machineToken(realm);
    expect(kidOf(fresh)).toBe(replacement?.kid);
    expect(await introspect(realm, fresh)).toMatchObject({ active: true });
    expect(await storedStatus(realm.id)).toMatchObject({
      [kid]: 'compromised',
      [replacement?.kid as string]: 'active',
    });

    // The sessions it served end, and the answer says where that is read.
    expect(retired.sessionRevocation).toMatchObject({
      reason: 'key_retired',
      retiredKid: kid,
    });
    expect(await signedOut(realm.id, response, requester)).toMatchObject({
      total: 1,
      ended: 1,
    });
    expect(
      await app().sessionService.get({ realmId: realm.id, sid: session.id })
    ).toBeNull();
    // Who approved it, as the audit row names them, and no second event of the
    // change (#1890).
    const approvals = await auditedApprovals(
      app().dbPool,
      realm.id,
      'keys.retire'
    );
    expect(approvals).toHaveLength(1);
    expect(await eventsOf(realm.id, EMERGENCY_RETIRED)).toEqual([
      {
        actor_type: 'user',
        actor_id: requester.userId,
        data: { keyId: kid, purpose: 'token_signing', approvals },
      },
    ]);
    expect(await eventsOf(realm.id, CHANGE_APPLIED)).toEqual([]);
    expect(await auditedOutcomes(realm.id, 'keys.retire')).toContain(
      'succeeded'
    );

    // Nothing more to retire: refused before an approval is filed.
    const twice = await file(realm.id, requester, 'keys.retire', kid);
    expect(twice.statusCode, twice.body).toBe(409);
  }, 180_000);

  it("holds a realm's emergency retirements to a number an hour, and leaves a refused one's approval unused", async () => {
    const realm = await tenant('keys-retire-limit');
    const requester = await adminOf(realm.id);
    const kid = await activeKid(realm.id, requester.token);
    await app().dbPool.query(
      `INSERT INTO realm_key_denylist (realm_id, kid, purpose, algorithm, denied_at)
       SELECT $1, 'past-' || n, 'token_signing', 'EdDSA', $2::bigint - n FROM generate_series(1, $3::int) n`,
      [realm.id, Date.now() - 60_000, KEY_RETIREMENTS_PER_HOUR]
    );

    const { response, filed } = await change(
      realm.id,
      requester,
      'retire',
      kid
    );
    expect(response.statusCode, response.body).toBe(429);
    expect(await storedStatus(realm.id)).toMatchObject({ [kid]: 'active' });

    // An hour later the same approval still does it.
    await app().dbPool.query(
      `UPDATE realm_key_denylist SET denied_at = denied_at - 3600000 WHERE realm_id = $1`,
      [realm.id]
    );
    const { etag } = await readKey(realm.id, requester.token, kid);
    const again = await send(
      'POST',
      keyPath(realm.id, kid, '/retire'),
      requester.token,
      {},
      { 'if-match': etag, 'qauth-approval': filed.json<Filed>().id }
    );
    expect(again.statusCode, again.body).toBe(200);
  }, 180_000);

  // Acceptance criterion: `qauth:admin:write` reaches neither operation.
  it('refuses both changes to the write scope, to an editor, and without an approval or a current version', async () => {
    const realm = await tenant('keys-refused');
    const requester = await adminOf(realm.id);
    const kid = await activeKid(realm.id, requester.token);
    const { etag } = await readKey(realm.id, requester.token, kid);
    // The role holds the permission; the token's scopes stop at write.
    const writer = await adminOf(realm.id, { scope: WRITE_SCOPES });
    const editor = await adminOf(realm.id, { role: 'editor' });
    const headers = { 'if-match': etag };
    const before = await storedStatus(realm.id);
    expect(before[kid]).toBe('active');

    for (const verb of ['rotate', 'retire'] as const) {
      const path = keyPath(realm.id, kid, `/${verb}`);
      const byWriter = await send('POST', path, writer.token, {}, headers);
      expect(byWriter.statusCode, byWriter.body).toBe(403);
      expect(byWriter.headers['www-authenticate']).toContain(
        'qauth:admin:security'
      );
      expect(
        (await file(realm.id, writer, `keys.${verb}`, kid)).statusCode
      ).toBe(403);
      const byEditor = await send('POST', path, editor.token, {}, headers);
      expect(byEditor.statusCode, byEditor.body).toBe(403);

      const unapproved = await send('POST', path, requester.token, {}, headers);
      expect(unapproved.statusCode, unapproved.body).toBe(403);
      expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
      expect((await send('POST', path, requester.token, {})).statusCode).toBe(
        428
      );
      const stale = await send(
        'POST',
        path,
        requester.token,
        {},
        { 'if-match': '"stale"' }
      );
      expect(stale.statusCode, stale.body).toBe(412);
    }
    // An approval of one key's rotation is no approval of its retirement.
    const filed = await file(realm.id, requester, 'keys.rotate', kid);
    const { id } = filed.json<Filed>();
    await approve(realm.id, id, requester);
    const crossed = await send(
      'POST',
      keyPath(realm.id, kid, '/retire'),
      requester.token,
      {},
      { ...headers, 'qauth-approval': id }
    );
    expect(crossed.statusCode, crossed.body).toBe(403);

    expect(await storedStatus(realm.id)).toEqual(before);
  }, 180_000);

  // Acceptance criterion: a realm that requires two admins gets two.
  it('takes two admins where the realm’s mandatory set asks for them', async () => {
    const realm = await tenant('keys-two');
    const requester = await adminOf(realm.id);
    const second = await adminOf(realm.id);
    await ageAdminAccount(app().dbPool, second.userId);
    // The rotation is mandatory: the retirement, which does more, is with it.
    const mandatory = {
      admin: { twoAdminMandatoryOperations: ['keys.rotate'] },
    };
    const read = await send('GET', realmPath(realm.id), requester.token);
    const policy = await send(
      'POST',
      `${realmPath(realm.id)}/approvals`,
      requester.token,
      {
        operation: 'realms.policies.update',
        body: mandatory,
      }
    );
    expect(policy.statusCode, policy.body).toBe(201);
    await approve(realm.id, policy.json<Filed>().id, requester);
    const patched = await send(
      'PATCH',
      `${realmPath(realm.id)}/policies`,
      requester.token,
      JSON.stringify(mandatory),
      {
        'content-type': MERGE_PATCH,
        'if-match': String(read.headers['etag']),
        'qauth-approval': policy.json<Filed>().id,
      }
    );
    expect(patched.statusCode, patched.body).toBe(200);

    const kid = await activeKid(realm.id, requester.token);
    for (const verb of ['rotate', 'retire'] as const) {
      const { etag } = await readKey(realm.id, requester.token, kid);
      const filed = await file(realm.id, requester, `keys.${verb}`, kid);
      expect(filed.statusCode, filed.body).toBe(201);
      const { id, approvalsRequired } = filed.json<Filed>();
      expect(approvalsRequired, verb).toBe(2);
      const run = () =>
        send(
          'POST',
          keyPath(realm.id, kid, `/${verb}`),
          requester.token,
          {},
          { 'if-match': etag, 'qauth-approval': id }
        );

      expect((await approve(realm.id, id, requester)).status).toBe('pending');
      const early = await run();
      expect(early.statusCode, early.body).toBe(403);
      expect(early.json()).toMatchObject({ code: 'approval_required' });
      expect((await storedStatus(realm.id))[kid]).toBe('active');

      expect((await approve(realm.id, id, second)).status).toBe('approved');
      const done = await run();
      expect(done.statusCode, done.body).toBe(200);
      // The next test empties the tables: the sign-out is over by then.
      if (verb === 'retire') await signedOut(realm.id, done, requester);
    }
    expect((await storedStatus(realm.id))[kid]).toBe('compromised');
  }, 180_000);

  // Acceptance criterion: a realm-local admin cannot touch another realm's keys.
  it("keeps a realm-local admin from another realm's keys, on its path and on their own", async () => {
    const alpha = await tenant('keys-alpha');
    const beta = await tenant('keys-beta');
    const operator = await adminOf(beta.id);
    const alphaAdmin = await adminOf(alpha.id, { realmLocal: true });
    const betaKid = await activeKid(beta.id, operator.token);
    const { etag } = await readKey(beta.id, operator.token, betaKid);

    // Their own realm's keys they do reach.
    expect(await activeKid(alpha.id, alphaAdmin.token)).not.toBe(betaKid);
    for (const realmId of [beta.id, alpha.id]) {
      expect(
        (await send('GET', keyPath(realmId, betaKid), alphaAdmin.token))
          .statusCode
      ).toBe(404);
      for (const verb of ['rotate', 'retire'] as const) {
        const response = await send(
          'POST',
          keyPath(realmId, betaKid, `/${verb}`),
          alphaAdmin.token,
          {},
          { 'if-match': etag }
        );
        expect(response.statusCode, `${verb}: ${response.body}`).toBe(404);
        const filed = await file(realmId, alphaAdmin, `keys.${verb}`, betaKid);
        expect(filed.statusCode, filed.body).toBe(404);
      }
    }
    expect(
      (await send('GET', `${realmPath(beta.id)}/keys`, alphaAdmin.token))
        .statusCode
    ).toBe(404);
    expect((await storedStatus(beta.id))[betaKid]).toBe('active');
  }, 180_000);
});
