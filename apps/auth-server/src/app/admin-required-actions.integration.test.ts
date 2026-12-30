import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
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
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import { leavePageTarget } from '../testing/leave-page';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';

/**
 * REQUIRED ACTIONS, ONE ACCOUNT'S AND A GROUP'S (#700; ADR-020 §3, ADR-017
 * step 8), against a real Postgres and Redis: the admin API on the admin
 * listener, and the sign-in through the Interaction API on a real socket.
 * One case per acceptance criterion:
 *
 * 1. A bulk job over a group of 1,000 accounts completes, and run twice adds
 *    nothing more.
 * 2. An account's list shows each pending action once.
 * 3. A required action disappears once the person has done it.
 * 4. On an account with a TOTP, a required action is asked for only after
 *    the TOTP step.
 * 5. Another realm's account answers 404, and another realm's group is
 *    refused.
 * 6. An admin requires a new password, and the person meets the step at the
 *    next sign-in.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const READ_SCOPES = 'qauth:admin:read';
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const STEP_MS = 30_000;

const ORIGIN = 'https://auth.example.com';
const HOST = 'auth.example.com';
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const TOTP = stepUrn('totp');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');
/** A password the realm's policy accepts. */
const NEW_PASSWORD_VALUE = 'Willow-Anvil-Meadow-Sextant-26#';

const AUTHORIZE_REQUEST = {
  response_type: 'code' as const,
  client_id: 'required-actions-client',
  redirect_uri: 'https://client.example.com/callback',
  code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  code_challenge_method: 'S256' as const,
  state: 'af0ifjsldkj',
  scope: 'openid email',
  resource: undefined,
};

/** Start an interaction at the identifier step, as the authorization endpoint does (#628). */
async function startRoute(app: FastifyInstance): Promise<void> {
  app.post(
    '/test/interactions',
    { config: { surface: 'browser' } },
    async (request, reply) => {
      // Imported here, after the boot reset the module registry, so this is the
      // instance the app loaded.
      const { startInteraction } = await import('./helpers/interaction');
      const { IDENTIFIER_STEP } = await import('./helpers/interaction-record');
      return startInteraction(request, reply, {
        request: AUTHORIZE_REQUEST,
        step: { name: IDENTIFIER_STEP, params: {}, alternatives: [] },
      });
    }
  );
}

/** An HTTP response, as the browser sees it. */
interface Answer {
  readonly status: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly body: string;
}

/** A step read: the step, its CSRF value, its params by URN and the error of a refused answer. */
interface StepRead {
  readonly step: string;
  readonly csrf: string;
  readonly params?: Record<string, Record<string, unknown>>;
  readonly error?: string;
}

/** A browser without JavaScript: a cookie jar and plain HTTP form posts on a real socket. */
class Browser {
  private readonly port: number;
  readonly cookies = new Map<string, string>();

  constructor(port: number) {
    this.port = port;
  }

  absorb(header: string | string[] | undefined): void {
    for (const line of header === undefined
      ? []
      : Array.isArray(header)
        ? header
        : [header]) {
      const [pair] = line.split(';');
      assert.isDefined(pair);
      const eq = pair.indexOf('=');
      if (/Max-Age=0/i.test(line)) this.cookies.delete(pair.slice(0, eq));
      else this.cookies.set(pair.slice(0, eq), pair.slice(eq + 1));
    }
  }

  send(
    method: 'GET' | 'POST',
    path: string,
    options: { body?: string; headers?: Record<string, string> } = {}
  ): Promise<Answer> {
    const cookie = [...this.cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join('; ');
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        {
          host: '127.0.0.1',
          port: this.port,
          method,
          path,
          headers: {
            host: HOST,
            ...(cookie.length === 0 ? {} : { cookie }),
            ...(options.body === undefined
              ? {}
              : {
                  'content-type': 'application/x-www-form-urlencoded',
                  'content-length': String(Buffer.byteLength(options.body)),
                }),
            ...options.headers,
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => {
            this.absorb(res.headers['set-cookie']);
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          });
        }
      );
      req.on('error', reject);
      if (options.body !== undefined) req.write(options.body);
      req.end();
    });
  }

  async start(): Promise<string> {
    const started = await this.send('POST', '/test/interactions');
    expect(started.status, started.body).toBe(200);
    return (JSON.parse(started.body) as { id: string }).id;
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  async read(id: string): Promise<StepRead> {
    const read = await new Browser(this.port).send(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}`
    );
    expect(read.status, read.body).toBe(200);
    return JSON.parse(read.body) as StepRead;
  }

  /** Answer the current step with a form post from a page of the realm origin. */
  async answer(
    id: string,
    type: string,
    fields: Record<string, string>
  ): Promise<Answer> {
    const { csrf } = await this.read(id);
    return this.send('POST', `${INTERACTION_API_PREFIX}/${id}/answer`, {
      body: new URLSearchParams({ type, csrf, ...fields }).toString(),
      headers: { origin: ORIGIN, 'sec-fetch-site': 'same-origin' },
    });
  }
}

/** Assert that an answer completed the sign-in: the leave page, on to the client with a code. */
function expectCompleted(answer: Answer): void {
  const location = new URL(leavePageTarget(answer));
  expect(`${location.origin}${location.pathname}`).toBe(
    AUTHORIZE_REQUEST.redirect_uri
  );
  expect(location.searchParams.get('code')).toMatch(/.+/);
}

/** Assert that an answer did not complete the sign-in: the browser goes on at the ceremony page. */
function expectNotCompleted(answer: Answer, id: string): void {
  expect(answer.status, answer.body).toBe(303);
  expect(new URL(String(answer.headers['location'])).href).toBe(
    `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`
  );
}

/** The authenticator app: the RFC 6238 code of `secret` now. */
function totpCodeNow(secret: Buffer): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / STEP_MS)));
  const mac = createHmac('sha1', secret).update(counter).digest();
  const at = mac.readUInt8(19) & 0x0f;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(
    6,
    '0'
  );
}

interface RequiredActionJob {
  readonly id: string;
  readonly state: 'running' | 'completed' | 'failed';
  readonly total: number;
  readonly processed: number;
  readonly added: number;
  readonly alreadyPending: number;
  readonly skipped: number;
}

describe('required actions, one account’s and a group’s (#700, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;
  let booted: BootedAuthServer | undefined;
  let port = 0;
  /** The codes mailed to each address, in order. */
  const codes = new Map<string, string[]>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}), routes: startRoute }
    );
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realm,
      to,
      mail: EngineMail,
      context
    ) => {
      if (mail.template === 'code')
        codes.set(to, [...(codes.get(to) ?? []), mail.code]);
      return original(realm, to, mail, context);
    };
    await booted.app.listen({ port: 0, host: '127.0.0.1' });
    port = (booted.app.server.address() as AddressInfo).port;
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    codes.clear();
    await resetE2eState(booted.app);
    await withoutProfileFields(booted.app);
  });

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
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

  /** An admin of the default realm with `role` on it, and its token. */
  async function adminWith(role: 'viewer' | 'editor', scope: string) {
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
    return { userId, token };
  }

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown
  ): Promise<LightMyRequestResponse> {
    const proofUrl = url.split('?')[0] as string;
    return admin().inject({
      method,
      url,
      headers: await adminCallHeaders(token, method, proofUrl),
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  const actionsPath = (realmId: string, userId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/users/${userId}/required-actions`;
  const jobsPath = (realmId: string, groupId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/groups/${groupId}/required-action-jobs`;

  async function group(
    realmId: string,
    name = `group-${randomUUID().slice(0, 8)}`
  ) {
    const created = await app().repositories.groups.create(realmId, {
      name,
      description: null,
      attributes: {},
      isDefault: false,
    });
    if (created === undefined) throw new Error('no group');
    return created;
  }

  /** `count` accounts of the realm, members of `groupId`, written in two statements. */
  async function members(
    realmId: string,
    groupId: string,
    count: number
  ): Promise<string[]> {
    const { rows } = await app().dbPool.query<{ id: string }>(
      `INSERT INTO users (realm_id) SELECT $1::uuid FROM generate_series(1, $2::int) RETURNING id`,
      [realmId, count]
    );
    const ids = rows.map((row) => row.id);
    await app().dbPool.query(
      `INSERT INTO group_members (realm_id, group_id, user_id)
         SELECT $1::uuid, $2::uuid, unnest($3::uuid[])`,
      [realmId, groupId, ids]
    );
    return ids;
  }

  /** Read the job until it no longer runs, on the monotonic clock. */
  async function finished(
    realmId: string,
    groupId: string,
    jobId: string,
    token: string
  ): Promise<RequiredActionJob> {
    const deadline = performance.now() + 60_000;
    for (;;) {
      const read = await send(
        'GET',
        `${jobsPath(realmId, groupId)}/${jobId}`,
        token
      );
      expect(read.statusCode, read.body).toBe(200);
      const job = read.json<RequiredActionJob>();
      if (job.state !== 'running' || performance.now() >= deadline) return job;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }

  /**
   * The diffs of the realm's admin audit rows of `operationId` that succeeded:
   * an admin operation's event, written in the transaction of its change.
   */
  async function changesOf(realmId: string, operationId: string) {
    const { rows } = await app().dbPool.query<{
      masked_diff: {
        before: unknown;
        after: Record<string, unknown> | null;
      } | null;
    }>(
      `SELECT masked_diff FROM admin_audit_log
        WHERE realm_id = $1 AND operation_id = $2 AND outcome = 'succeeded' ORDER BY seq`,
      [realmId, operationId]
    );
    return rows.map((row) => row.masked_diff);
  }

  /** A verified password account with the client's stored consent, so a sign-in completes at once. */
  async function accountWithConsent(
    email: string,
    password = E2E_PASSWORD
  ): Promise<string> {
    const userId = await registerPasswordAccount(app(), email, password);
    const realm = await defaultRealm();
    const existing = await app().repositories.oauthClients.findByClientId(
      realm.id,
      AUTHORIZE_REQUEST.client_id
    );
    const client =
      existing ??
      (await app().repositories.oauthClients.create({
        realmId: realm.id,
        clientId: AUTHORIZE_REQUEST.client_id,
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name: 'Required actions client',
        redirectUris: [AUTHORIZE_REQUEST.redirect_uri],
        scopes: ['openid', 'email'],
        grantTypes: ['authorization_code'],
        enabled: true,
        requirePkce: true,
        provisionedByOperator: true,
      }));
    await app().repositories.oauthConsents.upsertGrant(
      realm.id,
      userId,
      client.id,
      ['openid', 'email']
    );
    return userId;
  }

  /** Wait until `count` codes went to `to`, and return the last. */
  async function mailedCode(to: string, count: number): Promise<string> {
    const deadline = performance.now() + 5_000;
    while (
      (codes.get(to)?.length ?? 0) < count &&
      performance.now() < deadline
    ) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    const mailed = codes.get(to) ?? [];
    expect(mailed).toHaveLength(count);
    return mailed[count - 1] as string;
  }

  /** A new interaction of `email`, answered up to and including its password. */
  async function signInWithPassword(
    browser: Browser,
    email: string,
    password = E2E_PASSWORD
  ): Promise<{ id: string; answer: Answer }> {
    const id = await browser.start();
    const identified = await browser.answer(id, IDENTIFIER, {
      login_hint: email,
    });
    expect(identified.status, identified.body).toBe(303);
    return { id, answer: await browser.answer(id, PASSWORD, { password }) };
  }

  /** Bind an authenticator app as a set-up stores it, and return its secret. */
  async function bindTotp(realmId: string, userId: string): Promise<Buffer> {
    const secret = randomBytes(20);
    const { totpSecretContext } = await import('./helpers/totp-sign-in');
    const sealed = await app().signer.encrypt('api', {
      realmId,
      plaintext: new Uint8Array(secret),
      context: totpSecretContext(realmId, userId),
    });
    const bound = await app().repositories.userCredentials.upsertTotp({
      realmId,
      userId,
      credentialData: {
        secret: sealed,
        last_step: Math.floor(Date.now() / STEP_MS) - 2,
      },
      at: Date.now(),
    });
    expect(bound).toBeDefined();
    return secret;
  }

  // ── Criterion 1 ────────────────────────────────────────────────────────

  it('runs a job over a group of 1,000 accounts to its end, and a second run adds nothing more', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const crew = await group(realm.id);
    await members(realm.id, crew.id, 1_000);

    const started = await send(
      'POST',
      jobsPath(realm.id, crew.id),
      editor.token,
      {
        action: 'setup_mfa',
      }
    );
    expect(started.statusCode, started.body).toBe(202);
    const job = started.json<RequiredActionJob>();
    expect(started.headers['location']).toBe(
      `${jobsPath(realm.id, crew.id)}/${job.id}`
    );
    expect(job).toMatchObject({ state: 'running', total: 1_000 });

    const first = await finished(realm.id, crew.id, job.id, editor.token);
    expect(first).toMatchObject({
      state: 'completed',
      total: 1_000,
      processed: 1_000,
      added: 1_000,
      alreadyPending: 0,
      skipped: 0,
    });

    const again = await send(
      'POST',
      jobsPath(realm.id, crew.id),
      editor.token,
      {
        action: 'setup_mfa',
      }
    );
    expect(again.statusCode, again.body).toBe(202);
    const second = await finished(
      realm.id,
      crew.id,
      again.json<RequiredActionJob>().id,
      editor.token
    );
    expect(second).toMatchObject({
      state: 'completed',
      processed: 1_000,
      added: 0,
      alreadyPending: 1_000,
    });

    const { rows } = await app().dbPool.query<{ count: string }>(
      `SELECT count(*) FROM user_required_actions WHERE realm_id = $1 AND action = 'setup_mfa'`,
      [realm.id]
    );
    expect(Number(rows[0]?.count)).toBe(1_000);
    // Each job is one admin audit row, naming the job and the group.
    const jobs = await changesOf(realm.id, 'groups.requiredActionJobs.create');
    expect(jobs).toHaveLength(2);
    for (const change of jobs) {
      expect(change?.after).toMatchObject({
        groupId: crew.id,
        action: 'setup_mfa',
      });
    }
  }, 120_000);

  it('answers the running job to a second request, and refuses a viewer', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const viewer = await adminWith('viewer', READ_SCOPES);
    const crew = await group(realm.id);
    await members(realm.id, crew.id, 3);

    const refused = await send(
      'POST',
      jobsPath(realm.id, crew.id),
      viewer.token,
      {
        action: 'update_password',
      }
    );
    expect(refused.statusCode, refused.body).toBe(403);
    const profile = await send(
      'POST',
      jobsPath(realm.id, crew.id),
      editor.token,
      {
        action: 'complete_profile',
      }
    );
    expect(profile.statusCode, profile.body).toBe(409);

    const started = await send(
      'POST',
      jobsPath(realm.id, crew.id),
      editor.token,
      {
        action: 'update_password',
      }
    );
    expect(started.statusCode, started.body).toBe(202);
    const job = await finished(
      realm.id,
      crew.id,
      started.json<RequiredActionJob>().id,
      editor.token
    );
    expect(job).toMatchObject({ state: 'completed', added: 3 });
    // A viewer reads the job.
    const read = await send(
      'GET',
      `${jobsPath(realm.id, crew.id)}/${job.id}`,
      viewer.token
    );
    expect(read.statusCode, read.body).toBe(200);
  });

  // ── Criterion 2 ────────────────────────────────────────────────────────

  it('lists each pending action once, with the admin who asked first', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const userId = await accountWithConsent(
      `listed-${randomUUID().slice(0, 8)}@example.com`
    );

    const first = await send(
      'POST',
      actionsPath(realm.id, userId),
      editor.token,
      {
        action: 'update_password',
      }
    );
    expect(first.statusCode, first.body).toBe(200);
    expect(first.json()).toMatchObject({
      action: 'update_password',
      changed: true,
    });
    const twice = await send(
      'POST',
      actionsPath(realm.id, userId),
      editor.token,
      {
        action: 'update_password',
      }
    );
    expect(twice.json()).toMatchObject({
      action: 'update_password',
      changed: false,
    });
    // The bulk job asks it again: still once.
    const crew = await group(realm.id);
    await app().repositories.groups.addMember(realm.id, crew.id, userId);
    const job = await send('POST', jobsPath(realm.id, crew.id), editor.token, {
      action: 'update_password',
    });
    expect(
      await finished(
        realm.id,
        crew.id,
        job.json<RequiredActionJob>().id,
        editor.token
      )
    ).toMatchObject({ state: 'completed', added: 0, alreadyPending: 1 });
    // This server signs in with no passkey (WEBAUTHN_ENABLED off): no sign-in could register one.
    const passkey = await send(
      'POST',
      actionsPath(realm.id, userId),
      editor.token,
      {
        action: 'setup_passkey',
      }
    );
    expect(passkey.statusCode, passkey.body).toBe(409);
    expect(passkey.json()).toMatchObject({
      code: 'conflict',
      detail: expect.stringContaining('WEBAUTHN_ENABLED is off'),
    });
    await send('POST', actionsPath(realm.id, userId), editor.token, {
      action: 'setup_mfa',
    });

    const listed = await send(
      'GET',
      actionsPath(realm.id, userId),
      editor.token
    );
    expect(listed.statusCode, listed.body).toBe(200);
    expect(listed.json()).toEqual({
      items: [
        {
          action: 'update_password',
          source: 'admin',
          requestedBy: { type: 'user', userId: editor.userId },
          requestedAt: expect.any(String),
        },
        {
          action: 'setup_mfa',
          source: 'admin',
          requestedBy: { type: 'user', userId: editor.userId },
          requestedAt: expect.any(String),
        },
      ],
      nextCursor: null,
    });
    // An add that changed something, and one that did not, are both admin audit rows.
    expect(await changesOf(realm.id, 'users.requiredActions.add')).toHaveLength(
      3
    );
  });

  it('clears an action an admin asked for, but not one the person reported, nor an admin’s', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const userId = await accountWithConsent(
      `cleared-${randomUUID().slice(0, 8)}@example.com`
    );
    await send('POST', actionsPath(realm.id, userId), editor.token, {
      action: 'setup_mfa',
    });

    const cleared = await send(
      'DELETE',
      `${actionsPath(realm.id, userId)}/setup_mfa`,
      editor.token
    );
    expect(cleared.statusCode, cleared.body).toBe(204);
    const gone = await send(
      'DELETE',
      `${actionsPath(realm.id, userId)}/setup_mfa`,
      editor.token
    );
    expect(gone.statusCode, gone.body).toBe(404);
    expect(
      await changesOf(realm.id, 'users.requiredActions.delete')
    ).toHaveLength(1);

    await app().repositories.userRequiredActions.add({
      realmId: realm.id,
      userId,
      action: 'update_password',
      source: 'user_report',
    });
    const reported = await send(
      'DELETE',
      `${actionsPath(realm.id, userId)}/update_password`,
      editor.token
    );
    expect(reported.statusCode, reported.body).toBe(409);

    // Asked by an admin first, then reported by the person: reported as well.
    const both = await accountWithConsent(
      `both-${randomUUID().slice(0, 8)}@example.com`
    );
    await send('POST', actionsPath(realm.id, both), editor.token, {
      action: 'update_password',
    });
    await app().repositories.userRequiredActions.add({
      realmId: realm.id,
      userId: both,
      action: 'update_password',
      source: 'user_report',
    });
    const kept = await send(
      'DELETE',
      `${actionsPath(realm.id, both)}/update_password`,
      editor.token
    );
    expect(kept.statusCode, kept.body).toBe(409);

    const other = await adminWith('editor', WRITE_SCOPES);
    const onAdmin = await send(
      'POST',
      actionsPath(realm.id, other.userId),
      editor.token,
      {
        action: 'update_password',
      }
    );
    expect(onAdmin.statusCode, onAdmin.body).toBe(409);
  });

  // ── Criteria 3 and 6 ───────────────────────────────────────────────────

  it('asks the person for a new password at the next sign-in once an admin requires it, and then lists it no more', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const email = `renew-${randomUUID().slice(0, 8)}@example.com`;
    const userId = await accountWithConsent(email);
    const required = await send(
      'POST',
      actionsPath(realm.id, userId),
      editor.token,
      {
        action: 'update_password',
      }
    );
    expect(required.statusCode, required.body).toBe(200);

    const browser = new Browser(port);
    const { id, answer } = await signInWithPassword(browser, email);
    expectNotCompleted(answer, id);
    // The password is the account's only factor: its mailbox first.
    expect((await browser.read(id)).step).toBe(EMAIL_CODE);
    const proved = await browser.answer(id, EMAIL_CODE, {
      otp: await mailedCode(email, 1),
    });
    expectNotCompleted(proved, id);
    const step = await browser.read(id);
    expect(step.step).toBe(NEW_PASSWORD);
    expect(step.params?.[NEW_PASSWORD]).toMatchObject({
      purpose: 'update_required',
      cause: 'admin',
    });

    const done = await browser.answer(id, NEW_PASSWORD, {
      new_password: NEW_PASSWORD_VALUE,
    });
    expectCompleted(done);
    const listed = await send(
      'GET',
      actionsPath(realm.id, userId),
      editor.token
    );
    expect(listed.json()).toEqual({ items: [], nextCursor: null });

    const next = await signInWithPassword(
      new Browser(port),
      email,
      NEW_PASSWORD_VALUE
    );
    expectCompleted(next.answer);
  });

  // ── Criterion 4 ────────────────────────────────────────────────────────

  it('asks an account with a TOTP for its code before the required action', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const email = `totp-${randomUUID().slice(0, 8)}@example.com`;
    const userId = await accountWithConsent(email);
    const secret = await bindTotp(realm.id, userId);
    await send('POST', actionsPath(realm.id, userId), editor.token, {
      action: 'update_password',
    });

    const browser = new Browser(port);
    const { id, answer } = await signInWithPassword(browser, email);
    expectNotCompleted(answer, id);
    expect((await browser.read(id)).step).toBe(TOTP);

    const proved = await browser.answer(id, TOTP, { otp: totpCodeNow(secret) });
    expectNotCompleted(proved, id);
    const step = await browser.read(id);
    // The TOTP proved the factor beyond the password: no mailed code.
    expect(step.step).toBe(NEW_PASSWORD);
    expect(step.params?.[NEW_PASSWORD]).toMatchObject({
      purpose: 'update_required',
      cause: 'admin',
    });
    expect(codes.get(email)).toBeUndefined();
  });

  // ── Criterion 5 ────────────────────────────────────────────────────────

  it('answers 404 for another realm’s account and group, and changes nothing', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const host = `other-${randomUUID().slice(0, 8)}.example.com`;
    const { realm: other } =
      await app().repositories.realms.createWithPrimaryHost(
        {
          name: `other-${randomUUID()}`,
          issuer: `https://${host}`,
          enabled: true,
        },
        host
      );
    const foreignUser = (
      await app().repositories.users.create(
        { realmId: other.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.userRequiredActions.add({
      realmId: other.id,
      userId: foreignUser,
      action: 'setup_mfa',
      source: 'admin',
    });
    const foreignGroup = await group(other.id);
    await members(other.id, foreignGroup.id, 2);

    for (const [method, url, body] of [
      ['GET', actionsPath(realm.id, foreignUser), undefined],
      [
        'POST',
        actionsPath(realm.id, foreignUser),
        { action: 'update_password' },
      ],
      ['DELETE', `${actionsPath(realm.id, foreignUser)}/setup_mfa`, undefined],
      ['POST', jobsPath(realm.id, foreignGroup.id), { action: 'setup_mfa' }],
      [
        'GET',
        `${jobsPath(realm.id, foreignGroup.id)}/${randomUUID()}`,
        undefined,
      ],
    ] as const) {
      const response = await send(method, url, editor.token, body);
      expect(response.statusCode, `${method} ${url}: ${response.body}`).toBe(
        404
      );
    }
    expect(
      await app().repositories.userRequiredActions.listForUser(
        other.id,
        foreignUser
      )
    ).toEqual([expect.objectContaining({ action: 'setup_mfa' })]);
    const { rows } = await app().dbPool.query<{ count: string }>(
      `SELECT count(*) FROM required_action_jobs WHERE group_id = $1`,
      [foreignGroup.id]
    );
    expect(Number(rows[0]?.count)).toBe(0);
  });
});
