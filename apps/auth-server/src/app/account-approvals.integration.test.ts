import { randomUUID } from 'node:crypto';

import * as contract from '@qauth-labs/shared-account-contract';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  APPROVED_RENAME,
  approvedRelabelPath,
  approvedRenamePath,
  approvedRenameRoutes,
  type ApprovedRenameRuns,
} from '../testing/account-approval-operation';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  resetE2eState,
  signedInSession,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { type SoftPasskey, softPasskey } from '../testing/soft-passkey';

/**
 * A PASSKEY APPROVAL OF ONE ACCOUNT OPERATION (#1665; ADR-014 Decisions 15 and 17,
 * ADR-015 Decision 8, ADR-019 Decision 7), against a real Postgres and Redis, the
 * flow graph `graphs/flows/core/account-approval`: one case per acceptance
 * criterion of the issue.
 *
 * No operation of the account API asks for an approval yet, so the suite registers
 * one in the API's own scope (`testing/account-approval-operation.ts`). The
 * approvals are filed through the API, opened in a browser that holds a session of
 * the realm, and answered through the Interaction API with software passkeys
 * (`testing/soft-passkey.ts`), whose assertions the server's own WebAuthn verifier
 * checks.
 *
 * The same rules over approvals kept in memory are in
 * `routes/account/approvals.test.ts` and `helpers/account-approval-page.test.ts`;
 * the account console's round is in `apps/account-console`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const RP_ID = 'auth.example.com';
const APPROVAL = stepUrn('approval');
const PREFIX = contract.ACCOUNT_API_PREFIX;
const APPROVALS = `${PREFIX}/approvals`;
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony app's pages send it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const RENAMED = { displayName: 'Deploy bot' };
/** The secret a body carries: an uploaded key. */
const KEY = `uploaded-key-${randomUUID()}`;
/** Where the page ends, with how it ended. */
const endedAs = (result: string, reason?: string) =>
  `${ORIGIN}/approvals/status?result=${result}&operation_of=account${reason === undefined ? '' : `&reason=${reason}`}`;

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

/** A person with an agent, a passkey, a browser and a token of the account console. */
interface Person {
  readonly userId: string;
  readonly passkey: SoftPasskey;
  /** The handle of its first agent, which no other agent of the realm has. */
  readonly handle: string;
  readonly agentId: string;
  readonly otherAgentId: string;
  readonly token: string;
  readonly jar: CookieJar;
}

/** An approval page in progress: its browser and its interaction id. */
interface Flow {
  readonly jar: CookieJar;
  readonly id: string;
}

describe('a passkey approval of an account operation (#1665, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  const logged: string[] = [];
  const runs: ApprovedRenameRuns = { names: [], fails: false };

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        DPOP_ENABLED: 'true',
        AUTHORITY_TREE_ENABLED: 'true',
        WEBAUTHN_ENABLED: 'true',
      },
      {
        logStream: { write: (line) => void logged.push(line) },
        logLevel: 'debug',
        accountFixtureRoutes: () => approvedRenameRoutes(runs),
      }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    for (const name of [
      'DPOP_ENABLED',
      'AUTHORITY_TREE_ENABLED',
      'WEBAUTHN_ENABLED',
    ])
      delete process.env[name];
  });

  beforeEach(async (context) => {
    if (!dockerUp) {
      context.skip();
      return;
    }
    await resetE2eState(app());
    logged.length = 0;
    runs.names.length = 0;
    runs.fails = false;
  });

  const app = (): FastifyInstance => defined(booted).app;

  const realmId = async () =>
    defined(await app().repositories.realms.findByName(E2E_REALM_NAME)).id;

  /** A token of the person for the account API, of a passkey sign-in a moment ago. */
  async function tokenOf(
    userId: string,
    claims: { treeId?: string; act?: { sub: string } } = {}
  ): Promise<string> {
    const realm = await realmId();
    const signIn = {
      authTime: (Math.floor(Date.now() / 1000) - 5) * 1000,
      amr: ['pop', 'mfa'],
    };
    const session = {
      sid: await signedInSession(app(), realm, userId, signIn),
    };
    return signTestAccessToken(
      app(),
      { id: realm },
      {
        sub: userId,
        clientId: 'account-console',
        aud: contract.ACCOUNT_API_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        ...signIn,
        ...session,
        ...claims,
      }
    );
  }

  /** A browser signed in to the realm as `userId` with a passkey. */
  async function browserOf(userId: string): Promise<CookieJar> {
    // Imported after the boot, as the harness imports the app: the module reads
    // the environment the boot sets.
    const { signSessionCookie, SESSION_COOKIE_NAME } =
      await import('./helpers/session-cookie');
    const realm = await realmId();
    const { sid } = await app().sessionService.create({
      realmId: realm,
      userId,
      authTime: Date.now() - 60_000,
      amr: ['pop', 'mfa'],
      ipAddress: '192.0.2.10',
      userAgent: 'Browser/1',
    });
    const jar = new CookieJar();
    jar.absorb(
      `${SESSION_COOKIE_NAME}=${await signSessionCookie(app(), { sid, realmId: realm })}`
    );
    return jar;
  }

  /** Register a passkey to `userId`, as an enrolment stores it. */
  async function register(
    userId: string,
    newUntil: number | null = null
  ): Promise<SoftPasskey> {
    const passkey = softPasskey(RP_ID);
    await app().repositories.userCredentials.create({
      userId,
      realmId: await realmId(),
      providerType: 'webauthn',
      externalSub: passkey.credentialId,
      credentialData: passkey.credentialData,
      newUntil,
    });
    return passkey;
  }

  function call(
    bearer: string,
    method: Method,
    url: string,
    options: { body?: unknown; approval?: string } = {}
  ): Promise<LightMyRequestResponse> {
    const { body, approval } = options;
    return app().inject({
      method,
      url,
      headers: {
        authorization: `Bearer ${bearer}`,
        ...(approval === undefined ? {} : { 'qauth-approval': approval }),
        ...(method === 'PATCH' ? { 'if-match': '*' } : {}),
        ...(body === undefined
          ? {}
          : {
              'content-type':
                method === 'PATCH'
                  ? 'application/merge-patch+json'
                  : 'application/json',
            }),
      },
      ...(body === undefined ? {} : { payload: JSON.stringify(body) }),
    });
  }

  async function person(): Promise<Person> {
    const userId = await registerPasswordAccount(
      app(),
      `approver-${randomUUID()}@example.com`,
      E2E_PASSWORD
    );
    const passkey = await register(userId);
    const token = await tokenOf(userId);
    const agentOf = async (handle: string) => {
      const created = await call(token, 'POST', `${PREFIX}/agents`, {
        body: { handle, displayName: 'Release bot' },
      });
      expect(created.statusCode, created.body).toBe(201);
      return created.json<{ id: string }>().id;
    };
    const handle = `release-bot-${randomUUID().slice(0, 8)}`;
    return {
      userId,
      passkey,
      token,
      handle,
      agentId: await agentOf(handle),
      otherAgentId: await agentOf(`${handle}-2`),
      jar: await browserOf(userId),
    };
  }

  const fileBody = (agentId: string, body: unknown = RENAMED) => ({
    operation: APPROVED_RENAME,
    params: { agentId },
    body,
  });

  /** File an approval of the rename: its id and the page's path. */
  async function file(who: Person, body: unknown = RENAMED) {
    const response = await call(who.token, 'POST', APPROVALS, {
      body: fileBody(who.agentId, body),
    });
    expect(response.statusCode, response.body).toBe(201);
    const { id, approvalUrl } = response.json<{
      id: string;
      approvalUrl: string;
    }>();
    const url = new URL(approvalUrl);
    expect(url.origin).toBe(ORIGIN);
    return { id, path: url.pathname };
  }

  async function open(
    path: string,
    jar: CookieJar
  ): Promise<LightMyRequestResponse> {
    const cookie = jar.header();
    const response = await app().inject({
      method: 'GET',
      url: path,
      headers: cookie === undefined ? {} : { cookie },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Open the page, which must start an interaction. */
  async function start(path: string, jar: CookieJar): Promise<Flow> {
    const response = await open(path, jar);
    expect(response.statusCode, response.body).toBe(303);
    const { pathname } = new URL(String(response.headers['location']), ORIGIN);
    expect(pathname.startsWith(CEREMONY_PAGE_PREFIX), pathname).toBe(true);
    return { jar, id: pathname.slice(CEREMONY_PAGE_PREFIX.length) };
  }

  /** The step, as the ceremony app's server reads it: the id alone, no cookie. */
  async function read(flow: Flow) {
    const response = await app().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${flow.id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    const view = response.json<{
      step: string;
      csrf: string;
      error?: string;
      params?: Record<string, Record<string, unknown>>;
    }>();
    expect(view.step).toBe(APPROVAL);
    const params = view.params?.[APPROVAL] ?? {};
    return {
      csrf: view.csrf,
      error: view.error,
      params,
      options: {
        challenge: String(params['challenge']),
        rpId: String(params['rpId']),
      },
    };
  }

  /** Answer the step with a form post from the ceremony page. */
  async function answer(
    flow: Flow,
    fields: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(flow);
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

  /** Approve on the page with `passkey`. */
  const approve = async (flow: Flow, passkey: SoftPasskey) =>
    answer(flow, {
      decision: 'approve',
      webauthn_response: passkey.assert((await read(flow)).options),
    });

  /** File an approval and approve it on the page, as the person does. */
  async function approved(who: Person, body: unknown = RENAMED) {
    const filed = await file(who, body);
    const ended = await approve(await start(filed.path, who.jar), who.passkey);
    expect(ended.headers['location'], ended.body).toBe(endedAs('approved'));
    return filed;
  }

  const rename = (
    who: Pick<Person, 'token' | 'agentId'>,
    approval?: string,
    body: unknown = RENAMED
  ) =>
    call(who.token, 'PUT', `${PREFIX}${approvedRenamePath(who.agentId)}`, {
      body,
      ...(approval === undefined ? {} : { approval }),
    });

  async function stored(id: string) {
    const { rows } = await app().dbPool.query<{
      status: string;
      credential_id: string | null;
    }>('SELECT status, credential_id FROM account_approvals WHERE id = $1', [
      id,
    ]);
    return defined(rows[0]);
  }

  async function approvalCount(): Promise<number> {
    const { rows } = await app().dbPool.query<{ n: number }>(
      'SELECT count(*)::int AS n FROM account_approvals'
    );
    return defined(rows[0]).n;
  }

  async function nameOf(agentId: string): Promise<string> {
    const { rows } = await app().dbPool.query<{ display_name: string }>(
      'SELECT display_name FROM agents WHERE id = $1',
      [agentId]
    );
    return defined(rows[0]).display_name;
  }

  /** The refusal of a call no approval approves: nothing ran and nothing changed. */
  async function expectNotApproved(
    response: LightMyRequestResponse,
    who: Person
  ) {
    expect(response.statusCode, response.body).toBe(403);
    expect(response.json()).toMatchObject({ code: 'approval_required' });
    expect(runs.names).toEqual([]);
    expect(await nameOf(who.agentId)).toBe('Release bot');
    expect(await nameOf(who.otherAgentId)).toBe('Release bot');
  }

  /** The approval events about the person, in order. */
  async function approvalEvents(userId: string) {
    const { rows } = await app().dbPool.query<{
      type: string;
      data: Record<string, unknown>;
    }>(
      `SELECT type, data FROM events
        WHERE subject_id = $1
          AND (type LIKE 'urn:qauth:event:user.approval\\_%'
            OR type LIKE 'urn:qauth:event:user.agent\\_ownership\\_refused%')
        ORDER BY seq`,
      [userId]
    );
    return rows.map(({ type, data }) => ({
      name: type.replace('urn:qauth:event:', '').replace(':v1-rc.0', ''),
      data,
    }));
  }

  /** Say whether the address the account was created with is proved. */
  const setVerified = (userId: string, verified: boolean) =>
    app().dbPool.query(
      `UPDATE user_credentials
          SET credential_data = jsonb_set(credential_data, '{email_verified}', to_jsonb($2::boolean))
        WHERE user_id = $1 AND provider_type = 'password'`,
      [userId, verified]
    );

  it('runs the operation once, after the person approved it on the page, and changes nothing before', async () => {
    const who = await person();
    await expectNotApproved(await rename(who), who);

    const filed = await file(who);
    await expectNotApproved(await rename(who, filed.id), who);
    const flow = await start(filed.path, who.jar);
    const { params, options } = await read(flow);
    expect(params).toMatchObject({
      rpId: RP_ID,
      userVerification: 'required',
      operationOf: 'account',
    });
    const shown = await app().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/personal`,
      headers: { cookie: flow.jar.header() ?? '' },
    });
    expect(shown.statusCode, shown.body).toBe(200);
    expect(
      shown.json<{ data: Record<string, unknown> }>().data[APPROVAL]
    ).toEqual({
      operation: {
        id: APPROVED_RENAME,
        headline: `Rename the agent ${who.handle}`,
        fields: [{ label: 'Name', value: 'Deploy bot', before: 'Release bot' }],
      },
      ownRequest: true,
      approvalsRequired: 1,
      approvalsGiven: 0,
    });
    const ended = await answer(flow, {
      decision: 'approve',
      webauthn_response: who.passkey.assert(options),
    });
    expect(ended.statusCode, ended.body).toBe(303);
    expect(ended.headers['location']).toBe(endedAs('approved'));
    expect(await stored(filed.id)).toEqual({
      status: 'approved',
      credential_id: who.passkey.credentialId,
    });

    const ran = await rename(who, filed.id);
    expect(ran.statusCode, ran.body).toBe(204);
    expect(runs.names).toEqual(['Deploy bot']);
    expect(await nameOf(who.agentId)).toBe('Deploy bot');
    expect(await stored(filed.id)).toMatchObject({ status: 'used' });
    expect(
      (await call(who.token, 'GET', `${APPROVALS}/${filed.id}`)).json()
    ).toMatchObject({ status: 'used', usedAt: expect.any(String) });

    const again = await rename(who, filed.id);
    expect(again.statusCode).toBe(403);
    expect(again.json()).toMatchObject({ code: 'approval_required' });
    expect(runs.names).toEqual(['Deploy bot']);

    const data = { approvalId: filed.id, operation: APPROVED_RENAME };
    expect(await approvalEvents(who.userId)).toEqual([
      { name: 'user.approval_filed', data },
      { name: 'user.approval_approved', data },
      { name: 'user.approval_used', data },
    ]);
  });

  it('is used by one of two calls at once', async () => {
    const who = await person();
    const { id } = await approved(who);
    const answers = await Promise.all([rename(who, id), rename(who, id)]);
    expect(answers.map(({ statusCode }) => statusCode).sort()).toEqual([
      204, 403,
    ]);
    expect(runs.names).toEqual(['Deploy bot']);
  });

  it('approves no other body, no other agent and no other operation', async () => {
    const who = await person();
    const { id } = await approved(who);
    await expectNotApproved(
      await rename(who, id, { displayName: 'Other bot' }),
      who
    );
    await expectNotApproved(
      await rename({ ...who, agentId: who.otherAgentId }, id),
      who
    );
    await expectNotApproved(
      await call(
        who.token,
        'PUT',
        `${PREFIX}${approvedRelabelPath(who.agentId)}`,
        { body: RENAMED, approval: id }
      ),
      who
    );
    // It still approves the call it was filed for.
    expect((await rename(who, id)).statusCode).toBe(204);
  });

  it('counts for five minutes, and for nothing once the row changed', async () => {
    const who = await person();
    const old = await approved(who);
    const waiting = await file(who);
    await app().dbPool.query(
      'UPDATE account_approvals SET created_at = created_at - 300000, expires_at = expires_at - 300000'
    );
    await expectNotApproved(await rename(who, old.id), who);
    expect(
      (await call(who.token, 'GET', `${APPROVALS}/${old.id}`)).json()
    ).toMatchObject({ status: 'expired' });
    const page = await open(waiting.path, who.jar);
    expect(page.statusCode).toBe(400);
    expect(page.body).toContain('This approval link cannot be used');

    const fresh = await approved(who);
    const changed = await call(
      who.token,
      'PATCH',
      `${PREFIX}/agents/${who.agentId}`,
      { body: { description: 'Deploys the releases.' } }
    );
    expect(changed.statusCode, changed.body).toBe(200);
    await expectNotApproved(await rename(who, fresh.id), who);
  });

  it('counts for nothing once the person removed the passkey that gave it', async () => {
    const who = await person();
    await register(who.userId);
    const { id } = await approved(who);
    await app().dbPool.query(
      `DELETE FROM user_credentials WHERE user_id = $1 AND external_sub = $2`,
      [who.userId, who.passkey.credentialId]
    );
    await expectNotApproved(await rename(who, id), who);
    expect(await stored(id)).toMatchObject({ status: 'approved' });
  });

  it('is filed, answered and used by the person alone: no other person, no admin acting for them, no node of a tree', async () => {
    const who = await person();
    const stranger = await person();
    const given = await approved(who);
    const waiting = await file(who);
    const before = await approvalCount();

    const callers = [
      // For a row of the person's, the stranger is told it is not there.
      { bearer: stranger.token, status: 404 },
      {
        bearer: await tokenOf(who.userId, { act: { sub: 'admin' } }),
        status: 403,
      },
      {
        bearer: await tokenOf(who.userId, { treeId: randomUUID() }),
        status: 401,
      },
    ];
    for (const { bearer, status } of callers) {
      for (const [method, url, options] of [
        ['POST', APPROVALS, { body: fileBody(who.agentId) }],
        ['GET', `${APPROVALS}/${waiting.id}`, {}],
        ['DELETE', `${APPROVALS}/${waiting.id}`, {}],
        [
          'PUT',
          `${PREFIX}${approvedRenamePath(who.agentId)}`,
          { body: RENAMED, approval: given.id },
        ],
      ] as const) {
        const response = await call(bearer, method, url, options);
        expect(response.statusCode, `${method} ${url}: ${response.body}`).toBe(
          status
        );
      }
    }
    // For a row of their own, the person's approval is none.
    const own = await rename(stranger, given.id);
    expect(own.json()).toMatchObject({ code: 'approval_required' });
    expect(await approvalCount()).toBe(before);

    // The page: another person's browser, and one with no session.
    for (const [jar, title] of [
      [stranger.jar, 'This approval link cannot be used'],
      [new CookieJar(), 'Sign in to approve'],
    ] as const) {
      const page = await open(waiting.path, jar);
      expect(page.statusCode).toBe(400);
      expect(page.body).toContain(title);
      expect(page.body).not.toContain(who.handle);
    }
    // The person's page, answered with another person's passkey.
    const flow = await start(waiting.path, who.jar);
    expect((await approve(flow, stranger.passkey)).statusCode).toBe(303);
    expect((await read(flow)).error).toBe('invalid_credentials');
    expect(await stored(waiting.id)).toMatchObject({ status: 'pending' });
    expect(await stored(given.id)).toMatchObject({ status: 'approved' });
    expect(runs.names).toEqual([]);
  });

  it('is approved with a passkey and with nothing else', async () => {
    const who = await person();
    const filed = await file(who);
    const flow = await start(filed.path, who.jar);
    for (const fields of [
      { password: E2E_PASSWORD },
      { webauthn_response: E2E_PASSWORD },
      { code: '123456' },
      { webauthn_response: '123456' },
      { recovery_code: 'abcd-efgh-ijkl-mnop' },
      { webauthn_response: 'abcd-efgh-ijkl-mnop' },
      {},
      // The person's own passkey, which did not verify the person.
      'unverified',
    ] as (Record<string, string> | 'unverified')[]) {
      const given =
        fields === 'unverified'
          ? {
              webauthn_response: who.passkey.assert(
                (await read(flow)).options,
                { userVerified: false }
              ),
            }
          : fields;
      const response = await answer(flow, { decision: 'approve', ...given });
      expect(
        String(response.headers['location'] ?? ''),
        JSON.stringify(Object.keys(given))
      ).not.toContain('result=');
      expect(await stored(filed.id)).toMatchObject({ status: 'pending' });
    }

    // A passkey still in its waiting time is offered nothing to sign.
    await app().dbPool.query(
      `UPDATE user_credentials SET new_until = $2 WHERE user_id = $1 AND provider_type = 'webauthn'`,
      [who.userId, Date.now() + 3_600_000]
    );
    const isNew = await open(filed.path, who.jar);
    expect(isNew.statusCode).toBe(400);
    expect(isNew.body).toContain('You need a passkey to approve this');

    // An account whose other factors are all there, and no passkey.
    await app().dbPool.query(
      `DELETE FROM user_credentials WHERE user_id = $1 AND provider_type = 'webauthn'`,
      [who.userId]
    );
    const refused = await call(who.token, 'POST', APPROVALS, {
      body: fileBody(who.agentId),
    });
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json()).toMatchObject({ code: 'passkey_required' });
    const page = await open(filed.path, who.jar);
    expect(page.body).toContain('You need a passkey to approve this');
    expect(await stored(filed.id)).toMatchObject({ status: 'pending' });
  });

  it('asks for a verified account when it is filed and when it is answered', async () => {
    const who = await person();
    const filed = await file(who);
    const flow = await start(filed.path, who.jar);
    await setVerified(who.userId, false);

    const refused = await call(who.token, 'POST', APPROVALS, {
      body: fileBody(who.agentId),
    });
    expect(refused.statusCode, refused.body).toBe(403);
    expect(refused.json()).toMatchObject({ code: 'account_not_verified' });

    const ended = await approve(flow, who.passkey);
    expect(ended.headers['location'], ended.body).toBe(
      endedAs('refused', 'account_not_verified')
    );
    const page = await open(filed.path, who.jar);
    expect(page.statusCode).toBe(400);
    expect(page.body).toContain('Your account is not verified');
    expect(await stored(filed.id)).toMatchObject({ status: 'pending' });
    expect(await approvalCount()).toBe(1);

    const data = {
      action: 'operation_approval',
      reason: 'account_not_verified',
      primaryIdentity: 'password',
    };
    expect((await approvalEvents(who.userId)).slice(1)).toEqual(
      Array.from({ length: 3 }, () => ({
        name: 'user.agent_ownership_refused',
        data,
      }))
    );

    await setVerified(who.userId, true);
    const again = await start(filed.path, who.jar);
    expect((await approve(again, who.passkey)).headers['location']).toBe(
      endedAs('approved')
    );
  });

  it('stays usable until it expires when the operation is rolled back', async () => {
    const who = await person();
    const { id } = await approved(who);
    runs.fails = true;
    expect((await rename(who, id)).statusCode).toBe(500);
    expect(await nameOf(who.agentId)).toBe('Release bot');
    expect(await stored(id)).toMatchObject({ status: 'approved' });
    expect((await approvalEvents(who.userId)).map(({ name }) => name)).toEqual([
      'user.approval_filed',
      'user.approval_approved',
    ]);

    runs.fails = false;
    expect((await rename(who, id)).statusCode).toBe(204);
    expect(await nameOf(who.agentId)).toBe('Deploy bot');
  });

  it('is declined on the page for good, and taken back through the API', async () => {
    const who = await person();
    const declined = await file(who);
    const flow = await start(declined.path, who.jar);
    expect((await answer(flow, { decision: 'deny' })).headers['location']).toBe(
      endedAs('denied')
    );
    await expectNotApproved(await rename(who, declined.id), who);

    const given = await approved(who);
    const url = `${APPROVALS}/${given.id}`;
    expect((await call(who.token, 'DELETE', url)).statusCode).toBe(204);
    expect((await call(who.token, 'DELETE', url)).statusCode).toBe(409);
    await expectNotApproved(await rename(who, given.id), who);
    expect((await approvalEvents(who.userId)).map(({ name }) => name)).toEqual([
      'user.approval_filed',
      'user.approval_declined',
      'user.approval_filed',
      'user.approval_approved',
      'user.approval_withdrawn',
    ]);
  });

  it('leaves a secret body in no table, no key of Redis and no line of the log', async () => {
    const who = await person();
    const body = { ...RENAMED, key: KEY };
    const { id } = await approved(who, body);
    expect((await rename(who, id, body)).statusCode).toBe(204);
    // Refused calls with the secret in them too.
    await call(who.token, 'POST', APPROVALS, {
      body: fileBody(who.agentId, { displayName: 7, key: KEY }),
    });
    await rename(who, id, body);

    const hex = Buffer.from(KEY).toString('hex');
    const { rows: tables } = await app().dbPool.query<{ name: string }>(
      `SELECT tablename AS name FROM pg_tables WHERE schemaname = 'public'`
    );
    expect(tables.map(({ name }) => name)).toContain('account_approvals');
    const holding: string[] = [];
    for (const { name } of tables) {
      const { rows } = await app().dbPool.query<{ n: number }>(
        `SELECT count(*)::int AS n FROM "${name}" AS held
          WHERE strpos(held::text, $1) > 0 OR strpos(held::text, $2) > 0`,
        [KEY, hex]
      );
      if (defined(rows[0]).n > 0) holding.push(name);
    }
    expect(holding).toEqual([]);

    const { redis } = app();
    for (const key of await redis.keys('*')) {
      const kind = await redis.type(key);
      const value =
        kind === 'string'
          ? await redis.get(key)
          : kind === 'hash'
            ? JSON.stringify(await redis.hgetall(key))
            : '';
      expect(`${key} ${value ?? ''}`).not.toContain(KEY);
    }

    expect(logged.length).toBeGreaterThan(0);
    expect(logged.join('\n')).not.toContain(KEY);
  });
});
