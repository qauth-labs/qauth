import { randomBytes, randomUUID } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import * as contract from '@qauth-labs/shared-account-contract';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  answerInteractionStep,
  answerPasswordSignIn,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type InteractionAnswerResult,
  interactionIdOf,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signedInSession,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE ACCOUNT API'S ADDRESSES AND THEIR CHANGE (#690; ADR-020 §3, ADR-017
 * Decision 5, ADR-002), against a real Postgres and Redis, one case per
 * acceptance criterion:
 *
 * - a change needs a fresh sign-in with the strongest factor, and refuses an
 *   act-chain token;
 * - the code goes to the new address alone, and the old address is told;
 * - a new address that is another account's answers as a free one does, in
 *   body and in timing, and its owner is told;
 * - after the change, the new address signs in and the old one does not;
 * - the account's other sessions and refresh tokens end;
 * - with the realm's `accounts.allowIdentifierChange` off, the change is
 *   refused;
 *
 * and the contact address of an account without a password, the code's five
 * tries, and an address taken while the change waits for its code.
 *
 * Tokens are minted as the code exchange mints the account API's (`auth_time`,
 * `amr`, `sid`), for the account console's backend. The engine's mails are
 * read from the mail service the server sends them through.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ACCOUNT_AUDIENCE = contract.ACCOUNT_API_AUDIENCE;
const ADDRESSES = `${contract.ACCOUNT_API_PREFIX}/addresses`;
const START = `${contract.ACCOUNT_API_PREFIX}/address-change`;
const CONFIRM = `${contract.ACCOUNT_API_PREFIX}/address-change/confirm`;
const SIGN_IN_METHODS = `${contract.ACCOUNT_API_PREFIX}/sign-in-methods`;
const IDENTIFIER_CHANGED = 'urn:qauth:event:user.identifier_changed:v1-rc.0';
const REFUSED = 'urn:qauth:event:request.account_operation_refused:v1-rc.0';

/** A passkey's `credential_data`, as an enrolment stores it. */
function passkeyData(n: number): Record<string, unknown> {
  return {
    public_key: 'pQECAyYgASFYIK_voW-Xypst',
    algorithm: -7,
    sign_count: 0,
    transports: ['internal'],
    backup_eligible: true,
    backed_up: true,
    aaguid: '00000000-0000-0000-0000-000000000000',
    rp_id: 'auth.example.com',
    user_handle: `dXNlci1oYW5kbGU${n}`,
    nickname: null,
    created_at: Date.now(),
    last_used_at: null,
    sign_counter_regressed_at: null,
  };
}

/** The shortest of some durations, in milliseconds: a busy runner only ever adds to one. */
function fastest(runs: readonly { readonly ms: number }[]): number {
  return Math.min(...runs.map((run) => run.ms));
}

describe('the account API’s addresses and their change (#690, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  let accounts = 0;
  /** The engine mails, by address, in order. */
  const mails = new Map<string, EngineMail[]>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
    });
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realm,
      to,
      mail: EngineMail,
      context
    ) => {
      mails.set(to, [...(mails.get(to) ?? []), mail]);
      return original(realm, to, mail, context);
    };
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    mails.clear();
    const realm =
      await booted.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function query<Row extends Record<string, unknown>>(
    sql: string,
    params: unknown[]
  ): Promise<Row[]> {
    return (await app().dbPool.query<Row>(sql, params)).rows;
  }

  // ── Accounts ───────────────────────────────────────────────────────────

  function newAddress(label: string): string {
    return `${label}-${++accounts}-${randomUUID()}@example.com`;
  }

  /** A verified password account: its id and address. */
  async function passwordAccount(): Promise<{ userId: string; email: string }> {
    const email = newAddress('addresses');
    return { userId: await registerPasswordAccount(app(), email), email };
  }

  /** An account whose only credential is a passkey. */
  async function passkeyOnlyAccount(): Promise<string> {
    const created = await app().repositories.users.create(
      { realmId },
      {
        providerType: 'webauthn',
        externalSub: `cGFzc2tleS1vbmx5${++accounts}`,
        credentialData: passkeyData(accounts),
      }
    );
    return created.id;
  }

  /** A live browser session of the account, signed in with `amr`. */
  async function session(userId: string, amr: string[]): Promise<string> {
    const row = await app().repositories.sessions.create({
      realmId,
      userId,
      authTime: Date.now() - 1_000,
      amr,
      expiresAt: Date.now() + 3_600_000,
    });
    return row.id;
  }

  /** A refresh token of the account, at a client of the realm. */
  async function refreshToken(userId: string): Promise<string> {
    const [client] = await query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris)
       VALUES ($1, $2, 'h', 'Relying party', '["https://rp.example/cb"]')
       RETURNING id::text AS id`,
      [realmId, `rp-${randomUUID()}`]
    );
    const row = await app().repositories.refreshTokens.create({
      tokenHash: randomBytes(32).toString('hex'),
      userId,
      oauthClientId: client?.id as string,
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      upstream: null,
      treeId: null,
      grantedAud: null,
      authorizationDetails: null,
      agentId: null,
      scopes: ['openid'],
      expiresAt: Date.now() + 600_000,
    });
    return row.id;
  }

  /**
   * Change a realm's policies through the policy store, at the counter it has
   * now, and drop the resolver's host cache so the next request reads the row.
   */
  async function updatePolicies(patch: Record<string, unknown>): Promise<void> {
    const current = await app().policyStore.get(realmId);
    if (current === undefined)
      throw new Error(`no policies for realm ${realmId}`);
    await app().policyStore.update(realmId, patch, {
      expectedVersion: current.version,
    });
    app().realmHostCache.clear();
  }

  // ── Tokens and calls ───────────────────────────────────────────────────

  /** A sign-in `secondsAgo` old, as the token's `auth_time` keeps it: whole seconds, in ms. */
  function signedInAgo(secondsAgo: number): number {
    return (Math.floor(Date.now() / 1000) - secondsAgo) * 1000;
  }

  /** An account API token, as the code exchange mints it for the account console. */
  async function token(
    userId: string,
    claims: {
      authTime?: number;
      amr?: readonly string[];
      sid?: string;
      act?: { sub: string };
    } = {}
  ): Promise<string> {
    return signTestAccessToken(
      app(),
      { id: realmId },
      {
        sub: userId,
        clientId: 'account-console',
        aud: ACCOUNT_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        ...claims,
      }
    );
  }

  /** A fresh token with `amr` (the password by default), naming `sid`, or a session of its own. */
  async function freshToken(
    userId: string,
    sid?: string,
    amr: readonly string[] = ['pwd']
  ) {
    const authTime = signedInAgo(5);
    return token(userId, {
      authTime,
      amr,
      sid:
        sid ??
        (await signedInSession(app(), realmId, userId, { authTime, amr })),
    });
  }

  function read(
    bearer: string,
    url = ADDRESSES
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'GET',
      url,
      headers: { authorization: `Bearer ${bearer}` },
    });
  }

  function post(
    bearer: string,
    url: string,
    body: unknown
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url,
      headers: {
        authorization: `Bearer ${bearer}`,
        'content-type': 'application/json',
      },
      payload: JSON.stringify(body),
    });
  }

  function start(bearer: string, use: 'sign_in' | 'contact', address: string) {
    return post(bearer, START, { use, address });
  }

  function confirm(bearer: string, code: string) {
    return post(bearer, CONFIRM, { code });
  }

  /** The templates mailed to `address`, in order. */
  function templatesTo(address: string): string[] {
    return (mails.get(address) ?? []).map((mail) =>
      mail.template === 'code' ? `code:${mail.purpose}` : mail.template
    );
  }

  /** The address code mailed to `address`, once it went out. */
  async function codeMailedTo(address: string): Promise<string> {
    let code: string | undefined;
    await vi.waitFor(
      () => {
        const mail = (mails.get(address) ?? []).find(
          (candidate) =>
            candidate.template === 'code' &&
            candidate.purpose === 'confirm_address'
        );
        if (mail === undefined || mail.template !== 'code')
          throw new Error('no code yet');
        code = mail.code;
      },
      { timeout: 5_000, interval: 20 }
    );
    return code as string;
  }

  async function eventsOf(
    type: string,
    userId: string
  ): Promise<Record<string, unknown>[]> {
    return query(
      'SELECT data, client_id, actor_type FROM events WHERE type = $1 AND subject_id = $2 ORDER BY seq',
      [type, userId]
    );
  }

  /** Whether the hosted sign-in takes `email` with the account's password. */
  async function signsIn(email: string): Promise<boolean> {
    const jar = new CookieJar();
    const opened = await app().inject({ method: 'GET', url: '/device' });
    jar.absorb(opened.headers['set-cookie']);
    const browser = {
      jar,
      interactionId: interactionIdOf(opened, 'the device page'),
    };
    const answered = await answerPasswordSignIn(app(), browser, email);
    expect(answered.statusCode, answered.body).toBe(200);
    return answered.json<InteractionAnswerResult>().result === 'redirect';
  }

  // ── The read ───────────────────────────────────────────────────────────

  it('reads a password account’s addresses: its sign-in address is its contact address', async () => {
    const { userId, email } = await passwordAccount();

    const answer = await read(await token(userId));

    expect(answer.statusCode, answer.body).toBe(200);
    expect(answer.headers['cache-control']).toBe('no-store');
    expect(answer.json()).toEqual({
      signInAddress: email,
      contactAddress: email,
      signInAddressChange: 'allowed',
    });
  });

  // ── Fresh authentication ───────────────────────────────────────────────

  it('needs a fresh sign-in with the strongest factor, and refuses an act-chain token', async () => {
    const { userId, email } = await passwordAccount();
    const target = newAddress('stale');

    const stale = await start(
      await token(userId, { authTime: signedInAgo(600), amr: ['pwd'] }),
      'sign_in',
      target
    );
    expect(stale.statusCode, stale.body).toBe(401);
    expect(stale.headers['www-authenticate']).toBe(
      'Bearer error="insufficient_user_authentication", max_age="300"'
    );
    expect(stale.json()).toMatchObject({
      code: 'insufficient_user_authentication',
    });

    const delegated = await start(
      await token(userId, {
        authTime: signedInAgo(5),
        amr: ['pwd'],
        act: { sub: randomUUID() },
      }),
      'sign_in',
      target
    );
    expect(delegated.statusCode, delegated.body).toBe(403);
    expect(delegated.json()).toMatchObject({ code: 'delegated_token_refused' });

    const staleConfirm = await confirm(
      await token(userId, { authTime: signedInAgo(600), amr: ['pwd'] }),
      '12345678'
    );
    expect(staleConfirm.statusCode, staleConfirm.body).toBe(401);

    // Nothing was sent, and the address stays.
    expect(templatesTo(target)).toEqual([]);
    expect((await read(await token(userId))).json()).toMatchObject({
      signInAddress: email,
    });
    expect(
      (
        await query<{ data: Record<string, unknown> }>(
          'SELECT data FROM events WHERE type = $1 AND subject_id = $2 ORDER BY seq',
          [REFUSED, userId]
        )
      ).map((row) => row.data)
    ).toEqual([
      {
        operation: 'account.addressChange.create',
        reason: 'authentication_too_old',
        maxAge: 300,
      },
      { operation: 'account.addressChange.create', reason: 'delegated_token' },
      {
        operation: 'account.addressChange.confirm',
        reason: 'authentication_too_old',
        maxAge: 300,
      },
    ]);
  });

  // ── The sign-in address ────────────────────────────────────────────────

  it('changes the sign-in address: the code goes to the new address alone, the old one is told, and only the new one signs in', async () => {
    const { userId, email } = await passwordAccount();
    const own = await session(userId, ['pwd']);
    const other = await session(userId, ['pwd']);
    const refresh = await refreshToken(userId);
    const bearer = await freshToken(userId, own);
    const target = newAddress('new');
    mails.clear();

    const started = await start(bearer, 'sign_in', target.toUpperCase());
    expect(started.statusCode, started.body).toBe(202);
    expect(started.headers['cache-control']).toBe('no-store');
    const body = started.json<{ use: string; expiresAt: string }>();
    expect(body.use).toBe('sign_in');
    expect(Date.parse(body.expiresAt) - Date.now()).toBeGreaterThan(9 * 60_000);
    // The code goes to the new address, normalised, and nowhere else.
    const code = await codeMailedTo(target);
    expect(code).toMatch(/^[0-9]{8}$/);
    expect(templatesTo(email)).toEqual([]);
    // The old address stays until the change completes.
    expect((await read(bearer)).json()).toMatchObject({ signInAddress: email });
    expect(await signsIn(email)).toBe(true);
    // That sign-in's new browser is told of first (#693).
    await vi.waitFor(() => expect(templatesTo(email)).toEqual(['new_device']), {
      timeout: 5_000,
      interval: 20,
    });
    mails.delete(email);

    const confirmed = await confirm(bearer, code);
    expect(confirmed.statusCode, confirmed.body).toBe(200);
    expect(confirmed.json()).toEqual({
      signInAddress: target,
      contactAddress: target,
      signInAddressChange: 'allowed',
    });

    // The new address is proved, on the password and on its attribute.
    expect(
      await query(
        "SELECT external_sub, credential_data->>'email_verified' AS verified FROM user_credentials WHERE user_id = $1 AND provider_type = 'password'",
        [userId]
      )
    ).toEqual([{ external_sub: target, verified: 'true' }]);
    expect(
      await query(
        "SELECT attr_value, verified FROM user_attributes WHERE user_id = $1 AND source = 'self_reported' AND attr_key = 'email'",
        [userId]
      )
    ).toEqual([{ attr_value: target, verified: true }]);
    // The old address is told, by the notice no realm switches off.
    await vi.waitFor(
      () => expect(templatesTo(email)).toEqual(['address_changed']),
      {
        timeout: 5_000,
        interval: 20,
      }
    );
    expect(mails.get(email)?.[0]).toEqual({
      template: 'address_changed',
      use: 'sign_in',
    });
    // Recorded by the person, naming the password and the client.
    const [credential] = await query<{ id: string }>(
      "SELECT id::text AS id FROM user_credentials WHERE user_id = $1 AND provider_type = 'password'",
      [userId]
    );
    expect(await eventsOf(IDENTIFIER_CHANGED, userId)).toEqual([
      {
        data: { credentialId: credential?.id },
        client_id: 'account-console',
        actor_type: 'user',
      },
    ]);

    // The other session and every refresh token ended; the token's own
    // session lives.
    expect(
      await app().sessionService.get({ realmId, sid: own })
    ).not.toBeNull();
    expect(await app().sessionService.get({ realmId, sid: other })).toBeNull();
    expect(
      await query(
        'SELECT revoked, revoked_reason FROM refresh_tokens WHERE id = $1::uuid',
        [refresh]
      )
    ).toEqual([{ revoked: true, revoked_reason: 'identifier_changed' }]);

    // The new address signs in; the old one no longer does.
    expect(await signsIn(target)).toBe(true);
    expect(await signsIn(email)).toBe(false);
    // The code was taken: it does not change anything again.
    const again = await confirm(await freshToken(userId, own), code);
    expect(again.statusCode, again.body).toBe(404);
    expect(again.json()).toMatchObject({ code: 'not_found' });
  });

  it('answers a new address that is another account’s as it answers a free one, and tells its owner', async () => {
    const { userId, email } = await passwordAccount();
    const owner = await passwordAccount();
    const bearer = await freshToken(userId);
    mails.clear();

    const timed = async (address: string) => {
      const at = performance.now();
      const answer = await start(bearer, 'sign_in', address);
      return { answer, ms: performance.now() - at };
    };
    // Alternated, so neither path gets the warm caches alone. Four of each
    // stay under the account's ten starts an hour.
    const free: { answer: LightMyRequestResponse; ms: number }[] = [];
    const taken: { answer: LightMyRequestResponse; ms: number }[] = [];
    for (let round = 0; round < 4; round++) {
      free.push(await timed(newAddress('free')));
      taken.push(await timed(owner.email));
    }

    for (const { answer } of [...free, ...taken]) {
      expect(answer.statusCode, answer.body).toBe(202);
      expect(Object.keys(answer.json()).sort()).toEqual(['expiresAt', 'use']);
      expect(answer.json()).toMatchObject({ use: 'sign_in' });
      expect(answer.headers['content-type']).toBe(
        free[0]?.answer.headers['content-type']
      );
      expect(answer.body.length).toBe(free[0]?.answer.body.length);
    }
    // The same time either way, to what a shared CI runner can show: a password
    // hash or a wait on one path only. helpers/account-addresses.test.ts holds
    // the two paths to the same work, step by step, whatever the runner's speed.
    const [f, t] = [fastest(free), fastest(taken)];
    expect(
      Math.abs(f - t),
      `fastest ${f.toFixed(1)} ms free, ${t.toFixed(1)} ms taken`
    ).toBeLessThanOrEqual(Math.max(50, Math.max(f, t) / 2));

    // The owner gets the "account already exists" notice and never a code;
    // the person who asked gets nothing at their own address.
    // Once a day, however often it is asked.
    await vi.waitFor(() => expect(templatesTo(owner.email)).not.toEqual([]), {
      timeout: 5_000,
      interval: 20,
    });
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(mails.get(owner.email)).toEqual([
      { template: 'account_exists', attempt: 'address_change' },
    ]);
    expect(templatesTo(email)).toEqual([]);

    // No code of the taken address's change is right: the change cannot
    // complete, and the address stays the owner's.
    for (const code of ['00000000', '12345678']) {
      const answer = await confirm(bearer, code);
      expect(answer.statusCode, answer.body).toBe(400);
      expect(answer.json()).toMatchObject({ code: 'invalid_code' });
    }
    expect((await read(await token(userId))).json()).toMatchObject({
      signInAddress: email,
    });
    expect((await read(await token(owner.userId))).json()).toMatchObject({
      signInAddress: owner.email,
    });
  });

  it('refuses the change where the realm keeps it for an admin, at the start and at the confirmation', async () => {
    const { userId, email } = await passwordAccount();
    const bearer = await freshToken(userId);
    const target = newAddress('blocked');

    // Started while the realm allows it…
    const started = await start(bearer, 'sign_in', target);
    expect(started.statusCode, started.body).toBe(202);
    const code = await codeMailedTo(target);

    await updatePolicies({ accounts: { allowIdentifierChange: false } });
    try {
      expect((await read(bearer)).json()).toMatchObject({
        signInAddressChange: 'blocked',
      });
      // …confirmed after it stopped allowing it.
      const confirmed = await confirm(bearer, code);
      expect(confirmed.statusCode, confirmed.body).toBe(403);
      expect(confirmed.json()).toMatchObject({ code: 'disabled_by_realm' });
      // A new start is refused before any code goes out.
      const refused = await start(bearer, 'sign_in', newAddress('blocked'));
      expect(refused.statusCode, refused.body).toBe(403);
      expect(refused.json()).toMatchObject({ code: 'disabled_by_realm' });
      expect((await read(bearer)).json()).toMatchObject({
        signInAddress: email,
      });
      expect(await eventsOf(IDENTIFIER_CHANGED, userId)).toEqual([]);
    } finally {
      await updatePolicies({ accounts: { allowIdentifierChange: true } });
    }
  });

  it('ends the change at the fifth wrong code', async () => {
    const { userId, email } = await passwordAccount();
    const bearer = await freshToken(userId);
    const target = newAddress('tries');

    expect((await start(bearer, 'sign_in', target)).statusCode).toBe(202);
    const code = await codeMailedTo(target);
    const wrong = code === '00000000' ? '11111111' : '00000000';
    for (let attempt = 1; attempt <= 5; attempt++) {
      const answer = await confirm(bearer, wrong);
      expect(answer.statusCode, `attempt ${attempt}: ${answer.body}`).toBe(400);
      expect(answer.json()).toMatchObject({ code: 'invalid_code' });
    }
    // The right code no longer completes it.
    const late = await confirm(bearer, code);
    expect(late.statusCode, late.body).toBe(404);
    expect((await read(bearer)).json()).toMatchObject({ signInAddress: email });
  });

  it('compares at most fifteen codes a day of one account, however often the change is started again', async () => {
    const { userId, email } = await passwordAccount();
    const bearer = await freshToken(userId);
    const target = newAddress('again');
    const wrongTries = async (code: string, tries: number): Promise<void> => {
      const wrong = code === '00000000' ? '11111111' : '00000000';
      for (let attempt = 1; attempt <= tries; attempt++) {
        const answer = await confirm(bearer, wrong);
        expect(answer.statusCode, `attempt ${attempt}: ${answer.body}`).toBe(
          400
        );
      }
    };

    for (const tries of [5, 5, 4]) {
      expect((await start(bearer, 'sign_in', target)).statusCode).toBe(202);
      await wrongTries('', tries);
    }
    // Another address, so its code is mailed; the account is the same.
    const other = newAddress('again-other');
    expect((await start(bearer, 'sign_in', other)).statusCode).toBe(202);
    const code = await codeMailedTo(other);
    await wrongTries(code, 1);

    const refused = await confirm(bearer, code);
    expect(refused.statusCode, refused.body).toBe(429);
    expect(Number(refused.headers['retry-after'])).toBeGreaterThan(80_000);
    const another = await start(bearer, 'sign_in', target);
    expect(another.statusCode, another.body).toBe(429);
    expect(Number(another.headers['retry-after'])).toBeGreaterThan(80_000);
    expect((await read(bearer)).json()).toMatchObject({ signInAddress: email });

    // Another account has its own.
    const neighbour = await freshToken((await passwordAccount()).userId);
    expect(
      (await start(neighbour, 'sign_in', newAddress('neighbour'))).statusCode
    ).toBe(202);
  });

  it('compares at most five codes of a change, even sent at once', async () => {
    const { userId } = await passwordAccount();
    const bearer = await freshToken(userId);
    const target = newAddress('burst');

    expect((await start(bearer, 'sign_in', target)).statusCode).toBe(202);
    const code = await codeMailedTo(target);
    const guesses = Array.from({ length: 12 }, (_, i) =>
      String((Number(code) + i + 1) % 100_000_000).padStart(8, '0')
    );
    const answers = await Promise.all(
      guesses.map((guess) => confirm(bearer, guess))
    );
    const statuses = answers.map((answer) => answer.statusCode);
    expect(statuses.filter((status) => status === 400)).toHaveLength(5);
    expect(statuses.filter((status) => status === 404)).toHaveLength(7);
  });

  it('refuses an address another account’s password took while the change waited for its code', async () => {
    const { userId, email } = await passwordAccount();
    const bearer = await freshToken(userId);
    const target = newAddress('raced');

    expect((await start(bearer, 'sign_in', target)).statusCode).toBe(202);
    const code = await codeMailedTo(target);
    await registerPasswordAccount(app(), target);

    const confirmed = await confirm(bearer, code);
    expect(confirmed.statusCode, confirmed.body).toBe(409);
    expect(confirmed.json()).toMatchObject({ code: 'conflict' });
    expect((await read(bearer)).json()).toMatchObject({ signInAddress: email });
    expect(await signsIn(email)).toBe(true);
    expect(await eventsOf(IDENTIFIER_CHANGED, userId)).toEqual([]);
  });

  it('refuses the other use and the address the account has already, before any code goes out', async () => {
    const { userId, email } = await passwordAccount();
    const bearer = await freshToken(userId);
    const target = newAddress('contact');

    for (const [use, address] of [
      ['contact', target],
      ['sign_in', email],
      ['sign_in', email.toUpperCase()],
    ] as const) {
      const answer = await start(bearer, use, address);
      expect(answer.statusCode, `${use} ${address}: ${answer.body}`).toBe(409);
      expect(answer.json()).toMatchObject({ code: 'conflict' });
    }
    expect(templatesTo(target)).toEqual([]);
    expect(templatesTo(email)).toEqual([]);

    const noChange = await confirm(bearer, '12345678');
    expect(noChange.statusCode, noChange.body).toBe(404);
  });

  it('answers too_many_requests past the account’s ten starts an hour', async () => {
    const { userId } = await passwordAccount();
    const bearer = await freshToken(userId);

    for (let n = 0; n < 10; n++) {
      expect(
        (await start(bearer, 'sign_in', newAddress('cap'))).statusCode
      ).toBe(202);
    }
    const capped = await start(bearer, 'sign_in', newAddress('cap'));
    expect(capped.statusCode, capped.body).toBe(429);
    expect(capped.json()).toMatchObject({ code: 'too_many_requests' });
    expect(Number(capped.headers['retry-after'])).toBeGreaterThan(0);
  });

  it('counts every start on the account’s ten an hour, also to one address, and tells its owner once', async () => {
    const { userId } = await passwordAccount();
    const owner = await passwordAccount();
    const bearer = await freshToken(userId);

    for (let n = 0; n < 10; n++) {
      expect((await start(bearer, 'sign_in', owner.email)).statusCode).toBe(
        202
      );
    }
    const capped = await start(bearer, 'sign_in', owner.email);
    expect(capped.statusCode, capped.body).toBe(429);
    expect(capped.json()).toMatchObject({ code: 'too_many_requests' });
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(templatesTo(owner.email)).toEqual(['account_exists']);
  });

  // ── The contact address ────────────────────────────────────────────────

  it('reads the address of an admin’s link as the contact address, and stops the link once the person moves away from it', async () => {
    const userId = await passkeyOnlyAccount();
    const own = await session(userId, ['pop']);
    const bearer = await freshToken(userId, own, ['pop']);
    // An admin sent the account a reset link, to an address of the admin's choice.
    const linked = newAddress('linked');
    const now = Date.now();
    await query(
      `INSERT INTO user_invitations (realm_id, user_id, address, token_hash, created_at, expires_at, delivery)
       VALUES ($1, $2, $3, $4, $5, $6, 'mail')`,
      [realmId, userId, linked, randomBytes(32), now, now + 86_400_000]
    );

    expect((await read(bearer)).json()).toMatchObject({
      signInAddress: null,
      contactAddress: linked,
    });
    expect((await read(bearer, SIGN_IN_METHODS)).json()).toMatchObject({
      hasContactAddress: true,
    });

    const target = newAddress('moved');
    expect((await start(bearer, 'contact', target)).statusCode).toBe(202);
    const confirmed = await confirm(bearer, await codeMailedTo(target));
    expect(confirmed.statusCode, confirmed.body).toBe(200);
    expect(confirmed.json()).toMatchObject({ contactAddress: target });
    // The link that went to the old address no longer sets anything up.
    expect(
      await query('SELECT 1 FROM user_invitations WHERE user_id = $1', [userId])
    ).toEqual([]);
    await vi.waitFor(
      () => expect(templatesTo(linked)).toEqual(['address_changed']),
      {
        timeout: 5_000,
        interval: 20,
      }
    );
  });

  it('refuses a contact address change that an admin’s new link overtook', async () => {
    const userId = await passkeyOnlyAccount();
    const bearer = await freshToken(userId, undefined, ['pop']);
    const target = newAddress('overtaken');

    expect((await start(bearer, 'contact', target)).statusCode).toBe(202);
    const code = await codeMailedTo(target);
    // Meanwhile an admin gives the account a link to another address.
    const linked = newAddress('admin');
    const now = Date.now();
    await query(
      `INSERT INTO user_invitations (realm_id, user_id, address, token_hash, created_at, expires_at, delivery)
       VALUES ($1, $2, $3, $4, $5, $6, 'mail')`,
      [realmId, userId, linked, randomBytes(32), now, now + 86_400_000]
    );

    const confirmed = await confirm(bearer, code);
    expect(confirmed.statusCode, confirmed.body).toBe(404);
    expect((await read(bearer)).json()).toMatchObject({
      contactAddress: linked,
    });
    expect(
      await query('SELECT 1 FROM user_invitations WHERE user_id = $1', [userId])
    ).toHaveLength(1);
    expect(await eventsOf(IDENTIFIER_CHANGED, userId)).toEqual([]);
  });

  it('adds and replaces the contact address of an account without a password, ending nothing', async () => {
    const userId = await passkeyOnlyAccount();
    const own = await session(userId, ['pop']);
    const other = await session(userId, ['pop']);
    const bearer = await freshToken(userId, own, ['pop']);

    expect((await read(bearer)).json()).toEqual({
      signInAddress: null,
      contactAddress: null,
      signInAddressChange: 'allowed',
    });
    expect((await read(bearer, SIGN_IN_METHODS)).json()).toMatchObject({
      hasContactAddress: false,
    });
    // A passwordless account has no sign-in address to change.
    const wrongUse = await start(bearer, 'sign_in', newAddress('first'));
    expect(wrongUse.statusCode, wrongUse.body).toBe(409);

    const first = newAddress('first');
    expect((await start(bearer, 'contact', first)).statusCode).toBe(202);
    const added = await confirm(bearer, await codeMailedTo(first));
    expect(added.statusCode, added.body).toBe(200);
    expect(added.json()).toEqual({
      signInAddress: null,
      contactAddress: first,
      signInAddressChange: 'allowed',
    });
    expect((await read(bearer, SIGN_IN_METHODS)).json()).toMatchObject({
      hasContactAddress: true,
    });
    // It is no identifier: no credential holds it.
    expect(
      await query('SELECT 1 FROM user_credentials WHERE external_sub = $1', [
        first,
      ])
    ).toEqual([]);

    // A realm that keeps sign-in address changes for an admin still lets
    // the person change the contact address.
    await updatePolicies({ accounts: { allowIdentifierChange: false } });
    try {
      const second = newAddress('second');
      expect((await start(bearer, 'contact', second)).statusCode).toBe(202);
      const replaced = await confirm(bearer, await codeMailedTo(second));
      expect(replaced.statusCode, replaced.body).toBe(200);
      expect(replaced.json()).toMatchObject({ contactAddress: second });
    } finally {
      await updatePolicies({ accounts: { allowIdentifierChange: true } });
    }
    // The first address is told; nothing else was mailed to it but its code.
    await vi.waitFor(
      () =>
        expect(templatesTo(first)).toEqual([
          'code:confirm_address',
          'address_changed',
        ]),
      { timeout: 5_000, interval: 20 }
    );
    expect(mails.get(first)?.[1]).toEqual({
      template: 'address_changed',
      use: 'contact',
    });
    // No session ended.
    expect(
      await app().sessionService.get({ realmId, sid: own })
    ).not.toBeNull();
    expect(
      await app().sessionService.get({ realmId, sid: other })
    ).not.toBeNull();
    // Recorded twice by the person, naming no credential.
    expect(await eventsOf(IDENTIFIER_CHANGED, userId)).toEqual([
      { data: {}, client_id: 'account-console', actor_type: 'user' },
      { data: {}, client_id: 'account-console', actor_type: 'user' },
    ]);
  });

  it.each(['password change and sign out everywhere', 'password reset'])(
    'refuses an address change from a sign-in the owner ended: %s',
    async (recovery) => {
      const { userId, email } = await passwordAccount();
      const attackerSid = await session(userId, ['pwd']);
      // What the attacker's own sign-in with the stolen password gave them.
      const attacker = await token(userId, {
        authTime: Math.floor(Date.now() / 1000) * 1000 - 5_000,
        amr: ['pwd'],
        sid: attackerSid,
      });
      const NEW_PASSWORD = 'Copper-Heron-Lattice-Orchard-81';

      if (recovery === 'password reset') {
        // The owner's reset on the hosted pages, by the code mailed to them.
        await app().repositories.oauthClients.create({
          realmId,
          clientId: 'reset-app',
          clientSecretHash: 'unused',
          tokenEndpointAuthMethod: 'none',
          name: 'Reset app',
          redirectUris: ['https://client.example.com/callback'],
          scopes: ['openid'],
          grantTypes: ['authorization_code'],
          enabled: true,
        });
        const jar = new CookieJar();
        const opened = await app().inject({
          method: 'GET',
          url: `/oauth/authorize?${new URLSearchParams({
            response_type: 'code',
            client_id: 'reset-app',
            redirect_uri: 'https://client.example.com/callback',
            scope: 'openid',
            code_challenge: pkcePair().challenge,
            code_challenge_method: 'S256',
            state: 's',
          }).toString()}`,
        });
        jar.absorb(opened.headers['set-cookie']);
        const browser = {
          jar,
          interactionId: interactionIdOf(opened, 'authorize'),
        };
        const step = (
          name: Parameters<typeof stepUrn>[0],
          fields: Record<string, string> = {}
        ) =>
          answerInteractionStep(app(), browser, {
            type: stepUrn(name),
            ...fields,
          });
        await step('identifier', { login_hint: email });
        await step('password_reset');
        let code = '';
        await vi.waitFor(() => {
          const mail = (mails.get(email) ?? []).find(
            (sent) => sent.template === 'code'
          );
          if (mail?.template !== 'code') throw new Error('no reset code yet');
          code = mail.code;
        });
        await step('email_code', { otp: code });
        await step('new_password', { new_password: NEW_PASSWORD });
        expect(
          await eventsOf('urn:qauth:event:user.password_reset:v1-rc.0', userId)
        ).toHaveLength(1);
      } else {
        const owner = await freshToken(userId);
        const changed = await post(
          owner,
          `${contract.ACCOUNT_API_PREFIX}/password/change`,
          {
            currentPassword: E2E_PASSWORD,
            newPassword: NEW_PASSWORD,
          }
        );
        expect(changed.statusCode, changed.body).toBeLessThan(300);
        const ended = await post(
          owner,
          `${contract.ACCOUNT_API_PREFIX}/sessions/end-all`,
          {}
        );
        expect(ended.statusCode, ended.body).toBeLessThan(300);
      }
      // The attacker's session is over, and their password no longer signs in.
      expect(
        await app().sessionService.get({ realmId, sid: attackerSid })
      ).toBeNull();
      expect(await signsIn(email)).toBe(false);

      const mailbox = newAddress('attacker');
      const started = await start(attacker, 'sign_in', mailbox);
      const confirmed =
        started.statusCode === 202
          ? await confirm(attacker, await codeMailedTo(mailbox))
          : undefined;
      const [credential] = await query<{ external_sub: string }>(
        "SELECT external_sub FROM user_credentials WHERE user_id = $1 AND provider_type = 'password'",
        [userId]
      );
      expect({
        start: started.statusCode,
        confirm: confirmed?.statusCode,
        signInAddress:
          credential?.external_sub === mailbox
            ? "the attacker's"
            : "the owner's",
      }).toEqual({
        start: 401,
        confirm: undefined,
        signInAddress: "the owner's",
      });
    },
    60_000
  );
});
