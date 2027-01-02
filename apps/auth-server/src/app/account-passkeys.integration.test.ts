import { createHmac, randomBytes, randomUUID } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
import * as contract from '@qauth-labs/shared-account-contract';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { createLocalJWKSet, type JSONWebKeySet, jwtVerify } from 'jose';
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

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signedInSession,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { formAnswerTarget } from '../testing/leave-page';
import { passkeyCreationOptions } from '../testing/passkey-creation';
import { type SoftPasskey, softPasskey } from '../testing/soft-passkey';

/**
 * THE ACCOUNT API'S PASSKEYS, AND A PASSKEY SET-UP THROUGH AN AUTHORIZATION
 * REQUEST (#1108; ADR-020 §1 and §3, ADR-017 Decision 8, ADR-019 Decision 7),
 * against a real Postgres and Redis, booted with WEBAUTHN_ENABLED on. One case
 * per acceptance criterion:
 *
 * - the list shows each passkey's nickname, creation time, last use and
 *   whether it syncs; one passkey reads with its ETag, and its rename takes
 *   `If-Match`;
 * - removing the only passkey of a passkey-only account answers
 *   `last_credential`;
 * - a stale sign-in gets the `insufficient_user_authentication` challenge on
 *   a removal;
 * - an act-chain token gets `delegated_token_refused` on the rename and the
 *   removal;
 * - an authorization request with `qauth_action=setup_passkey`, from a client
 *   whose audience lists the account API, signs the person in fresh although
 *   the browser has a session, binds a passkey through `webauthn_create` (a
 *   software authenticator), and returns a code;
 * - a client whose audience does not list the account API is refused;
 * - the first passkey of a password-only account shows the account's first
 *   recovery codes, after the passkey, and the owner gets the "passkey
 *   added" notice; a removal sends the "passkey removed" one (#686, ACC-13).
 *
 * And, of a passkey bound at an ordinary sign-in:
 *
 * - one that someone who knows only the password binds is new for the realm's
 *   window: the owner's password alone removes it, which ends the sessions,
 *   codes and refresh families its sign-in opened; after the window its
 *   removal needs a sign-in with it (#1064);
 * - each binding reaches a subscribed Shared Signals receiver as a CAEP
 *   `credential-change` while no mail can be sent (#1064);
 * - a realm that turns its passkey offer off (`passkeys.offerAfterSignIn`)
 *   completes the sign-in without one, and still runs the set-up (#1083);
 * - a password change ends a sign-in that proved the old password and waits at
 *   the passkey offer.
 *
 * Tokens are minted as the code exchange mints the account API's (`auth_time`,
 * `amr`), for the account console's backend.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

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

const ACCOUNT_AUDIENCE = contract.ACCOUNT_API_AUDIENCE;
const PASSKEYS = `${contract.ACCOUNT_API_PREFIX}/passkeys`;
const MERGE_PATCH = 'application/merge-patch+json';
const ORIGIN = 'https://auth.example.com';
const RP_ID = 'auth.example.com';
const CONSOLE_ID = 'account-console';
const OTHER_ID = 'ordinary-app';
const REDIRECT_URI = 'https://console.example.com/callback';
const SCOPES = ['openid', 'email'];
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony page sends it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const WEBAUTHN_GET = stepUrn('webauthn_get');
const WEBAUTHN_CREATE = stepUrn('webauthn_create');
const RECOVERY_CODES = stepUrn('recovery_codes');
const CONSENT = stepUrn('consent');
const DAY_MS = 86_400_000;
/** A TOTP time step, in milliseconds. */
const STEP_MS = 30_000;
const NEW_PASSWORD = 'Another-Correct-Horse-Battery-77!';
/** A public address the fixture DNS hands out; a local server stands for it. */
const SSF_RECEIVER_ADDRESS = '151.101.1.140';
const CREDENTIAL_CHANGE =
  'https://schemas.openid.net/secevent/caep/event-type/credential-change';
const PUSH_DELIVERY = 'urn:ietf:rfc:8935';
/** Every step a passkey binding may ask: none is a mailed code or a phone number. */
const BINDING_STEPS = [
  WEBAUTHN_GET,
  IDENTIFIER,
  PASSWORD,
  WEBAUTHN_CREATE,
  RECOVERY_CODES,
  CONSENT,
];

/** The step view the ceremony page reads. */
interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly params?: Record<string, Record<string, unknown>>;
}

/** An interaction in progress: its browser, its id and its PKCE verifier. */
interface Flow {
  readonly jar: CookieJar;
  id: string;
  readonly verifier: string;
}

/** A passkey's `credential_data`, as an enrolment stores it. */
function passkeyData(
  n: number,
  fields: {
    readonly nickname?: string | null;
    readonly createdAt?: number;
    readonly lastUsedAt?: number | null;
    readonly backedUp?: boolean;
  } = {}
): Record<string, unknown> {
  return {
    public_key: 'pQECAyYgASFYIK_voW-Xypst',
    algorithm: -7,
    sign_count: 0,
    transports: ['internal'],
    backup_eligible: fields.backedUp ?? true,
    backed_up: fields.backedUp ?? true,
    aaguid: '00000000-0000-0000-0000-000000000000',
    rp_id: RP_ID,
    user_handle: `dXNlci1oYW5kbGU${n}`,
    nickname: fields.nickname ?? null,
    created_at: fields.createdAt ?? Date.now(),
    last_used_at: fields.lastUsedAt ?? null,
    sign_counter_regressed_at: null,
  };
}

/** RFC 4648 §6 base32, unpadded, as an enrolment answers the secret. */
function base32Decode(text: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const character of text) {
    const index = alphabet.indexOf(character);
    if (index < 0) throw new Error(`not base32: ${character}`);
    value = ((value << 5) | index) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/** The authenticator app: the RFC 6238 code of `secret` at `at`. */
function codeAt(secret: Buffer, at: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / STEP_MS)));
  const mac = createHmac('sha1', secret).update(counter).digest();
  const offset = mac.readUInt8(19) & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(
    6,
    '0'
  );
}

describe('the account API’s passkeys and the passkey set-up (#1108, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let net: FixtureNetwork | undefined;
  let ssfReceiver: FixtureServer;
  let dockerUp = false;
  let realmId = '';
  let accounts = 0;
  let signCookie:
    | ((session: { sid: string; realmId: string }) => Promise<string>)
    | undefined;
  /** The engine mails' templates, by address, in order. */
  const mails = new Map<string, string[]>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    net = await createFixtureNetwork();
    ssfReceiver = await net.serve(SSF_RECEIVER_ADDRESS, (_req, _body, res) => {
      res.writeHead(202);
      res.end();
    });
    network.current = net.transport;
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      WEBAUTHN_ENABLED: 'true',
      // The realm turns the transmitter on only for the case with a receiver.
      SSF_TRANSMITTER_ENABLED: 'true',
      // Each case drives its pages from one address.
      AUTHORIZE_RATE_LIMIT: '10000',
      AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
    });
    // The notices go out queued: each one is noted as it is handed to the mail service.
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realm,
      to,
      mail: EngineMail,
      context
    ) => {
      mails.set(to, [...(mails.get(to) ?? []), mail.template]);
      return original(realm, to, mail, context);
    };
    // Imported after the boot, as the harness imports the app: the module
    // reads the environment the boot sets.
    const { signSessionCookie, SESSION_COOKIE_NAME } =
      await import('./helpers/session-cookie');
    const app = booted.app;
    signCookie = async (session) =>
      `${SESSION_COOKIE_NAME}=${await signSessionCookie(app, session)}`;
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await net?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined || net === undefined) {
      ctx.skip();
      return;
    }
    net.dns.clear();
    net.dns.set('ssf.egress.test', [SSF_RECEIVER_ADDRESS]);
    ssfReceiver.requests.length = 0;
    await resetE2eState(booted.app);
    const realm =
      await booted.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
  }, 120_000);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  async function query<Row extends Record<string, unknown>>(
    sql: string,
    params: unknown[] = []
  ): Promise<Row[]> {
    return (await app().dbPool.query<Row>(sql, params)).rows;
  }

  async function eventsOf(
    type: string,
    userId: string
  ): Promise<Record<string, unknown>[]> {
    const rows = await query<{ data: Record<string, unknown> }>(
      'SELECT data FROM events WHERE type = $1 AND subject_id = $2 ORDER BY seq',
      [`urn:qauth:event:${type}:v1-rc.0`, userId]
    );
    return rows.map((row) => row.data);
  }

  // ── Accounts ───────────────────────────────────────────────────────────

  /** A verified password account: its id and address. */
  async function passwordAccount(): Promise<{ userId: string; email: string }> {
    const email = `passkeys-${++accounts}-${randomUUID()}@example.test`;
    return { userId: await registerPasswordAccount(app(), email), email };
  }

  /** An account whose only credential is a passkey; its id and the passkey's. */
  async function passkeyOnlyAccount(): Promise<{
    userId: string;
    passkeyId: string;
  }> {
    const created = await app().repositories.users.create(
      { realmId },
      {
        providerType: 'webauthn',
        externalSub: `cGFzc2tleS1vbmx5${++accounts}`,
        credentialData: passkeyData(accounts),
      }
    );
    const [row] = await query<{ id: string }>(
      "SELECT id::text AS id FROM user_credentials WHERE user_id = $1 AND provider_type = 'webauthn'",
      [created.id]
    );
    return { userId: created.id, passkeyId: row?.id as string };
  }

  /** Bind a passkey to the account; its credential id. */
  async function bindPasskey(
    userId: string,
    fields: Parameters<typeof passkeyData>[1] = {}
  ): Promise<string> {
    const row = await app().repositories.userCredentials.create({
      userId,
      realmId,
      providerType: 'webauthn',
      externalSub: `cGFzc2tleS0${++accounts}`,
      credentialData: passkeyData(accounts, fields),
    });
    return row.id;
  }

  async function passkeyRows(
    userId: string
  ): Promise<{ id: string; external_sub: string }[]> {
    return query(
      "SELECT id::text AS id, external_sub FROM user_credentials WHERE user_id = $1 AND provider_type = 'webauthn' ORDER BY id",
      [userId]
    );
  }

  // ── Tokens and calls ───────────────────────────────────────────────────

  /** A sign-in `secondsAgo` old, as the token's `auth_time` keeps it: whole seconds, in ms. */
  function signedInAgo(secondsAgo: number): number {
    return (Math.floor(Date.now() / 1000) - secondsAgo) * 1000;
  }

  /** An account API token, as the code exchange mints it for the account console: it
   * names a live session of its sign-in, or none with `sid: null`, as a refreshed one.
   */
  async function token(
    userId: string,
    {
      sid,
      ...claims
    }: {
      authTime?: number;
      amr?: readonly string[];
      sid?: string | null;
      act?: { sub: string };
    } = {}
  ): Promise<string> {
    const named =
      sid === undefined
        ? await signedInSession(app(), realmId, userId, claims)
        : sid;
    return signTestAccessToken(
      app(),
      { id: realmId },
      {
        sub: userId,
        clientId: CONSOLE_ID,
        aud: ACCOUNT_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        ...claims,
        ...(named === null ? {} : { sid: named }),
      }
    );
  }

  /** A token of a sign-in with a passkey five seconds ago. */
  function freshPasskeyToken(
    userId: string,
    act?: { sub: string }
  ): Promise<string> {
    return token(userId, {
      authTime: signedInAgo(5),
      amr: ['pop', 'mfa'],
      ...(act === undefined ? {} : { act }),
    });
  }

  function call(
    method: 'GET' | 'PATCH' | 'DELETE',
    path: string,
    bearer: string,
    options: {
      readonly headers?: Record<string, string>;
      readonly body?: unknown;
    } = {}
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method,
      url: path,
      headers: {
        authorization: `Bearer ${bearer}`,
        ...(options.body === undefined ? {} : { 'content-type': MERGE_PATCH }),
        ...options.headers,
      },
      ...(options.body === undefined
        ? {}
        : { payload: JSON.stringify(options.body) }),
    });
  }

  // ── Authorization requests and their interactions ──────────────────────

  /** A client of the realm, with the account API's audience when `account`. */
  async function client(clientId: string, account: boolean): Promise<void> {
    const created = await app().repositories.oauthClients.create({
      realmId,
      clientId,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: account ? 'Account console' : 'Ordinary app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      // A seeded client: its redirect URI receives authorization errors.
      provisionedByOperator: true,
    });
    if (account) {
      await query(
        'UPDATE oauth_clients SET audience = $2::jsonb WHERE id = $1',
        [created.id, JSON.stringify([ACCOUNT_AUDIENCE])]
      );
    }
  }

  /** A browser with a live session of the account, signed in a minute ago with its password. */
  async function signedInBrowser(userId: string): Promise<CookieJar> {
    if (signCookie === undefined) throw new Error('server not booted');
    const session = await app().sessionService.create({
      realmId,
      userId,
      authTime: Date.now() - 60_000,
      amr: ['pwd'],
      ipAddress: '192.0.2.10',
      userAgent: 'Browser/1',
    });
    const jar = new CookieJar();
    jar.absorb(await signCookie({ sid: session.sid, realmId }));
    return jar;
  }

  /**
   * `/oauth/authorize` from `jar`'s browser: for the set-up, or for a sign-in
   * and no more when `action` is null.
   */
  async function authorize(
    jar: CookieJar,
    clientId: string,
    action: 'setup_passkey' | null = 'setup_passkey'
  ): Promise<{ response: LightMyRequestResponse; verifier: string }> {
    const { verifier, challenge } = pkcePair();
    const response = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'set-up-state',
        ...(action === null ? {} : { qauth_action: action }),
      }).toString()}`,
      headers: { cookie: jar.header() ?? '' },
    });
    jar.absorb(response.headers['set-cookie']);
    return { response, verifier };
  }

  /** The path of a redirect, without the realm origin. */
  function locationOf(response: LightMyRequestResponse): string {
    expect([302, 303], response.body).toContain(response.statusCode);
    const location = String(response.headers['location']);
    return location.startsWith(`${ORIGIN}/`)
      ? location.slice(ORIGIN.length)
      : location;
  }

  async function read(id: string): Promise<StepView> {
    const response = await app().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json();
  }

  async function answer(
    flow: Flow,
    type: string,
    fields: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(flow.id);
    const response = await app().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/answer`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: flow.jar.header() ?? '' },
      payload: new URLSearchParams({ type, csrf, ...fields }).toString(),
    });
    flow.jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /**
   * Follow the interaction from the authorization endpoint's redirect to
   * the client's redirect URI: the address and the password, the passkey
   * (created by a software authenticator unless `decline`), the recovery
   * codes, the consent. Returns the steps it was asked, the passkey and the
   * redirect.
   */
  async function setUp(
    email: string,
    started: LightMyRequestResponse,
    jar: CookieJar,
    verifier: string,
    decline = false
  ): Promise<{
    steps: string[];
    created?: SoftPasskey;
    callback: URL;
    flow: Flow;
  }> {
    const path = locationOf(started);
    expect(path.startsWith(CEREMONY_PAGE_PREFIX), path).toBe(true);
    const flow: Flow = {
      jar,
      id: path.slice(CEREMONY_PAGE_PREFIX.length),
      verifier,
    };
    const steps: string[] = [];
    let created: SoftPasskey | undefined;
    for (let round = 0; round < 12; round += 1) {
      const view = await read(flow.id);
      steps.push(view.step);
      let response: LightMyRequestResponse;
      if (view.step === WEBAUTHN_GET || view.step === IDENTIFIER) {
        response = await answer(flow, IDENTIFIER, { login_hint: email });
      } else if (view.step === PASSWORD) {
        response = await answer(flow, PASSWORD, { password: E2E_PASSWORD });
      } else if (view.step === WEBAUTHN_CREATE && decline) {
        response = await answer(flow, WEBAUTHN_CREATE);
      } else if (view.step === WEBAUTHN_CREATE) {
        const options = await passkeyCreationOptions(app(), {
          jar,
          interactionId: flow.id,
        });
        const passkey = softPasskey(RP_ID, options.user.id);
        response = await answer(flow, WEBAUTHN_CREATE, {
          webauthn_response: passkey.create(options),
        });
        created = passkey;
      } else if (view.step === RECOVERY_CODES) {
        response = await answer(flow, RECOVERY_CODES, { acknowledged: 'true' });
      } else if (view.step === CONSENT) {
        // Remembered, so a later request of a signed-in browser needs no page.
        response = await answer(flow, CONSENT, {
          decision: 'allow',
          remember: 'true',
        });
      } else {
        throw new Error(`no answer for the step ${view.step}`);
      }
      const location = formAnswerTarget(response);
      if (location.startsWith(REDIRECT_URI)) {
        return {
          steps,
          ...(created === undefined ? {} : { created }),
          callback: new URL(location),
          flow,
        };
      }
      const next = locationOf(response);
      expect(next.startsWith(CEREMONY_PAGE_PREFIX), next).toBe(true);
      flow.id = next.slice(CEREMONY_PAGE_PREFIX.length);
    }
    throw new Error('the interaction never reached the redirect URI');
  }

  async function exchange(
    code: string,
    verifier: string
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        client_id: CONSOLE_ID,
        redirect_uri: REDIRECT_URI,
        code_verifier: verifier,
      }).toString(),
    });
  }

  // ── The operations ─────────────────────────────────────────────────────

  describe('GET /passkeys and GET /passkeys/{passkeyId}', () => {
    it('lists each passkey’s nickname, creation time, last use and whether it syncs, newest first', async () => {
      const { userId } = await passwordAccount();
      const older = Date.now() - 3 * DAY_MS;
      const used = Date.now() - DAY_MS;
      const laptop = await bindPasskey(userId, {
        nickname: 'Work laptop',
        createdAt: older,
        lastUsedAt: used,
        backedUp: false,
      });
      const phone = await bindPasskey(userId, {
        nickname: null,
        createdAt: older + 60_000,
      });

      const listed = await call('GET', PASSKEYS, await token(userId));
      expect(listed.statusCode, listed.body).toBe(200);
      expect(listed.headers['cache-control']).toBe('no-store');
      expect(listed.json()).toEqual({
        items: [
          {
            id: phone,
            // A passkey the person never named shows the default name.
            nickname: 'Passkey',
            backedUp: true,
            createdAt: new Date(older + 60_000).toISOString(),
            lastUsedAt: null,
          },
          {
            id: laptop,
            nickname: 'Work laptop',
            backedUp: false,
            createdAt: new Date(older).toISOString(),
            lastUsedAt: new Date(used).toISOString(),
          },
        ],
        nextCursor: null,
      });

      // A page of one, then the rest from its cursor.
      const first = await call(
        'GET',
        `${PASSKEYS}?limit=1`,
        await token(userId)
      );
      expect(first.statusCode, first.body).toBe(200);
      const page = first.json<{
        items: { id: string }[];
        nextCursor: string | null;
      }>();
      expect(page.items.map((item) => item.id)).toEqual([phone]);
      expect(page.nextCursor).toEqual(expect.any(String));
      const rest = await call(
        'GET',
        `${PASSKEYS}?limit=1&cursor=${encodeURIComponent(page.nextCursor as string)}`,
        await token(userId)
      );
      expect(
        rest.json<{ items: { id: string }[] }>().items.map((item) => item.id)
      ).toEqual([laptop]);

      // A read takes a delegated token (ADR-019 Decision 7).
      const delegated = await call(
        'GET',
        PASSKEYS,
        await token(userId, { act: { sub: 'support-agent' } })
      );
      expect(delegated.statusCode, delegated.body).toBe(200);
      expect(delegated.json()).toEqual(listed.json());

      // One passkey, with its entity tag; another account's is not found.
      const one = await call(
        'GET',
        `${PASSKEYS}/${laptop}`,
        await token(userId)
      );
      expect(one.statusCode, one.body).toBe(200);
      expect(one.headers['etag']).toMatch(/^"[^"]+"$/);
      expect(one.json()).toMatchObject({ id: laptop, nickname: 'Work laptop' });
      const other = await passwordAccount();
      const foreign = await call(
        'GET',
        `${PASSKEYS}/${laptop}`,
        await token(other.userId)
      );
      expect(foreign.statusCode, foreign.body).toBe(404);
      expect(foreign.json()).toMatchObject({ code: 'not_found' });
    });
  });

  describe('PATCH /passkeys/{passkeyId}', () => {
    it('renames a passkey under If-Match, with no fresh sign-in, and records it', async () => {
      const { userId } = await passwordAccount();
      const passkeyId = await bindPasskey(userId, { nickname: 'Phone' });
      // A sign-in an hour old: a name is no credential.
      const bearer = await token(userId, {
        authTime: signedInAgo(3_600),
        amr: ['pwd'],
      });
      const read = await call('GET', `${PASSKEYS}/${passkeyId}`, bearer);
      const etag = String(read.headers['etag']);

      const unconditional = await call(
        'PATCH',
        `${PASSKEYS}/${passkeyId}`,
        bearer,
        {
          body: { nickname: 'Pixel' },
        }
      );
      expect(unconditional.statusCode, unconditional.body).toBe(428);

      const renamed = await call('PATCH', `${PASSKEYS}/${passkeyId}`, bearer, {
        headers: { 'if-match': etag },
        body: { nickname: 'Pixel' },
      });
      expect(renamed.statusCode, renamed.body).toBe(200);
      expect(renamed.json()).toMatchObject({
        id: passkeyId,
        nickname: 'Pixel',
      });
      expect(renamed.headers['etag']).not.toBe(etag);

      // The old tag no longer matches.
      const stale = await call('PATCH', `${PASSKEYS}/${passkeyId}`, bearer, {
        headers: { 'if-match': etag },
        body: { nickname: 'Again' },
      });
      expect(stale.statusCode, stale.body).toBe(412);
      expect(
        (await call('GET', `${PASSKEYS}/${passkeyId}`, bearer)).json<{
          nickname: string;
        }>().nickname
      ).toBe('Pixel');

      expect(await eventsOf('user.passkey_renamed', userId)).toHaveLength(1);
    });

    it('refuses an act-chain token with delegated_token_refused, and renames nothing', async () => {
      const { userId } = await passwordAccount();
      const passkeyId = await bindPasskey(userId, { nickname: 'Phone' });
      const etag = String(
        (await call('GET', `${PASSKEYS}/${passkeyId}`, await token(userId)))
          .headers['etag']
      );

      const delegated = await call(
        'PATCH',
        `${PASSKEYS}/${passkeyId}`,
        await freshPasskeyToken(userId, { sub: 'support-agent' }),
        { headers: { 'if-match': etag }, body: { nickname: 'Taken over' } }
      );
      expect(delegated.statusCode, delegated.body).toBe(403);
      expect(delegated.json()).toMatchObject({
        code: 'delegated_token_refused',
      });
      expect(
        (
          await call('GET', `${PASSKEYS}/${passkeyId}`, await token(userId))
        ).json<{
          nickname: string;
        }>().nickname
      ).toBe('Phone');
    });
  });

  describe('DELETE /passkeys/{passkeyId}', () => {
    it('removes a passkey after a fresh sign-in with it, and sends the person no data back', async () => {
      const { userId, email } = await passwordAccount();
      const passkeyId = await bindPasskey(userId);

      const removed = await call(
        'DELETE',
        `${PASSKEYS}/${passkeyId}`,
        await freshPasskeyToken(userId)
      );
      expect(removed.statusCode, removed.body).toBe(204);
      expect(await passkeyRows(userId)).toEqual([]);
      expect(await eventsOf('user.credential_removed', userId)).toEqual([
        expect.objectContaining({ type: 'passkey', credentialId: passkeyId }),
      ]);
      // The owner is told, at the account's address (ACC-13).
      await expect
        .poll(() => mails.get(email) ?? [])
        .toContain('passkey_removed');

      // The account holds only its password now, so a fresh password sign-in
      // reaches the handler, which finds no such passkey.
      const again = await call(
        'DELETE',
        `${PASSKEYS}/${passkeyId}`,
        await token(userId, { authTime: signedInAgo(5), amr: ['pwd'] })
      );
      expect(again.statusCode, again.body).toBe(404);
    });

    it('refuses to remove the only passkey of a passkey-only account with last_credential', async () => {
      const { userId, passkeyId } = await passkeyOnlyAccount();

      const refused = await call(
        'DELETE',
        `${PASSKEYS}/${passkeyId}`,
        await freshPasskeyToken(userId)
      );
      expect(refused.statusCode, refused.body).toBe(409);
      expect(refused.json()).toMatchObject({ code: 'last_credential' });
      expect((await passkeyRows(userId)).map((row) => row.id)).toEqual([
        passkeyId,
      ]);
    });

    it('answers a stale sign-in with the insufficient_user_authentication challenge', async () => {
      const { userId } = await passwordAccount();
      const passkeyId = await bindPasskey(userId);

      const stale = await call(
        'DELETE',
        `${PASSKEYS}/${passkeyId}`,
        await token(userId, {
          authTime: signedInAgo(3_600),
          amr: ['pop', 'mfa'],
        })
      );
      expect(stale.statusCode, stale.body).toBe(401);
      expect(stale.headers['www-authenticate']).toBe(
        'Bearer error="insufficient_user_authentication", max_age="300"'
      );
      expect(stale.json()).toMatchObject({
        code: 'insufficient_user_authentication',
      });

      // A fresh sign-in with the password alone is not the strongest factor.
      const weaker = await call(
        'DELETE',
        `${PASSKEYS}/${passkeyId}`,
        await token(userId, { authTime: signedInAgo(5), amr: ['pwd'] })
      );
      expect(weaker.statusCode, weaker.body).toBe(401);
      expect(weaker.headers['www-authenticate']).toBe(
        'Bearer error="insufficient_user_authentication", max_age="0"'
      );
      expect(await passkeyRows(userId)).toHaveLength(1);
    });

    it('refuses an act-chain token with delegated_token_refused, and removes nothing', async () => {
      const { userId } = await passwordAccount();
      const passkeyId = await bindPasskey(userId);

      const delegated = await call(
        'DELETE',
        `${PASSKEYS}/${passkeyId}`,
        await freshPasskeyToken(userId, { sub: 'support-agent' })
      );
      expect(delegated.statusCode, delegated.body).toBe(403);
      expect(delegated.json()).toMatchObject({
        code: 'delegated_token_refused',
      });
      expect(await passkeyRows(userId)).toHaveLength(1);
    });

    it('removes a passkey still new with a fresh sign-in by password alone (#1064)', async () => {
      const { userId } = await passwordAccount();
      const passkeyId = await bindPasskey(userId);
      await query(
        'UPDATE user_credentials SET new_until = $2 WHERE id = $1::uuid',
        [passkeyId, Date.now() + DAY_MS]
      );

      const removed = await call(
        'DELETE',
        `${PASSKEYS}/${passkeyId}`,
        await token(userId, { authTime: signedInAgo(5), amr: ['pwd'] })
      );
      expect(removed.statusCode, removed.body).toBe(204);
      expect(await passkeyRows(userId)).toEqual([]);
    });

    it('needs a sign-in with a passkey whose new-factor window passed (#1064)', async () => {
      const { userId } = await passwordAccount();
      const passkeyId = await bindPasskey(userId);
      await query(
        'UPDATE user_credentials SET new_until = $2 WHERE id = $1::uuid',
        [passkeyId, Date.now() - 1]
      );

      const refused = await call(
        'DELETE',
        `${PASSKEYS}/${passkeyId}`,
        await token(userId, { authTime: signedInAgo(5), amr: ['pwd'] })
      );
      expect(refused.statusCode, refused.body).toBe(401);
      expect(refused.json()).toMatchObject({
        code: 'insufficient_user_authentication',
      });
      expect(
        await eventsOf('request.account_operation_refused', userId)
      ).toEqual([
        expect.objectContaining({
          reason: 'strongest_factor_missing',
          requiredFactor: 'pop',
        }),
      ]);
      const removed = await call(
        'DELETE',
        `${PASSKEYS}/${passkeyId}`,
        await freshPasskeyToken(userId)
      );
      expect(removed.statusCode, removed.body).toBe(204);
      expect(await eventsOf('user.credential_removed', userId)).toEqual([
        expect.not.objectContaining({ whileNew: true }),
      ]);
    });
  });

  // ── The set-up through an authorization request ───────────────────────

  describe('an authorization request with qauth_action=setup_passkey', () => {
    it('signs the person in fresh, binds a passkey through webauthn_create, and returns a code', async () => {
      await client(CONSOLE_ID, true);
      const { userId, email } = await passwordAccount();
      const jar = await signedInBrowser(userId);

      const { response, verifier } = await authorize(jar, CONSOLE_ID);
      // The session the browser has does not stand in for the sign-in.
      const { steps, created, callback } = await setUp(
        email,
        response,
        jar,
        verifier
      );
      expect(steps).toContain(PASSWORD);
      expect(steps).toContain(WEBAUTHN_CREATE);
      expect(steps.indexOf(PASSWORD)).toBeLessThan(
        steps.indexOf(WEBAUTHN_CREATE)
      );
      expect(await eventsOf('user.signed_in', userId)).toEqual([
        expect.objectContaining({ method: 'password' }),
      ]);

      // The passkey is bound to the account.
      if (created === undefined) throw new Error('no passkey was created');
      const rows = await passkeyRows(userId);
      expect(rows.map((row) => row.external_sub)).toEqual([
        created.credentialId,
      ]);
      expect(await eventsOf('user.credential_added', userId)).toEqual([
        expect.objectContaining({ type: 'passkey', credentialId: rows[0]?.id }),
      ]);
      // The account's first factor beyond its password: the set-up showed
      // its first recovery codes, after the passkey, and kept them.
      expect(steps.indexOf(RECOVERY_CODES)).toBeGreaterThan(
        steps.indexOf(WEBAUTHN_CREATE)
      );
      expect(
        await query<{ n: number }>(
          'SELECT count(*)::int AS n FROM user_recovery_codes WHERE user_id = $1',
          [userId]
        )
      ).toEqual([{ n: 10 }]);
      // The owner is told, at the account's address (ACC-13).
      await expect
        .poll(() => mails.get(email) ?? [])
        .toContain('passkey_added');

      // The code at the client's redirect URI, with its state; it exchanges.
      expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT_URI);
      expect(callback.searchParams.get('state')).toBe('set-up-state');
      const code = callback.searchParams.get('code');
      expect(code).toEqual(expect.any(String));
      const exchanged = await exchange(code as string, verifier);
      expect(exchanged.statusCode, exchanged.body).toBe(200);

      // The console's backend sees it in the account API's list.
      const listed = await call('GET', PASSKEYS, await token(userId));
      expect(
        listed.json<{ items: { id: string }[] }>().items.map((item) => item.id)
      ).toEqual([rows[0]?.id]);
    });

    it('returns a code with no passkey when the person declines it', async () => {
      await client(CONSOLE_ID, true);
      const { userId, email } = await passwordAccount();
      const jar = new CookieJar();

      const { response, verifier } = await authorize(jar, CONSOLE_ID);
      const { steps, callback } = await setUp(
        email,
        response,
        jar,
        verifier,
        true
      );
      expect(steps).toContain(WEBAUTHN_CREATE);
      expect(callback.searchParams.get('code')).toEqual(expect.any(String));
      expect(await passkeyRows(userId)).toEqual([]);
    });

    it('refuses a client whose audience does not list the account API, before any sign-in', async () => {
      await client(OTHER_ID, false);
      const { userId } = await passwordAccount();
      const jar = await signedInBrowser(userId);

      const { response } = await authorize(jar, OTHER_ID);
      expect(response.statusCode, response.body).toBe(302);
      const callback = new URL(String(response.headers['location']));
      expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT_URI);
      expect(callback.searchParams.get('error')).toBe('unauthorized_client');
      expect(callback.searchParams.get('state')).toBe('set-up-state');
      expect(callback.searchParams.has('code')).toBe(false);
      expect(await passkeyRows(userId)).toEqual([]);
    });
  });

  // ── A passkey bound at an ordinary sign-in ─────────────────────────────

  describe('the passkey a password sign-in offers (#651)', () => {
    /**
     * Sign in at the console, with no set-up asked for, and follow the
     * interaction to the code. The passkey offered is taken unless `decline`.
     */
    async function signIn(
      email: string,
      jar: CookieJar,
      decline = false
    ): Promise<Awaited<ReturnType<typeof setUp>>> {
      const { response, verifier } = await authorize(jar, CONSOLE_ID, null);
      return setUp(email, response, jar, verifier, decline);
    }

    /** The realm's `passkeys.offerAfterSignIn`, as an operator sets it. */
    async function realmOffersPasskey(offered: boolean): Promise<void> {
      const current = await app().policyStore.get(realmId);
      if (current === undefined)
        throw new Error(`no policies for realm ${realmId}`);
      await app().policyStore.update(
        realmId,
        { passkeys: { offerAfterSignIn: offered } },
        { expectedVersion: current.version }
      );
      app().realmHostCache.clear();
    }

    /** The step of the interaction the console's next request starts for `jar`'s browser. */
    async function stepAtReturn(jar: CookieJar): Promise<string> {
      const { response } = await authorize(jar, CONSOLE_ID, null);
      const path = locationOf(response);
      expect(path.startsWith(CEREMONY_PAGE_PREFIX), path).toBe(true);
      return (await read(path.slice(CEREMONY_PAGE_PREFIX.length))).step;
    }

    it('lets the owner remove with the password a passkey someone bound with it, ending what it opened (#1064)', async () => {
      await client(CONSOLE_ID, true);
      const { userId, email } = await passwordAccount();

      // Someone who knows only the password signs in and takes the passkey
      // the sign-in offers: no mailed code and no phone number on the way.
      const intruder = new CookieJar();
      const bound = await signIn(email, intruder);
      expect(bound.steps).toContain(WEBAUTHN_CREATE);
      expect(
        bound.steps.filter((step) => !BINDING_STEPS.includes(step))
      ).toEqual([]);
      const [passkey] = await passkeyRows(userId);
      if (passkey === undefined) throw new Error('the passkey is not bound');
      // New for the realm's window, seven days by default; the session the
      // sign-in opened names it.
      const [row] = await query<{ new_until: string | null }>(
        'SELECT new_until::text AS new_until FROM user_credentials WHERE id = $1::uuid',
        [passkey.id]
      );
      expect(Number(row?.new_until)).toBeGreaterThan(
        Date.now() + 7 * DAY_MS - 5 * 60_000
      );
      expect(Number(row?.new_until)).toBeLessThanOrEqual(
        Date.now() + 7 * DAY_MS
      );
      const sessions = await query<{
        id: string;
        auth_time: string;
        new_credential_ids: string[];
      }>(
        'SELECT id::text AS id, auth_time::text AS auth_time, new_credential_ids FROM sessions WHERE user_id = $1 AND revoked_at IS NULL',
        [userId]
      );
      expect(sessions).toHaveLength(1);
      const [opened] = sessions;
      if (opened === undefined)
        throw new Error('the sign-in opened no session');
      expect(opened.new_credential_ids).toEqual([passkey.id]);

      // What that sign-in minted: the unredeemed code it returned, and a
      // refresh family carrying its auth_time (#662).
      const [consoleRow] = await query<{ id: string }>(
        'SELECT id::text AS id FROM oauth_clients WHERE client_id = $1',
        [CONSOLE_ID]
      );
      const familyOf = (authTime: number, amr: string[]) =>
        app().repositories.refreshTokens.create({
          tokenHash: randomBytes(32).toString('hex'),
          userId,
          oauthClientId: consoleRow?.id as string,
          familyCreatedAt: Date.now(),
          familySessionExpiresAt: null,
          consentBasis: 'user' as const,
          authTime,
          amr,
          upstream: null,
          treeId: null,
          grantedAud: null,
          authorizationDetails: null,
          agentId: null,
          scopes: ['openid'],
          expiresAt: Date.now() + 600_000,
        });
      const family = await familyOf(Number(opened.auth_time), ['pwd']);
      // A sign-in with the passkey whose browser session has ended since: the
      // family it opened outlives it.
      const signedOutAt = Date.now() - 30_000;
      const signedOut = await app().repositories.sessions.create({
        realmId,
        userId,
        authTime: signedOutAt,
        amr: ['pop'],
        expiresAt: Date.now() + 3_600_000,
        newCredentialIds: [passkey.id],
      });
      await app().repositories.sessions.revoke(
        realmId,
        signedOut.id,
        'sign_out'
      );
      const outlived = await familyOf(signedOutAt, ['pop']);
      // The binding showed its taker the account's first recovery codes.
      const codesHeld = () =>
        query<{ n: number }>(
          'SELECT count(*)::int AS n FROM user_recovery_codes WHERE user_id = $1',
          [userId]
        );
      expect(await codesHeld()).toEqual([{ n: 10 }]);

      // The owner signs in with the password: the new passkey is not asked
      // for after it.
      const owner = new CookieJar();
      const { steps } = await signIn(email, owner, true);
      expect(steps).toContain(PASSWORD);
      expect(steps.slice(steps.indexOf(PASSWORD))).not.toContain(WEBAUTHN_GET);

      // That sign-in alone removes it.
      const removed = await call(
        'DELETE',
        `${PASSKEYS}/${passkey.id}`,
        await token(userId, { authTime: signedInAgo(0), amr: ['pwd'] })
      );
      expect(removed.statusCode, removed.body).toBe(204);
      expect(await passkeyRows(userId)).toEqual([]);
      expect(await eventsOf('user.credential_removed', userId)).toEqual([
        {
          type: 'passkey',
          credentialId: passkey.id,
          authenticator: 'platform',
          whileNew: true,
        },
      ]);

      // The intruder's session ended, with its code and its family, and the
      // family of the sign-in whose session had ended goes too.
      expect(
        await query('SELECT revoked_reason FROM sessions WHERE id = $1::uuid', [
          opened.id,
        ])
      ).toEqual([{ revoked_reason: 'reset' }]);
      for (const { id } of [family, outlived]) {
        expect(
          await query(
            'SELECT revoked, revoked_reason FROM refresh_tokens WHERE id = $1::uuid',
            [id]
          )
        ).toEqual([
          { revoked: true, revoked_reason: 'new_credential_removed' },
        ]);
      }
      const spent = await exchange(
        bound.callback.searchParams.get('code') as string,
        bound.flow.verifier
      );
      expect(spent.statusCode, spent.body).toBe(400);
      expect(spent.json()).toMatchObject({ error: 'invalid_grant' });
      // The recovery codes shown with the passkey no longer work.
      expect(await codesHeld()).toEqual([{ n: 0 }]);
      expect([IDENTIFIER, WEBAUTHN_GET]).toContain(
        await stepAtReturn(intruder)
      );
      // The owner's session stays: the next request returns a code at once.
      const { response } = await authorize(owner, CONSOLE_ID, null);
      const callback = new URL(String(response.headers['location']));
      expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT_URI);
      expect(callback.searchParams.get('code')).toEqual(expect.any(String));
    });

    it('sends each binding to a subscribed receiver as a CAEP credential-change, with no mail transport (#1064)', async () => {
      await client(CONSOLE_ID, true);
      const { userId, email } = await passwordAccount();
      await query(
        'UPDATE realms SET ssf_transmitter_enabled = true WHERE id = $1',
        [realmId]
      );
      app().realmHostCache.clear();

      // A receiver with a stream, and the user added to it.
      const clientId = `receiver-${randomUUID()}`;
      const secret = `secret-${randomUUID()}`;
      const receiver = await app().repositories.oauthClients.create({
        realmId,
        clientId,
        clientSecretHash: await app().passwordHasher.hashPassword(secret),
        tokenEndpointAuthMethod: 'client_secret_post',
        name: 'SSF receiver',
        redirectUris: ['https://receiver.example.com/callback'],
        scopes: ['openid', 'ssf:stream'],
        grantTypes: [
          'authorization_code',
          'refresh_token',
          'client_credentials',
        ],
        audience: [ORIGIN],
        enabled: true,
        requirePkce: true,
      });
      const issued = await app().inject({
        method: 'POST',
        url: '/oauth/token',
        headers: FORM,
        payload: new URLSearchParams({
          grant_type: 'client_credentials',
          client_id: clientId,
          client_secret: secret,
          scope: 'ssf:stream',
        }).toString(),
      });
      expect(issued.statusCode, issued.body).toBe(200);
      const bearer = {
        authorization: `Bearer ${issued.json<{ access_token: string }>().access_token}`,
      };
      const stream = await app().inject({
        method: 'POST',
        url: '/ssf/stream',
        headers: bearer,
        payload: {
          events_requested: [CREDENTIAL_CHANGE],
          delivery: {
            method: PUSH_DELIVERY,
            endpoint_url: 'https://ssf.egress.test/events',
          },
        },
      });
      expect(stream.statusCode, stream.body).toBe(201);
      await app().repositories.oauthConsents.upsertGrant(
        realmId,
        userId,
        receiver.id,
        ['openid']
      );
      const subject = { format: 'iss_sub', iss: ORIGIN, sub: userId };
      const added = await app().inject({
        method: 'POST',
        url: '/ssf/subjects/add',
        headers: bearer,
        payload: {
          stream_id: stream.json<{ stream_id: string }>().stream_id,
          subject,
        },
      });
      expect(added.statusCode, added.body).toBe(200);
      // The first fan-out that sees a stream in a realm starts at the
      // horizon: the bindings come once its position exists.
      await vi.waitFor(
        async () =>
          expect(
            await query(
              `SELECT 1 FROM event_delivery_positions WHERE realm_id = $1 AND destination_kind = 'ssf'`,
              [realmId]
            )
          ).toHaveLength(1),
        { timeout: 15_000, interval: 100 }
      );

      // No mail transport: the realm can send nothing, and every send fails.
      const { emailService } = app();
      vi.spyOn(emailService, 'canSend').mockResolvedValue(false);
      vi.spyOn(emailService, 'sendEngineMail').mockRejectedValue(
        new Error('no mail transport')
      );

      // A passkey at a sign-in, then an authenticator app through the account API.
      const { steps } = await signIn(email, new CookieJar());
      expect(steps).toContain(WEBAUTHN_CREATE);
      expect(steps.filter((step) => !BINDING_STEPS.includes(step))).toEqual([]);
      const authTime = signedInAgo(5);
      const session = await app().repositories.sessions.create({
        realmId,
        userId,
        authTime: authTime + 250,
        amr: ['pwd'],
        expiresAt: Date.now() + 3_600_000,
      });
      const account = {
        authorization: `Bearer ${await token(userId, { authTime, amr: ['pwd'], sid: session.id })}`,
      };
      const enrolment = await app().inject({
        method: 'POST',
        url: `${contract.ACCOUNT_API_PREFIX}/totp/enrollment`,
        headers: account,
      });
      expect(enrolment.statusCode, enrolment.body).toBe(201);
      const confirmed = await app().inject({
        method: 'POST',
        url: `${contract.ACCOUNT_API_PREFIX}/totp/enrollment/confirm`,
        headers: account,
        payload: {
          code: codeAt(
            base32Decode(enrolment.json<{ secret: string }>().secret),
            Date.now()
          ),
        },
      });
      expect(confirmed.statusCode, confirmed.body).toBe(200);

      // Both reach the receiver, signed with the transmitter's keys.
      const metadata = await app().inject({
        method: 'GET',
        url: '/.well-known/ssf-configuration',
      });
      const jwksPath = new URL(metadata.json<{ jwks_uri: string }>().jwks_uri)
        .pathname;
      const keys = createLocalJWKSet(
        (
          await app().inject({ method: 'GET', url: jwksPath })
        ).json<JSONWebKeySet>()
      );
      let changes: Record<string, unknown>[] = [];
      await vi.waitFor(
        async () => {
          changes = [];
          for (const request of ssfReceiver.requests) {
            expect(request.headers['content-type']).toBe(
              'application/secevent+jwt'
            );
            const { payload } = await jwtVerify(
              request.body.toString('utf8'),
              keys,
              {
                issuer: ORIGIN,
                audience: clientId,
                typ: 'secevent+jwt',
              }
            );
            expect(payload['sub_id']).toEqual(subject);
            const events = payload['events'] as Record<
              string,
              Record<string, unknown>
            >;
            if (events[CREDENTIAL_CHANGE] !== undefined)
              changes.push(events[CREDENTIAL_CHANGE]);
          }
          expect(changes).toHaveLength(2);
        },
        { timeout: 20_000, interval: 200 }
      );
      expect(changes).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            change_type: 'create',
            credential_type: 'fido2-platform',
          }),
          expect.objectContaining({
            change_type: 'create',
            credential_type: 'app',
          }),
        ])
      );
    });

    it('is not offered in a realm that turns the offer off, where the set-up still runs (#1083)', async () => {
      await client(CONSOLE_ID, true);
      // On, the default: the sign-in offers one.
      const offered = await passwordAccount();
      expect(
        (await signIn(offered.email, new CookieJar(), true)).steps
      ).toContain(WEBAUTHN_CREATE);

      await realmOffersPasskey(false);
      const { userId, email } = await passwordAccount();
      const plain = await signIn(email, new CookieJar());
      expect(plain.steps).toContain(PASSWORD);
      expect(plain.steps).not.toContain(WEBAUTHN_CREATE);
      expect(plain.callback.searchParams.get('code')).toEqual(
        expect.any(String)
      );
      expect(await passkeyRows(userId)).toEqual([]);

      const jar = new CookieJar();
      const { response, verifier } = await authorize(jar, CONSOLE_ID);
      const { steps, created } = await setUp(email, response, jar, verifier);
      expect(steps).toContain(WEBAUTHN_CREATE);
      if (created === undefined) throw new Error('no passkey was created');
      expect(
        (await passkeyRows(userId)).map((row) => row.external_sub)
      ).toEqual([created.credentialId]);
    });

    it('signs nobody in once the password it followed was changed', async () => {
      await client(CONSOLE_ID, true);
      const { userId, email } = await passwordAccount();

      // A browser proves the old password and waits at the offer.
      const jar = new CookieJar();
      const { response, verifier } = await authorize(jar, CONSOLE_ID, null);
      const flow: Flow = {
        jar,
        id: locationOf(response).slice(CEREMONY_PAGE_PREFIX.length),
        verifier,
      };
      for (let round = 0; round < 4; round += 1) {
        const { step } = await read(flow.id);
        if (step === WEBAUTHN_CREATE) break;
        const answered =
          step === PASSWORD
            ? await answer(flow, PASSWORD, { password: E2E_PASSWORD })
            : await answer(flow, IDENTIFIER, { login_hint: email });
        expect(answered.statusCode, answered.body).toBe(303);
      }
      expect((await read(flow.id)).step).toBe(WEBAUTHN_CREATE);

      const own = await signedInSession(app(), realmId, userId);
      const changed = await app().inject({
        method: 'POST',
        url: `${contract.ACCOUNT_API_PREFIX}/password/change`,
        headers: {
          authorization: `Bearer ${await token(userId, { authTime: signedInAgo(5), amr: ['pwd'], sid: own })}`,
        },
        payload: { currentPassword: E2E_PASSWORD, newPassword: NEW_PASSWORD },
      });
      expect(changed.statusCode, changed.body).toBe(204);

      // Declining the offer signs nobody in: the sign-in starts again.
      const declined = await answer(flow, WEBAUTHN_CREATE);
      expect(declined.statusCode, declined.body).toBe(303);
      expect([IDENTIFIER, WEBAUTHN_GET]).toContain((await read(flow.id)).step);
      // The session the change came through is the only one left.
      expect(
        await query(
          'SELECT id::text AS id FROM sessions WHERE user_id = $1 AND revoked_at IS NULL',
          [userId]
        )
      ).toEqual([{ id: own }]);
    });
  });
});
