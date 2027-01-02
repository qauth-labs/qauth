import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import * as contract from '@qauth-labs/shared-account-contract';
import {
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
  assert,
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
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { leavePageTarget } from '../testing/leave-page';
import { buildMmdb } from '../testing/mmdb-writer';

/**
 * THE ACCOUNT API'S SECURITY LOG AND "THIS WASN'T ME" (#689; ADR-018 §3,
 * ADR-020 §3), against a real Postgres and Redis. Browsers sign in through
 * the Interaction API on a real socket, so each keeps its own cookies, the
 * device cookie among them. One case per acceptance criterion:
 *
 * - the log lists only the caller's events, and only from the realm's
 *   window (90 days by default);
 * - a new browser is a "new device" entry, and the same browser later is
 *   not;
 * - the raw IP address is in no response: an entry carries the device label
 *   and the approximate location only;
 * - "this wasn't me" ends the session and its refresh tokens, and the next
 *   sign-in asks for a new password;
 * - an account with no address sees its log too.
 *
 * And the notice of a new device (#693): mailed once per browser, unless the
 * realm switched it off, and where its link to the log leads.
 *
 * The server trusts the loopback proxy hop, so each browser's address is
 * the `X-Forwarded-For` it sends. The suite's offline location database
 * knows 192.0.2.0/24 as Berlin, and no other address.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const HOST = 'auth.example.com';
const PREFIX = contract.ACCOUNT_API_PREFIX;
const CONSOLE_ID = 'account-console';
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const TOTP = stepUrn('totp');
const RECOVERY_CODES = stepUrn('recovery_codes');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');
const DAY_MS = 86_400_000;
const STEP_MS = 30_000;
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGN_IN_REPORTED = 'urn:qauth:event:user.sign_in_reported:v1-rc.0';

/** The address the suite's location database places in Berlin. */
const BERLIN_ADDRESS = '192.0.2.10';
/** An address the suite's location database holds nothing for. */
const UNKNOWN_ADDRESS = '198.51.100.7';
const FIREFOX_ON_LINUX =
  'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0';
const SAFARI_ON_IPHONE =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1';

/** The variables this suite sets beyond the harness's, removed when it ends. */
const SUITE_KEYS = ['TRUST_PROXY', 'DEVICE_LOCATION_DB_PATH'];

const AUTHORIZE_REQUEST = {
  response_type: 'code' as const,
  client_id: 'security-log-client',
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

/** A step read: the step, its CSRF value and its params by URN. */
interface StepRead {
  readonly step: string;
  readonly csrf: string;
  readonly params?: Record<string, Record<string, unknown>>;
}

/** An entry as the log lists it. */
interface Entry {
  readonly id: string;
  readonly kind: string;
  readonly occurredAt: string;
  readonly initiator: string;
  readonly delegated: boolean;
  readonly reportable: boolean;
  readonly device?: { readonly label: string };
  readonly location?: { readonly country: string; readonly region?: string };
  readonly client?: {
    readonly client_id: string;
    readonly client_name?: string;
  };
}

/**
 * A browser without JavaScript: a cookie jar and plain HTTP form posts on a
 * real socket, from one address with one user agent.
 */
class Browser {
  private readonly port: number;
  readonly userAgent: string;
  readonly address: string;
  readonly cookies = new Map<string, string>();

  constructor(
    port: number,
    userAgent = FIREFOX_ON_LINUX,
    address = BERLIN_ADDRESS
  ) {
    this.port = port;
    this.userAgent = userAgent;
    this.address = address;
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
            'user-agent': this.userAgent,
            'x-forwarded-for': this.address,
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

/**
 * The kinds of `entries`, in order, except that a sign-in's two entries
 * (its `signed_in` and its `new_device`) are written in the same moment, so
 * their order among themselves is not fixed: a run of them is sorted.
 */
function kindsOf(entries: readonly Entry[]): string[] {
  const kinds: string[] = [];
  let run: string[] = [];
  let at = '';
  for (const entry of entries) {
    if (entry.occurredAt !== at) {
      kinds.push(...run.sort());
      run = [];
      at = entry.occurredAt;
    }
    run.push(entry.kind);
  }
  return [...kinds, ...run.sort()];
}

/** The authenticator app: the RFC 6238 code of `secret` at `at`. */
function totpCodeAt(secret: Buffer, at: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / STEP_MS)));
  const mac = createHmac('sha1', secret).update(counter).digest();
  const offset = mac.readUInt8(19) & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(
    6,
    '0'
  );
}

describe('the account API’s security log and “this wasn’t me” (#689, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let dockerUp = false;
  let booted: BootedAuthServer | undefined;
  let port = 0;
  let locationDir: string | undefined;
  /** The codes mailed to each address, in order. */
  const codes = new Map<string, string[]>();
  /** The new-device notices, in order, with what the realm's mail service did with each. */
  const deviceNotices: { to: string; device?: string; switchedOff: boolean }[] =
    [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    locationDir = await mkdtemp(
      join(tmpdir(), 'account-security-log-location-')
    );
    const locationDb = join(locationDir, 'city.mmdb');
    await writeFile(
      locationDb,
      buildMmdb({
        ipVersion: 6,
        entries: [
          {
            network: '192.0.2.0/24',
            data: {
              country: { iso_code: 'DE', names: { en: 'Germany' } },
              subdivisions: [{ iso_code: 'BE', names: { en: 'Berlin' } }],
            },
          },
        ],
      })
    );
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        // The browsers come through the loopback hop, each with its address.
        TRUST_PROXY: 'loopback',
        DEVICE_LOCATION_DB_PATH: locationDb,
      },
      { routes: startRoute }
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
      const result = await original(realm, to, mail, context);
      if (mail.template === 'new_device') {
        deviceNotices.push({
          to,
          device: mail.device,
          switchedOff: result.switchedOff === true,
        });
      }
      return result;
    };
    await booted.app.listen({ port: 0, host: '127.0.0.1' });
    port = (booted.app.server.address() as AddressInfo).port;
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    if (locationDir !== undefined)
      await rm(locationDir, { recursive: true, force: true });
    for (const key of SUITE_KEYS) delete process.env[key];
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    codes.clear();
    deviceNotices.length = 0;
    await resetE2eState(booted.app);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  async function realmId(): Promise<string> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    return realm.id;
  }

  async function query<Row extends Record<string, unknown>>(
    sql: string,
    params: unknown[] = []
  ): Promise<Row[]> {
    const { rows } = await app().dbPool.query<Row>(sql, params);
    return rows;
  }

  /** The suite's client, made once per case. */
  async function client(): Promise<{ id: string }> {
    const realm = await realmId();
    const existing = await app().repositories.oauthClients.findByClientId(
      realm,
      AUTHORIZE_REQUEST.client_id
    );
    return (
      existing ??
      (await app().repositories.oauthClients.create({
        realmId: realm,
        clientId: AUTHORIZE_REQUEST.client_id,
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name: 'Security log client',
        redirectUris: [AUTHORIZE_REQUEST.redirect_uri],
        scopes: ['openid', 'email'],
        grantTypes: ['authorization_code'],
        enabled: true,
        requirePkce: true,
        provisionedByOperator: true,
      }))
    );
  }

  /** A verified password account with the client's stored consent, so a sign-in completes at once. */
  async function account(
    email = `log-${randomUUID().slice(0, 8)}@example.com`
  ): Promise<{ email: string; userId: string }> {
    const userId = await registerPasswordAccount(app(), email);
    const { id } = await client();
    await app().repositories.oauthConsents.upsertGrant(
      await realmId(),
      userId,
      id,
      ['openid', 'email']
    );
    return { email, userId };
  }

  /** A new interaction of `email` in `browser`, answered up to and including its password. */
  async function signIn(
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

  /** The live sessions of the account, oldest first. */
  async function liveSessions(
    userId: string
  ): Promise<{ id: string; auth_time: string }[]> {
    return query<{ id: string; auth_time: string }>(
      `SELECT id::text AS id, auth_time::text AS auth_time FROM sessions
        WHERE user_id = $1 AND revoked_at IS NULL ORDER BY auth_time, id`,
      [userId]
    );
  }

  /**
   * The account console's own session and an account API token issued
   * through it, as the code exchange mints it.
   */
  async function consoleToken(
    userId: string
  ): Promise<{ sid: string; token: string }> {
    const realm = await realmId();
    const session = await app().sessionService.create({
      realmId: realm,
      userId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      ipAddress: UNKNOWN_ADDRESS,
      userAgent: SAFARI_ON_IPHONE,
    });
    // The code exchange's claims of the session, `sid` among them.
    const sessionClaims = {
      sid: session.sid,
      authTime: Math.floor(session.authTime / 1000) * 1000,
    };
    const token = await signTestAccessToken(
      app(),
      { id: realm },
      {
        sub: userId,
        clientId: CONSOLE_ID,
        aud: contract.ACCOUNT_API_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        amr: ['pwd'],
        ...sessionClaims,
      }
    );
    return { sid: session.sid, token };
  }

  /**
   * An account API token as a refresh mints it for the console that runs
   * through the session signed in at `authTime`: no `sid`, the sign-in's
   * `auth_time` kept.
   */
  function refreshedToken(userId: string, authTime: number): Promise<string> {
    return realmId().then((realm) =>
      signTestAccessToken(
        app(),
        { id: realm },
        {
          sub: userId,
          clientId: CONSOLE_ID,
          aud: contract.ACCOUNT_API_AUDIENCE,
          scope: 'qauth:account:read qauth:account:write',
          amr: ['pwd'],
          authTime: Math.floor(authTime / 1000) * 1000,
        }
      )
    );
  }

  function call(
    method: 'GET' | 'POST',
    path: string,
    bearer: string
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method,
      url: `${PREFIX}${path}`,
      headers: { authorization: `Bearer ${bearer}` },
    });
  }

  /** The account's log, every page, newest first. */
  async function log(bearer: string, kind?: string): Promise<Entry[]> {
    const entries: Entry[] = [];
    let cursor: string | null = null;
    do {
      const params = new URLSearchParams({ limit: '2' });
      if (kind !== undefined) params.set('kind', kind);
      if (cursor !== null) params.set('cursor', cursor);
      const response = await call('GET', `/security-log?${params}`, bearer);
      expect(response.statusCode, response.body).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      const page = response.json<{
        items: Entry[];
        nextCursor: string | null;
      }>();
      entries.push(...page.items);
      cursor = page.nextCursor;
    } while (cursor !== null);
    return entries;
  }

  // ── Criterion 1 ────────────────────────────────────────────────────────

  it('lists only the caller’s own events, newest first, and only from the realm’s window', async () => {
    const realm = await realmId();
    const alice = await account();
    const bob = await account();
    expectCompleted((await signIn(new Browser(port), alice.email)).answer);
    expectCompleted((await signIn(new Browser(port), bob.email)).answer);

    const entries = await log((await consoleToken(alice.userId)).token);

    // The sign-in and its new device, newest first; nothing of Bob's.
    expect(entries.map((entry) => entry.kind).sort()).toEqual([
      'new_device',
      'signed_in',
    ]);
    expect(Date.parse(entries[0]?.occurredAt ?? '')).toBeGreaterThanOrEqual(
      Date.parse(entries[1]?.occurredAt ?? '')
    );
    const bobs = await query<{ id: string }>(
      'SELECT id::text AS id FROM events WHERE subject_id = $1',
      [bob.userId]
    );
    expect(bobs.length).toBeGreaterThan(0);
    const listed = new Set(entries.map((entry) => entry.id));
    for (const { id } of bobs) expect(listed.has(id)).toBe(false);
    // A filter lists that kind only.
    expect(
      (await log((await consoleToken(alice.userId)).token, 'new_device')).map(
        (entry) => entry.kind
      )
    ).toEqual(['new_device']);

    // 91 days on, past the realm's 90, the sign-in is no longer listed.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 91 * DAY_MS);
    expect(await log((await consoleToken(alice.userId)).token)).toEqual([]);
    // The window is the realm's own: kept for a year, it is listed again.
    await query(
      'UPDATE realms SET user_event_retention_days = 365 WHERE id = $1',
      [realm]
    );
    app().realmHostCache.clear();
    expect(
      (await log((await consoleToken(alice.userId)).token)).map(
        (entry) => entry.id
      )
    ).toEqual(entries.map((entry) => entry.id));
  });

  // ── Criterion 2 ────────────────────────────────────────────────────────

  it('lists a new browser as a new device, and the same browser later not again', async () => {
    const alice = await account();
    const laptop = new Browser(port);
    expectCompleted((await signIn(laptop, alice.email)).answer);
    expect(laptop.cookies.get('__Host-qauth_device')).toMatch(
      /^[^.]+\.[A-Za-z0-9_-]{43}\.[^.]+$/
    );
    expectCompleted((await signIn(laptop, alice.email)).answer);
    const { token } = await consoleToken(alice.userId);
    const twice = await log(token);
    expect(twice[0]?.kind).toBe('signed_in');
    expect(
      twice
        .slice(1)
        .map((entry) => entry.kind)
        .sort()
    ).toEqual(['new_device', 'signed_in']);

    const phone = new Browser(port, SAFARI_ON_IPHONE, UNKNOWN_ADDRESS);
    expectCompleted((await signIn(phone, alice.email)).answer);
    const devices = await log(token, 'new_device');
    expect(devices).toHaveLength(2);
    expect(devices[0]?.device?.label).toMatch(/Safari/);
    expect(devices[1]?.device?.label).toMatch(/Firefox/);
    // One record per browser; the device id itself is stored as its hash only.
    const rows = await query<{ device_hash: string; user_id: string }>(
      'SELECT device_hash, user_id::text AS user_id FROM user_devices WHERE user_id = $1',
      [alice.userId]
    );
    expect(rows).toHaveLength(2);
    const laptopId =
      (laptop.cookies.get('__Host-qauth_device') ?? '').split('.')[1] ?? '';
    // The hash covers the account the row names, so the same browser leaves
    // another account an unrelated hash.
    const owner = rows[0]?.user_id ?? '';
    expect(owner).toBe(alice.userId);
    expect(rows.map((row) => row.device_hash)).toContain(
      createHash('sha256')
        .update(
          `qauth-device-record/v1-rc.0\u0000${owner}\u0000${laptopId}`,
          'utf8'
        )
        .digest('hex')
    );
    const stored = JSON.stringify(
      await query('SELECT * FROM user_devices WHERE user_id = $1', [
        alice.userId,
      ])
    );
    expect(stored).not.toContain(laptopId);
  });

  it('mails the owner of each new browser once, until the realm switches the notice off (#693)', async () => {
    const alice = await account();
    const laptop = new Browser(port);
    expectCompleted((await signIn(laptop, alice.email)).answer);
    await expect.poll(() => deviceNotices.length, { timeout: 5_000 }).toBe(1);
    expect(deviceNotices[0]).toEqual({
      to: alice.email,
      device: expect.stringMatching(/Firefox/),
      switchedOff: false,
    });
    // The same browser is known: the next notice is the phone's.
    expectCompleted((await signIn(laptop, alice.email)).answer);
    const phone = new Browser(port, SAFARI_ON_IPHONE, UNKNOWN_ADDRESS);
    expectCompleted((await signIn(phone, alice.email)).answer);
    await expect.poll(() => deviceNotices.length, { timeout: 5_000 }).toBe(2);
    expect(deviceNotices[1]?.device).toMatch(/Safari/);

    // Switched off, the mail stops and the log goes on.
    const { token } = await consoleToken(alice.userId);
    const current = await app().policyStore.get(await realmId());
    if (current === undefined)
      throw new Error('no policies for the default realm');
    await app().policyStore.update(
      await realmId(),
      {
        notices: { newDevice: false },
        accounts: { consoleUrl: 'https://account.example.com' },
      },
      { expectedVersion: current.version }
    );
    app().realmHostCache.clear();
    expectCompleted((await signIn(new Browser(port), alice.email)).answer);
    await expect.poll(() => deviceNotices.length, { timeout: 5_000 }).toBe(3);
    expect(deviceNotices[2]).toMatchObject({
      to: alice.email,
      switchedOff: true,
    });
    expect(await log(token, 'new_device')).toHaveLength(3);

    // The account's preferences say the same, and what no realm may switch off.
    const preferences = await call('GET', '/notification-preferences', token);
    expect(preferences.statusCode, preferences.body).toBe(200);
    const { delivery, notices } = preferences.json<{
      delivery: string;
      notices: { notice: string; mandatory: boolean; enabled: boolean }[];
    }>();
    expect(delivery).toBe('email');
    expect(notices.map(({ notice }) => notice)).toEqual(contract.NOTICE_NAMES);
    expect(notices.filter(({ mandatory }) => !mandatory)).toEqual([
      { notice: 'new_device', mandatory: false, enabled: false },
      { notice: 'new_agent_grant', mandatory: false, enabled: true },
      { notice: 'recovery_codes_failed', mandatory: false, enabled: true },
    ]);
    expect(
      notices
        .filter(({ mandatory }) => mandatory)
        .every(({ enabled }) => enabled)
    ).toBe(true);

    // Where a notice's link leads: the log of the console the realm named.
    const link = await phone.send('GET', '/auth/security-log');
    expect(link.status).toBe(303);
    expect(link.headers['location']).toBe(
      'https://account.example.com/security-log'
    );
  });

  // ── Criterion 3 ────────────────────────────────────────────────────────

  it('puts the raw IP address in no response: a device label and an approximate location only', async () => {
    const realm = await realmId();
    const alice = await account();
    const secret = randomBytes(20);
    const { totpSecretContext } = await import('./helpers/totp-sign-in');
    await app().repositories.userCredentials.upsertTotp({
      realmId: realm,
      userId: alice.userId,
      credentialData: {
        secret: await app().signer.encrypt('api', {
          realmId: realm,
          plaintext: new Uint8Array(secret),
          context: totpSecretContext(realm, alice.userId),
        }),
        last_step: Math.floor(Date.now() / STEP_MS) - 2,
      },
      at: Date.now(),
    });
    const berlin = new Browser(port, FIREFOX_ON_LINUX, BERLIN_ADDRESS);
    // A wrong password, then a right one and a wrong code: only the code is listed.
    await signIn(berlin, alice.email, 'not-the-password');
    const { id } = await signIn(berlin, alice.email);
    expect((await berlin.read(id)).step).toBe(TOTP);
    // The right code with its last digit moved: refused.
    const right = totpCodeAt(secret, Date.now());
    const wrong = `${right.slice(0, 5)}${(Number(right[5]) + 5) % 10}`;
    const refused = await berlin.answer(id, TOTP, { otp: wrong });
    expect(refused.status, refused.body).toBe(303);
    const elsewhere = new Browser(port, SAFARI_ON_IPHONE, UNKNOWN_ADDRESS);
    const other = await signIn(elsewhere, alice.email);
    const proved = await elsewhere.answer(other.id, TOTP, {
      otp: totpCodeAt(secret, Date.now()),
    });
    expect(proved.status, proved.body).toBe(303);
    // The account holds no confirmed recovery codes: its first set is shown
    // before the sign-in completes.
    expect((await elsewhere.read(other.id)).step).toBe(RECOVERY_CODES);
    expectCompleted(
      await elsewhere.answer(other.id, RECOVERY_CODES, { acknowledged: 'true' })
    );
    const { token } = await consoleToken(alice.userId);

    const list = await call('GET', '/security-log', token);

    expect(list.statusCode, list.body).toBe(200);
    for (const address of [BERLIN_ADDRESS, UNKNOWN_ADDRESS, '127.0.0.1']) {
      expect(list.body).not.toContain(address);
    }
    const entries = list.json<{ items: Entry[] }>().items;
    expect(kindsOf(entries)).toEqual([
      'new_device',
      'signed_in',
      'second_factor_failed',
    ]);
    const failed = entries[2];
    expect(failed?.kind).toBe('second_factor_failed');
    expect(failed?.device?.label).toMatch(/Firefox/);
    expect(failed?.location).toMatchObject({ country: 'DE' });
    // An address the database knows nothing of places the entry nowhere.
    const signedIn = entries.find((entry) => entry.kind === 'signed_in');
    expect(signedIn?.location).toBeUndefined();
    expect(signedIn?.client).toMatchObject({
      client_id: AUTHORIZE_REQUEST.client_id,
    });
    for (const entry of entries) {
      expect(Object.keys(entry)).not.toContain('ip');
      expect(Object.keys(entry)).not.toContain('ipAddress');
    }
  });

  it('names no admin’s browser or whereabouts on an entry an admin caused', async () => {
    const realm = await realmId();
    const alice = await account();
    // An admin ended one of Alice's sessions, from the admin's own browser.
    const ended = await app().repositories.events.emitInOwnTransaction({
      type: 'urn:qauth:event:user.signed_out:v1-rc.0',
      realm,
      actor: { type: 'user', id: randomUUID() },
      subject: { type: 'user', id: alice.userId },
      request: { ip: BERLIN_ADDRESS, userAgent: FIREFOX_ON_LINUX },
      data: { sid: randomUUID() },
    });
    const { token } = await consoleToken(alice.userId);

    const [entry] = await log(token);

    expect(entry).toMatchObject({
      id: ended,
      initiator: 'admin',
      reportable: false,
    });
    expect(entry).not.toHaveProperty('device');
    expect(entry).not.toHaveProperty('location');
  });

  // ── Criterion 4 ────────────────────────────────────────────────────────

  it('ends the reported session and its refresh tokens, and asks the next sign-in for a new password', async () => {
    const alice = await account();
    const { id: clientRow } = await client();
    const stranger = new Browser(port, SAFARI_ON_IPHONE, UNKNOWN_ADDRESS);
    expectCompleted((await signIn(stranger, alice.email)).answer);
    const [strangers] = await liveSessions(alice.userId);
    if (strangers === undefined) throw new Error('the sign-in made no session');
    const family = await app().repositories.refreshTokens.create({
      tokenHash: randomBytes(32).toString('hex'),
      userId: alice.userId,
      oauthClientId: clientRow,
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: Number(strangers.auth_time),
      amr: ['pwd'],
      upstream: null,
      treeId: null,
      grantedAud: null,
      authorizationDetails: null,
      agentId: null,
      scopes: ['openid'],
      expiresAt: Date.now() + 600_000,
    });
    const own = await consoleToken(alice.userId);
    const signedIn = (await log(own.token, 'signed_in'))[0];
    expect(signedIn).toMatchObject({
      kind: 'signed_in',
      reportable: true,
      initiator: 'user',
    });

    const reported = await call(
      'POST',
      `/security-log/${signedIn?.id}/report`,
      own.token
    );

    expect(reported.statusCode, reported.body).toBe(204);
    expect(reported.body).toBe('');
    // The stranger's session ends, with its refresh family; the console's stays.
    expect(
      (await liveSessions(alice.userId)).map((session) => session.id)
    ).toEqual([own.sid]);
    const [token] = await query<{ revoked: boolean }>(
      'SELECT revoked FROM refresh_tokens WHERE id = $1::uuid',
      [family.id]
    );
    expect(token?.revoked).toBe(true);
    await expect(
      query(
        'SELECT action, source FROM user_required_actions WHERE user_id = $1',
        [alice.userId]
      )
    ).resolves.toEqual([{ action: 'update_password', source: 'user_report' }]);
    await expect(
      query<{ data: unknown }>(
        'SELECT data FROM events WHERE type = $1 AND subject_id = $2',
        [SIGN_IN_REPORTED, alice.userId]
      )
    ).resolves.toEqual([{ data: { entry: signedIn?.id, sid: strangers.id } }]);
    // Reported, the sign-in and its new device are no longer reportable.
    const after = await log(own.token);
    expect(after.filter((entry) => entry.reportable)).toEqual([]);
    const again = await call(
      'POST',
      `/security-log/${signedIn?.id}/report`,
      own.token
    );
    expect(again.statusCode, again.body).toBe(409);
    expect(again.json()).toMatchObject({ code: 'conflict' });
    // Nor is the console's own session, nor another account's entry.
    const bob = await account();
    expectCompleted((await signIn(new Browser(port), bob.email)).answer);
    const [bobs] = await query<{ id: string }>(
      'SELECT id::text AS id FROM events WHERE subject_id = $1 AND type = $2',
      [bob.userId, SIGNED_IN]
    );
    const foreign = await call(
      'POST',
      `/security-log/${bobs?.id}/report`,
      own.token
    );
    expect(foreign.statusCode, foreign.body).toBe(404);
    expect((await liveSessions(bob.userId)).length).toBe(1);

    // The next sign-in proves the mailbox, then asks for a new password.
    const owner = new Browser(port);
    const next = await signIn(owner, alice.email);
    expect(next.answer.status, next.answer.body).toBe(303);
    expect((await owner.read(next.id)).step).toBe(EMAIL_CODE);
    await owner.answer(next.id, EMAIL_CODE, {
      otp: await mailedCode(alice.email, 1),
    });
    const step = await owner.read(next.id);
    expect(step.step).toBe(NEW_PASSWORD);
    expect(step.params?.[NEW_PASSWORD]).toMatchObject({
      purpose: 'update_required',
      cause: 'user_report',
    });
  });

  it('ends the refresh family of a reported sign-in whose session QAuth no longer holds', async () => {
    const alice = await account();
    const { id: clientRow } = await client();
    expectCompleted(
      (
        await signIn(
          new Browser(port, SAFARI_ON_IPHONE, UNKNOWN_ADDRESS),
          alice.email
        )
      ).answer
    );
    const [strangers] = await liveSessions(alice.userId);
    if (strangers === undefined) throw new Error('the sign-in made no session');
    // A confidential client's family, which rotation keeps alive after the
    // session it came from has ended and been purged.
    const family = await app().repositories.refreshTokens.create({
      tokenHash: randomBytes(32).toString('hex'),
      userId: alice.userId,
      oauthClientId: clientRow,
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: Number(strangers.auth_time),
      amr: ['pwd'],
      upstream: null,
      treeId: null,
      grantedAud: null,
      authorizationDetails: null,
      agentId: null,
      scopes: ['openid'],
      expiresAt: Date.now() + 600_000,
    });
    await query('DELETE FROM sessions WHERE id = $1::uuid', [strangers.id]);
    const own = await consoleToken(alice.userId);
    const signedIn = (await log(own.token, 'signed_in'))[0];
    expect(signedIn).toMatchObject({ kind: 'signed_in', reportable: true });

    const reported = await call(
      'POST',
      `/security-log/${signedIn?.id}/report`,
      own.token
    );

    expect(reported.statusCode, reported.body).toBe(204);
    const [token] = await query<{ revoked: boolean }>(
      'SELECT revoked FROM refresh_tokens WHERE id = $1::uuid',
      [family.id]
    );
    expect(token?.revoked).toBe(true);
    // The console's own session stays.
    expect(
      (await liveSessions(alice.userId)).map((session) => session.id)
    ).toEqual([own.sid]);
  });

  it('never offers the sign-in a refreshed console token came from, and refuses its report', async () => {
    const alice = await account();
    expectCompleted((await signIn(new Browser(port), alice.email)).answer);
    const [session] = await liveSessions(alice.userId);
    if (session === undefined) throw new Error('the sign-in made no session');
    // The console runs through that session; its refreshed token names no
    // session, but keeps the sign-in's auth_time.
    const token = await refreshedToken(alice.userId, Number(session.auth_time));

    const entries = await log(token);

    expect(entries.map((entry) => entry.kind).sort()).toEqual([
      'new_device',
      'signed_in',
    ]);
    expect(entries.filter((entry) => entry.reportable)).toEqual([]);
    const signedIn = entries.find((entry) => entry.kind === 'signed_in');
    const refused = await call(
      'POST',
      `/security-log/${signedIn?.id}/report`,
      token
    );
    expect(refused.statusCode, refused.body).toBe(409);
    expect((await liveSessions(alice.userId)).map((live) => live.id)).toEqual([
      session.id,
    ]);
  });

  // ── Criterion 5 ────────────────────────────────────────────────────────

  it('lists the log of an account with no address', async () => {
    const realm = await realmId();
    const [row] = await query<{ id: string }>(
      'INSERT INTO users (realm_id) VALUES ($1) RETURNING id::text AS id',
      [realm]
    );
    const userId = row?.id ?? '';
    await expect(
      query('SELECT 1 FROM user_credentials WHERE user_id = $1', [userId])
    ).resolves.toEqual([]);
    // Its sign-in, as a passkey's records it: the account has no password to
    // sign in with here.
    const signedIn = await app().repositories.events.emitInOwnTransaction({
      type: SIGNED_IN,
      realm,
      actor: { type: 'user', id: userId },
      subject: { type: 'user', id: userId },
      request: { ip: BERLIN_ADDRESS, userAgent: FIREFOX_ON_LINUX },
      data: {
        method: 'passkey',
        sid: randomUUID(),
        authenticatedAt: new Date().toISOString(),
      },
    });
    const { token } = await consoleToken(userId);

    const entries = await log(token);

    expect(entries.map((entry) => entry.id)).toEqual([signedIn]);
    expect(entries[0]).toMatchObject({
      kind: 'signed_in',
      reportable: true,
      location: { country: 'DE' },
    });
  });
});
