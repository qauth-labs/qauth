import { randomBytes, randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  flowWalks,
  type WalkEvent,
  type WalkPath,
  type WalkPlan,
} from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance } from 'fastify';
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

import { ADMIN_LISTENER_ENVIRONMENT } from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { before, failOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import {
  expectScopeNamed,
  type RealmAdmins,
  realmAdmins,
  type TestRealm,
  WRITE_SCOPES,
} from '../testing/realm-admins';

/**
 * The walks of signing a whole realm out (graphs/flows/admin/realm-sign-out and realm-sign-out-run) on the
 * real server, with Postgres and Redis: the admin's call, and the run that ends the sessions after it.
 * The run is started here on a record of its own, so each step of it can be made to fail or to stop.
 * admin-realm-sessions.integration.test.ts checks what each client is told and what a bound leaves alone.
 */

const signOut = flowWalks('admin/realm-sign-out');
const signOutRun = flowWalks('admin/realm-sign-out-run');

type Given = WalkPath['given'];

const HOUR_MS = 3_600_000;
/** `SESSION_LAST_SEEN_INTERVAL`, which a sign-out with no bound does not read. */
const SETTINGS = { lastSeenIntervalSeconds: 60 };

let infra: E2eInfrastructure | undefined;
let server: BootedAuthServer | undefined;
let app: FastifyInstance;
let admins: RealmAdmins;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  server = await bootAuthServer(
    {
      ...baseEnvironment(infra, await generateJwtPem()),
      ...ADMIN_LISTENER_ENVIRONMENT,
    },
    { adminListener: async () => ({}) }
  );
  app = server.app;
  admins = await realmAdmins(app, defined(server.admin));
}, 240_000);

afterAll(async () => {
  await server?.close();
  await infra?.teardown();
});

beforeEach(async (context) => {
  if (server === undefined) context.skip();
  else await resetE2eState(app);
});

afterEach(() => {
  vi.restoreAllMocks();
});

/** A person of the realm, signed in `sessions` times, and a client they use. */
async function signedIn(realm: TestRealm, sessions: number) {
  const { id: userId } = await app.repositories.users.create(
    { realmId: realm.id },
    testPrimaryCredential()
  );
  for (let made = 0; made < sessions; made += 1) {
    await app.sessionService.create({
      realmId: realm.id,
      userId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      ipAddress: '192.0.2.44',
      userAgent: 'walk',
    });
  }
  const { id: clientId } = await app.repositories.oauthClients.create({
    realmId: realm.id,
    clientId: `app-${randomUUID()}`,
    // A public client: the column is required, and nothing reads it.
    clientSecretHash: 'unused-public-client',
    name: 'Reports',
    redirectUris: ['https://reports.example.com/callback'],
    grantTypes: ['authorization_code', 'refresh_token'],
    responseTypes: ['code'],
    scopes: ['openid'],
    tokenEndpointAuthMethod: 'none',
    enabled: true,
  } as Parameters<
    FastifyInstance['repositories']['oauthClients']['create']
  >[0]);
  /** Opens a refresh-token family, as a sign-in of a second ago does. */
  const openFamily = () =>
    app.repositories.refreshTokens.create({
      userId,
      oauthClientId: clientId,
      tokenHash: app.jwtUtils.hashRefreshToken(randomBytes(32).toString('hex')),
      scopes: ['openid'],
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: Date.now() - 1_000,
      amr: null,
      upstream: null,
      expiresAt: Date.now() + HOUR_MS,
    } as Parameters<
      FastifyInstance['repositories']['refreshTokens']['create']
    >[0]);
  return { userId, openFamily };
}

async function count(sql: string, realm: TestRealm): Promise<number> {
  const { rows } = await app.dbPool.query<{ count: string }>(sql, [realm.id]);
  return Number(rows[0]?.count);
}

const liveSessions = (realm: TestRealm) =>
  count(
    'SELECT count(*) FROM sessions WHERE realm_id = $1 AND revoked_at IS NULL',
    realm
  );
const liveFamilies = (realm: TestRealm) =>
  count(
    `SELECT count(*) FROM refresh_tokens t JOIN users u ON u.id = t.user_id
      WHERE u.realm_id = $1 AND NOT t.revoked`,
    realm
  );
const signOuts = (realm: TestRealm) =>
  count(
    'SELECT count(*) FROM realm_session_revocations WHERE realm_id = $1',
    realm
  );

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${signOut.id}, on the real server`, () => {
  async function run({ given, states, transitions }: WalkPath) {
    const last = defined(states.at(-1));
    const realm = await admins.realm();
    const { openFamily } = await signedIn(realm, 2);
    await openFamily();
    const by = await admins.person(
      given['caller'] === 'noPermission'
        ? { role: 'editor' }
        : given['caller'] === 'writeScopeOnly'
          ? { scope: WRITE_SCOPES }
          : {}
    );
    const bounds: Record<string, Record<string, unknown>> = {
      everyone: {},
      past: { activeSince: new Date(Date.now() - HOUR_MS).toISOString() },
      refused: { activeSince: new Date(Date.now() + HOUR_MS).toISOString() },
    };
    const body = defined(bounds[String(given['bound'])]);
    const approval =
      given['approval'] === 'approved'
        ? await admins.approved(by, realm.id, {
            operation: 'realms.sessions.revokeAll',
            body,
          })
        : undefined;
    const fault = transitions.some((taken) => taken.includes('|FAIL.server|'))
      ? failOnce(app.repositories.realmSessionRevocations, 'start')
      : undefined;

    const response = await admins.call(by, {
      method: 'POST',
      path: `${realm.id}/sessions/revoke-all`,
      body,
      ...(approval === undefined ? {} : { headers: approval }),
    });

    if (last === 'forbidden.no_permission')
      expectScopeNamed(response, undefined);
    if (last === 'insufficient_scope.no_security_scope')
      expectScopeNamed(response, 'qauth:admin:security');
    if (fault !== undefined) expect(fault.failed()).toBe(true);
    if (last === 'accepted') {
      expect(await liveFamilies(realm)).toBe(0);
      expect(response.json()).toMatchObject({ total: 2, refreshFamilies: 1 });
      await vi.waitFor(async () => expect(await liveSessions(realm)).toBe(0));
    } else {
      expect(await liveFamilies(realm)).toBe(1);
      expect(await signOuts(realm)).toBe(0);
      expect(await liveSessions(realm)).toBe(2);
    }
    if (approval !== undefined)
      expect(await admins.approvalStatus(approval)).toBe(
        last === 'accepted' ? 'consumed' : 'approved'
      );
    return httpAnswer(response);
  }

  const NO_APPROVAL: Given = { approval: 'missing' };
  const asked = (
    title: string,
    given: Given,
    events: WalkEvent[],
    ends: string
  ): readonly [string, WalkPlan] => [
    title,
    { given, events: ['REVOKE_ALL', ...events], ends },
  ];
  it.each([
    asked('signs everyone out', {}, ['DONE'], 'accepted'),
    asked(
      'signs out what was used since a time',
      { bound: 'past' },
      ['DONE'],
      'accepted'
    ),
    asked(
      'refuses a bound in the future',
      { bound: 'refused', ...NO_APPROVAL },
      [],
      'validation_error.active_since'
    ),
    asked(
      'refuses a role without realms.sessions.security',
      { caller: 'noPermission', ...NO_APPROVAL },
      [],
      'forbidden.no_permission'
    ),
    asked(
      'refuses a token of the write scope',
      { caller: 'writeScopeOnly', ...NO_APPROVAL },
      [],
      'insufficient_scope.no_security_scope'
    ),
    asked(
      'refuses a call without an approval',
      NO_APPROVAL,
      [],
      'approval_required.no_approval'
    ),
    asked(
      'revokes nothing when the database fails',
      {},
      ['FAIL.server'],
      'internal_error.token_store'
    ),
  ])('%s', (_title, plan) => signOut.walk(plan, run));
});

// outside replay: a background run, which no page and no request drives
describe(`${signOutRun.id}, on the real server`, () => {
  /** A realm with `sessions` live ones, and a sign-out of it that is recorded and runs nowhere. */
  async function recorded(sessions: number) {
    const realm = await admins.realm();
    const person = await signedIn(realm, sessions);
    const { id } = await app.repositories.realmSessionRevocations.start({
      realmId: realm.id,
      reason: 'admin',
      activeSince: null,
      seenSince: null,
      createdThrough: Date.now() + 5_000,
      requestedBy: { type: 'user', id: person.userId },
      families: 0,
    });
    return { ...person, realm, id };
  }
  type Recorded = Awaited<ReturnType<typeof recorded>>;

  const read = async ({ realm, id }: Recorded) =>
    defined(await app.repositories.realmSessionRevocations.find(realm.id, id));

  /** Runs the sign-out as the admin call's process does. */
  async function runIt(
    { realm, id }: Recorded,
    options: { batchSize?: number; stopping?: () => boolean } = {}
  ): Promise<boolean> {
    const { runRealmSignOut } = await import('./helpers/realm-sign-out');
    return runRealmSignOut(
      app,
      { realmId: realm.id, id },
      { ...SETTINGS, retryDelayMs: 1, stopping: () => false, ...options }
    );
  }

  /** The job of any node of the admin role, two minutes after a batch last moved the record. */
  async function takeOver({ id }: Recorded): Promise<void> {
    await app.dbPool.query(
      'UPDATE realm_session_revocations SET updated_at = updated_at - 120000 WHERE id = $1',
      [id]
    );
    const { createRealmSignOutJob } = await import('./jobs/realm-sign-out');
    await createRealmSignOutJob(app, SETTINGS).run({
      signal: new AbortController().signal,
      now: () => Date.now(),
      log: app.log,
    });
  }

  /** Holds that no session is left and the record says so; the graph's words for it. */
  async function expectCompleted(run: Recorded, families: number) {
    expect(await read(run)).toMatchObject({
      state: 'completed',
      total: 3,
      ended: 3,
      families,
      finishedAt: expect.any(Number),
    });
    expect(await liveSessions(run.realm)).toBe(0);
    expect(await liveFamilies(run.realm)).toBe(0);
    return {
      body: {
        outcome:
          'completed: the record holds the sessions ended, the refresh-token families revoked and when it finished',
      },
    };
  }

  const LAST_BATCH: WalkEvent = { event: 'DONE', then: { left: 'none' } };

  it('ends every session, and a refresh token one of them opened meanwhile', async () => {
    await signOutRun.walk(
      { events: [LAST_BATCH, 'DONE'], ends: 'completed' },
      async () => {
        const started = await recorded(3);
        before(
          app.repositories.refreshTokens,
          'revokeFamiliesOpenedDuringSignOut',
          async () => {
            expect(await liveSessions(started.realm)).toBe(0);
            await started.openFamily();
          }
        );
        expect(await runIt(started)).toBe(true);
        return expectCompleted(started, 1);
      }
    );
  });

  it('stops between two batches when its process does', async () => {
    await signOutRun.walk(
      {
        events: [
          { event: 'DONE', then: { left: 'some', process: 'stopping' } },
        ],
        ends: 'leftRunning',
      },
      async () => {
        const started = await recorded(3);
        let asked = 0;
        const stopping = () => (asked += 1) > 1;
        expect(await runIt(started, { batchSize: 2, stopping })).toBe(false);
        expect(await read(started)).toMatchObject({
          state: 'running',
          ended: 2,
          cursor: expect.any(String),
        });
        expect(await liveSessions(started.realm)).toBe(1);
      }
    );
  });

  it('leaves the record running after five failures, and the job completes it', async () => {
    const failsAgain: WalkEvent = {
      event: 'FAIL.server',
      then: { attempt: 'first' },
    };
    await signOutRun.walk(
      {
        events: [
          ...Array.from({ length: 4 }, () => failsAgain),
          { event: 'FAIL.server', then: { attempt: 'last' } },
          'TAKE_OVER',
          LAST_BATCH,
          'DONE',
        ],
        ends: 'completed',
      },
      async () => {
        const started = await recorded(3);
        const batches = vi.spyOn(app.repositories.sessions, 'revokeRealmBatch');
        for (let failure = 0; failure < 5; failure += 1)
          batches.mockRejectedValueOnce(new Error('the database is gone'));
        await expect(runIt(started)).rejects.toThrow('the database is gone');
        expect(batches).toHaveBeenCalledTimes(5);
        expect(await read(started)).toMatchObject({
          state: 'running',
          ended: 0,
        });
        expect(await liveSessions(started.realm)).toBe(3);

        await takeOver(started);
        return expectCompleted(started, 0);
      }
    );
  });

  it('tries the last step again when it fails', async () => {
    await signOutRun.walk(
      {
        events: [
          LAST_BATCH,
          { event: 'FAIL.server', then: { attempt: 'first' } },
          'DONE',
        ],
        ends: 'completed',
      },
      async () => {
        const started = await recorded(3);
        const { failed } = failOnce(
          app.repositories.realmSessionRevocations,
          'complete'
        );
        expect(await runIt(started)).toBe(true);
        expect(failed()).toBe(true);
        return expectCompleted(started, 0);
      }
    );
  });
});
