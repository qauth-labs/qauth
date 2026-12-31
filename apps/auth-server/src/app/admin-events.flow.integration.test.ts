import { randomUUID } from 'node:crypto';

import type * as SharedErrors from '@qauth-labs/shared-errors';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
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

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  dpopTestKey,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { failOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';

/**
 * The admin API's half of `admin.events` (graphs/flows/admin/events) on the real server, with Postgres and Redis:
 * the three reads of a realm's events. The console's pages that show them are walked by the flow's binding.yaml
 * and by apps/admin-console/src/events.flow.test.ts.
 */

const { id: flowId, walk } = flowWalks('admin/events');

type Given = Readonly<Record<string, unknown>>;
type Operation = 'list' | 'types' | 'retention';

const PATHS: Readonly<Record<Operation, string>> = {
  list: 'events',
  types: 'event-types',
  retention: 'event-retention',
};
/** Nothing about the token, the caller or the query stands in the way. */
const GRANTED = {
  token: 'valid',
  caller: 'viewer',
  query: 'valid',
  cursor: 'start',
  typeCursor: 'issued',
};
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';

// outside replay: the admin API has no page of its own, and the console's pages show few of its answers
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let admin: FastifyInstance;
  let realm: { readonly id: string; readonly issuer: string | null };
  let signer: FastifyInstance['signer'];

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
    app = booted.app;
    admin = defined(booted.admin);
    signer = admin.signer;
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (context) => {
    if (booted === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(app);
    realm = defined(await app.repositories.realms.findByName(E2E_REALM_NAME));
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    if (booted !== undefined) admin.signer = signer;
  });

  /** Another realm of the deployment, which `realm`'s admins hold nothing on. */
  async function otherRealm(): Promise<string> {
    const name = `other-${randomUUID().slice(0, 8)}`;
    const host = `${name}.example.com`;
    const made = await app.repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    return made.realm.id;
  }

  /** The token of an admin of `realm` as `caller` says. */
  async function tokenOf({ caller }: Given): Promise<string> {
    const { users, adminRoles, adminGrants } = app.repositories;
    const { id: sub } = await users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    const role =
      caller === 'noPermission'
        ? {
            kind: 'custom' as const,
            roleId: (
              await adminRoles.create({
                realmId: realm.id,
                name: `clients-only-${randomUUID().slice(0, 8)}`,
                permissionIds: ['clients.read'],
              })
            ).id,
          }
        : { kind: 'built-in' as const, name: 'viewer' as const };
    await adminGrants.create({
      userId: sub,
      role,
      targetRealmId: realm.id,
      createdBy: null,
    });
    return signBoundAccessToken(app, realm, {
      sub,
      clientId: 'admin-console',
      aud: API_FAMILY_AUDIENCES.admin,
      scope:
        caller === 'readScopeMissing'
          ? 'qauth:admin:write'
          : 'qauth:admin:read',
    });
  }

  /** One read of the realm's events as `given` says, with the query it is asked with. */
  async function read(
    given: Given,
    query: Readonly<Record<string, string>> = {}
  ) {
    const on =
      given['caller'] === 'otherRealmAdmin' ? await otherRealm() : realm.id;
    const path = `/admin/v1-rc.0/realms/${on}/${PATHS[given['operation'] as Operation]}`;
    const bearer = await tokenOf(given);
    // The token ran out a day ago; the proof is of this moment.
    if (given['token'] === 'expired')
      vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 86_400_000 });
    const headers =
      given['token'] === 'none'
        ? {}
        : await adminCallHeaders(bearer, 'GET', path);
    if (given['token'] === 'badProof') delete headers['dpop'];
    if (given['token'] === 'refused')
      headers['authorization'] = `Bearer ${bearer}`;
    const search = new URLSearchParams({
      ...query,
      ...(given['query'] === 'malformed' ? { limit: '0' } : {}),
      ...(given['typeCursor'] === 'foreign' ? { cursor: 'nowhere' } : {}),
    }).toString();
    return admin.inject({
      method: 'GET',
      url: search === '' ? path : `${path}?${search}`,
      headers,
    });
  }

  const signIn = () => {
    const user = { type: 'user', id: randomUUID() } as const;
    return app.repositories.events.emitInOwnTransaction({
      type: SIGNED_IN,
      realm: realm.id,
      actor: user,
      subject: user,
      data: { method: 'password' },
    });
  };

  /** The cursor after the realm's first user event, as a read answers it. */
  async function firstCursor(given: Given): Promise<string> {
    const response = await read(given, { category: 'user', limit: '1' });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<{ nextCursor: string }>().nextCursor;
  }

  /** The last place in `realmId`'s stream that a release before 0.4.2 could answer, as it wrote it. */
  async function lastPlain(realmId: string): Promise<string> {
    const { rows } = await app.dbPool.query<{ position: string }>(
      `SELECT 'p1:' || $1::text || ':' || xid::text || ':0' AS position
         FROM event_plain_cursor_limits`,
      [realmId]
    );
    return Buffer.from(defined(rows[0]).position, 'utf8').toString('base64url');
  }

  it('answers the oldest events first, with where to read on from', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'list' },
        events: ['CALL', 'DONE', 'DONE'],
        ends: 'events_listed',
      },
      async ({ given }) => {
        const first = await signIn();
        await signIn();
        const answer = httpAnswer(
          await read(given, { category: 'user', limit: '1' })
        );
        expect(answer.body.items.map(({ id }: { id: string }) => id)).toEqual([
          first,
        ]);
        return answer;
      }
    ));

  it('answers the events after a sealed cursor', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'list', cursor: 'sealed' },
        events: ['CALL', 'DONE', 'DONE', 'DONE'],
        ends: 'events_listed',
      },
      async ({ given }) => {
        await signIn();
        const second = await signIn();
        const answer = httpAnswer(
          await read(given, {
            category: 'user',
            cursor: await firstCursor(given),
          })
        );
        expect(answer.body.items.map(({ id }: { id: string }) => id)).toEqual([
          second,
        ]);
        return answer;
      }
    ));

  it('answers the events after a cursor in the plain form of an earlier release', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'list', cursor: 'plain' },
        events: ['CALL', 'DONE', 'DONE', 'DONE'],
        ends: 'events_listed',
      },
      async ({ given }) => {
        const first = await signIn();
        const answer = httpAnswer(
          await read(given, {
            category: 'user',
            cursor: await lastPlain(realm.id),
          })
        );
        expect(answer.body.items.map(({ id }: { id: string }) => id)).toEqual([
          first,
        ]);
        return answer;
      }
    ));

  it('answers the types QAuth records, each with its title', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'types' },
        events: ['CALL'],
        ends: 'event_types_listed',
      },
      async ({ given }) => {
        const answer = httpAnswer(
          await read(given, { category: 'user', limit: '1' })
        );
        const [type] = answer.body.items;
        expect(type).toMatchObject({
          category: 'user',
          title: expect.stringMatching(/\S/),
        });
        const next = await read(given, { cursor: answer.body.nextCursor });
        expect(next.statusCode, next.body).toBe(200);
        expect(next.json<{ items: unknown[] }>().items).not.toContainEqual(
          type
        );
        return answer;
      }
    ));

  it('answers how long the realm keeps its events, and the oldest it holds', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'retention' },
        events: ['CALL', 'DONE'],
        ends: 'event_retention_read',
      },
      async ({ given }) => {
        await signIn();
        const answer = httpAnswer(await read(given));
        expect(answer.body).toEqual({
          user: {
            retentionDays: expect.any(Number),
            oldestEventTime: expect.stringMatching(/^\d{4}-\d\d-\d\dT.*Z$/),
          },
          admin: { retentionDays: expect.any(Number), oldestEventTime: null },
        });
        return answer;
      }
    ));

  // Each is refused for the first check it fails: what comes after that check would refuse it too.
  it.each([
    ['no token', { token: 'none' }, 'invalid_token.no_token'],
    ['a Bearer token', { token: 'refused' }, 'invalid_token.refused'],
    ['an expired token', { token: 'expired' }, 'invalid_token.expired'],
    ['no proof', { token: 'badProof' }, 'invalid_dpop_proof.refused'],
    [
      'an admin of another realm, whatever the query',
      { caller: 'otherRealmAdmin', query: 'malformed' },
      'not_found.realm_outside_grants',
    ],
    [
      'a malformed query, whatever the role',
      { caller: 'noPermission', query: 'malformed' },
      'validation_error.query',
    ],
    [
      'a role without events.read',
      { caller: 'noPermission' },
      'forbidden.no_permission',
    ],
    [
      'a token without the read scope',
      { caller: 'readScopeMissing' },
      'insufficient_scope.no_read_scope',
    ],
    [
      'a cursor the type list did not issue',
      { operation: 'types', typeCursor: 'foreign' },
      'invalid_cursor.type_list',
    ],
  ] as const)('refuses %s', (_what, given, ends) =>
    walk(
      {
        given: { operation: 'list', ...GRANTED, ...given },
        events: ['CALL'],
        ends,
      },
      async (path) => {
        const response = await read(path.given);
        // No scope would lift the refusal, so the challenge names none.
        if (ends === 'forbidden.no_permission')
          expect(response.headers['www-authenticate']).not.toContain('scope');
        return httpAnswer(response);
      }
    )
  );

  it('refuses a proof under another key as it refuses the token', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'list', token: 'refused' },
        events: ['CALL'],
        ends: 'invalid_token.refused',
      },
      async () => {
        const path = `/admin/v1-rc.0/realms/${realm.id}/events`;
        return httpAnswer(
          await admin.inject({
            method: 'GET',
            url: path,
            headers: await adminCallHeaders(await tokenOf({}), 'GET', path, {
              key: await dpopTestKey(),
            }),
          })
        );
      }
    ));

  it('refuses a sealed cursor that was changed', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'list', cursor: 'sealed' },
        events: ['CALL', 'FAIL.refusedCursor'],
        ends: 'invalid_cursor.not_this_realm',
      },
      async ({ given }) => {
        await signIn();
        const cursor = await firstCursor(given);
        const other = cursor.at(-1) === 'A' ? 'B' : 'A';
        return httpAnswer(
          await read(given, { cursor: `${cursor.slice(0, -1)}${other}` })
        );
      }
    ));

  it('refuses a plain cursor that a release before 0.4.2 cannot have answered', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'list', cursor: 'plain' },
        events: ['CALL', 'FAIL.refusedCursor'],
        ends: 'invalid_cursor.not_this_realm',
      },
      async ({ given }) => {
        // The event store's own position of this moment, after the migration.
        const page = await app.repositories.events.readStream(
          realm.id,
          'latest',
          1
        );
        if (page.expired) throw new Error('the realm lost no event');
        return httpAnswer(await read(given, { cursor: page.next }));
      }
    ));

  it('refuses another realm’s position, in the plain form of an earlier release', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'list', cursor: 'plain' },
        events: ['CALL', 'DONE', 'FAIL.refusedCursor'],
        ends: 'invalid_cursor.not_this_realm',
      },
      async ({ given }) =>
        httpAnswer(
          await read(given, { cursor: await lastPlain(await otherRealm()) })
        )
    ));

  it('refuses a cursor older than an event the retention deleted', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'list', cursor: 'sealed' },
        events: ['CALL', 'DONE', 'FAIL.expired'],
        ends: 'cursor_expired.retention_deleted',
      },
      async ({ given }) => {
        await signIn();
        const lost = await signIn();
        const nextCursor = await firstCursor(given);
        // The mark the retention job leaves on the newest event it deletes.
        await app.dbPool.query(
          `INSERT INTO event_retention_marks (realm_id, category, xid, seq)
             SELECT realm_id, category, xid, seq FROM events WHERE id = $1`,
          [lost]
        );
        return httpAnswer(
          await read(given, { category: 'user', cursor: nextCursor })
        );
      }
    ));

  // The signer alone opens a cursor and seals the next one.
  it.each([
    ['open the cursor it is given', 'sealed', ['CALL', 'FAIL.unavailable']],
    [
      'seal the cursor to answer',
      'start',
      ['CALL', 'DONE', 'FAIL.unavailable'],
    ],
  ] as const)(
    'asks the reader to come back when no signer can %s',
    (_what, cursor, events) =>
      walk(
        {
          given: { ...GRANTED, operation: 'list', cursor },
          events,
          ends: 'service_unavailable.no_signer',
        },
        async ({ given }) => {
          await signIn();
          const query: Record<string, string> =
            cursor === 'sealed' ? { cursor: await firstCursor(given) } : {};
          // What the client of the signer service throws, in the class of the
          // booted server, whose modules the boot loaded anew.
          const errors = await vi.importActual<typeof SharedErrors>(
            '@qauth-labs/shared-errors'
          );
          const away = () =>
            Promise.reject(
              new errors.TemporarilyUnavailableError(3, {
                reason: 'signer_unreachable',
              })
            );
          admin.signer = { ...signer, encrypt: away, decrypt: away };
          const answer = httpAnswer(await read(given, query));
          expect(answer.headers['Retry-After']).toBe('3');
          return answer;
        }
      )
  );

  it.each([
    ['open the cursor', 'sealed', ['CALL', 'FAIL.server']],
    ['seal the next one', 'start', ['CALL', 'DONE', 'FAIL.server']],
  ] as const)('fails when the signer fails to %s', (_what, cursor, events) =>
    walk(
      {
        given: { ...GRANTED, operation: 'list', cursor },
        events,
        ends: 'server_error.stream',
      },
      async ({ given }) => {
        await signIn();
        const query: Record<string, string> =
          cursor === 'sealed' ? { cursor: await firstCursor(given) } : {};
        const fails = () => Promise.reject(new Error('the signer failed'));
        admin.signer = { ...signer, encrypt: fails, decrypt: fails };
        return httpAnswer(await read(given, query));
      }
    )
  );

  it('fails when the store cannot say how far a plain cursor may lie', () =>
    walk(
      {
        given: { ...GRANTED, operation: 'list', cursor: 'plain' },
        events: ['CALL', 'FAIL.server'],
        ends: 'server_error.stream',
      },
      async ({ given }) => {
        const cursor = await lastPlain(realm.id);
        const fault = failOnce(app.repositories.events, 'acceptsPlainPosition');
        const response = await read(given, { cursor });
        expect(fault.failed()).toBe(true);
        return httpAnswer(response);
      }
    ));

  it.each([
    ['the stream', 'list', 'readStream', 'server_error.stream'],
    ['the oldest events', 'retention', 'oldestKept', 'server_error.retention'],
  ] as const)(
    'fails when the store cannot read %s',
    (_what, operation, method, ends) =>
      walk(
        {
          given: { ...GRANTED, operation },
          events: ['CALL', 'FAIL.server'],
          ends,
        },
        async ({ given }) => {
          const fault = failOnce(app.repositories.events, method);
          const response = await read(given);
          expect(fault.failed()).toBe(true);
          return httpAnswer(response);
        }
      )
  );
});
