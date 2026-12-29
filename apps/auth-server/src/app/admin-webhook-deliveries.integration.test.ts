import { randomUUID } from 'node:crypto';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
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
  vi,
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
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * A WEBHOOK SUBSCRIPTION'S DELIVERY HISTORY IN THE ADMIN API (issue #538),
 * against a real Postgres and Redis, with the delivery role sending to a
 * local HTTPS receiver behind the egress client's network edges (as in
 * `webhook-delivery.integration.test.ts`).
 *
 * The acceptance criterion: `webhooks.deliveries.list` returns each
 * delivery's attempts, their status codes and error classes, and never a
 * secret or a whole answer, only its first 256 characters.
 * `webhooks.deliveries.redeliver` sends a finished delivery again, with the
 * same `webhook-id`, once approved; an unknown delivery is 404 and a disabled
 * subscription 409. The history names each event's type and is filtered by
 * result and by type, and a read of a subscription shows its newest delivery
 * (#1509).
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

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGNED_OUT = 'urn:qauth:event:user.signed_out:v1-rc.0';
const RECEIVER_ADDRESS = '93.184.215.14';

/** Two attempts per delivery, about two seconds apart. */
const DELIVERY_SETTINGS: Readonly<Record<string, string>> = Object.freeze({
  EVENT_DELIVERY_MAX_ATTEMPTS: '2',
  EVENT_DELIVERY_RETRY_INITIAL_DELAY: '2',
  EVENT_DELIVERY_RETRY_MAX_DELAY: '2',
});

/** The tail of the receiver's long answer: the history must never show it. */
const ANSWER_TAIL = 'END-OF-A-LONG-ANSWER';

interface Attempt {
  attempt: number;
  result: string;
  statusCode: number | null;
  errorClass: string | null;
  responseExcerpt: string | null;
  startedAt: string;
  finishedAt: string;
}

interface Delivery {
  id: string;
  eventId: string;
  eventType: string;
  status: string;
  attemptCount: number;
  attempts: Attempt[];
}

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let net: FixtureNetwork | undefined;
let receiver: FixtureServer;
/** What the receiver answers now. */
let answer: { status: number; body: string } = { status: 204, body: '' };
let dockerUp = false;

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  net = await createFixtureNetwork();
  receiver = await net.serve(RECEIVER_ADDRESS, (_req, _body, res) => {
    res.writeHead(answer.status, { 'content-type': 'text/plain' });
    res.end(answer.body);
  });
}, 240_000);

afterAll(async () => {
  await net?.close();
  await infra?.teardown();
});

describe('the delivery history of a webhook subscription (#538, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt || !net) return;
    network.current = net.transport;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        ...DELIVERY_SETTINGS,
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted || !net) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    net.dns.clear();
    net.dns.set('hooks.egress.test', [RECEIVER_ADDRESS]);
    receiver.requests.length = 0;
    answer = { status: 204, body: '' };
    network.current = net.transport;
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

  async function defaultRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An admin of the default realm with `role` on it: its token and its account as an approver. */
  async function adminWith(role: 'viewer' | 'security-admin') {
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
      scope: ALL_ADMIN_SCOPES,
    });
    return {
      userId,
      token,
      approver: { realmId: realm.id, accountId: userId },
    };
  }

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const path = defined(url.split('?')[0]);
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, path)), ...headers },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  /** File an approval for `operation` and approve it with the test factor. */
  async function fileAndApprove(
    realmId: string,
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<string> {
    const filed = await send(
      'POST',
      `/admin/v1-rc.0/realms/${realmId}/approvals`,
      requester.token,
      {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'The operator asked for it in ticket OPS-538.',
      }
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;

    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver: requester.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, requester.approver),
    });
    return approvalId;
  }

  /** A subscription to `eventTypes` (`user.signed_in` alone) at `url`, stored as the admin API stores one: its secret too. */
  async function storedSubscription(
    realmId: string,
    url: string,
    eventTypes: string[] = [SIGNED_IN]
  ) {
    const secrets = app().webhookSecrets;
    if (secrets === null || secrets === undefined) {
      throw new Error('the boot holds no webhook secrets');
    }
    const id = randomUUID();
    return app().db.transaction(async (tx) => {
      const generated = await secrets.create({
        realmId,
        subscriptionId: id,
        tx,
      });
      await app().repositories.webhookSubscriptions.create(
        realmId,
        {
          id,
          url,
          description: null,
          eventTypes,
          categories: ['user'],
          enabled: true,
          disabledReason: null,
          secretRef: generated.kid,
          createdBy: null,
        },
        tx
      );
      return { id, secret: generated.secret };
    });
  }

  /** Wait until the fan-out has a webhook position in the realm (it starts at the horizon). */
  async function fanOutStarted(realmId: string): Promise<void> {
    await vi.waitFor(
      async () => {
        const { rows } = await app().dbPool.query(
          `SELECT 1 FROM event_delivery_positions
            WHERE realm_id = $1 AND destination_kind = 'webhook'`,
          [realmId]
        );
        expect(rows).toHaveLength(1);
      },
      { timeout: 15_000, interval: 100 }
    );
  }

  async function deliveryStatus(
    subscriptionId: string
  ): Promise<string | undefined> {
    const { rows } = await app().dbPool.query<{ status: string }>(
      `SELECT status FROM event_deliveries
        WHERE destination_kind = 'webhook' AND destination_id = $1`,
      [subscriptionId]
    );
    return rows[0]?.status;
  }

  const deliveriesPath = (realmId: string, subscriptionId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/webhooks/${subscriptionId}/deliveries`;

  it('lists the attempts with their status codes and error classes, never a secret or a whole answer, and redelivers with the same webhook-id', async () => {
    const realm = await defaultRealm();
    const securityAdmin = await adminWith('security-admin');
    const viewer = await adminWith('viewer');
    const path = `/hooks/${randomUUID()}`;
    const hook = await storedSubscription(
      realm.id,
      `https://hooks.egress.test${path}`
    );
    await fanOutStarted(realm.id);

    // The receiver fails with a long answer: the delivery fails for good.
    answer = { status: 500, body: `${'x'.repeat(1_000)}${ANSWER_TAIL}` };
    const eventId = await app().repositories.events.emitInOwnTransaction({
      type: SIGNED_IN,
      realm: realm.id,
      actor: { type: 'user', id: randomUUID() },
      data: { method: 'password' },
    });
    await vi.waitFor(
      async () => expect(await deliveryStatus(hook.id)).toBe('failed'),
      {
        timeout: 30_000,
        interval: 250,
      }
    );

    const listed = await send(
      'GET',
      deliveriesPath(realm.id, hook.id),
      viewer.token
    );
    expect(listed.statusCode, listed.body).toBe(200);
    expect(listed.headers['cache-control']).toBe('no-store');
    const page = listed.json<{
      items: Delivery[];
      nextCursor: string | null;
    }>();
    expect(page.nextCursor).toBeNull();
    expect(page.items).toHaveLength(1);
    // A UUID in capitals names the same subscription, and the same deliveries.
    const shouted = await send(
      'GET',
      deliveriesPath(realm.id, hook.id.toUpperCase()),
      viewer.token
    );
    expect(shouted.statusCode, shouted.body).toBe(200);
    expect(
      shouted.json<{ items: Delivery[] }>().items.map((item) => item.id)
    ).toEqual(page.items.map((item) => item.id));
    const [failed] = page.items;
    assert.isDefined(failed);
    expect(failed).toMatchObject({
      eventId,
      eventType: SIGNED_IN,
      status: 'failed',
      attemptCount: 2,
    });
    expect(
      failed.attempts.map(
        ({ attempt, result, statusCode, errorClass, responseExcerpt }) => ({
          attempt,
          result,
          statusCode,
          errorClass,
          responseExcerpt,
        })
      )
    ).toEqual([
      {
        attempt: 1,
        result: 'retry',
        statusCode: 500,
        errorClass: 'http_status',
        responseExcerpt: 'x'.repeat(256),
      },
      {
        attempt: 2,
        result: 'failed',
        statusCode: 500,
        errorClass: 'http_status',
        responseExcerpt: 'x'.repeat(256),
      },
    ]);
    for (const attempt of failed.attempts) {
      expect(Date.parse(attempt.finishedAt)).toBeGreaterThanOrEqual(
        Date.parse(attempt.startedAt)
      );
    }
    // Never a secret, a signature or the whole answer.
    expect(listed.body).not.toContain(ANSWER_TAIL);
    expect(listed.body).not.toContain(hook.secret);
    expect(listed.body).not.toContain(hook.secret.slice('whsec_'.length));
    for (const request of receiver.requests) {
      const signature = request.headers['webhook-signature'];
      expect(typeof signature).toBe('string');
      expect(listed.body).not.toContain(
        (signature as string).slice('v1,'.length)
      );
    }

    // Redelivered once approved: the same event, so the same webhook-id.
    answer = { status: 204, body: '' };
    const params = { subscriptionId: hook.id, deliveryId: failed.id };
    const redeliverPath = `${deliveriesPath(realm.id, hook.id)}/${failed.id}/redeliver`;
    const unapproved = await send(
      'POST',
      redeliverPath,
      securityAdmin.token,
      {}
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'webhooks.deliveries.redeliver',
      params,
      {}
    );
    const redelivered = await send(
      'POST',
      redeliverPath,
      securityAdmin.token,
      {},
      {
        'qauth-approval': approvalId,
      }
    );
    expect(redelivered.statusCode, redelivered.body).toBe(202);
    expect(redelivered.json()).toMatchObject({
      deliveryId: failed.id,
      eventId,
    });
    await vi.waitFor(
      async () => expect(await deliveryStatus(hook.id)).toBe('delivered'),
      {
        timeout: 20_000,
        interval: 250,
      }
    );
    const sent = receiver.requests.filter((request) => request.url === path);
    expect(sent).toHaveLength(3);
    expect(
      new Set(sent.map((request) => request.headers['webhook-id']))
    ).toEqual(new Set([eventId]));

    const after = await send(
      'GET',
      deliveriesPath(realm.id, hook.id),
      viewer.token
    );
    expect(after.statusCode, after.body).toBe(200);
    const [redone] = after.json<{ items: Delivery[] }>().items;
    assert.isDefined(redone);
    expect(redone).toMatchObject({
      id: failed.id,
      status: 'delivered',
      attemptCount: 1,
    });
    expect(
      redone.attempts.map(({ attempt, result }) => [attempt, result])
    ).toEqual([
      [1, 'retry'],
      [2, 'failed'],
      [1, 'delivered'],
    ]);
    expect(redone.attempts[2]).toMatchObject({
      statusCode: 204,
      errorClass: null,
      responseExcerpt: null,
    });

    // The call is audited.
    const { rows: audited } = await app().dbPool.query<{ outcome: string }>(
      `SELECT outcome FROM admin_audit_log WHERE realm_id = $1 AND operation_id = $2`,
      [realm.id, 'webhooks.deliveries.redeliver']
    );
    expect(audited.map((row) => row.outcome)).toContain('succeeded');
  });

  it('filters the history by result and by event type, page by page, and shows the newest delivery beside the subscription (#1509)', async () => {
    const realm = await defaultRealm();
    const viewer = await adminWith('viewer');
    const hook = await storedSubscription(
      realm.id,
      'https://hooks.egress.test/hooks/filtered',
      [SIGNED_IN, SIGNED_OUT]
    );
    const silent = await storedSubscription(
      realm.id,
      'https://hooks.egress.test/hooks/silent',
      ['urn:qauth:event:user.registered:v1-rc.0']
    );
    await fanOutStarted(realm.id);

    const sent = async (type: typeof SIGNED_IN | typeof SIGNED_OUT) => {
      const event = {
        realm: realm.id,
        actor: { type: 'user' as const, id: randomUUID() },
      };
      const eventId = await (type === SIGNED_IN
        ? app().repositories.events.emitInOwnTransaction({
            ...event,
            type,
            data: { method: 'password' },
          })
        : app().repositories.events.emitInOwnTransaction({
            ...event,
            type,
            data: {},
          }));
      await vi.waitFor(
        async () => {
          const { rows } = await app().dbPool.query<{ status: string }>(
            `SELECT status FROM event_deliveries WHERE event_id = $1 AND destination_id = $2`,
            [eventId, hook.id]
          );
          expect(rows[0]?.status).toMatch(/^(?:delivered|failed)$/);
        },
        { timeout: 30_000, interval: 250 }
      );
      return eventId;
    };
    const first = await sent(SIGNED_IN);
    const second = await sent(SIGNED_OUT);
    answer = { status: 500, body: 'no' };
    const third = await sent(SIGNED_IN);

    const listed = async (query: string) => {
      const response = await send(
        'GET',
        `${deliveriesPath(realm.id, hook.id)}${query}`,
        viewer.token
      );
      expect(response.statusCode, response.body).toBe(200);
      const page = response.json<{
        items: Delivery[];
        nextCursor: string | null;
      }>();
      return {
        ids: page.items.map((item) => item.eventId),
        nextCursor: page.nextCursor,
      };
    };
    const type = (value: string) => `eventType=${encodeURIComponent(value)}`;
    expect((await listed('')).ids).toEqual([third, second, first]);
    expect((await listed('?status=failed')).ids).toEqual([third]);
    expect((await listed('?status=delivered')).ids).toEqual([second, first]);
    expect((await listed('?status=pending')).ids).toEqual([]);
    expect((await listed(`?${type(SIGNED_OUT)}`)).ids).toEqual([second]);
    expect((await listed(`?${type(SIGNED_IN)}&status=delivered`)).ids).toEqual([
      first,
    ]);
    expect(
      (await listed(`?${type(SIGNED_IN)}&${type(SIGNED_OUT)}`)).ids
    ).toHaveLength(3);
    // The cursor of a filtered page reads on under the same filter.
    const page = await listed(`?${type(SIGNED_IN)}&limit=1`);
    expect(page.ids).toEqual([third]);
    const next = await listed(
      `?${type(SIGNED_IN)}&limit=1&cursor=${encodeURIComponent(page.nextCursor ?? '')}`
    );
    expect(next).toEqual({ ids: [first], nextCursor: null });
    const unknown = await send(
      'GET',
      `${deliveriesPath(realm.id, hook.id)}?status=retry`,
      viewer.token
    );
    expect(unknown.statusCode, unknown.body).toBe(400);

    // The newest delivery, in the list and in the subscription's own read.
    const lastDelivery = {
      status: 'failed',
      statusCode: 500,
      errorClass: 'http_status',
      updatedAt: expect.any(String),
    };
    const list = await send(
      'GET',
      `/admin/v1-rc.0/realms/${realm.id}/webhooks`,
      viewer.token
    );
    expect(list.statusCode, list.body).toBe(200);
    const byId = new Map(
      list
        .json<{ items: { id: string; lastDelivery: unknown }[] }>()
        .items.map((item) => [item.id, item.lastDelivery])
    );
    expect(byId.get(hook.id)).toEqual(lastDelivery);
    expect(byId.get(silent.id)).toBeNull();
    const read = await send(
      'GET',
      `/admin/v1-rc.0/realms/${realm.id}/webhooks/${hook.id}`,
      viewer.token
    );
    expect(read.json()).toMatchObject({ id: hook.id, lastDelivery });
  }, 90_000);

  it('answers 404 for a delivery the subscription does not have, and 409 while it is disabled', async () => {
    const realm = await defaultRealm();
    const securityAdmin = await adminWith('security-admin');
    const hook = await storedSubscription(
      realm.id,
      'https://hooks.egress.test/hooks/quiet'
    );
    const other = await storedSubscription(
      realm.id,
      'https://hooks.egress.test/hooks/other'
    );
    await fanOutStarted(realm.id);
    await app().repositories.events.emitInOwnTransaction({
      type: SIGNED_IN,
      realm: realm.id,
      actor: { type: 'user', id: randomUUID() },
      data: { method: 'password' },
    });
    await vi.waitFor(
      async () => expect(await deliveryStatus(other.id)).toBe('delivered'),
      {
        timeout: 20_000,
        interval: 250,
      }
    );
    const { rows } = await app().dbPool.query<{ id: string }>(
      `SELECT id::text AS id FROM event_deliveries
        WHERE destination_kind = 'webhook' AND destination_id = $1`,
      [other.id]
    );
    const othersDelivery = defined(rows[0]).id;

    // Another subscription's delivery is not this one's.
    const params = { subscriptionId: hook.id, deliveryId: othersDelivery };
    const path = `${deliveriesPath(realm.id, hook.id)}/${othersDelivery}/redeliver`;
    const missing = await send(
      'POST',
      path,
      securityAdmin.token,
      {},
      {
        'qauth-approval': await fileAndApprove(
          realm.id,
          securityAdmin,
          'webhooks.deliveries.redeliver',
          params,
          {}
        ),
      }
    );
    expect(missing.statusCode, missing.body).toBe(404);

    // A disabled subscription sends nothing: 409.
    await app().dbPool.query(
      `UPDATE webhook_subscriptions SET enabled = false, disabled_reason = 'disabled_by_admin'
        WHERE id = $1`,
      [other.id]
    );
    const disabledParams = {
      subscriptionId: other.id,
      deliveryId: othersDelivery,
    };
    const disabled = await send(
      'POST',
      `${deliveriesPath(realm.id, other.id)}/${othersDelivery}/redeliver`,
      securityAdmin.token,
      {},
      {
        'qauth-approval': await fileAndApprove(
          realm.id,
          securityAdmin,
          'webhooks.deliveries.redeliver',
          disabledParams,
          {}
        ),
      }
    );
    expect(disabled.statusCode, disabled.body).toBe(409);
    expect(disabled.json()).toMatchObject({ code: 'conflict' });
    expect(await deliveryStatus(other.id)).toBe('delivered');
  });
});
