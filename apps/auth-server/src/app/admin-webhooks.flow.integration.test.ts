import { randomUUID } from 'node:crypto';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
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
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * The walks of `admin.webhook-subscriptions` (graphs/flows/admin/webhook-subscriptions) on the real server, with
 * Postgres and Redis: each request meets what its walk says of its caller, its approval, the signer and the
 * subscription. The delivery role sends what is queued to a receiver on the fixture network.
 */

const { id: flowId, walk } = flowWalks('admin/webhook-subscriptions');

const network = vi.hoisted(() => ({
  current: undefined as EgressTransport | undefined,
}));

// The production egress client on the fixture network: its DNS and its dialler alone are the test's.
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

const RECEIVER_ADDRESS = '93.184.215.14';
const PUBLIC_URL = 'https://hooks.egress.test/qauth';
const PRIVATE_URL = 'https://internal.egress.test/qauth';

/** What one request meets, in the graph's words. */
type Meets = {
  readonly caller:
    | 'securityAdmin'
    | 'writeScopeOnly'
    | 'noSecurityRole'
    | 'noRead';
  readonly approval: 'approved' | 'missing';
  readonly signer: 'reached' | 'absent';
  readonly address: 'public' | 'refused';
  readonly webhook: 'current' | 'moved' | 'unknown';
  readonly enabled: boolean;
  readonly delivery: 'finished' | 'pending' | 'unknown';
  readonly cursor: 'issued' | 'foreign';
};
/** A request nothing refuses. */
const GRANTED: Meets = {
  caller: 'securityAdmin',
  approval: 'approved',
  signer: 'reached',
  address: 'public',
  webhook: 'current',
  enabled: true,
  delivery: 'finished',
  cursor: 'issued',
};
const then = (event: string, meets: Partial<Meets>) => ({
  event,
  then: { ...GRANTED, ...meets },
});

interface Admin {
  readonly token: string;
  readonly approver: { readonly realmId: string; readonly accountId: string };
}
interface Asked {
  readonly operation: string;
  readonly method: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  /** The path below the realm's webhooks. */
  readonly path?: string;
  readonly params?: Record<string, string>;
  readonly body?: Record<string, unknown>;
  readonly headers?: Record<string, string>;
  /** What changes between the approval and the request. */
  readonly meanwhile?: () => Promise<unknown>;
}

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let net: FixtureNetwork | undefined;
  let receiver: FixtureServer;
  /** What the receiver answers a delivery. */
  let answers = 204;
  let app: FastifyInstance;
  let admin: FastifyInstance;
  let factor: TestApprovalFactor;
  let realm: { readonly id: string; readonly issuer: string | null };

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    net = await createFixtureNetwork();
    network.current = net.transport;
    receiver = await net.serve(
      RECEIVER_ADDRESS,
      (_request, _body, response) => {
        response.writeHead(answers).end();
      }
    );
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
    // Imported once the boot reset the modules, as the approval engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    factor = createTestApprovalFactor();
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await net?.close();
    await infra?.teardown();
  });

  let custody: FastifyInstance['webhookSecrets'];
  beforeEach(async (context) => {
    if (booted === undefined || net === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(app);
    realm = defined(await app.repositories.realms.findByName(E2E_REALM_NAME));
    net.dns.clear();
    net.dns.set('hooks.egress.test', [RECEIVER_ADDRESS]);
    net.dns.set('internal.egress.test', ['10.0.0.9']);
    receiver.requests.length = 0;
    answers = 204;
    custody = admin.webhookSecrets;
  });
  afterEach(() => {
    if (booted !== undefined) admin.webhookSecrets = custody;
  });

  /** An admin of the realm as `caller` says. */
  async function person(caller: Meets['caller']): Promise<Admin> {
    const { users, adminRoles, adminGrants } = app.repositories;
    const { id } = await users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    await adminGrants.create({
      userId: id,
      role:
        caller === 'noRead'
          ? {
              kind: 'custom',
              roleId: (
                await adminRoles.create({
                  realmId: realm.id,
                  name: `clients-only-${randomUUID().slice(0, 8)}`,
                  permissionIds: ['clients.read'],
                })
              ).id,
            }
          : {
              kind: 'built-in',
              name: caller === 'noSecurityRole' ? 'viewer' : 'security-admin',
            },
      targetRealmId: realm.id,
      createdBy: null,
    });
    return {
      token: await signBoundAccessToken(app, realm, {
        sub: id,
        clientId: 'admin-console',
        aud: API_FAMILY_AUDIENCES.admin,
        scope:
          caller === 'writeScopeOnly'
            ? 'qauth:admin:read qauth:admin:write'
            : ADMIN_SCOPE_LIST.join(' '),
      }),
      approver: { realmId: realm.id, accountId: id },
    };
  }

  async function send(
    by: Admin,
    { method, path, body, headers = {} }: Omit<Asked, 'operation'>
  ): Promise<LightMyRequestResponse> {
    const url = `/admin/v1-rc.0/realms/${realm.id}/${path}`;
    return admin.inject({
      method,
      url,
      headers: {
        ...(await adminCallHeaders(
          by.token,
          method,
          defined(url.split('?')[0])
        )),
        ...(method === 'PATCH'
          ? { 'content-type': 'application/merge-patch+json' }
          : {}),
        ...headers,
      },
      ...(body === undefined
        ? {}
        : { payload: method === 'PATCH' ? JSON.stringify(body) : body }),
    });
  }

  /** An approval of exactly this request, given by the admin who asks. */
  async function approved(
    by: Admin,
    { operation, params = {}, body }: Asked
  ): Promise<Record<string, string>> {
    const filed = await send(by, {
      method: 'POST',
      path: 'approvals',
      body: {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'The walk of the webhook subscriptions asks for it.',
      },
    });
    expect(filed.statusCode, filed.body).toBe(201);
    const { id: approvalId } = filed.json<{ id: string }>();
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId: realm.id,
      approvalId,
      approver: by.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app,
      factor.factor,
      decision
    );
    await engine.completeApproval(app, factor.factor, {
      ...decision,
      response: factor.answer(challenge, by.approver),
    });
    return { 'qauth-approval': approvalId };
  }

  /** Sends a request to the realm's webhooks as `meets` says. */
  async function ask(
    { caller, approval, signer }: Meets,
    asked: Asked
  ): Promise<LightMyRequestResponse> {
    const by = await person(caller);
    const given =
      approval === 'approved' && asked.method !== 'GET'
        ? await approved(by, asked)
        : {};
    await asked.meanwhile?.();
    if (signer === 'absent') admin.webhookSecrets = null;
    const response = await send(by, {
      ...asked,
      path: `webhooks${asked.path ?? ''}`,
      headers: { ...asked.headers, ...given },
    });
    admin.webhookSecrets = custody;
    return response;
  }

  const add = (meets: Partial<Meets> = {}) =>
    ask(
      { ...GRANTED, ...meets },
      {
        operation: 'webhooks.create',
        method: 'POST',
        body: {
          url: meets.address === 'refused' ? PRIVATE_URL : PUBLIC_URL,
          categories: ['user'],
        },
      }
    );

  /** The subscriptions, their secrets and their deliveries, as a refusal must leave them. */
  async function stored() {
    const { rows } = await app.dbPool.query(
      `SELECT (SELECT json_agg(json_build_array(id, version, url, enabled, secret_ref) ORDER BY id)
                 FROM webhook_subscriptions) AS subscriptions,
              (SELECT count(*) FROM realm_keys WHERE purpose = 'webhook_signing') AS keys,
              (SELECT json_agg(id ORDER BY id) FROM event_deliveries
                WHERE destination_kind = 'webhook') AS deliveries`
    );
    return rows[0] as Record<string, unknown>;
  }

  /** The admin's subscription, added by an approved request, with the secret its answer carried. */
  async function subscription() {
    const response = await add();
    expect(response.statusCode, response.body).toBe(201);
    return response.json<{ id: string; secret: string }>();
  }

  const deliveryOf = async (id: string) => {
    const { rows } = await app.dbPool.query<{ id: string; status: string }>(
      `SELECT id::text AS id, status FROM event_deliveries
        WHERE destination_kind = 'webhook' AND destination_id = $1`,
      [id]
    );
    return rows[0];
  };
  const reaches = (id: string, status: string) =>
    vi.waitFor(
      async () => {
        const delivery = defined(await deliveryOf(id));
        expect(delivery.status).toBe(status);
        return delivery;
      },
      { timeout: 20_000, interval: 100 }
    );

  const test = (id: string): Asked => ({
    operation: 'webhooks.test',
    method: 'POST',
    path: `/${id}/test`,
    params: { subscriptionId: id },
    body: {},
  });

  /** A delivery of the subscription that stands as `delivery` says. */
  async function delivered(id: string, delivery: Meets['delivery']) {
    if (delivery === 'unknown') return randomUUID();
    if (delivery === 'pending') answers = 503;
    const queued = await ask(GRANTED, test(id));
    expect(queued.statusCode, queued.body).toBe(202);
    if (delivery === 'finished') return (await reaches(id, 'delivered')).id;
    // The receiver refused the first attempt, and more are to come.
    await vi.waitFor(() => expect(receiver.requests).toHaveLength(1), {
      timeout: 20_000,
    });
    return (await reaches(id, 'pending')).id;
  }

  /** The request `event` sends for the subscription `id`, which it meets as `meets` says. */
  async function requestOf(
    event: string,
    id: string,
    meets: Meets
  ): Promise<Asked> {
    const params = { subscriptionId: id };
    const etag = { 'if-match': '"1"' };
    const meanwhile = async () => {
      if (meets.webhook === 'moved')
        await app.dbPool.query(
          `UPDATE webhook_subscriptions SET description = 'moved', version = version + 1 WHERE id = $1`,
          [id]
        );
      if (!meets.enabled)
        await app.dbPool.query(
          `UPDATE webhook_subscriptions SET enabled = false, disabled_reason = 'disabled_by_admin' WHERE id = $1`,
          [id]
        );
    };
    switch (event) {
      case 'LIST':
        return { operation: 'webhooks.list', method: 'GET' };
      case 'READ':
        return { operation: 'webhooks.get', method: 'GET', path: `/${id}` };
      case 'READ_HISTORY':
        return {
          operation: 'webhooks.deliveries.list',
          method: 'GET',
          path: `/${id}/deliveries${meets.cursor === 'foreign' ? '?cursor=nowhere' : ''}`,
        };
      case 'CHANGE':
        return {
          operation: 'webhooks.update',
          method: 'PATCH',
          path: `/${id}`,
          params,
          headers: etag,
          body: {
            description: 'CRM sync',
            ...(meets.address === 'refused' ? { url: PRIVATE_URL } : {}),
          },
          meanwhile,
        };
      case 'REMOVE':
        return {
          operation: 'webhooks.delete',
          method: 'DELETE',
          path: `/${id}`,
          params,
          headers: etag,
          meanwhile,
        };
      case 'ROTATE':
        return {
          operation: 'webhooks.rotateSecret',
          method: 'POST',
          path: `/${id}/rotate-secret`,
          params,
          body: { overlapSeconds: 3600 },
        };
      case 'TEST':
        return { ...test(id), meanwhile };
      case 'SEND_AGAIN': {
        const deliveryId = await delivered(id, meets.delivery);
        return {
          operation: 'webhooks.deliveries.redeliver',
          method: 'POST',
          path: `/${id}/deliveries/${deliveryId}/redeliver`,
          params: { ...params, deliveryId },
          body: {},
          meanwhile,
        };
      }
      default:
        throw new Error(`the walks send no ${event}`);
    }
  }

  /** Holds the two 403 answers of a missing permission apart: only one names a scope that would pass. */
  function expectChallenge(ends: string, response: LightMyRequestResponse) {
    const challenge = String(response.headers['www-authenticate'] ?? '');
    if (ends === 'forbidden.no_permission')
      expect(challenge).not.toContain('scope');
    if (ends === 'insufficient_scope.no_security_scope') {
      expect(challenge).toContain('error="insufficient_scope"');
      expect(challenge).toContain('scope="qauth:admin:security"');
    }
  }

  it('adds a subscription, and answers its secret', () =>
    walk(
      { given: GRANTED, events: ['ADD'], ends: 'webhookStored' },
      async () => {
        const response = await add();
        expect(response.statusCode, response.body).toBe(201);
        expect(response.headers['etag']).toBe('"1"');
        expect(response.json()).toMatchObject({
          url: PUBLIC_URL,
          enabled: true,
          secret: expect.stringMatching(/^whsec_/),
        });
        expect(await stored()).toMatchObject({
          subscriptions: [
            [
              response.json<{ id: string }>().id,
              1,
              PUBLIC_URL,
              true,
              expect.any(String),
            ],
          ],
          keys: '1',
        });
      }
    ));

  // Each is refused for the first check it fails: what comes after that check would refuse it too.
  it.each<[string, Partial<Meets>, string]>([
    [
      'a role without the permission',
      { caller: 'noSecurityRole', approval: 'missing' },
      'forbidden.no_permission',
    ],
    [
      'a token without the security scope',
      { caller: 'writeScopeOnly', approval: 'missing' },
      'insufficient_scope.no_security_scope',
    ],
    [
      'a request with no approval, whatever its address',
      { approval: 'missing', address: 'refused', signer: 'absent' },
      'approval_required.no_approval',
    ],
    [
      'a private address, before it asks for the signer',
      { address: 'refused', signer: 'absent' },
      'unprocessable_content.address_refused',
    ],
    [
      'an addition where the signer is not reached',
      { signer: 'absent' },
      'temporarily_unavailable.no_signer',
    ],
  ])('refuses %s', (_what, meets, ends) =>
    walk(
      { given: { ...GRANTED, ...meets }, events: ['ADD'], ends },
      async () => {
        const response = await add(meets);
        expectChallenge(ends, response);
        expect(await stored()).toEqual({
          subscriptions: null,
          keys: '0',
          deliveries: null,
        });
        return httpAnswer(response);
      }
    )
  );

  const LACKING: readonly [Partial<Meets>, string][] = [
    [
      { caller: 'noSecurityRole', approval: 'missing', webhook: 'unknown' },
      'forbidden.no_permission',
    ],
    [
      { caller: 'writeScopeOnly', approval: 'missing', webhook: 'unknown' },
      'insufficient_scope.no_security_scope',
    ],
  ];
  it.each<[string, readonly [Partial<Meets>, string][]]>([
    ['LIST', [[{ caller: 'noRead' }, 'forbidden.no_permission']]],
    [
      'READ',
      [
        [{ caller: 'noRead', webhook: 'unknown' }, 'forbidden.no_permission'],
        [{ webhook: 'unknown' }, 'not_found.no_such_webhook'],
      ],
    ],
    [
      'READ_HISTORY',
      [
        [{ caller: 'noRead', webhook: 'unknown' }, 'forbidden.no_permission'],
        [
          { webhook: 'unknown', cursor: 'foreign' },
          'not_found.no_such_webhook',
        ],
        [{ cursor: 'foreign' }, 'invalid_cursor.not_this_history'],
      ],
    ],
    [
      'CHANGE',
      [
        ...LACKING,
        [
          { webhook: 'unknown', approval: 'missing', address: 'refused' },
          'not_found.no_such_webhook',
        ],
        [
          { webhook: 'moved', approval: 'missing', address: 'refused' },
          'unprocessable_content.address_refused',
        ],
        [{ webhook: 'moved' }, 'precondition_failed.webhook_moved'],
        [{ approval: 'missing' }, 'approval_required.no_approval'],
      ],
    ],
    [
      'ROTATE',
      [
        ...LACKING,
        [
          { approval: 'missing', signer: 'absent', webhook: 'unknown' },
          'approval_required.no_approval',
        ],
        [
          { signer: 'absent', webhook: 'unknown' },
          'temporarily_unavailable.no_signer',
        ],
        [{ webhook: 'unknown' }, 'not_found.no_such_webhook'],
      ],
    ],
    [
      'TEST',
      [
        ...LACKING,
        [
          { approval: 'missing', webhook: 'unknown' },
          'approval_required.no_approval',
        ],
        [{ webhook: 'unknown' }, 'not_found.no_such_webhook'],
        [{ enabled: false }, 'conflict.webhook_off'],
      ],
    ],
    [
      'SEND_AGAIN',
      [
        ...LACKING.map(([meets, ends]): [Partial<Meets>, string] => [
          { ...meets, delivery: 'unknown' },
          ends,
        ]),
        [
          { approval: 'missing', webhook: 'unknown', delivery: 'unknown' },
          'approval_required.no_approval',
        ],
        [
          { webhook: 'unknown', delivery: 'unknown' },
          'not_found.no_such_webhook',
        ],
        [{ enabled: false, delivery: 'unknown' }, 'conflict.webhook_off'],
        [{ delivery: 'unknown' }, 'not_found.no_such_delivery'],
        [{ delivery: 'pending' }, 'conflict.still_pending'],
      ],
    ],
    [
      'REMOVE',
      [
        ...LACKING,
        [
          { webhook: 'unknown', approval: 'missing', signer: 'absent' },
          'not_found.no_such_webhook',
        ],
        [
          { webhook: 'moved', signer: 'absent' },
          'precondition_failed.webhook_moved',
        ],
        [
          { approval: 'missing', signer: 'absent' },
          'approval_required.no_approval',
        ],
        [{ signer: 'absent' }, 'temporarily_unavailable.no_signer'],
      ],
    ],
  ])(
    'refuses %s for the first check it fails, and changes nothing',
    async (event, refusals) => {
      for (const [meets, ends] of refusals) {
        const met = { ...GRANTED, ...meets };
        await walk(
          { given: GRANTED, events: ['ADD', then(event, meets)], ends },
          async () => {
            const { id } = await subscription();
            const asked = await requestOf(
              event,
              met.webhook === 'unknown' ? randomUUID() : id,
              met
            );
            let before = await stored();
            const response = await ask(met, {
              ...asked,
              meanwhile: async () => {
                await asked.meanwhile?.();
                before = await stored();
              },
            });
            expectChallenge(ends, response);
            expect(response.body).not.toContain('whsec_');
            expect(await stored(), ends).toEqual(before);
            return httpAnswer(response);
          }
        );
      }
    }
  );

  /** A walk that adds a subscription and sends one more request, which nothing refuses. */
  const granted = (
    event: string,
    ends: string,
    check: (
      response: LightMyRequestResponse,
      added: { readonly id: string; readonly secret: string },
      asked: Asked
    ) => Promise<unknown>
  ) =>
    walk(
      { given: GRANTED, events: ['ADD', then(event, {})], ends },
      async () => {
        const added = await subscription();
        const asked = await requestOf(event, added.id, GRANTED);
        const response = await ask(GRANTED, asked);
        expect(response.body).not.toContain(added.secret);
        if (ends !== 'secretRotated')
          expect(response.body).not.toContain('whsec_');
        await check(response, added, asked);
        return httpAnswer(response);
      }
    );

  it('lists the subscriptions, newest first, to an admin who only reads them', () =>
    walk(
      {
        given: GRANTED,
        events: ['ADD', then('LIST', { caller: 'noSecurityRole' })],
        ends: 'listed',
      },
      async () => {
        const older = await subscription();
        const newer = await subscription();
        const page = (query: string) =>
          ask(
            { ...GRANTED, caller: 'noSecurityRole' },
            {
              operation: 'webhooks.list',
              method: 'GET',
              path: `?limit=1${query}`,
            }
          );
        const first = await page('');
        const { items, nextCursor } = first.json<{
          items: unknown[];
          nextCursor: string;
        }>();
        expect(items).toEqual([
          expect.objectContaining({ id: newer.id, lastDelivery: null }),
        ]);
        const last = await page(`&cursor=${nextCursor}`);
        expect(last.json()).toMatchObject({
          items: [{ id: older.id }],
          nextCursor: null,
        });
        expect(first.body + last.body).not.toContain('whsec_');
        return httpAnswer(first);
      }
    ));

  it('reads one with its version', () =>
    walk(
      {
        given: GRANTED,
        events: ['ADD', then('READ', {})],
        ends: 'webhookRead',
      },
      async () => {
        const { id } = await subscription();
        await delivered(id, 'finished');
        const response = await ask(
          GRANTED,
          await requestOf('READ', id, GRANTED)
        );
        // A delivery does not move the version of the subscription.
        expect(response.headers['etag']).toBe('"1"');
        expect(response.json()).toMatchObject({
          id,
          lastDelivery: { status: 'delivered' },
        });
        expect(response.body).not.toContain('whsec_');
        return httpAnswer(response);
      }
    ));

  it('reads its history, page by page', () =>
    walk(
      {
        given: GRANTED,
        events: ['ADD', then('READ_HISTORY', {})],
        ends: 'historyListed',
      },
      async () => {
        const { id } = await subscription();
        const deliveryId = await delivered(id, 'finished');
        await ask(GRANTED, test(id));
        const { path } = await requestOf('READ_HISTORY', id, GRANTED);
        const page = (query: string) =>
          ask(GRANTED, {
            operation: 'webhooks.deliveries.list',
            method: 'GET',
            path: `${path}?limit=1${query}`,
          });
        const newest = await page('');
        const { items, nextCursor } = newest.json<{
          items: { id: string; eventType: string }[];
          nextCursor: string;
        }>();
        expect(items).toHaveLength(1);
        expect(items[0]?.id).not.toBe(deliveryId);
        const older = await page(`&cursor=${nextCursor}`);
        expect(older.json()).toMatchObject({
          items: [{ id: deliveryId, status: 'delivered' }],
          nextCursor: null,
        });
        return httpAnswer(newest);
      }
    ));

  it('changes it, and answers its new version', () =>
    granted('CHANGE', 'changed', async (response, { id }) => {
      expect(response.headers['etag']).toBe('"2"');
      expect(response.json()).toMatchObject({ id, description: 'CRM sync' });
    }));

  it('makes a new secret beside the old one', () =>
    granted('ROTATE', 'secretRotated', async (response) => {
      const { secret, previousSecretExpiresAt } = response.json<{
        secret: string;
        previousSecretExpiresAt: string;
      }>();
      expect(secret).toMatch(/^whsec_/);
      expect(Date.parse(previousSecretExpiresAt)).toBeGreaterThan(Date.now());
      expect(await stored()).toMatchObject({ keys: '2' });
    }));

  it('sends a test event to it', () =>
    granted('TEST', 'testQueued', async (response, { id }) => {
      await reaches(id, 'delivered');
      expect(
        receiver.requests.map(({ headers }) => headers['webhook-id'])
      ).toEqual([response.json<{ eventId: string }>().eventId]);
    }));

  it('sends a finished delivery again, with the same webhook-id', () =>
    granted('SEND_AGAIN', 'deliveryQueued', async (response, { id }, asked) => {
      expect(response.json()).toMatchObject({
        deliveryId: asked.params?.['deliveryId'],
      });
      await vi.waitFor(() => expect(receiver.requests).toHaveLength(2), {
        timeout: 20_000,
      });
      await reaches(id, 'delivered');
      const sent = receiver.requests.map(
        ({ headers }) => headers['webhook-id']
      );
      expect(new Set(sent)).toEqual(
        new Set([response.json<{ eventId: string }>().eventId])
      );
    }));

  it('deletes it with its secrets', () =>
    granted('REMOVE', 'deleted', async () =>
      expect(await stored()).toMatchObject({ subscriptions: null, keys: '0' })
    ));
});
