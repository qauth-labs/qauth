import { randomUUID } from 'node:crypto';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance } from 'fastify';
import { Webhook, WebhookVerificationError } from 'standardwebhooks';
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

import {
  createDatabaseUsers,
  databaseUrlAs,
  grantDatabaseUsers,
  PERMISSION_ERROR,
} from '../testing/database-users';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { SIGNER_LISTENER } from '../testing/service-role-env';
import type { ServiceRole } from './service-roles';

/**
 * WEBHOOKS IN THE STANDARD WEBHOOKS FORMAT, END TO END (issue #538).
 *
 * The real app boots with Postgres, Redis, the in-process signer and the
 * delivery role; the receivers are local HTTPS servers behind the egress
 * client's two network edges, as in the SSF and back-channel logout suites,
 * so the egress client's address checks run as in production.
 *
 * Covers the integration acceptance criteria of #538 that need no admin
 * call: a receiver using the `standardwebhooks` Node library verifies a
 * delivery, refuses it with one byte of the body changed, and refuses it
 * once its timestamp is older than the library's tolerance; a retry carries
 * the same `webhook-id` with a new timestamp and signature; a destination
 * that resolves to a private address at delivery time is never dialled and
 * fails with `destination_blocked`; after the failure threshold the
 * subscription is disabled and `webhook.subscription_disabled` is recorded.
 * `admin-webhook-deliveries.integration.test.ts` covers the history routes.
 *
 * The suite runs twice: as one process holding every role, and with the
 * roles apart, each process on a database user that `db:grants` gave exactly
 * its roles' grants (#498), so the delivery role reads subscriptions with its
 * column grants, writes the history and counts failures through migration
 * 0094's function. A permission error either logs fails the test.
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

const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SUBSCRIPTION_DISABLED =
  'urn:qauth:event:webhook.subscription_disabled:v1-rc.0';

/** Public addresses the fixture DNS hands out; each is served by a local server. */
const RECEIVER_ADDRESS = '93.184.215.14';
const FLAKY_ADDRESS = '104.16.132.229';
const DOWN_ADDRESS = '151.101.1.69';
/** A private address no server stands for: the egress client must never dial it. */
const PRIVATE_ADDRESS = '10.20.30.40';

/** The Standard Webhooks libraries' tolerance for a timestamp, in seconds. */
const LIBRARY_TOLERANCE_SECONDS = 5 * 60;

type Deployment = 'one process' | 'split roles';

/** The split deployment's database users: one per role, and two with the signer's grants added. */
const USERS: Readonly<Record<ServiceRole, string>> = {
  web: 'qauth_webhook_web',
  api: 'qauth_webhook_api',
  admin: 'qauth_webhook_admin',
  signer: 'qauth_webhook_signer',
  delivery: 'qauth_webhook_delivery',
};
const FRONT_USER = 'qauth_webhook_front';
const DELIVERY_USER = 'qauth_webhook_delivery_signer';

/**
 * The deployment's own settings, on every process the suite boots (a node
 * whose deployment-wide settings differ from a running node's refuses to
 * boot, #499): two attempts per delivery, about two seconds apart, and a
 * subscription disabled after two events in a row fail for good.
 */
const DEPLOYMENT_SETTINGS: Readonly<Record<string, string>> = Object.freeze({
  EVENT_DELIVERY_MAX_ATTEMPTS: '2',
  EVENT_DELIVERY_RETRY_INITIAL_DELAY: '2',
  EVENT_DELIVERY_RETRY_MAX_DELAY: '2',
  WEBHOOK_DISABLE_AFTER_FAILURES: '2',
});

/** A request a fixture server read. */
type Received = FixtureServer['requests'][number];

/** One header of a received request, as a string. */
function header(request: Received, name: string): string {
  const value = request.headers[name];
  if (typeof value !== 'string') throw new Error(`no ${name} header`);
  return value;
}

/** The three Standard Webhooks headers of a received request. */
function webhookHeaders(request: Received): Record<string, string> {
  return {
    'webhook-id': header(request, 'webhook-id'),
    'webhook-timestamp': header(request, 'webhook-timestamp'),
    'webhook-signature': header(request, 'webhook-signature'),
  };
}

describe.each<Deployment>(['one process', 'split roles'])(
  'webhook delivery (%s, real containers)',
  (deployment) => {
    let infra: E2eInfrastructure | undefined;
    let jwt: PemKeyPair | undefined;
    let net: FixtureNetwork | undefined;
    let receiver: FixtureServer;
    let flaky: FixtureServer;
    let down: FixtureServer;
    /** How many requests the flaky receiver answers 500 before it answers 204. */
    let flakyFailures = 0;
    let dockerUp = false;
    const booted: BootedAuthServer[] = [];
    let fixture: BootedAuthServer | undefined;
    let owner: FastifyInstance['dbPool'] | undefined;
    const logLines: string[] = [];

    beforeAll(async () => {
      dockerUp = await requireDockerOrSkip();
      if (!dockerUp) return;
      infra = await startE2eInfrastructure();
      jwt = await generateJwtPem();
      net = await createFixtureNetwork();
      receiver = await net.serve(RECEIVER_ADDRESS, (_req, _body, res) => {
        res.writeHead(204);
        res.end();
      });
      flaky = await net.serve(FLAKY_ADDRESS, (_req, _body, res) => {
        if (flakyFailures > 0) {
          flakyFailures -= 1;
          res.writeHead(500);
        } else {
          res.writeHead(204);
        }
        res.end();
      });
      down = await net.serve(DOWN_ADDRESS, (_req, _body, res) => {
        res.writeHead(503, { 'content-type': 'text/plain' });
        res.end('unavailable');
      });
      if (deployment === 'split roles') {
        // The owner's deployment, as the migration runner's user: the signer
        // alone, so it creates the default realm and its keys and delivers
        // nothing.
        fixture = await bootAuthServer({
          ...baseEnvironment(infra, jwt),
          ...DEPLOYMENT_SETTINGS,
          ...SIGNER_LISTENER,
          SERVICE_ROLES: 'signer',
        });
        await createDatabaseUsers(fixture.app.dbPool, [
          ...Object.values(USERS),
          FRONT_USER,
          DELIVERY_USER,
        ]);
        const connectionString = infra.postgres.connectionString;
        await grantDatabaseUsers(connectionString, USERS);
        await grantDatabaseUsers(connectionString, {
          ...USERS,
          web: FRONT_USER,
          api: FRONT_USER,
          signer: FRONT_USER,
        });
        await grantDatabaseUsers(connectionString, {
          ...USERS,
          delivery: DELIVERY_USER,
          signer: DELIVERY_USER,
        });
      }
    }, 240_000);

    afterAll(async () => {
      await net?.close();
      await fixture?.close();
      await infra?.teardown();
    });

    beforeEach((ctx) => {
      if (!dockerUp || !net) {
        ctx.skip();
        return;
      }
      net.dns.clear();
      net.dns.set('hooks.egress.test', [RECEIVER_ADDRESS]);
      net.dns.set('flaky.egress.test', [FLAKY_ADDRESS]);
      net.dns.set('down.egress.test', [DOWN_ADDRESS]);
      net.dns.set('private.egress.test', [PRIVATE_ADDRESS]);
      for (const server of [receiver, flaky, down]) server.requests.length = 0;
      net.dialled.length = 0;
      flakyFailures = 0;
      network.current = net.transport;
    });

    afterEach(async () => {
      // The database keeps every test's rows: a later test's events must not
      // reach an earlier test's subscriptions.
      if (owner !== undefined) {
        await owner.query(
          `UPDATE webhook_subscriptions SET enabled = false, disabled_reason = 'disabled_by_admin'
            WHERE enabled`
        );
      }
      await Promise.all(booted.splice(0).map((server) => server.close()));
      const denied = logLines.filter((line) => PERMISSION_ERROR.test(line));
      logLines.length = 0;
      expect(denied).toEqual([]);
    });

    function ownerPool(): FastifyInstance['dbPool'] {
      if (owner === undefined) throw new Error('not booted');
      return owner;
    }

    /**
     * Boot the server. Split, it boots `web,api,signer` and `delivery,signer`,
     * each on its own user, and returns the first: the one that writes the
     * events and holds the webhook secrets' custody.
     */
    async function boot(): Promise<{ app: FastifyInstance; realmId: string }> {
      if (!infra || !jwt) throw new Error('infrastructure not started');
      const environment: Record<string, string> = {
        ...baseEnvironment(infra, jwt),
        ...DEPLOYMENT_SETTINGS,
      };
      let app: FastifyInstance;
      if (deployment === 'one process') {
        const server = await bootAuthServer(environment);
        booted.push(server);
        app = server.app;
        owner = server.app.dbPool;
      } else {
        if (!fixture) throw new Error('no fixture');
        const connectionString = infra.postgres.connectionString;
        const log = { write: (line: string) => void logLines.push(line) };
        for (const [roles, user] of [
          ['web,api,signer', FRONT_USER],
          ['delivery,signer', DELIVERY_USER],
        ] as const) {
          booted.push(
            await bootAuthServer(
              {
                ...environment,
                ...SIGNER_LISTENER,
                SERVICE_ROLES: roles,
                DATABASE_URL: databaseUrlAs(connectionString, user),
              },
              { logStream: log }
            )
          );
        }
        app = defined(booted[0]).app;
        owner = fixture.app.dbPool;
      }
      const { rows } = await ownerPool().query<{ id: string }>(
        'SELECT id::text AS id FROM realms WHERE name = $1',
        [E2E_REALM_NAME]
      );
      // An earlier test's fan-out position would let fanOutStarted return
      // before this boot's delivery role has seen the new subscription: a
      // cycle that listed no webhook destination drops the position, and the
      // next one starts a new position at the horizon, past an event written
      // in between. With none left, only a cycle that lists the new
      // subscription makes one. A role's cycles run one at a time.
      await ownerPool().query(
        `DELETE FROM event_delivery_positions WHERE realm_id = $1 AND destination_kind = 'webhook'`,
        [defined(rows[0]).id]
      );
      return { app, realmId: defined(rows[0]).id };
    }

    /**
     * A subscription to `user.signed_in` at `url`, stored as the admin API
     * stores one: its secret generated in the signer's custody, the row
     * written as the owner (the front user holds no admin grant). Its URL
     * passed no registration check: the tests play a host whose address is
     * not what it was when it was registered.
     */
    async function subscription(
      app: FastifyInstance,
      realmId: string,
      url: string
    ): Promise<{ id: string; secret: string }> {
      const secrets = app.webhookSecrets;
      if (secrets === null || secrets === undefined) {
        throw new Error('the boot holds no webhook secrets');
      }
      const id = randomUUID();
      const generated = await app.db.transaction((tx) =>
        secrets.create({ realmId, subscriptionId: id, tx })
      );
      await ownerPool().query(
        `INSERT INTO webhook_subscriptions (id, realm_id, url, event_types, categories, secret_ref)
         VALUES ($1, $2, $3, $4::jsonb, '["user"]'::jsonb, $5)`,
        [id, realmId, url, JSON.stringify([SIGNED_IN]), generated.kid]
      );
      return { id, secret: generated.secret };
    }

    /**
     * Wait until the fan-out has a webhook position in the realm: the first
     * fan-out that sees a destination of a kind starts at the horizon, so a
     * test writes its events only once the position exists. `boot` removed
     * any earlier one, so the position is one made with the new subscription.
     */
    async function fanOutStarted(realmId: string): Promise<void> {
      await vi.waitFor(
        async () => {
          const { rows } = await ownerPool().query(
            `SELECT 1 FROM event_delivery_positions
              WHERE realm_id = $1 AND destination_kind = 'webhook'`,
            [realmId]
          );
          expect(rows).toHaveLength(1);
        },
        { timeout: 15_000, interval: 100 }
      );
    }

    /** A `user.signed_in` event of the realm: its id. */
    function signedIn(app: FastifyInstance, realmId: string): Promise<string> {
      return app.repositories.events.emitInOwnTransaction({
        type: SIGNED_IN,
        realm: realmId,
        actor: { type: 'user', id: randomUUID() },
        data: { method: 'password' },
      });
    }

    /** The requests `server` read for the subscription whose path is `path`. */
    const requestsTo = (server: FixtureServer, path: string) =>
      server.requests.filter((request) => request.url === path);

    async function deliveriesOf(subscriptionId: string) {
      const { rows } = await ownerPool().query<{
        id: string;
        event_id: string;
        status: string;
        attempt_count: number;
        last_error_class: string | null;
      }>(
        `SELECT id::text AS id, event_id::text AS event_id, status, attempt_count, last_error_class
           FROM event_deliveries
          WHERE destination_kind = 'webhook' AND destination_id = $1
          ORDER BY created_at, id`,
        [subscriptionId]
      );
      return rows;
    }

    async function attemptsOf(deliveryId: string) {
      const { rows } = await ownerPool().query<{
        attempt: number;
        result: string;
        status_code: number | null;
        error_class: string | null;
      }>(
        `SELECT attempt, result, status_code, error_class
           FROM event_delivery_attempts WHERE delivery_id = $1 ORDER BY id`,
        [deliveryId]
      );
      return rows;
    }

    it('signs a delivery that the standardwebhooks library verifies, and refuses a changed byte or an old timestamp', async () => {
      const { app, realmId } = await boot();
      const path = `/hooks/${randomUUID()}`;
      const hook = await subscription(
        app,
        realmId,
        `https://hooks.egress.test${path}`
      );
      await fanOutStarted(realmId);
      const eventId = await signedIn(app, realmId);

      await vi.waitFor(
        () => expect(requestsTo(receiver, path)).toHaveLength(1),
        {
          timeout: 20_000,
          interval: 200,
        }
      );
      const [request] = requestsTo(receiver, path);
      assert.isDefined(request);
      expect(request.method).toBe('POST');
      expect(request.headers['content-type']).toBe('application/json');
      const headers = webhookHeaders(request);
      expect(headers['webhook-id']).toBe(eventId);
      expect(headers['webhook-timestamp']).toMatch(/^\d+$/);
      expect(headers['webhook-signature']).toMatch(/^v1,[A-Za-z0-9+/]+=*$/);

      // The receiver's side: the library verifies the body as it arrived.
      const receiverSide = new Webhook(hook.secret);
      const payload = receiverSide.verify(request.body, headers) as Record<
        string,
        unknown
      >;
      expect(payload).toMatchObject({
        id: eventId,
        type: SIGNED_IN,
        realm: realmId,
      });

      // One byte of the body changed: no signature matches.
      const changed = Buffer.from(request.body);
      changed.writeUInt8(
        changed.readUInt8(changed.length - 2) ^ 0x01,
        changed.length - 2
      );
      expect(() => receiverSide.verify(changed, headers)).toThrow(
        WebhookVerificationError
      );

      // The same delivery replayed past the library's tolerance is refused.
      const sentAt = Number(headers['webhook-timestamp']) * 1000;
      const later = vi
        .spyOn(Date, 'now')
        .mockReturnValue(sentAt + (LIBRARY_TOLERANCE_SECONDS + 60) * 1000);
      try {
        expect(() => receiverSide.verify(request.body, headers)).toThrow(
          /too old/
        );
      } finally {
        later.mockRestore();
      }

      await vi.waitFor(
        async () =>
          expect(
            (await deliveriesOf(hook.id)).map((row) => row.status)
          ).toEqual(['delivered']),
        { timeout: 10_000, interval: 200 }
      );
    });

    it('retries with the same webhook-id, a new timestamp and a new signature', async () => {
      const { app, realmId } = await boot();
      flakyFailures = 1;
      const path = `/hooks/${randomUUID()}`;
      const hook = await subscription(
        app,
        realmId,
        `https://flaky.egress.test${path}`
      );
      await fanOutStarted(realmId);
      const eventId = await signedIn(app, realmId);

      await vi.waitFor(
        async () => {
          const [row] = await deliveriesOf(hook.id);
          expect(row?.status).toBe('delivered');
        },
        { timeout: 30_000, interval: 250 }
      );
      const requests = requestsTo(flaky, path);
      expect(requests).toHaveLength(2);
      const [first, second] = requests.map(webhookHeaders);
      assert.isDefined(first);
      assert.isDefined(second);
      expect(first['webhook-id']).toBe(eventId);
      expect(second['webhook-id']).toBe(eventId);
      expect(Number(second['webhook-timestamp'])).toBeGreaterThan(
        Number(first['webhook-timestamp'])
      );
      expect(second['webhook-signature']).not.toBe(first['webhook-signature']);
      // The same bytes, each attempt signed on its own: both verify.
      expect(requests[1]?.body.equals(defined(requests[0]).body)).toBe(true);
      const receiverSide = new Webhook(hook.secret);
      for (const request of requests) {
        expect(() =>
          receiverSide.verify(request.body, webhookHeaders(request))
        ).not.toThrow();
      }

      const [delivery] = await deliveriesOf(hook.id);
      assert.isDefined(delivery);
      expect(await attemptsOf(delivery.id)).toEqual([
        {
          attempt: 1,
          result: 'retry',
          status_code: 500,
          error_class: 'http_status',
        },
        {
          attempt: 2,
          result: 'delivered',
          status_code: 204,
          error_class: null,
        },
      ]);
    });

    it('never dials a destination that resolves to a private address at delivery time: destination_blocked', async () => {
      const { app, realmId } = await boot();
      // Registered while it resolved publicly; it resolves privately now.
      const hook = await subscription(
        app,
        realmId,
        'https://private.egress.test/hooks/moved'
      );
      await fanOutStarted(realmId);
      await signedIn(app, realmId);

      await vi.waitFor(
        async () => {
          const [row] = await deliveriesOf(hook.id);
          expect(row).toMatchObject({
            status: 'failed',
            last_error_class: 'destination_blocked',
          });
        },
        { timeout: 30_000, interval: 250 }
      );
      expect(net?.dialled.flat()).not.toContain(PRIVATE_ADDRESS);
      expect(net?.lookups).toContain('private.egress.test');
      const [delivery] = await deliveriesOf(hook.id);
      assert.isDefined(delivery);
      const attempts = await attemptsOf(delivery.id);
      expect(attempts.map((attempt) => attempt.error_class)).toEqual([
        'destination_blocked',
        'destination_blocked',
      ]);
      expect(attempts.map((attempt) => attempt.status_code)).toEqual([
        null,
        null,
      ]);
    });

    it('disables a subscription after its threshold of failed events and records webhook.subscription_disabled', async () => {
      const { app, realmId } = await boot();
      const path = `/hooks/${randomUUID()}`;
      const hook = await subscription(
        app,
        realmId,
        `https://down.egress.test${path}`
      );
      await fanOutStarted(realmId);
      await signedIn(app, realmId);
      await signedIn(app, realmId);

      await vi.waitFor(
        async () => {
          const { rows } = await ownerPool().query<{
            enabled: boolean;
            disabled_reason: string | null;
          }>(
            'SELECT enabled, disabled_reason FROM webhook_subscriptions WHERE id = $1',
            [hook.id]
          );
          expect(rows).toEqual([
            { enabled: false, disabled_reason: 'consecutive_failures' },
          ]);
        },
        { timeout: 40_000, interval: 250 }
      );
      const { rows: counted } = await ownerPool().query<{
        consecutive_failures: number;
        failure_count: string;
        version: number;
      }>(
        `SELECT consecutive_failures, failure_count::text AS failure_count, version
           FROM webhook_subscriptions WHERE id = $1`,
        [hook.id]
      );
      expect(counted).toEqual([
        { consecutive_failures: 2, failure_count: '2', version: 2 },
      ]);
      expect((await deliveriesOf(hook.id)).map((row) => row.status)).toEqual([
        'failed',
        'failed',
      ]);

      const { rows: events } = await ownerPool().query<{
        category: string;
        actor_type: string;
        subject_type: string;
        data: unknown;
      }>(
        `SELECT category, actor_type, subject_type, data
           FROM events WHERE type = $1 AND subject_id = $2`,
        [SUBSCRIPTION_DISABLED, hook.id]
      );
      expect(events).toEqual([
        {
          category: 'admin',
          actor_type: 'system',
          subject_type: 'webhook_subscription',
          data: { reason: 'consecutive_failures', consecutiveFailures: 2 },
        },
      ]);

      // Disabled, it receives nothing more.
      const received = requestsTo(down, path).length;
      await signedIn(app, realmId);
      await new Promise((resolve) => setTimeout(resolve, 3_000));
      expect(requestsTo(down, path)).toHaveLength(received);
    });
  }
);
