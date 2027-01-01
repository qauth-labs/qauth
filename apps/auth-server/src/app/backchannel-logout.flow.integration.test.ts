import { randomUUID } from 'node:crypto';

import type * as EventDelivery from '@qauth-labs/fastify-plugin-event-delivery';
import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * The walks of `core.backchannel-logout` (graphs/flows/core/backchannel-logout, #624), each in the real
 * server with its delivery role, on Postgres and Redis. The app that gets the logout token is a local
 * HTTPS server behind the egress client's network edge, as in backchannel-logout.integration.test.ts,
 * which checks the token itself and the split roles.
 *
 * What a walk ends in is read from the delivery's row. A delivery has two attempts here, a second
 * apart; what the graph lets change between two attempts is changed by the app before it answers the
 * first one, so that it is there when the second one starts.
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

/** What the delivery role's next signature fails with; the signer and its handle are frozen objects. */
const signer = vi.hoisted(() => ({ fails: undefined as Error | undefined }));

vi.mock(
  '../../../../libs/fastify/plugins/event-delivery/src/lib/signer-handle',
  async (importOriginal) => {
    const actual = await importOriginal<typeof EventDelivery>();
    return {
      ...actual,
      deliverySignerHandle: (
        ...args: Parameters<typeof actual.deliverySignerHandle>
      ) => {
        const handle = actual.deliverySignerHandle(...args);
        const signEventToken: typeof handle.signEventToken = async (
          request
        ) => {
          const { fails } = signer;
          signer.fails = undefined;
          if (fails !== undefined) throw fails;
          return handle.signEventToken(request);
        };
        return { ...handle, signEventToken };
      },
    };
  }
);

const { id, walk } = flowWalks('core/backchannel-logout');
const APP_ADDRESS = '93.184.215.14';
/** A public address where nothing listens. */
const SILENT_ADDRESS = '104.16.132.229';
const PRIVATE_ADDRESS = '10.20.30.40';
const APP_URI = 'https://rp.egress.test/backchannel';
const POLL = { timeout: 30_000, interval: 100 };

/** A client's row id and `client_id`. */
interface Client {
  readonly id: string;
  readonly clientId: string;
}

// outside replay: a background delivery, which answers no request and has no address
describe(`${id}, an app is told that a session it served ended`, () => {
  let infra: E2eInfrastructure | undefined;
  let net: FixtureNetwork | undefined;
  let server: BootedAuthServer | undefined;
  let relyingParty: FixtureServer;
  let app: FastifyInstance;
  let realmId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    net = await createFixtureNetwork();
    network.current = net.transport;
    relyingParty = await net.serve(APP_ADDRESS, (_request, _body, response) =>
      response.end()
    );
    net.dns.set('rp.egress.test', [APP_ADDRESS]);
    net.dns.set('silent.egress.test', [SILENT_ADDRESS]);
    net.dns.set('private.egress.test', [PRIVATE_ADDRESS]);
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      EVENT_DELIVERY_MAX_ATTEMPTS: '2',
      EVENT_DELIVERY_RETRY_INITIAL_DELAY: '1',
      EVENT_DELIVERY_RETRY_MAX_DELAY: '1',
    });
    app = server.app;
    const [realm] = await rows<{ id: string }>(
      'SELECT id FROM realms WHERE name = $1',
      [E2E_REALM_NAME]
    );
    realmId = defined(realm).id;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await net?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  async function rows<Row extends object>(
    sql: string,
    values: unknown[] = []
  ): Promise<Row[]> {
    return (await app.dbPool.query<Row>(sql, values)).rows;
  }

  async function newClient(
    uri: string | null = APP_URI,
    realm = realmId
  ): Promise<Client> {
    const clientId = `rp-${randomUUID()}`;
    const [row] = await rows<{ id: string }>(
      `INSERT INTO oauth_clients
         (realm_id, client_id, client_secret_hash, name, redirect_uris, backchannel_logout_uri,
          backchannel_logout_uri_source)
       VALUES ($1, $2, 'h', 'Relying party', '["https://rp.example/cb"]', $3, $4)
       RETURNING id`,
      [realm, clientId, uri, uri === null ? null : 'client']
    );
    return { id: defined(row).id, clientId };
  }

  /** A browser session that signed a person in to `clients`, as the code mint records it. */
  async function sessionServing(...clients: readonly Client[]) {
    const userId = await registerPasswordAccount(
      app,
      `flow-${randomUUID()}@example.test`
    );
    const { sid } = await app.sessionService.create({
      realmId,
      userId,
      authTime: Date.now(),
      amr: ['pwd'],
      ipAddress: '192.0.2.10',
      userAgent: 'Browser/1',
    });
    for (const client of clients) {
      await rows(
        'INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)',
        [sid, client.id]
      );
    }
    return { userId, sid };
  }

  const revoke = ({ sid, userId }: { sid: string; userId: string }) =>
    app.sessionService.revoke({
      realmId,
      sid,
      userId,
      reason: 'sign_out',
      actor: { type: 'user', id: userId },
    });

  async function signOut(who: { sid: string; userId: string }): Promise<void> {
    expect((await revoke(who)).outcome).toBe('ended');
    expect(await app.sessionService.get({ realmId, sid: who.sid })).toBeNull();
  }

  const deliveriesOf = (client: Client) =>
    rows<{ status: string; attempts: number; error: string | null }>(
      `SELECT status, attempt_count AS attempts, last_error_class AS error FROM event_deliveries
        WHERE destination_kind = 'backchannel_logout' AND destination_id = $1`,
      [client.id]
    );

  /** The one delivery of a client once it is over, and what it says in the graph's words. */
  async function outcomeOf(client: Client) {
    const delivery = await vi.waitFor(async () => {
      const found = await deliveriesOf(client);
      expect(found).toHaveLength(1);
      expect(['delivered', 'failed']).toContain(found[0]?.status);
      return defined(found[0]);
    }, POLL);
    const { status, error, attempts } = delivery;
    return {
      attempts,
      error,
      answer: { body: { delivery: status, errorClass: error } },
    };
  }

  /** The app answers one request after another; what stands before an answer is done before it. */
  function appAnswers(
    ...answers: readonly (number | (() => Promise<number>))[]
  ): void {
    const left = [...answers];
    relyingParty.requests.length = 0;
    relyingParty.handler = (_request, _body, response) => {
      const next = left.shift() ?? 200;
      void Promise.resolve(typeof next === 'number' ? next : next()).then(
        (status) => {
          response.writeHead(status).end();
        }
      );
    };
  }

  /**
   * Holds the fan-out back while `change` runs: no reader of the event store passes the id of a
   * transaction that is still open.
   */
  async function beforeFanOut(change: () => Promise<void>): Promise<void> {
    const open = await app.dbPool.connect();
    try {
      await open.query('BEGIN');
      await open.query('SELECT pg_current_xact_id()');
      await change();
    } finally {
      await open.query('COMMIT');
      open.release();
    }
  }

  const SENT = ['DONE', 'FAN_OUT', 'ATTEMPT'];

  it('is done when the app answers 200', async () => {
    const client = await newClient();
    appAnswers(200);

    await walk({ events: SENT, ends: 'delivered' }, async () => {
      await signOut(await sessionServing(client));
      const { answer, attempts } = await outcomeOf(client);
      expect(attempts).toBe(1);
      expect(relyingParty.requests).toHaveLength(1);
      return answer;
    });
  });

  it('is over when the app refuses the token', async () => {
    const client = await newClient();
    appAnswers(400);

    await walk(
      { given: { answer: 'refused' }, events: SENT, ends: 'refusedByApp' },
      async () => {
        await signOut(await sessionServing(client));
        const { answer, attempts } = await outcomeOf(client);
        expect(attempts).toBe(1);
        return answer;
      }
    );
  });

  it('is sent again to an app that could not answer', async () => {
    const client = await newClient();
    appAnswers(500, 204);

    await walk(
      {
        given: { answer: 'unavailable' },
        events: [
          ...SENT,
          'DONE',
          'DONE',
          'DONE',
          { event: 'RETRY', then: { answer: 'ok' } },
        ],
        ends: 'delivered',
      },
      async () => {
        await signOut(await sessionServing(client));
        const { answer, attempts } = await outcomeOf(client);
        expect(attempts).toBe(2);
        expect(relyingParty.requests).toHaveLength(2);
        return answer;
      }
    );
  });

  it('fails for good when no attempt reaches the app', async () => {
    const client = await newClient('https://silent.egress.test/backchannel');
    const retry = { event: 'RETRY', then: { attempts: 'spent' } };

    await walk(
      {
        events: [
          ...SENT,
          'DONE',
          'DONE',
          'FAIL.network',
          retry,
          'DONE',
          'DONE',
          'FAIL.network',
        ],
        ends: 'failedForGood',
      },
      async () => {
        await signOut(await sessionServing(client));
        const { answer, attempts } = await outcomeOf(client);
        expect(attempts).toBe(2);
        expect(net?.dialled.flat()).toContain(SILENT_ADDRESS);
        return answer;
      }
    );
  });

  it('is not sent to a private address, and fails for good', async () => {
    const client = await newClient('https://private.egress.test/backchannel');

    await walk(
      {
        given: { address: 'private' },
        events: [
          ...SENT,
          'DONE',
          'DONE',
          { event: 'RETRY', then: { address: 'private', attempts: 'spent' } },
        ],
        ends: 'failedForGood',
      },
      async () => {
        await signOut(await sessionServing(client));
        const { answer, error } = await outcomeOf(client);
        expect(error).toBe('destination_blocked');
        expect(net?.dialled.flat()).not.toContain(PRIVATE_ADDRESS);
        return answer;
      }
    );
  });

  it('fails for good when the client cannot be read', async () => {
    const client = await newClient();
    const who = await sessionServing(client);
    const retry = { event: 'RETRY', then: { attempts: 'spent' } };
    appAnswers();

    await walk(
      {
        events: [...SENT, 'FAIL.server', retry, 'FAIL.server'],
        ends: 'failedForGood',
      },
      async () => {
        // A column that only an attempt's read of the client takes.
        await rows(
          'ALTER TABLE oauth_clients RENAME COLUMN backchannel_logout_session_required TO sid_away'
        );
        try {
          await signOut(who);
          const { answer, error } = await outcomeOf(client);
          expect(error).toBe('route_error');
          expect(relyingParty.requests).toHaveLength(0);
          return answer;
        } finally {
          await rows(
            'ALTER TABLE oauth_clients RENAME COLUMN sid_away TO backchannel_logout_session_required'
          );
        }
      }
    );
  });

  it('fails for good when the signer cannot sign the token', async () => {
    const client = await newClient();
    // The client's own algorithm, which the realm holds no key of: the signer signs with no other.
    await rows(
      `UPDATE oauth_clients SET id_token_signed_response_alg = 'ML-DSA-65' WHERE id = $1`,
      [client.id]
    );
    const retry = { event: 'RETRY', then: { attempts: 'spent' } };
    appAnswers();

    await walk(
      {
        events: [...SENT, 'DONE', 'FAIL.server', retry, 'DONE', 'FAIL.server'],
        ends: 'failedForGood',
      },
      async () => {
        await signOut(await sessionServing(client));
        const { answer, error } = await outcomeOf(client);
        expect(error).toBe('route_error');
        expect(relyingParty.requests).toHaveLength(0);
        return answer;
      }
    );
  });

  it('waits for a signer that cannot be reached, and spends no attempt on it', async () => {
    const client = await newClient();
    const who = await sessionServing(client);
    appAnswers(200);
    // What a remote signer throws while the signer role is away.
    signer.fails = Object.assign(
      new Error('the flow test took the signer away'),
      {
        statusCode: 503,
        code: 'TEMPORARILY_UNAVAILABLE',
      }
    );

    try {
      await walk(
        {
          events: [...SENT, 'DONE', 'FAIL.unavailable', 'RETRY'],
          ends: 'delivered',
        },
        async () => {
          await signOut(who);
          await vi.waitFor(async () => {
            // Until the attempt has met the signer, a delivery the fan-out just stored can pass for held:
            // it is due at the fan-out's own clock, which can be past the one read here.
            expect(signer.fails).toBeUndefined();
            const [held] = await rows<{
              attempts: number;
              error: string | null;
            }>(
              `SELECT attempt_count AS attempts, last_error_class AS error FROM event_deliveries
                WHERE destination_id = $1 AND locked_until IS NULL AND next_attempt_at > $2`,
              [client.id, Date.now()]
            );
            expect(held).toEqual({ attempts: 0, error: null });
          }, POLL);
          expect(relyingParty.requests).toHaveLength(0);
          // A held delivery comes due after thirty seconds: here at once.
          await rows(
            'UPDATE event_deliveries SET next_attempt_at = 0 WHERE destination_id = $1',
            [client.id]
          );
          const { answer, attempts } = await outcomeOf(client);
          expect(attempts).toBe(1);
          return answer;
        }
      );
    } finally {
      signer.fails = undefined;
    }
  });

  it('is over when the app answers a redirect', async () => {
    const client = await newClient();
    appAnswers();
    relyingParty.handler = (_request, _body, response) =>
      response
        .writeHead(302, { location: 'https://rp.egress.test/elsewhere' })
        .end();

    await walk(
      {
        events: [...SENT, 'DONE', 'DONE', 'FAIL.blocked'],
        ends: 'destinationRefused',
      },
      async () => {
        await signOut(await sessionServing(client));
        const { answer, attempts } = await outcomeOf(client);
        expect(attempts).toBe(1);
        expect(relyingParty.requests).toHaveLength(1);
        return answer;
      }
    );
  });

  it('is not sent to a URI that is not https', async () => {
    const client = await newClient('http://rp.egress.test/backchannel');
    appAnswers();

    await walk(
      {
        given: { uriForm: 'refused' },
        events: SENT,
        ends: 'destinationRefused',
      },
      async () => {
        await signOut(await sessionServing(client));
        const { answer, attempts } = await outcomeOf(client);
        expect(attempts).toBe(1);
        expect(relyingParty.requests).toHaveLength(0);
        return answer;
      }
    );
  });

  // The fan-out writes no such row, so the row is changed while the app answers the first attempt.
  it.each([
    ['of another realm', 'otherRealm', 'droppedRealmMismatch'],
    ['the event does not name', 'notItsEvent', 'droppedEventNotOffered'],
  ])('is not sent to a client %s', async (_what, clientAtAttempt, ends) => {
    const client = await newClient();
    const other = await newClient(
      APP_URI,
      clientAtAttempt === 'otherRealm'
        ? (
            await app.repositories.realms.create({
              name: `other-${randomUUID()}`,
            })
          ).id
        : realmId
    );
    appAnswers(async () => {
      await rows(
        'UPDATE event_deliveries SET destination_id = $2 WHERE destination_id = $1',
        [client.id, other.id]
      );
      return 500;
    });

    await walk(
      {
        given: { answer: 'unavailable' },
        events: [
          ...SENT,
          'DONE',
          'DONE',
          'DONE',
          { event: 'RETRY', then: { clientAtAttempt } },
        ],
        ends,
      },
      async () => {
        await signOut(await sessionServing(client));
        const { answer } = await outcomeOf(other);
        expect(relyingParty.requests).toHaveLength(1);
        return answer;
      }
    );
  });

  it.each([
    [
      'is gone',
      'gone',
      'droppedClientGone',
      'DELETE FROM oauth_clients WHERE id = $1',
    ],
    [
      'is disabled',
      'inactive',
      'droppedClientInactive',
      'UPDATE oauth_clients SET enabled = false WHERE id = $1',
    ],
    [
      'dropped its URI',
      'uriDropped',
      'droppedNoLogoutUri',
      `UPDATE oauth_clients SET backchannel_logout_uri = NULL, backchannel_logout_uri_source = NULL
        WHERE id = $1`,
    ],
  ])(
    'is not sent again to a client that %s',
    async (_what, clientAtAttempt, ends, change) => {
      const client = await newClient();
      appAnswers(async () => {
        await rows(change, [client.id]);
        return 500;
      });

      await walk(
        {
          given: { answer: 'unavailable' },
          events: [
            ...SENT,
            'DONE',
            'DONE',
            'DONE',
            { event: 'RETRY', then: { clientAtAttempt } },
          ],
          ends,
        },
        async () => {
          await signOut(await sessionServing(client));
          const { answer } = await outcomeOf(client);
          expect(relyingParty.requests).toHaveLength(1);
          return answer;
        }
      );
    }
  );

  it.each([
    [
      'without the sid a client requires',
      true,
      { needsSid: true, sessionSid: 'absent' },
      'droppedSidUnavailable',
      `data = data - 'sid'`,
    ],
    [
      'when it would name nobody',
      false,
      { needsSid: false, sessionSid: 'absent', eventUser: 'none' },
      'droppedEventNotOffered',
      `data = data - 'sid', subject_type = NULL, subject_id = NULL`,
    ],
  ])('is not sent %s', async (_what, needsSid, given, ends, change) => {
    const client = await newClient();
    await rows(
      'UPDATE oauth_clients SET backchannel_logout_session_required = $2 WHERE id = $1',
      [client.id, needsSid]
    );
    const who = await sessionServing(client);
    appAnswers();

    await walk(
      {
        given,
        events: SENT,
        ends,
      },
      async () => {
        await beforeFanOut(async () => {
          await signOut(who);
          // Every session has a sid and a user, so the notice loses them here; the table takes no other change.
          await rows('ALTER TABLE events DISABLE TRIGGER events_no_update');
          await rows(`UPDATE events SET ${change} WHERE client_id = $1`, [
            client.clientId,
          ]);
          await rows('ALTER TABLE events ENABLE TRIGGER events_no_update');
        });
        const { answer } = await outcomeOf(client);
        expect(relyingParty.requests).toHaveLength(0);
        return answer;
      }
    );
  });

  it('is not sent to a client that has no URI any more when the notice is read', async () => {
    const client = await newClient();
    const other = await newClient();
    const who = await sessionServing(client, other);
    appAnswers();

    await walk(
      {
        given: { uriAtFanOut: 'none' },
        events: ['DONE', 'FAN_OUT'],
        ends: 'notSentNoLogoutUri',
      },
      async () => {
        await beforeFanOut(async () => {
          await signOut(who);
          await rows(
            `UPDATE oauth_clients SET backchannel_logout_uri = NULL,
               backchannel_logout_uri_source = NULL WHERE id = $1`,
            [client.id]
          );
        });
        // The session's other app is told, so the fan-out has read the notices of both.
        expect((await outcomeOf(other)).answer.body.delivery).toBe('delivered');
        expect(await noticesOf(who.sid)).toHaveLength(2);
        expect(await deliveriesOf(client)).toEqual([]);
      }
    );
  });

  const noticesOf = (sid: string) =>
    rows(
      `SELECT 1 FROM events WHERE type LIKE '%:user.client_session_ended:%' AND data->>'sid' = $1`,
      [sid]
    );

  it('does not start for a session that served no app with a URI', async () => {
    const who = await sessionServing(await newClient(null));

    await walk(
      { given: { served: 'none' }, events: ['DONE'], ends: 'nothingToNotify' },
      async () => {
        await signOut(who);
        expect(await noticesOf(who.sid)).toEqual([]);
      }
    );
  });

  it('does not start when the end of the session cannot be stored: the session goes on', async () => {
    const who = await sessionServing(await newClient());

    await walk({ events: ['FAIL.server'], ends: 'endFailed' }, async () => {
      await rows('ALTER TABLE session_clients RENAME TO session_clients_away');
      try {
        await expect(revoke(who)).rejects.toThrow();
      } finally {
        await rows(
          'ALTER TABLE session_clients_away RENAME TO session_clients'
        );
      }
      expect(
        await app.sessionService.get({ realmId, sid: who.sid })
      ).not.toBeNull();
      expect(await noticesOf(who.sid)).toEqual([]);
    });
  });
});
