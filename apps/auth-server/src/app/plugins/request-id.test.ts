import { Writable } from 'node:stream';

import Fastify, { type FastifyInstance, LogController } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/** The one variable the plugin reads, which a test may set to another name. */
const env = vi.hoisted(() => ({ REQUEST_ID_HEADER: 'x-request-id' }));
vi.mock('../../config/env', () => ({ env }));

import {
  answerFrameworkError,
  answerRouteNotFound,
  answerUnknownRouteBeforeBody,
} from '../helpers/request-bounds';
import { callerRequestId, requestIdPlugin } from './request-id';

const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** Every character an id may have, repeated to `length`. */
function allowedId(length: number): string {
  const allowed = Array.from({ length: 0x7e - 0x21 + 1 }, (_, i) =>
    String.fromCharCode(0x21 + i)
  )
    .filter((character) => !'"<>'.includes(character))
    .join('');
  return allowed.repeat(Math.ceil(length / allowed.length)).slice(0, length);
}

/** The log lines of the running server, parsed. */
let lines: Record<string, unknown>[];
let app: FastifyInstance | undefined;

/**
 * A server that takes, logs and echoes the request id as `main.ts` composes
 * the public one, which starts as it is imported; `main.invariants.test.ts`
 * pins that `main.ts` does the same. The root answers an unknown path and what
 * the router refuses; the plugin runs in the app's scope.
 */
async function buildServer(): Promise<FastifyInstance> {
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      for (const line of chunk.toString().split('\n').filter(Boolean)) {
        lines.push(JSON.parse(line) as Record<string, unknown>);
      }
      callback();
    },
  });
  const server = Fastify({
    logger: { level: 'info', stream },
    requestIdHeader: false,
    logController: new LogController({ requestIdLogLabel: 'reqId' }),
    genReqId: callerRequestId(env.REQUEST_ID_HEADER),
    frameworkErrors: answerFrameworkError,
  });
  server.decorate('requestIdEchoHeader', env.REQUEST_ID_HEADER);
  server.setNotFoundHandler(answerRouteNotFound);
  server.addHook('onRequest', answerUnknownRouteBeforeBody);
  await server.register(async (scope) => {
    await scope.register(requestIdPlugin);
    scope.get('/items/:id', async () => ({ ok: true }));
  });
  return server;
}

/** The ids of the request log lines, each once. */
function loggedIds(): unknown[] {
  return [
    ...new Set(
      lines.filter((line) => 'reqId' in line).map((line) => line['reqId'])
    ),
  ];
}

beforeEach(() => {
  env.REQUEST_ID_HEADER = 'x-request-id';
  lines = [];
});

afterEach(async () => {
  await app?.close();
  app = undefined;
});

describe('the request id of the public listener (#1863)', () => {
  it('takes an id of 128 allowed characters, in the answer and in the log line', async () => {
    app = await buildServer();
    const sent = allowedId(128);

    const response = await app.inject({
      method: 'GET',
      url: '/items/1',
      headers: { 'x-request-id': sent },
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['x-request-id']).toBe(sent);
    expect(loggedIds()).toEqual([sent]);
  });

  it.each([
    ['of 129 characters', allowedId(129)],
    ['with a space', 'trace 1'],
    ['with a double quote', 'trace"1'],
    ['with an angle bracket', 'trace<1>'],
    ['with a character outside ASCII', 'trace-é'],
    ['that is empty', ''],
  ])(
    'replaces an id %s by a UUID, in the answer and in the log line',
    async (_case, sent) => {
      app = await buildServer();

      const response = await app.inject({
        method: 'GET',
        url: '/items/1',
        headers: { 'x-request-id': sent },
      });

      expect(response.statusCode).toBe(200);
      const id = response.headers['x-request-id'];
      expect(id).toMatch(UUID);
      expect(loggedIds()).toEqual([id]);
    }
  );

  it('makes a UUID for a request without the header, another for each', async () => {
    app = await buildServer();

    const first = await app.inject({ method: 'GET', url: '/items/1' });
    const second = await app.inject({ method: 'GET', url: '/items/1' });

    const ids = [first, second].map(
      (response) => response.headers['x-request-id']
    );
    expect(ids[0]).toMatch(UUID);
    expect(ids[1]).toMatch(UUID);
    expect(ids[0]).not.toBe(ids[1]);
    expect(loggedIds()).toEqual(ids);
  });

  it('reads and writes only the header REQUEST_ID_HEADER names', async () => {
    env.REQUEST_ID_HEADER = 'X-Correlation-Id';
    app = await buildServer();

    const named = await app.inject({
      method: 'GET',
      url: '/items/1',
      headers: { 'x-correlation-id': 'trace-1', 'x-request-id': 'trace-2' },
    });
    expect(named.headers['x-correlation-id']).toBe('trace-1');
    expect(named.headers).not.toHaveProperty('x-request-id');
    expect(loggedIds()).toEqual(['trace-1']);

    const other = await app.inject({
      method: 'GET',
      url: '/items/1',
      headers: { 'x-request-id': 'trace-3' },
    });
    expect(other.headers['x-correlation-id']).toMatch(UUID);
    expect(other.headers).not.toHaveProperty('x-request-id');
  });

  it.each([
    ['the 404 of an unknown path', '/nope', 404],
    ['the 400 of a path the router refuses', '/items/%E0%A4%A', 400],
  ])(
    'echoes on %s the id its trace_id names, taken or made',
    async (_case, url, status) => {
      app = await buildServer();

      const taken = await app.inject({
        method: 'GET',
        url,
        headers: { 'x-request-id': 'trace-1' },
      });
      expect(taken.statusCode).toBe(status);
      expect(taken.headers['x-request-id']).toBe('trace-1');
      expect(taken.json()).toMatchObject({ trace_id: 'trace-1' });

      const made = await app.inject({
        method: 'GET',
        url,
        headers: { 'x-request-id': 'x'.repeat(129) },
      });
      expect(made.statusCode).toBe(status);
      expect(made.headers['x-request-id']).toMatch(UUID);
      expect(made.json()).toMatchObject({
        trace_id: made.headers['x-request-id'],
      });
      expect(loggedIds()).toEqual(['trace-1', made.headers['x-request-id']]);
    }
  );
});
