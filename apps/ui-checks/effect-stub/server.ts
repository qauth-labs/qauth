/**
 * The effect stub (#566): a small API server the app under test is pointed at, which answers each
 * action of a domain graph in one of three modes, so that a replay can check the screens a real
 * server passes too fast or never shows:
 *
 * - `ok`, the default: the example of the entity the action returns;
 * - `fail`: a problem document, of one of the action's refusals or of a server that broke;
 * - `hold`: no answer, until the request is released.
 *
 * It is a server, not a route in the browser, because the consoles call their API from their own
 * server, where no browser sees the call.
 *
 * The modes are set over HTTP under `/__effect-stub/`, which `control.ts` speaks for a binding.
 * A request no action answers goes to `upstream` where one is given, such as the fake realm an app
 * signs in to, and is a 404 otherwise. For tests on this machine only: it listens on loopback and
 * asks nobody who they are.
 */
import { EventEmitter, once } from 'node:events';
import { mkdirSync, writeFileSync } from 'node:fs';
import {
  createServer,
  type IncomingMessage,
  request as httpRequest,
  type ServerResponse,
  STATUS_CODES,
} from 'node:http';
import type { AddressInfo } from 'node:net';
import { dirname } from 'node:path';

import { z } from 'zod';

import type { Domain, Operation } from './operations.ts';

/** The port a binding's commands look for the stub at. */
export const EFFECT_STUB_PORT = 4470;
const HOST = '127.0.0.1';
const CONTROL_PREFIX = '/__effect-stub/';
/** The code of a failure no refusal of the action names: a server that broke. delurio's word for it. */
export const SERVER_ERROR = '5xx';
/** How long a release waits for the request it is to release, which the app may still be sending. */
const RELEASE_WAIT_MS = 10_000;
const CONTROL_BODY_BYTES = 16 * 1024;

const outcomeSchema = z.discriminatedUnion('mode', [
  z.strictObject({ mode: z.literal('ok') }),
  z.strictObject({
    mode: z.literal('fail'),
    code: z.string().default(SERVER_ERROR),
  }),
]);
const modeSchema = z.discriminatedUnion('mode', [
  ...outcomeSchema.options,
  z.strictObject({ mode: z.literal('hold') }),
]);
const setSchema = z.strictObject({ action: z.string(), to: modeSchema });
const releaseSchema = z.strictObject({
  action: z.string().optional(),
  as: outcomeSchema,
});

export type Outcome = z.infer<typeof outcomeSchema>;
export type Mode = z.infer<typeof modeSchema>;

/** A control request the stub cannot do, with the status it answers. */
export class ControlError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface EffectStubOptions {
  readonly domains: readonly Domain[];
  /** 0 takes a free one. */
  readonly port: number;
  /** The origin a request that is no action's goes to, such as `http://127.0.0.1:4442`. */
  readonly upstream?: string | undefined;
  readonly releaseWaitMs?: number;
}

export interface EffectStub {
  /** `http://127.0.0.1:<port>`: what the app under test is pointed at. */
  readonly origin: string;
  /** The first example of each entity, for a binding's `data`. */
  readonly examples: Readonly<Record<string, unknown>>;
  /**
   * Sets how an action answers from now on. A request of it that is held is answered so too, or
   * dropped where the mode is `hold` again: it is an earlier walk's.
   */
  set(action: string, mode: Mode): void;
  /**
   * Answers what is held, of one action or of any, and leaves the mode as it is, so the next
   * request is held again. Waits for the request where it has not arrived yet.
   */
  release(as: Outcome, action?: string): Promise<void>;
  close(): Promise<void>;
}

/** Writes the examples to the file the shared binding's `data` names (graphs/bindings/effects.binding.yaml). */
export function writeExamples(stub: EffectStub, file: string): void {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify({ examples: stub.examples }, null, 2));
}

/** Whether a request's path is an action's, whose `{id}` is one segment of any value. */
function matches(template: string, path: string): boolean {
  const segments = path.split('/');
  const wanted = template.split('/');
  return (
    segments.length === wanted.length &&
    wanted.every((want, at) =>
      want.startsWith('{') ? segments[at] !== '' : segments[at] === want
    )
  );
}

function sendJson(
  response: ServerResponse,
  status: number,
  body: unknown,
  type: string
): void {
  response
    .writeHead(status, { 'content-type': type, 'cache-control': 'no-store' })
    .end(JSON.stringify(body));
}

/** An error as QAuth answers one (RFC 9457, docs.qauth.dev/reference/problem-types). */
function sendProblem(
  response: ServerResponse,
  status: number,
  code: string,
  detail?: string
) {
  const problem = {
    type: `https://docs.qauth.dev/reference/problem-types/#${code.replaceAll('_', '-')}`,
    title: STATUS_CODES[status],
    status,
    code,
    ...(detail === undefined ? {} : { detail }),
    trace_id: 'effect-stub',
  };
  sendJson(response, status, problem, 'application/problem+json');
}

function answer(
  response: ServerResponse,
  operation: Operation,
  outcome: Outcome
): void {
  if (outcome.mode === 'fail') {
    const refusal = operation.refusals.get(outcome.code);
    if (refusal === undefined) sendProblem(response, 500, 'internal_error');
    else sendProblem(response, refusal, outcome.code);
  } else if (operation.success === undefined) {
    const detail = `the domain has no example of what ${operation.id} returns`;
    sendProblem(response, 501, 'not_implemented', detail);
  } else if (operation.success.body === undefined) {
    response
      .writeHead(operation.success.status, { 'cache-control': 'no-store' })
      .end();
  } else {
    sendJson(
      response,
      operation.success.status,
      operation.success.body,
      'application/json'
    );
  }
}

function forward(
  request: IncomingMessage,
  response: ServerResponse,
  upstream: URL
): void {
  const { method, url: path, headers } = request;
  const { hostname: host, port } = upstream;
  const sent = httpRequest(
    { host, port, method, path, headers },
    (answered) => {
      response.writeHead(answered.statusCode ?? 502, answered.headers);
      answered.pipe(response);
    }
  );
  sent.on('error', () => {
    if (response.headersSent) response.destroy();
    else
      sendProblem(response, 502, 'bad_gateway', 'the upstream did not answer');
  });
  request.pipe(sent);
}

async function jsonOf(request: IncomingMessage): Promise<unknown> {
  // A page of another origin can post a form here, not JSON: the browser asks first, and gets a 404.
  if (request.headers['content-type'] !== 'application/json') {
    throw new ControlError(415, 'the body must be application/json');
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > CONTROL_BODY_BYTES)
      throw new ControlError(413, 'the body is over 16 KiB');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch (cause) {
    throw new ControlError(
      400,
      `the body is not JSON: ${(cause as Error).message}`
    );
  }
}

function parsed<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  if (!result.success)
    throw new ControlError(400, z.prettifyError(result.error));
  return result.data;
}

interface Held {
  readonly operation: Operation;
  readonly response: ServerResponse;
}

export async function startEffectStub(
  options: EffectStubOptions
): Promise<EffectStub> {
  const operations = new Map<string, Operation>();
  for (const operation of options.domains.flatMap(
    (domain) => domain.operations
  )) {
    if (operations.has(operation.id))
      throw new Error(`two domains have ${operation.id}`);
    operations.set(operation.id, operation);
  }
  // A path written out goes before one with a parameter: /consents/count before /consents/{id}.
  const routes = [...operations.values()].sort(
    (a, b) => a.path.split('{').length - b.path.split('{').length
  );
  const upstream =
    options.upstream === undefined ? undefined : new URL(options.upstream);
  if (upstream !== undefined && upstream.protocol !== 'http:') {
    throw new Error(
      `the upstream must be an http address: ${options.upstream}`
    );
  }

  const modes = new Map<string, Mode>();
  const held = new Set<Held>();
  const arrivals = new EventEmitter();

  const operationOf = (action: string): Operation => {
    const operation = operations.get(action);
    if (operation === undefined) {
      const known = [...operations.keys()].join(', ') || 'none';
      throw new ControlError(
        404,
        `no action with a route is named ${action}; there are: ${known}`
      );
    }
    return operation;
  };
  const holdOutcome = (operation: Operation, outcome: Mode) => {
    if (outcome.mode !== 'fail' || outcome.code === SERVER_ERROR) return;
    if (!operation.refusals.has(outcome.code)) {
      const known = [...operation.refusals.keys(), SERVER_ERROR].join(', ');
      throw new ControlError(
        400,
        `${operation.id} does not refuse with ${outcome.code}; it can fail with: ${known}`
      );
    }
  };
  const heldOf = (action?: string) =>
    [...held].filter(
      ({ operation }) => action === undefined || operation.id === action
    );

  function set(action: string, mode: Mode): void {
    const operation = operationOf(action);
    holdOutcome(operation, mode);
    modes.set(action, mode);
    for (const request of heldOf(action)) {
      held.delete(request);
      if (mode.mode === 'hold') request.response.destroy();
      else answer(request.response, operation, mode);
    }
  }

  async function release(as: Outcome, action?: string): Promise<void> {
    if (action !== undefined) operationOf(action);
    const signal = AbortSignal.timeout(
      options.releaseWaitMs ?? RELEASE_WAIT_MS
    );
    while (heldOf(action).length === 0) {
      try {
        await once(arrivals, 'held', { signal });
      } catch {
        throw new ControlError(
          409,
          `no request ${action ? `of ${action} ` : ''}is held`
        );
      }
    }
    const requests = heldOf(action);
    for (const { operation } of requests) holdOutcome(operation, as);
    for (const request of requests) {
      held.delete(request);
      answer(request.response, request.operation, as);
    }
  }

  async function control(
    request: IncomingMessage,
    response: ServerResponse,
    command: string
  ) {
    try {
      if (request.method === 'POST' && command === 'set') {
        const { action, to } = parsed(setSchema, await jsonOf(request));
        set(action, to);
      } else if (request.method === 'POST' && command === 'release') {
        const { action, as } = parsed(releaseSchema, await jsonOf(request));
        await release(as, action);
      } else {
        throw new ControlError(404, 'the stub takes POST set and POST release');
      }
      response.writeHead(204).end();
    } catch (error) {
      if (!(error instanceof ControlError)) throw error;
      sendProblem(response, error.status, 'effect_stub', error.message);
    }
  }

  const server = createServer((request, response) => {
    const path = (request.url ?? '/').split('?', 1)[0] ?? '/';
    if (path.startsWith(CONTROL_PREFIX)) {
      control(request, response, path.slice(CONTROL_PREFIX.length)).catch(() =>
        response.destroy()
      );
      return;
    }
    const operation = routes.find(
      (route) => route.method === request.method && matches(route.path, path)
    );
    if (operation === undefined) {
      if (upstream !== undefined) forward(request, response, upstream);
      else
        sendProblem(
          response,
          404,
          'not_found',
          `no action answers ${request.method} ${path}`
        );
      return;
    }
    request.resume();
    const mode = modes.get(operation.id) ?? { mode: 'ok' };
    if (mode.mode !== 'hold') {
      answer(response, operation, mode);
      return;
    }
    const waiting: Held = { operation, response };
    held.add(waiting);
    response.on('close', () => held.delete(waiting));
    arrivals.emit('held');
  });

  server.listen(options.port, HOST);
  await once(server, 'listening');
  return {
    origin: `http://${HOST}:${(server.address() as AddressInfo).port}`,
    examples: Object.assign(
      {},
      ...options.domains.map((domain) => domain.examples)
    ),
    set,
    release,
    close: async () => {
      server.close();
      server.closeAllConnections();
      await once(server, 'close');
    },
  };
}
