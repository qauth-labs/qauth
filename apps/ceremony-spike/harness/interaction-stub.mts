/**
 * A tiny stand-in for the auth server's Interaction API (#616), enough for the
 * spike's ceremony: identifier, then password, then the redirect to the
 * client; and a wallet QR wait. It keeps the contract's shapes and the rules
 * the stack has to live with: the step read needs only the id and carries no
 * personal data; an answer needs the realm origin, the flow cookie and the
 * step's CSRF value; a form post gets `303 See Other` to the ceremony page or
 * to the client (ADR-019 Decision 6). It is not the engine and checks nothing
 * else. Never use it outside the spike.
 */
import { randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';

import {
  CEREMONY_PAGE_PREFIX,
  FLOW_COOKIE_NAME,
  IDENTIFIER_STEP,
  INTERACTION_API_PREFIX,
  PASSWORD_STEP,
  WALLET_STEP,
} from '../src/contract.ts';

/** The one password the stub accepts. */
export const STUB_PASSWORD = 'correct horse battery staple';

interface Interaction {
  readonly id: string;
  readonly flow: string;
  csrf: string;
  step: string;
  loginHint?: string;
  error?: string;
  finished?: string;
  walletComplete?: boolean;
}

export interface StubOptions {
  /** The realm origins the proxies serve: an answer must come from one. */
  readonly realmOrigins: readonly string[];
  /** The client's origin: the redirect after success goes there. */
  readonly clientOrigin: string;
}

/** One step read the stub answered, for the checks: did it carry a cookie? */
export interface StepReadLog {
  readonly interactionId: string;
  readonly withCookie: boolean;
}

const random = (bytes: number) => randomBytes(bytes).toString('base64url');

function json(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
  });
  response.end(JSON.stringify(body));
}

function problem(response: ServerResponse, status: number): void {
  response.writeHead(status, {
    'content-type': 'application/problem+json',
    'cache-control': 'no-store',
  });
  response.end(JSON.stringify({ type: 'about:blank', status }));
}

function seeOther(
  response: ServerResponse,
  location: string,
  cookie?: string
): void {
  response.writeHead(303, {
    location,
    'cache-control': 'no-store',
    ...(cookie === undefined ? {} : { 'set-cookie': cookie }),
  });
  response.end();
}

function cookieOf(request: IncomingMessage, name: string): string | undefined {
  for (const pair of (request.headers.cookie ?? '').split(';')) {
    const [key, ...value] = pair.trim().split('=');
    if (key === name) return value.join('=');
  }
  return undefined;
}

async function bodyOf(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    size += (chunk as Buffer).length;
    if (size > 16 * 1024) throw new Error('body too large');
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** The request handler of the stub, and what the checks read back from it. */
export function createInteractionStub(options: StubOptions) {
  const interactions = new Map<string, Interaction>();
  const stepReads: StepReadLog[] = [];

  /** The same-origin rule of an answer: `Sec-Fetch-Site`, else `Origin`. */
  function fromRealmOrigin(request: IncomingMessage): boolean {
    const site = request.headers['sec-fetch-site'];
    if (site !== undefined) return site === 'same-origin';
    const origin = request.headers.origin;
    return origin !== undefined && options.realmOrigins.includes(origin);
  }

  function holdsFlow(
    request: IncomingMessage,
    interaction: Interaction
  ): boolean {
    return cookieOf(request, FLOW_COOKIE_NAME) === interaction.flow;
  }

  function stepRead(interaction: Interaction) {
    return {
      step: interaction.step,
      ...(interaction.error === undefined ? {} : { error: interaction.error }),
      alternatives: [],
      params: {},
      csrf: interaction.csrf,
      brand: { font: 'system', darkMode: 'enabled' },
      formAction: options.clientOrigin,
      expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
    };
  }

  function finish(interaction: Interaction): string {
    const code = random(24);
    interaction.finished = `${options.clientOrigin}/callback?code=${code}&state=spike`;
    return interaction.finished;
  }

  async function answer(
    request: IncomingMessage,
    response: ServerResponse,
    interaction: Interaction
  ): Promise<void> {
    if (
      request.headers['content-type']?.split(';')[0] !==
      'application/x-www-form-urlencoded'
    ) {
      problem(response, 415);
      return;
    }
    const fields = new URLSearchParams(await bodyOf(request));
    if (
      !fromRealmOrigin(request) ||
      !holdsFlow(request, interaction) ||
      fields.get('csrf') !== interaction.csrf
    ) {
      problem(response, 403);
      return;
    }
    if (
      fields.get('type') !== interaction.step ||
      interaction.finished !== undefined
    ) {
      problem(response, 400);
      return;
    }
    const page = `${CEREMONY_PAGE_PREFIX}${interaction.id}`;
    // A CSRF value answers one step once: every answer gets a new one.
    interaction.csrf = random(32);
    if (interaction.step === IDENTIFIER_STEP) {
      const loginHint = fields.get('login_hint') ?? '';
      if (loginHint === '') {
        problem(response, 400);
        return;
      }
      interaction.loginHint = loginHint;
      interaction.step = PASSWORD_STEP;
      seeOther(response, page);
      return;
    }
    if (interaction.step === PASSWORD_STEP) {
      if (fields.get('password') === STUB_PASSWORD) {
        seeOther(response, finish(interaction));
        return;
      }
      interaction.error = 'invalid_credentials';
      seeOther(response, page);
      return;
    }
    problem(response, 400);
  }

  async function handle(
    request: IncomingMessage,
    response: ServerResponse
  ): Promise<void> {
    const url = new URL(request.url ?? '/', 'http://stub.invalid');
    const path = url.pathname;

    if (request.method === 'GET' && path === '/authorize') {
      const wallet = url.searchParams.get('start') === 'wallet';
      const interaction: Interaction = {
        id: random(32),
        flow: random(32),
        csrf: random(32),
        step: wallet ? WALLET_STEP : IDENTIFIER_STEP,
      };
      interactions.set(interaction.id, interaction);
      seeOther(
        response,
        wallet
          ? `/ui/wallet/${interaction.id}`
          : `${CEREMONY_PAGE_PREFIX}${interaction.id}`,
        `${FLOW_COOKIE_NAME}=${interaction.flow}; Path=/; Secure; HttpOnly; SameSite=Lax`
      );
      return;
    }

    if (request.method === 'POST' && path === '/stub/echo') {
      json(
        response,
        200,
        Object.fromEntries(new URLSearchParams(await bodyOf(request)))
      );
      return;
    }

    const wallet = /^\/stub\/wallet\/([A-Za-z0-9_-]{43})\/complete$/.exec(path);
    if (request.method === 'POST' && wallet) {
      const interaction = interactions.get(wallet[1] ?? '');
      if (!interaction) return problem(response, 404);
      interaction.walletComplete = true;
      finish(interaction);
      json(response, 200, { ok: true });
      return;
    }

    if (request.method === 'GET' && path === '/stub/step-reads') {
      json(response, 200, stepReads);
      return;
    }

    const match = new RegExp(
      `^${INTERACTION_API_PREFIX.replace('.', '\\.')}/([A-Za-z0-9_-]{43})(/answer|/personal|/wallet-status)?$`
    ).exec(path);
    const interaction = match ? interactions.get(match[1] ?? '') : undefined;
    if (!match || !interaction) {
      problem(response, 404);
      return;
    }
    const operation = match[2];
    if (request.method === 'GET' && operation === undefined) {
      stepReads.push({
        interactionId: interaction.id,
        withCookie: request.headers.cookie !== undefined,
      });
      if (interaction.finished !== undefined && !interaction.walletComplete)
        return problem(response, 404);
      json(response, 200, stepRead(interaction));
      return;
    }
    if (request.method === 'GET' && operation === '/personal') {
      if (
        request.headers['sec-fetch-site'] === 'cross-site' ||
        !holdsFlow(request, interaction)
      ) {
        return problem(response, 403);
      }
      json(response, 200, {
        step: interaction.step,
        // StepPersonalData: the current step's data under its step name.
        data:
          interaction.loginHint === undefined
            ? {}
            : { [interaction.step]: { identifier: interaction.loginHint } },
      });
      return;
    }
    if (request.method === 'GET' && operation === '/wallet-status') {
      if (!holdsFlow(request, interaction)) return problem(response, 403);
      json(
        response,
        200,
        interaction.walletComplete
          ? { status: 'complete', redirect_to: interaction.finished }
          : { status: 'pending' }
      );
      return;
    }
    if (request.method === 'POST' && operation === '/answer') {
      await answer(request, response, interaction);
      return;
    }
    problem(response, 405);
  }

  return {
    stepReads,
    handler: (request: IncomingMessage, response: ServerResponse): void => {
      handle(request, response).catch(() => {
        if (!response.headersSent) problem(response, 500);
        else response.destroy();
      });
    },
  };
}

/** The client app the redirect after success lands on, on its own origin. */
export function clientHandler(
  request: IncomingMessage,
  response: ServerResponse
): void {
  const url = new URL(request.url ?? '/', 'http://client.invalid');
  if (url.pathname !== '/callback') {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  response.end(
    `<!doctype html><title>Client</title><h1>Signed in to the client</h1><p id="code">${
      url.searchParams.has('code') ? 'code received' : 'no code'
    }</p>`
  );
}
