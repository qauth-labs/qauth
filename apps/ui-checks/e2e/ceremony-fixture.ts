/**
 * A fixture realm origin for the checks' own tests of ceremony pages (#572): a password step page
 * that posts to a stub Interaction API on the same origin, the page it signs in to, and the
 * defect pages of fixtures/ceremony/. The fixture password step stands in for the ceremony app's
 * real one until the core beta builds it (#584).
 *
 * The stub keeps the rules a no-JavaScript answer lives with (ADR-019 Decision 6): an answer is
 * a URL-encoded form post from the same origin, carries the current step's CSRF value and step
 * name, gets a new CSRF value, and is answered `303 See Other`: back to the step with its error
 * after a wrong password, on to the signed-in page after the right one. It is not the engine,
 * and holds no flow cookie.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';

import { loadFormContract } from '../src/ceremony.js';
import { UI_CHECKS_ROOT } from '../src/registry.js';

const DIR = join(UI_CHECKS_ROOT, 'fixtures/ceremony');

/** The fixture's interaction id: 32 bytes, base64url, as the contract's ids are. */
export const FIXTURE_INTERACTION =
  'Zml4dHVyZS1wYXNzd29yZC1zdGVwLW9mLTMyLWJ5dGU';

/** The one password the stub takes (fixtures/flows/password.json types it). */
export const FIXTURE_PASSWORD = 'correct horse battery staple';
/** The made-up third party the defect pages reach for; the self-tests answer it themselves. */
export const THIRD_PARTY = 'http://third-party.test';

const PASSWORD_STEP = 'urn:qauth:ia:password:v1-rc.0';
const STEP_PAGE = `/ui/interaction/${FIXTURE_INTERACTION}`;
const ANSWER = `/interaction/v1-rc.0/${FIXTURE_INTERACTION}/answer`;
const ERROR = '<p role="alert">That password is not right. Try again.</p>';
const TYPES: Record<string, string> = {
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
};

/** How the stub answered each post: the outcome, or why it refused the answer. */
export type Answer =
  | 'wrong-password'
  | 'signed-in'
  | 'failed'
  | `refused: ${string}`;

export interface CeremonyFixture {
  /** `http://127.0.0.1:<port>`: the fixture's realm origin. */
  origin: string;
  /** `http://localhost:<port>`: the same server on another origin, where `/ui/leaves` sends. */
  elsewhere: string;
  /** Each answer the stub took, in order. */
  answers: Answer[];
  close(): Promise<void>;
}

export interface CeremonyFixtureOptions {
  /** Changes the password step page as served: removes its action, its CSRF input, … */
  editPasswordPage?: (html: string) => string;
  /** The stub fails every answer: a 500 with a page of its own, heading and all. */
  failAnswers?: boolean;
}

const UNAVAILABLE =
  '<!doctype html><html lang="en"><head><meta charset="utf-8" /><title>Unavailable</title>' +
  '</head><body><main><h1>Unavailable</h1></main></body></html>';

const csrfValue = () => randomBytes(32).toString('base64url');

function send(
  response: ServerResponse,
  status: number,
  type: string,
  body: string
): void {
  response.writeHead(status, {
    'content-type': type,
    'cache-control': 'no-store',
  });
  response.end(body);
}

async function bodyOf(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    size += (chunk as Buffer).length;
    if (size > 16 * 1024) throw new Error('the body is over 16 KiB');
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Starts the fixture on a free loopback port. */
export async function startCeremonyFixture(
  options: CeremonyFixtureOptions = {}
): Promise<CeremonyFixture> {
  const { csrf } = loadFormContract();
  const step = { csrf: csrfValue(), error: false };
  const answers: Answer[] = [];

  const passwordPage = () => {
    const html = readFileSync(join(DIR, 'password.html'), 'utf8')
      .replaceAll('{{interaction}}', FIXTURE_INTERACTION)
      .replaceAll('{{csrf-name}}', csrf.name)
      .replaceAll('{{csrf}}', step.csrf)
      .replaceAll('{{error}}', step.error ? ERROR : '');
    return options.editPasswordPage ? options.editPasswordPage(html) : html;
  };

  const answer = async (request: IncomingMessage, response: ServerResponse) => {
    const refuse = (status: number, why: string) => {
      answers.push(`refused: ${why}`);
      send(response, status, 'text/plain; charset=utf-8', `${why}\n`);
    };
    if (options.failAnswers) {
      answers.push('failed');
      return send(response, 500, 'text/html; charset=utf-8', UNAVAILABLE);
    }
    if (
      request.headers['content-type']?.split(';')[0]?.trim() !==
      'application/x-www-form-urlencoded'
    ) {
      return refuse(415, 'not a URL-encoded form post');
    }
    if (request.headers['sec-fetch-site'] !== 'same-origin') {
      return refuse(403, 'not from the realm origin');
    }
    const fields = new URLSearchParams(await bodyOf(request));
    if (
      fields.getAll(csrf.name).length !== 1 ||
      fields.get(csrf.name) !== step.csrf
    ) {
      return refuse(403, "not the step's CSRF value");
    }
    if (fields.get('type') !== PASSWORD_STEP)
      return refuse(400, 'not an answer to this step');
    // A CSRF value answers one step view once.
    step.csrf = csrfValue();
    const right = fields.get('password') === FIXTURE_PASSWORD;
    step.error = !right;
    answers.push(right ? 'signed-in' : 'wrong-password');
    response.writeHead(303, {
      location: right ? '/ui/signed-in' : STEP_PAGE,
      'cache-control': 'no-store',
    });
    response.end();
  };

  const handle = async (request: IncomingMessage, response: ServerResponse) => {
    const path = new URL(request.url ?? '/', 'http://fixture.invalid').pathname;
    if (request.method === 'POST' && path === ANSWER)
      return answer(request, response);
    if (request.method !== 'GET')
      return send(response, 405, 'text/plain', 'Method not allowed\n');
    if (path === STEP_PAGE)
      return send(response, 200, 'text/html; charset=utf-8', passwordPage());
    if (path === '/ui/leaves') {
      // A page that sends the browser to another origin before it shows anything: this server
      // under another name, so the browser gets there without leaving the machine.
      const elsewhere = `http://localhost:${request.socket.localPort}`;
      response.writeHead(302, { location: `${elsewhere}/ui/signed-in` });
      return response.end();
    }
    const page = /^\/ui\/([a-z][a-z-]*)$/.exec(path)?.[1];
    if (
      page !== undefined &&
      page !== 'password' &&
      existsSync(join(DIR, `${page}.html`))
    ) {
      return send(
        response,
        200,
        'text/html; charset=utf-8',
        readFileSync(join(DIR, `${page}.html`), 'utf8')
      );
    }
    const [, file, extension] =
      /^\/ui\/assets\/([A-Za-z0-9-]+(\.css|\.js))$/.exec(path) ?? [];
    const type = extension === undefined ? undefined : TYPES[extension];
    if (
      file !== undefined &&
      type !== undefined &&
      existsSync(join(DIR, 'assets', file))
    ) {
      return send(
        response,
        200,
        type,
        readFileSync(join(DIR, 'assets', file), 'utf8')
      );
    }
    send(response, 404, 'text/plain', 'Not found\n');
  };

  const server = createServer((request, response) => {
    handle(request, response).catch(() => {
      if (!response.headersSent)
        send(response, 500, 'text/plain', 'The fixture failed\n');
      else response.destroy();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    elsewhere: `http://localhost:${port}`,
    answers,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
