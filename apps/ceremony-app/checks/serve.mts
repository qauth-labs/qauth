/**
 * Serves the built ceremony app for the browser checks of apps/ui-checks
 * (`pages.json`), as a realm origin would: the app behind a front that sets
 * the reference proxy's `/ui/` headers, reading its steps from a stub
 * Interaction API.
 *
 * - `127.0.0.1:4430`, the front: `/ui/*` goes to the app with the browser's
 *   cookies stripped, and every answer gets the Content-Security-Policy,
 *   Referrer-Policy and Cache-Control that `deploy/reference/proxy` sets
 *   (ADR-019 Decision 5); the policies are read from `qauth/realm.conf` and
 *   `nginx.conf` themselves, so the checks run under the policies a
 *   deployment sends: the interaction page's names the challenge host below
 *   as its frame source, as a deployment with a hosted bot challenge's does
 *   (#1021), and `/ui/challenge/` is refused. `/` answers `200`
 *   once the app's own `/health` does, and `503` until then, so Playwright
 *   starts the checks only when the app listens. `/brand/` serves the
 *   realm's logos, which the stub's brand block names, as the realm origin
 *   serves a brand's images.
 * - `127.0.0.1:4431`, the stub Interaction API (`interaction-stub.mts`): the
 *   contract's example interaction is at its identifier step, with more
 *   interactions (a realm with dark mode off, a step with no screen, the
 *   sign-in screens' and the consent's steps and states); any other id has
 *   ended (`410`). The
 *   front sends `/interaction/` to it, as the reference proxy sends it to the
 *   auth server, so a form's post and the sign-in script's reads reach it
 *   from the page's origin; and `/auth/admin-enrolment`, the admin
 *   enrolment's start, which the enrolment page posts its token to (#622),
 *   and `/device`, the verification URI a device shows (#661).
 * - `127.0.0.1:4433`, the client a finished sign-in or consent sends the
 *   browser to, on an origin of its own: one page that says so, or that the
 *   consent was denied.
 * - `127.0.0.1:4434`, the challenge host of a hosted bot challenge (#1021), as
 *   `qauth/challenge.conf` serves it: the app's `/ui/challenge/` and
 *   `/ui/assets/`, with that file's headers and `nginx.conf`'s policy for the
 *   frame document, naming the two providers' script hosts (the checks answer
 *   those scripts with stand-ins) and the front as the one realm origin that
 *   may frame it; nothing else.
 * - `127.0.0.1:4432`, the app: `dist/apps/ceremony-app/server/index.mjs`,
 *   which the command in `pages.json` builds first, with the test locale
 *   `en-XA` installed (`CEREMONY_PSEUDO_LOCALE=on`), so a page registered with
 *   that locale is shown in it. It trusts the front (`CEREMONY_TRUST_PROXY`),
 *   which forwards each browser connection as an address of its own, as the
 *   reference proxy forwards each browser's: every check's page loads come
 *   from 127.0.0.1, and would otherwise share one step-read limit.
 *
 * Node built-ins only, run with Node's type stripping: `node checks/serve.mts`
 * from apps/ceremony-app. It stops the app and its servers on SIGTERM or
 * SIGINT, and exits when the app does.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import {
  createServer,
  type IncomingMessage,
  request as httpRequest,
  type ServerResponse,
} from 'node:http';
import { join } from 'node:path';

import {
  ADMIN_ENROLMENT_START,
  createInteractionStub,
  DARK_LOGO_PATH,
  DEVICE_START,
  LOGO_PATH,
  PAGE_SETTINGS_START,
} from './interaction-stub.mts';

const FRONT_PORT = 4430;
const API_PORT = 4431;
const APP_PORT = 4432;
const CLIENT_PORT = 4433;
const CHALLENGE_PORT = 4434;
const HOST = '127.0.0.1';
const CHALLENGE_ORIGIN = `http://${HOST}:${CHALLENGE_PORT}`;

const WORKSPACE_ROOT = join(import.meta.dirname, '../../..');

/**
 * The policy the reference proxy sends on every `/ui/` answer
 * (`location ^~ /ui/` of `qauth/realm.conf`). `/ui/interaction/*` sends
 * `$qauth_interaction_csp`, the same policy while no bot challenge is set.
 */
function referencePolicy(): string {
  const conf = readFileSync(
    join(WORKSPACE_ROOT, 'deploy/reference/proxy/qauth/realm.conf'),
    'utf8'
  );
  const block = conf.slice(conf.indexOf('location ^~ /ui/ {'));
  const policy = /add_header Content-Security-Policy "([^"]+)" always;/.exec(
    block
  )?.[1];
  if (policy === undefined)
    throw new Error('realm.conf sets no policy on /ui/');
  return policy;
}

/**
 * The values `site/bot-challenge.conf` would name for the front and the challenge host, as
 * `nginx.conf` puts them in its policies once checked: the challenge host's origin, the
 * providers' script hosts (those `src/enhance/challenge-frame.js` loads Turnstile's and
 * hCaptcha's scripts from) and the front as the realm origin that may frame the challenge host.
 * nginx checks for https; the checks run on http, so these are put in unchecked.
 */
const SITE_VALUES: Readonly<Record<string, string>> = {
  $qauth_bot_challenge_frame_source: CHALLENGE_ORIGIN,
  $qauth_bot_challenge_sources:
    'https://challenges.cloudflare.com https://hcaptcha.com https://*.hcaptcha.com',
  $qauth_bot_challenge_ancestors: `http://${HOST}:${FRONT_PORT}`,
};

/** The `default` policy of `nginx.conf`'s map that sets `variable`, with {@link SITE_VALUES} in it. */
function nginxPolicy(variable: string): string {
  const conf = readFileSync(
    join(WORKSPACE_ROOT, 'deploy/reference/proxy/nginx.conf'),
    'utf8'
  );
  const block = new RegExp(`map [^{\\n]+ \\$${variable} \\{([^}]+)\\}`).exec(
    conf
  )?.[1];
  const value = /default\s+"([^"]+)";/.exec(block ?? '')?.[1];
  if (value === undefined)
    throw new Error(`nginx.conf sets no default ${variable}`);
  return value.replace(/\$qauth_[a-z_]+/g, (name) => {
    const named = SITE_VALUES[name];
    if (named === undefined) {
      throw new Error(
        `${variable} names ${name}, which the front does not set`
      );
    }
    return named;
  });
}

/** The headers `qauth/challenge.conf` adds in its location for `location`. */
function challengeHeaders(location: string): {
  policy: string | undefined;
  referrer: string;
} {
  const conf = readFileSync(
    join(WORKSPACE_ROOT, 'deploy/reference/proxy/qauth/challenge.conf'),
    'utf8'
  );
  const start = conf.indexOf(`location ${location} {`);
  if (start === -1)
    throw new Error(`challenge.conf has no location ${location}`);
  const block = conf.slice(start, conf.indexOf('\n}', start));
  const referrer = /add_header Referrer-Policy "([^"]+)" always;/.exec(
    block
  )?.[1];
  if (referrer === undefined)
    throw new Error(`challenge.conf sets no Referrer-Policy on ${location}`);
  return {
    policy: /add_header Content-Security-Policy "([^"]+)" always;/.exec(
      block
    )?.[1],
    referrer,
  };
}

/** `$qauth_ui_cache_control` of the reference proxy's nginx.conf. */
const HASHED_ASSET =
  /^\/ui\/assets\/(?:[A-Za-z0-9._-]+-)?[A-Za-z0-9_-]{8,}\.(?:js|mjs|css|woff2|woff|svg|png|jpg|jpeg|gif|webp|avif|ico)$/;

function cacheControlOf(
  method: string,
  path: string,
  status: number,
  setsCookie: boolean
): string {
  const cacheable =
    (method === 'GET' || method === 'HEAD') &&
    (status === 200 || status === 304) &&
    !setsCookie &&
    HASHED_ASSET.test(path);
  return cacheable ? 'public, max-age=31536000, immutable' : 'no-store';
}

const policy = referencePolicy();
/** The interaction page's policy (`$qauth_interaction_csp`), with the challenge host named. */
const interactionPolicy = nginxPolicy('qauth_interaction_csp');
/** The challenge host's frame document and static files. */
const frameDocument = {
  ...challengeHeaders('= /ui/challenge/'),
  policy: nginxPolicy('qauth_challenge_csp'),
};
const frameAssets = challengeHeaders('^~ /ui/assets/');

/** A logo of shapes alone, so it draws the same on every machine: `ink` on no background. */
const logo = (ink: string) =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="160" height="40" viewBox="0 0 160 40">` +
  `<rect x="2" y="6" width="28" height="28" rx="6" fill="${ink}"/>` +
  `<rect x="40" y="12" width="110" height="6" rx="3" fill="${ink}"/>` +
  `<rect x="40" y="24" width="70" height="4" rx="2" fill="${ink}" opacity="0.6"/></svg>`;

/** The realm's logos, by path: dark ink for light mode, light ink for dark mode. */
const LOGOS: ReadonlyMap<string, string> = new Map([
  [LOGO_PATH, logo('#1c1917')],
  [DARK_LOGO_PATH, logo('#f5f5f4')],
]);

const api = createInteractionStub();

const app = spawn(
  process.execPath,
  ['../../dist/apps/ceremony-app/server/index.mjs'],
  {
    cwd: join(import.meta.dirname, '..'),
    env: {
      ...process.env,
      PORT: String(APP_PORT),
      HOST,
      INTERACTION_API_URL: `http://${HOST}:${API_PORT}`,
      // The test locale, for the page pages.json registers in it.
      CEREMONY_PSEUDO_LOCALE: 'on',
      CEREMONY_TRUST_PROXY: HOST,
      // The challenge host a hosted bot challenge's frame comes from (#1021).
      CEREMONY_CHALLENGE_ORIGIN: CHALLENGE_ORIGIN,
    },
    stdio: ['ignore', 'inherit', 'inherit'],
  }
);

/**
 * The address the front forwards for a browser connection: one of
 * 198.18.0.0/15 (RFC 2544's benchmarking range), by the connection's port, so
 * each connection is a browser of its own to the app's step-read limit and
 * the reads of one page's loads count together.
 */
function browserAddress(request: IncomingMessage): string {
  const port = request.socket.remotePort ?? 0;
  return `198.18.${(port >> 8) & 0xff}.${port & 0xff}`;
}

/**
 * The request's headers for the app: the browser's, without its cookies and
 * with the front's own `X-Forwarded-For`, as the reference proxy sets it.
 */
function forwardedHeaders(
  request: IncomingMessage
): Record<string, string | string[]> {
  const headers: Record<string, string | string[]> = {};
  for (const [name, value] of Object.entries(request.headers)) {
    if (
      value !== undefined &&
      name !== 'cookie' &&
      !name.startsWith('x-forwarded-')
    ) {
      headers[name] = value;
    }
  }
  headers['x-forwarded-for'] = browserAddress(request);
  return headers;
}

const front = createServer((request, response) => {
  const path = new URL(request.url ?? '/', `http://${HOST}`).pathname;
  if (path === '/') {
    const probe = httpRequest(
      { host: HOST, port: APP_PORT, path: '/health' },
      (answer) => {
        answer.resume();
        const up = answer.statusCode === 200;
        response.writeHead(up ? 200 : 503, {
          'content-type': 'text/plain; charset=utf-8',
        });
        response.end(
          up
            ? 'The ceremony app, for the browser checks: its pages are under /ui/.\n'
            : 'The ceremony app is not ready.\n'
        );
      }
    );
    probe.on('error', () => {
      response.writeHead(503, { 'content-type': 'text/plain; charset=utf-8' });
      response.end('The ceremony app is not listening yet.\n');
    });
    probe.end();
    return;
  }
  const brandImage = LOGOS.get(path);
  if (brandImage !== undefined) {
    response.writeHead(200, {
      'content-type': 'image/svg+xml',
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'",
    });
    response.end(brandImage);
    return;
  }
  if (
    path.startsWith('/interaction/') ||
    path === ADMIN_ENROLMENT_START ||
    path === DEVICE_START ||
    path === PAGE_SETTINGS_START
  ) {
    // The Interaction API, the admin enrolment's start (#622) and the device code entry's (#661),
    // as the reference proxy routes them to the auth server; and the stub's own start of a
    // sign-in with a realm's page settings (#1599).
    const toApi = httpRequest(
      {
        host: HOST,
        port: API_PORT,
        method: request.method,
        path: request.url,
        headers: request.headers,
      },
      (answer) => {
        response.writeHead(answer.statusCode ?? 502, answer.headers);
        answer.pipe(response);
      }
    );
    toApi.on('error', () => {
      response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
      response.end('The stub Interaction API did not answer.\n');
    });
    request.pipe(toApi);
    return;
  }
  // The challenge host's alone (qauth/realm.conf).
  if (!path.startsWith('/ui/') || path.startsWith('/ui/challenge/')) {
    notFound(response);
    return;
  }
  toApp(request, response, path, {
    policy: path.startsWith('/ui/interaction/') ? interactionPolicy : policy,
    referrer: 'no-referrer',
  });
});

function notFound(response: ServerResponse): void {
  response.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
  response.end('Not found.\n');
}

/**
 * Sends `request` to the app with the browser's cookies stripped, and its answer back with
 * `headers` in place of the app's, no cookie, and the reference proxy's Cache-Control, or
 * `no-store` with `noStore`.
 */
function toApp(
  request: IncomingMessage,
  response: ServerResponse,
  path: string,
  headers: { policy: string; referrer: string; noStore?: boolean }
): void {
  const upstream = httpRequest(
    {
      host: HOST,
      port: APP_PORT,
      method: request.method,
      path: request.url,
      headers: forwardedHeaders(request),
    },
    (answer) => {
      const sent = { ...answer.headers };
      const setsCookie = sent['set-cookie'] !== undefined;
      delete sent['set-cookie'];
      sent['content-security-policy'] = headers.policy;
      sent['referrer-policy'] = headers.referrer;
      sent['cache-control'] = headers.noStore
        ? 'no-store'
        : cacheControlOf(
            request.method ?? 'GET',
            path,
            answer.statusCode ?? 502,
            setsCookie
          );
      response.writeHead(answer.statusCode ?? 502, sent);
      answer.pipe(response);
    }
  );
  upstream.on('error', () => {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The ceremony app did not answer.\n');
  });
  request.pipe(upstream);
}

/** The challenge host (qauth/challenge.conf): the frame document and the app's static files. */
const challengeHost = createServer((request, response) => {
  const path = new URL(request.url ?? '/', `http://${HOST}`).pathname;
  if (path === '/ui/challenge/') {
    toApp(request, response, path, { ...frameDocument, noStore: true });
  } else if (
    path.startsWith('/ui/assets/') &&
    frameAssets.policy !== undefined
  ) {
    toApp(request, response, path, {
      policy: frameAssets.policy,
      referrer: frameAssets.referrer,
    });
  } else {
    notFound(response);
  }
});

/**
 * The client a finished sign-in sends the browser to: a page that says so, and
 * nothing else; or, for a denied consent (`error=access_denied`), that it was
 * denied.
 */
const client = createServer((request, response) => {
  const denied =
    new URL(request.url ?? '/', `http://${HOST}`).searchParams.get('error') ===
    'access_denied';
  response.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy': "default-src 'none'",
  });
  response.end(
    `<!DOCTYPE html><html lang="en"><title>Example client</title><h1>${
      denied
        ? 'The example client was denied access'
        : 'Signed in to the example client'
    }</h1></html>`
  );
});

// A replay's engine is far away and keeps its connections between walks. Node
// closes an idle one after some seconds, and a request sent before the engine
// hears of it is lost, so these stay open for longer than a walk takes.
const IDLE_LIMIT = 10 * 60_000;
for (const server of [api, front, client, challengeHost])
  server.keepAliveTimeout = IDLE_LIMIT;

api.listen(API_PORT, HOST);
front.listen(FRONT_PORT, HOST);
client.listen(CLIENT_PORT, HOST);
challengeHost.listen(CHALLENGE_PORT, HOST);

function closeServers(): void {
  for (const server of [api, front, client, challengeHost]) {
    server.close();
    server.closeAllConnections();
  }
}

function stop(code: number): void {
  app.kill('SIGTERM');
  closeServers();
  process.exitCode = code;
}

process.on('SIGTERM', () => stop(0));
process.on('SIGINT', () => stop(0));
app.on('exit', (code) => {
  closeServers();
  process.exitCode ??= code ?? 1;
});
