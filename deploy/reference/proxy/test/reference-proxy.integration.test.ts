/**
 * The reference reverse proxy (#482, ADR-019 Decisions 1, 5 and 8), end to end.
 *
 * Runs the shipped configuration, unchanged, in the nginx image: `nginx.conf`,
 * `qauth/` and the example `site/` files, which name the upstreams
 * `auth-server:3000` and `ceremony-app:3000` and the realm hosts
 * `auth.example.com` and `login.example.org`. Two stub upstreams stand behind
 * it under those names (`stub-upstream.mjs`): each echoes the request it
 * received and logs a line per request, so a test can prove what reached
 * which side, and that a refused request reached neither. The certificate is
 * a throwaway one, made with `openssl` for this run and mounted as files.
 *
 * A second proxy runs the same rules with a copy of `site/` whose
 * `bot-challenge.conf` sets up a hosted bot challenge (#643, #1021): a
 * challenge host the realm's interaction page frames, the provider's script
 * hosts on that host alone, and values that try to add a directive. A third
 * one's `realms.conf` sets a limit of its own on the requests a client may
 * have open, and restores the client's address from `X-Forwarded-For`, so a
 * test can be any client (#1861). `site-0.4.0/` is `site/` as 0.4.0 shipped it.
 *
 * Needs Docker and `openssl`. Locally the suite skips without them; on CI it
 * fails instead, as the other container suites do.
 */
import { execFile } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import type { IncomingHttpHeaders } from 'node:http';
import { type ClientHttp2Session, connect as http2Connect } from 'node:http2';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { connect as tlsConnect, type ConnectionOptions } from 'node:tls';
import { promisify } from 'node:util';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { NGINX_IMAGE, NODE_IMAGE } from './images';

const run = promisify(execFile);

/** The realm hosts `site/realms.conf` names. */
const REALM_HOSTS = ['auth.example.com', 'login.example.org'] as const;
const [REALM_HOST] = REALM_HOSTS;
const UNKNOWN_HOST = 'unknown.example.net';

/** The policy `qauth/realm.conf` puts on every /ui/* answer. */
const REFERENCE_CSP =
  "default-src 'self'; base-uri 'self'; script-src 'self'; style-src 'self'; " +
  "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'self'; " +
  "object-src 'none'; frame-ancestors 'none'";
const IMMUTABLE = 'public, max-age=31536000, immutable';

/** The challenge host the second proxy's `site/bot-challenge.conf` sets up (#1021). */
const CHALLENGE_HOST = 'challenge.example.net';
const CHALLENGE_ORIGIN = `https://${CHALLENGE_HOST}`;
/** Challenge hosts whose provider hosts or realm origins are dropped, or missing. */
const BROKEN_CHALLENGE_HOSTS = [
  'hosts-injected.example.net',
  'parents-injected.example.net',
  'no-parents.example.net',
] as const;
/** The provider's script hosts, named for {@link CHALLENGE_HOST} (#643). */
const PROVIDER_HOSTS =
  'https://challenges.example.net https://*.captcha.example.net:8443';
/** The interaction page's policy on the second proxy, for {@link REALM_HOST}: one frame source. */
const HOSTED_INTERACTION_CSP =
  "default-src 'self'; base-uri 'self'; script-src 'self'; style-src 'self'; " +
  "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'self'; " +
  `object-src 'none'; frame-src ${CHALLENGE_ORIGIN}; frame-ancestors 'none'`;
/** The challenge document's policy, on {@link CHALLENGE_HOST}: the provider's hosts, framed by the realm. */
const CHALLENGE_CSP =
  `default-src 'none'; base-uri 'none'; script-src 'self' ${PROVIDER_HOSTS}; ` +
  `style-src 'self' ${PROVIDER_HOSTS}; img-src 'self' data:; connect-src ${PROVIDER_HOSTS}; ` +
  `frame-src ${PROVIDER_HOSTS}; form-action 'none'; object-src 'none'; ` +
  `frame-ancestors https://${REALM_HOSTS[0]}`;
/** The policy of the ceremony app's static files on the challenge host. */
const CHALLENGE_ASSET_CSP =
  "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
/** The hosted challenge's frame document, as the ceremony app serves it. */
const CHALLENGE_FRAME = '/ui/challenge/';
/**
 * The second proxy's `site/bot-challenge.conf`: a challenge host for one realm host and an
 * injection for the other; the provider's hosts and the realm origins for the challenge host, and
 * an injection or a gap for each other challenge host. The realm host's line in the provider
 * hosts' map is a #643 site's, which named them per realm host: it must reach no realm page.
 */
const HOSTED_CHALLENGE_SITE = `map $host $qauth_bot_challenge_frame {
    ${REALM_HOSTS[0]}  "${CHALLENGE_ORIGIN}";
    ${REALM_HOSTS[1]}  "${CHALLENGE_ORIGIN}; script-src *";
    default  "";
}

map $host $qauth_bot_challenge_hosts {
    ${REALM_HOSTS[0]}  "${PROVIDER_HOSTS}";
    ${CHALLENGE_HOST}  "${PROVIDER_HOSTS}";
    ${BROKEN_CHALLENGE_HOSTS[0]}  "https://challenges.example.net; script-src *";
    ${BROKEN_CHALLENGE_HOSTS[1]}  "${PROVIDER_HOSTS}";
    ${BROKEN_CHALLENGE_HOSTS[2]}  "${PROVIDER_HOSTS}";
    default  "";
}

map $host $qauth_bot_challenge_parents {
    ${CHALLENGE_HOST}  "https://${REALM_HOSTS[0]}";
    ${BROKEN_CHALLENGE_HOSTS[0]}  "https://${REALM_HOSTS[0]}";
    ${BROKEN_CHALLENGE_HOSTS[1]}  "https://${REALM_HOSTS[0]}; script-src *";
    default  "";
}

server {
    listen 443 ssl;
    http2 on;
    server_name ${CHALLENGE_HOST} ${BROKEN_CHALLENGE_HOSTS.join(' ')};

    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;

    include /etc/nginx/qauth/challenge.conf;
}
`;
/** How many requests one client may have open at once (#1861, `nginx.conf`). */
const CLIENT_LIMIT = 256;
/** The limit the third proxy's `site/realms.conf` sets in its place. */
const SITE_LIMIT = 2;
/** The seconds a client has for a header and for a pause in a body (`nginx.conf`). */
const CLIENT_TIMEOUT_S = 20;

/** An interaction page, as the authorization endpoint sends a browser to it. */
const INTERACTION_PAGE = `/ui/interaction/${'A'.repeat(43)}`;

/** A QAuth session cookie and the wallet flow's binder cookie. */
const QAUTH_COOKIES =
  '__Host-qauth_session=s3ss10n; __Host-qauth_wallet_flow=fl0w';

const PROXY_ROOT = join(import.meta.dirname, '..');

function isCiLane(): boolean {
  const ci = process.env['CI'];
  if (ci === undefined || ci === '') return false;
  return ci !== '0' && ci.toLowerCase() !== 'false';
}

/** True when Docker and openssl are here; on CI, their absence is an error. */
async function prerequisitesOrSkip(): Promise<boolean> {
  const missing: string[] = [];
  await run('docker', ['version', '--format', '{{.Server.Version}}']).catch(
    () => missing.push('a reachable Docker daemon')
  );
  await run('openssl', ['version']).catch(() => missing.push('openssl'));
  if (missing.length === 0) return true;
  if (isCiLane()) {
    throw new Error(
      `The reference proxy suite needs ${missing.join(' and ')}, and must never skip on CI.`
    );
  }
  return false;
}

async function docker(...args: string[]): Promise<string> {
  const { stdout } = await run('docker', args, { maxBuffer: 16 * 1024 * 1024 });
  return stdout.trim();
}

/** stdout and stderr of a container, for a log check or a failure message. */
async function logsOf(container: string): Promise<string> {
  const { stdout, stderr } = await run('docker', ['logs', container], {
    maxBuffer: 16 * 1024 * 1024,
  });
  return stdout + stderr;
}

async function until(
  what: string,
  check: () => Promise<boolean>,
  timeoutMs = 60_000
) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await check().catch(() => false)) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

interface ProxyResponse {
  status: number;
  headers: IncomingHttpHeaders;
  rawHeaders: string[];
  body: string;
  /** The `X-Test-Marker` the request carried, to look for in the stub logs. */
  marker: string;
}

/** What a stub received, from its echo. */
interface Echo {
  upstream: 'auth-server' | 'ceremony-app';
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
}

interface Stack {
  port: number;
  /** The second proxy's port: the same rules, a site that sets up a hosted bot challenge. */
  hostedChallengePort: number;
  /** The third proxy's port: the same rules, a site that sets {@link SITE_LIMIT}. */
  siteLimitPort: number;
  ca: string;
  containers: {
    proxy: string;
    siteLimitProxy: string;
    authServer: string;
    ceremonyApp: string;
  };
}

let stack: Stack | undefined;
let prerequisites = false;
let workDir: string | undefined;
let network: string | undefined;
const started: string[] = [];

/**
 * Send one request through the proxy over TLS. The client sends the request
 * target exactly as given: Node does not normalise it.
 */
function send(
  path: string,
  options: {
    host?: string;
    method?: string;
    headers?: Record<string, string>;
    port?: number;
  } = {}
): Promise<ProxyResponse> {
  if (stack === undefined) throw new Error('the stack is not running');
  const { ca } = stack;
  const port = options.port ?? stack.port;
  const host = options.host ?? REALM_HOST;
  const hostname = host.replace(/:\d+$/, '').toLowerCase();
  const knownHost = [...REALM_HOSTS, CHALLENGE_HOST].includes(hostname);
  const marker = randomUUID();
  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      {
        host: '127.0.0.1',
        port,
        method: options.method ?? 'GET',
        path,
        // SNI names the host, as a browser would; an IP address gets none.
        ...(isIP(hostname) === 0 ? { servername: hostname } : {}),
        ca,
        // The throwaway certificate names the realm hosts and the challenge host only.
        ...(knownHost ? {} : { checkServerIdentity: () => undefined }),
        agent: false,
        headers: { host, 'x-test-marker': marker, ...options.headers },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            rawHeaders: res.rawHeaders,
            body: Buffer.concat(chunks).toString('utf8'),
            marker,
          })
        );
        res.on('error', reject);
      }
    );
    req.on('error', reject);
    req.end();
  });
}

/** Open an HTTP/2 connection to a proxy, as a browser does. */
function openHttp2(port: number): ClientHttp2Session {
  if (stack === undefined) throw new Error('the stack is not running');
  const session = http2Connect(`https://127.0.0.1:${port}`, {
    servername: REALM_HOST,
    ca: stack.ca,
  });
  // A failed connection fails each of its requests, which report it.
  session.on('error', () => undefined);
  return session;
}

/** Send one GET over an open HTTP/2 connection, as a stream of its own. */
function sendOver(
  session: ClientHttp2Session,
  path: string,
  headers: Record<string, string | string[]> = {}
): Promise<ProxyResponse> {
  const marker = randomUUID();
  return new Promise((resolve, reject) => {
    const stream = session.request({
      ':method': 'GET',
      ':path': path,
      ':authority': REALM_HOST,
      'x-test-marker': marker,
      ...headers,
    });
    let status = 0;
    let responseHeaders: IncomingHttpHeaders = {};
    const chunks: Buffer[] = [];
    stream.on('response', (received) => {
      status = Number(received[':status']);
      responseHeaders = received as IncomingHttpHeaders;
    });
    stream.on('data', (chunk: Buffer) => chunks.push(chunk));
    stream.on('end', () =>
      resolve({
        status,
        headers: responseHeaders,
        rawHeaders: [],
        body: Buffer.concat(chunks).toString('utf8'),
        marker,
      })
    );
    stream.on('error', reject);
    stream.end();
  });
}

/**
 * Send one GET through the proxy over an HTTP/2 connection of its own, with
 * the cookies as separate `cookie` fields (RFC 9113 §8.2.3 lets a client split
 * them, and browsers do).
 */
async function sendHttp2(
  path: string,
  cookies: string[]
): Promise<ProxyResponse> {
  if (stack === undefined) throw new Error('the stack is not running');
  const session = openHttp2(stack.port);
  try {
    return await sendOver(session, path, { cookie: cookies });
  } finally {
    session.close();
  }
}

/**
 * Send one GET to a proxy's container from the auth server stub's, and resolve
 * with its status. Every request of this process reaches nginx from one
 * address, the network's gateway; this one comes from another.
 */
async function statusFromAnotherAddress(
  proxy: string,
  path: string,
  headers: Record<string, string> = {}
): Promise<number> {
  if (stack === undefined) throw new Error('the stack is not running');
  const options = {
    host: await docker(
      'inspect',
      '--format',
      '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
      proxy
    ),
    path,
    servername: REALM_HOST,
    ca: stack.ca,
    headers: { host: REALM_HOST, ...headers },
  };
  const status = await docker(
    'exec',
    stack.containers.authServer,
    'node',
    '-e',
    "require('node:https').get(JSON.parse(process.argv[1]), (response) => { console.log(response.statusCode); response.resume(); })",
    JSON.stringify(options)
  );
  return Number(status);
}

/** Resolves once the auth server stub holds `count` requests under `name`. */
async function untilHeld(name: string, count: number): Promise<void> {
  if (stack === undefined) throw new Error('the stack is not running');
  const { authServer } = stack.containers;
  await until(
    `${count} open requests`,
    async () =>
      (await logsOf(authServer)).split(`"held":"${name}"`).length - 1 === count,
    30_000
  );
}

/**
 * Open a TLS connection to the proxy, send `start`, then `more` every three
 * seconds, and resolve with what came back and the seconds until the proxy
 * closed it.
 */
function sendSlowly(
  start: string,
  more = ''
): Promise<{ seconds: number; received: string }> {
  if (stack === undefined) throw new Error('the stack is not running');
  const { port, ca } = stack;
  return new Promise((resolve, reject) => {
    const socket = tlsConnect({
      host: '127.0.0.1',
      port,
      servername: REALM_HOST,
      ca,
    });
    let startedAt = 0;
    let timer: NodeJS.Timeout | undefined;
    let received = '';
    socket.once('secureConnect', () => {
      startedAt = Date.now();
      socket.write(start);
      if (more !== '') timer = setInterval(() => socket.write(more), 3_000);
    });
    socket.on('data', (chunk: Buffer) => (received += chunk.toString('utf8')));
    // Once connected, an error is a write that crossed the proxy's close.
    socket.on('error', (error) => {
      if (startedAt === 0) reject(error);
    });
    socket.once('close', () => {
      clearInterval(timer);
      resolve({ seconds: (Date.now() - startedAt) / 1_000, received });
    });
  });
}

/**
 * Open one TLS connection to the proxy as a client with `options`, and
 * resolve with the key exchange group the handshake negotiated, read on the
 * client side (Node reports it there only).
 */
function handshake(options: ConnectionOptions): Promise<string | undefined> {
  if (stack === undefined) throw new Error('the stack is not running');
  const { port, ca } = stack;
  return new Promise((resolve, reject) => {
    const socket = tlsConnect({
      host: '127.0.0.1',
      port,
      servername: REALM_HOST,
      ca,
      ...options,
    });
    socket.once('secureConnect', () => {
      const info = socket.getEphemeralKeyInfo() as { name?: string } | null;
      socket.end();
      resolve(info?.name);
    });
    socket.once('error', reject);
  });
}

/** The stub's echo; fails when the answer did not come from a stub. */
function echoOf(response: ProxyResponse): Echo {
  expect(response.headers['x-stub-upstream'], response.body).toBeDefined();
  return JSON.parse(response.body) as Echo;
}

/** Every value of one response header, in order, as sent. */
function headerValues(response: ProxyResponse, name: string): string[] {
  const values: string[] = [];
  for (let i = 0; i < response.rawHeaders.length; i += 2) {
    const value = response.rawHeaders[i + 1];
    if (value !== undefined && response.rawHeaders[i]?.toLowerCase() === name)
      values.push(value);
  }
  return values;
}

/** Asserts the proxy answered by itself: no stub answered or logged the request. */
async function expectReachedNeitherStub(
  response: ProxyResponse
): Promise<void> {
  if (stack === undefined) throw new Error('the stack is not running');
  expect(response.headers['x-stub-upstream']).toBeUndefined();
  const { authServer, ceremonyApp } = stack.containers;
  expect(await logsOf(authServer)).not.toContain(response.marker);
  expect(await logsOf(ceremonyApp)).not.toContain(response.marker);
}

async function startStub(
  name: 'auth-server' | 'ceremony-app'
): Promise<string> {
  if (network === undefined) throw new Error('no network');
  const container = await docker(
    'run',
    '--detach',
    '--label',
    'qauth-test=reference-proxy',
    '--network',
    network,
    '--network-alias',
    name,
    '--env',
    `STUB_NAME=${name}`,
    // Both send weak headers: the ceremony app's must be replaced, and the
    // auth server's must pass untouched.
    '--env',
    'STUB_WEAK=1',
    '--volume',
    `${join(PROXY_ROOT, 'test', 'stub-upstream.mjs')}:/stub/stub-upstream.mjs:ro`,
    NODE_IMAGE,
    'node',
    '/stub/stub-upstream.mjs'
  );
  started.push(container);
  await until(`the ${name} stub`, async () =>
    (await logsOf(container)).includes('"listening"')
  );
  return container;
}

beforeAll(async () => {
  prerequisites = await prerequisitesOrSkip();
  if (!prerequisites) return;

  workDir = await mkdtemp(join(tmpdir(), 'qauth-reference-proxy-'));
  const certs = join(workDir, 'certs');
  await mkdir(certs);
  await run('openssl', [
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:P-256',
    '-nodes',
    '-days',
    '1',
    '-subj',
    `/CN=${REALM_HOST}`,
    '-addext',
    `subjectAltName=${[...REALM_HOSTS, CHALLENGE_HOST].map((host) => `DNS:${host}`).join(',')}`,
    '-keyout',
    join(certs, 'privkey.pem'),
    '-out',
    join(certs, 'fullchain.pem'),
  ]);

  network = `qauth-reference-proxy-${randomBytes(4).toString('hex')}`;
  await docker(
    'network',
    'create',
    '--label',
    'qauth-test=reference-proxy',
    network
  );

  // nginx resolves the upstream names once, at start, so the stubs come first.
  const [authServer, ceremonyApp] = await Promise.all([
    startStub('auth-server'),
    startStub('ceremony-app'),
  ]);

  /** The shipped rules in front of the stubs, with the site files of `site`; its port. */
  const startProxy = async (
    site: string
  ): Promise<{ container: string; port: number }> => {
    if (network === undefined) throw new Error('no network');
    const container = await docker(
      'run',
      '--detach',
      '--label',
      'qauth-test=reference-proxy',
      '--network',
      network,
      '--publish',
      '127.0.0.1::443',
      '--volume',
      `${join(PROXY_ROOT, 'nginx.conf')}:/etc/nginx/nginx.conf:ro`,
      '--volume',
      `${join(PROXY_ROOT, 'qauth')}:/etc/nginx/qauth:ro`,
      '--volume',
      `${site}:/etc/nginx/site:ro`,
      '--volume',
      `${certs}:/etc/nginx/certs:ro`,
      NGINX_IMAGE
    );
    started.push(container);
    const published = await docker('port', container, '443/tcp');
    return {
      container,
      port: Number(published.split('\n')[0]?.split(':').pop()),
    };
  };

  // The second proxy's site: the shipped one, with a hosted bot challenge.
  const hostedSite = join(workDir, 'site');
  await cp(join(PROXY_ROOT, 'site'), hostedSite, { recursive: true });
  await writeFile(
    join(hostedSite, 'bot-challenge.conf'),
    HOSTED_CHALLENGE_SITE
  );

  // The third proxy's site: the shipped one, with a limit of its own, behind
  // a hop that names each client.
  const limitedSite = join(workDir, 'site-limited');
  await cp(join(PROXY_ROOT, 'site'), limitedSite, { recursive: true });
  const realms = await readFile(join(limitedSite, 'realms.conf'), 'utf8');
  const include = '    include /etc/nginx/qauth/realm.conf;\n';
  if (!realms.includes(include))
    throw new Error('site/realms.conf no longer includes qauth/realm.conf');
  await writeFile(
    join(limitedSite, 'realms.conf'),
    `set_real_ip_from 0.0.0.0/0;\nreal_ip_header X-Forwarded-For;\n${realms.replace(
      include,
      `    limit_conn qauth_client_requests ${SITE_LIMIT};\n${include}`
    )}`
  );

  const [proxy, hostedProxy, limitedProxy] = await Promise.all([
    startProxy(join(PROXY_ROOT, 'site')),
    startProxy(hostedSite),
    startProxy(limitedSite),
  ]);
  stack = {
    port: proxy.port,
    hostedChallengePort: hostedProxy.port,
    siteLimitPort: limitedProxy.port,
    ca: await readFile(join(certs, 'fullchain.pem'), 'utf8'),
    containers: {
      proxy: proxy.container,
      siteLimitProxy: limitedProxy.container,
      authServer,
      ceremonyApp,
    },
  };

  for (const { container, port } of [proxy, hostedProxy, limitedProxy]) {
    try {
      await until('the proxy', async () => {
        const response = await send('/health', { port });
        return (
          response.status === 200 &&
          response.headers['x-stub-upstream'] === 'auth-server'
        );
      });
    } catch (error) {
      const state = await docker(
        'inspect',
        '--format',
        '{{json .State}}',
        container
      ).catch(() => '');
      throw new Error(
        `${String(error)}\n--- proxy state ---\n${state}\n--- proxy log ---\n${await logsOf(container)}`,
        { cause: error }
      );
    }
  }
}, 300_000);

afterAll(async () => {
  if (started.length > 0)
    await docker('rm', '--force', ...started).catch(() => undefined);
  if (network !== undefined)
    await docker('network', 'rm', network).catch(() => undefined);
  if (workDir !== undefined)
    await rm(workDir, { recursive: true, force: true });
});

describe('the reference proxy (#482)', () => {
  describe('the TLS key exchange (#1188)', () => {
    it('negotiates X25519MLKEM768 with a client that offers it', async () => {
      if (!prerequisites) return;
      // As a browser does: both key shares, the hybrid one first.
      expect(await handshake({ ecdhCurve: '*X25519MLKEM768:*X25519' })).toBe(
        'X25519MLKEM768'
      );
      expect(await handshake({ ecdhCurve: 'X25519MLKEM768' })).toBe(
        'X25519MLKEM768'
      );
    });

    it('asks again for X25519MLKEM768 from a client that supports it but sent another key share first', async () => {
      if (!prerequisites) return;
      // Both shares, the classical one first: the server's order decides.
      expect(await handshake({ ecdhCurve: '*X25519:*X25519MLKEM768' })).toBe(
        'X25519MLKEM768'
      );
      // Only an X25519 share: the hybrid group's own tuple makes nginx ask
      // again (HelloRetryRequest) instead of settling for X25519.
      expect(await handshake({ ecdhCurve: 'X25519:X25519MLKEM768' })).toBe(
        'X25519MLKEM768'
      );
    });

    it('still serves a classical client, over X25519 or P-256', async () => {
      if (!prerequisites) return;
      expect(await handshake({ ecdhCurve: 'X25519' })).toBe('X25519');
      expect(
        await handshake({ ecdhCurve: 'P-256', maxVersion: 'TLSv1.2' })
      ).toBe('prime256v1');
    });
  });

  describe('routing', () => {
    it.each(REALM_HOSTS)(
      'sends %s to the auth server with its cookies',
      async (host) => {
        if (!prerequisites) return;
        const response = await send('/oauth/token', {
          host,
          method: 'POST',
          headers: { cookie: QAUTH_COOKIES },
        });

        const echo = echoOf(response);
        expect(echo.upstream).toBe('auth-server');
        expect(echo.method).toBe('POST');
        expect(echo.url).toBe('/oauth/token');
        expect(echo.headers.host).toBe(host);
        expect(echo.headers.cookie).toBe(QAUTH_COOKIES);
      }
    );

    it.each(REALM_HOSTS)(
      'sends /ui/* on %s to the ceremony app with no Cookie header',
      async (host) => {
        if (!prerequisites) return;
        const response = await send('/ui/login?interaction=abc', {
          host,
          headers: { cookie: QAUTH_COOKIES },
        });

        const echo = echoOf(response);
        expect(echo.upstream).toBe('ceremony-app');
        expect(echo.url).toBe('/ui/login?interaction=abc');
        expect(echo.headers.host).toBe(host);
        expect(echo.headers).not.toHaveProperty('cookie');
      }
    );

    it('strips cookies sent over HTTP/2 as separate fields, and passes them to the auth server', async () => {
      if (!prerequisites) return;
      const cookies = [
        '__Host-qauth_session=s3ss10n',
        '__Host-qauth_wallet_flow=fl0w',
      ];

      const ui = echoOf(await sendHttp2('/ui/login', cookies));
      expect(ui.upstream).toBe('ceremony-app');
      expect(ui.headers).not.toHaveProperty('cookie');

      const auth = echoOf(await sendHttp2('/oauth/authorize', cookies));
      expect(auth.upstream).toBe('auth-server');
      expect(auth.headers.cookie).toBe(cookies.join('; '));
    });

    it('matches a realm host case-insensitively and without its port', async () => {
      if (!prerequisites) return;
      const echo = echoOf(
        await send('/oauth/token', { host: 'AUTH.Example.com:443' })
      );

      expect(echo.upstream).toBe('auth-server');
      expect(echo.headers.host).toBe(REALM_HOST);
    });

    it.each([
      '//ui/login',
      '/ui/../ui/login',
      '/%75i/login',
      '/ui//login',
      '/ui/./login',
      '/oauth/../ui/login',
      '/%2E/ui/login',
    ])(
      'routes %s on its normalised path to the ceremony app, with no Cookie header',
      async (path) => {
        if (!prerequisites) return;
        const echo = echoOf(
          await send(path, { headers: { cookie: QAUTH_COOKIES } })
        );

        expect(echo.upstream).toBe('ceremony-app');
        expect(echo.url).toBe('/ui/login');
        expect(echo.headers).not.toHaveProperty('cookie');
      }
    );

    it.each(['/ui/%2E%2E/oauth/token', '//oauth//token', '/%6Fauth/token'])(
      'routes %s on its normalised path to the auth server',
      async (path) => {
        if (!prerequisites) return;
        const echo = echoOf(await send(path));

        expect(echo.upstream).toBe('auth-server');
        expect(echo.url).toBe('/oauth/token');
      }
    );

    it.each([
      '/ui%2Flogin',
      '/ui%2flogin',
      '/UI/login',
      '/Ui/login',
      '/%55I/login',
      '/ui;x/login',
      '/ui%3Bx/login',
      '/ui',
      '/UI',
      '/x/..%2Fui/login',
      '/ui/..%2Foauth/token',
      '/oauth%2Ftoken',
      '/ui\\login',
      '/oauth/..\\ui/login',
      '/ui/..%5Coauth/token',
      '/ui/..%5coauth/token',
    ])(
      'answers %s with 404 from the proxy, reaching neither stub',
      async (path) => {
        if (!prerequisites) return;
        const response = await send(path, {
          headers: { cookie: QAUTH_COOKIES },
        });

        expect(response.status).toBe(404);
        await expectReachedNeitherStub(response);
      }
    );
  });

  describe('the /ui/* response headers', () => {
    it.each(['200', '302', '404', '500'])(
      'replaces a weak CSP, Cache-Control: public and the Referrer-Policy on a %s answer',
      async (status) => {
        if (!prerequisites) return;
        const response = await send('/ui/login', {
          headers: { 'x-stub-status': status },
        });

        expect(response.status).toBe(Number(status));
        expect(response.headers['x-stub-upstream']).toBe('ceremony-app');
        expect(headerValues(response, 'content-security-policy')).toEqual([
          REFERENCE_CSP,
        ]);
        expect(headerValues(response, 'referrer-policy')).toEqual([
          'no-referrer',
        ]);
        expect(headerValues(response, 'cache-control')).toEqual(['no-store']);
      }
    );

    it('allows scripts from the realm origin only and no framing', async () => {
      if (!prerequisites) return;
      const [policy] = headerValues(
        await send('/ui/login'),
        'content-security-policy'
      );
      const directives = new Map(
        (policy ?? '').split(';').map((directive) => {
          const [name, ...sources] = directive.trim().split(/\s+/);
          return [name, sources] as const;
        })
      );

      expect(directives.get('script-src')).toEqual(["'self'"]);
      expect(directives.get('default-src')).toEqual(["'self'"]);
      expect(directives.get('frame-ancestors')).toEqual(["'none'"]);
    });

    it('sets the same headers on an answer the proxy makes itself', async () => {
      if (!prerequisites) return;
      // The stub closes the connection, so nginx answers 502 on its own.
      const response = await send('/ui/login', {
        headers: { 'x-stub-hang-up': '1' },
      });

      expect(response.status).toBe(502);
      expect(response.headers['x-stub-upstream']).toBeUndefined();
      expect(headerValues(response, 'content-security-policy')).toEqual([
        REFERENCE_CSP,
      ]);
      expect(headerValues(response, 'referrer-policy')).toEqual([
        'no-referrer',
      ]);
      expect(headerValues(response, 'cache-control')).toEqual(['no-store']);
    });

    it('leaves the auth server answers alone', async () => {
      if (!prerequisites) return;
      const response = await send('/oauth/token', { method: 'POST' });

      expect(response.headers['x-stub-upstream']).toBe('auth-server');
      expect(headerValues(response, 'content-security-policy')).toEqual([
        "script-src * 'unsafe-inline' 'unsafe-eval'",
      ]);
      expect(headerValues(response, 'cache-control')).toEqual([
        'public, max-age=3600',
      ]);
    });

    // Rule 13 (#666): a native app's backend reads the next step of its
    // sign-in from the authorization challenge endpoint's 403, a throttle and
    // the handle to retry with from its 429, and the error from its 400. The
    // proxy hands each back as the auth server sent it.
    it.each(['400', '403', '429'])(
      "passes the authorization challenge endpoint's %s through unchanged",
      async (status) => {
        if (!prerequisites) return;
        const response = await send('/oauth/authorize-challenge', {
          method: 'POST',
          headers: { 'x-stub-status': status },
        });

        expect(response.status).toBe(Number(status));
        expect(headerValues(response, 'content-type')).toEqual([
          'application/json',
        ]);
        // The stub's own Cache-Control, as it sent it: the proxy neither
        // replaces nor adds one on this path.
        expect(headerValues(response, 'cache-control')).toEqual([
          'public, max-age=3600',
        ]);
        expect(echoOf(response)).toMatchObject({
          upstream: 'auth-server',
          method: 'POST',
          url: '/oauth/authorize-challenge',
        });
      }
    );

    it.each([
      ['the ceremony app', '/ui/login', 'ceremony-app', '/oauth/authorize'],
      ['the auth server', '/oauth/authorize', 'auth-server', '/ui/login'],
    ] as const)(
      'ignores an X-Accel-Redirect from %s',
      async (_side, path, upstream, target) => {
        if (!prerequisites || stack === undefined) return;
        const response = await send(path, {
          headers: { cookie: QAUTH_COOKIES, 'x-stub-accel-redirect': target },
        });

        expect(response.status).toBe(200);
        expect(echoOf(response).upstream).toBe(upstream);
        expect(response.headers).not.toHaveProperty('x-accel-redirect');
        const other =
          upstream === 'ceremony-app'
            ? stack.containers.authServer
            : stack.containers.ceremonyApp;
        expect(await logsOf(other)).not.toContain(response.marker);
        if (upstream === 'ceremony-app') {
          expect(headerValues(response, 'content-security-policy')).toEqual([
            REFERENCE_CSP,
          ]);
          expect(headerValues(response, 'cache-control')).toEqual(['no-store']);
        }
      }
    );

    it.each(['GET', 'HEAD'])(
      'lets a cache keep a content-hashed asset answered to a %s',
      async (method) => {
        if (!prerequisites) return;
        const response = await send('/ui/assets/index-BxY2abcd.js', { method });

        expect(response.headers['x-stub-upstream']).toBe('ceremony-app');
        expect(headerValues(response, 'cache-control')).toEqual([IMMUTABLE]);
        expect(headerValues(response, 'content-security-policy')).toEqual([
          REFERENCE_CSP,
        ]);
      }
    );

    // The stylesheet and fonts of the pages the auth server renders (#472,
    // apps/auth-server/src/app/helpers/ui-assets.ts) are outside /ui/: they go
    // to the auth server with every other path, and its Cache-Control passes
    // through as it sent it (the stub's, here), never the /ui/* one.
    it.each([
      '/assets/ui/qauth-1a2b3c4d.css',
      '/assets/ui/dm-sans-latin-wght-normal-1a2b3c4d.woff2',
    ])(
      "sends the auth server's page asset %s to the auth server",
      async (path) => {
        if (!prerequisites || stack === undefined) return;
        const response = await send(path);

        expect(response.status).toBe(200);
        expect(echoOf(response).upstream).toBe('auth-server');
        expect(echoOf(response).url).toBe(path);
        expect(headerValues(response, 'cache-control')).toEqual([
          'public, max-age=3600',
        ]);
        expect(await logsOf(stack.containers.ceremonyApp)).not.toContain(
          response.marker
        );
      }
    );

    it.each([
      ['a POST', '/ui/assets/index-BxY2abcd.js', { method: 'POST' }],
      [
        'a 404',
        '/ui/assets/index-BxY2abcd.js',
        { headers: { 'x-stub-status': '404' } },
      ],
      [
        'an answer that sets a cookie',
        '/ui/assets/index-BxY2abcd.js',
        {
          headers: { 'x-stub-set-cookie': 'theme=dark; Path=/' },
        },
      ],
      ['a name with no hash', '/ui/assets/logo.svg', {}],
      ['a source map', '/ui/assets/index-BxY2abcd.js.map', {}],
      ['a name with a trailing newline', '/ui/assets/index-BxY2abcd.js%0A', {}],
      ['a path outside the asset prefix', '/ui/index-BxY2abcd.js', {}],
      ['a path below the asset prefix', '/ui/assets/sub/index-BxY2abcd.js', {}],
    ] as const)('keeps no-store on %s', async (_case, path, options) => {
      if (!prerequisites) return;
      const response = await send(path, options);

      expect(response.headers['x-stub-upstream']).toBe('ceremony-app');
      expect(headerValues(response, 'cache-control')).toEqual(['no-store']);
    });

    it.each(['/ui/login', '/ui/assets/index-BxY2abcd.js'])(
      'drops a Set-Cookie the ceremony app sends on %s, so it cannot set a realm cookie',
      async (path) => {
        if (!prerequisites) return;
        const response = await send(path, {
          headers: {
            'x-stub-set-cookie':
              '__Host-qauth_session=minted; Path=/; Secure; HttpOnly',
          },
        });

        expect(response.headers['x-stub-upstream']).toBe('ceremony-app');
        expect(headerValues(response, 'set-cookie')).toEqual([]);
        expect(headerValues(response, 'cache-control')).toEqual(['no-store']);
      }
    );

    it("passes the auth server's Set-Cookie through", async () => {
      if (!prerequisites) return;
      const cookie = '__Host-qauth_session=s3ss10n; Path=/; Secure; HttpOnly';
      const response = await send('/oauth/authorize', {
        headers: { 'x-stub-set-cookie': cookie },
      });

      expect(response.headers['x-stub-upstream']).toBe('auth-server');
      expect(headerValues(response, 'set-cookie')).toEqual([cookie]);
    });
  });

  describe('a hosted bot challenge (#643, #1021)', () => {
    /** The CSP of `response`, by directive. */
    function directivesOf(response: ProxyResponse): Map<string, string[]> {
      const [policy] = headerValues(response, 'content-security-policy');
      return new Map(
        (policy ?? '').split(';').map((directive) => {
          const [name, ...sources] = directive.trim().split(/\s+/);
          return [name ?? '', sources] as const;
        })
      );
    }

    /** The provider's script hosts, one by one. */
    const providerHosts = PROVIDER_HOSTS.split(' ');

    it('keeps the strict CSP on the interaction page while nothing is set up', async () => {
      if (!prerequisites) return;
      const response = await send(INTERACTION_PAGE);

      expect(echoOf(response)).toMatchObject({
        upstream: 'ceremony-app',
        url: INTERACTION_PAGE,
      });
      expect(headerValues(response, 'content-security-policy')).toEqual([
        REFERENCE_CSP,
      ]);
      expect(headerValues(response, 'referrer-policy')).toEqual([
        'no-referrer',
      ]);
      expect(headerValues(response, 'cache-control')).toEqual(['no-store']);
      expect(directivesOf(response).get('script-src')).toEqual(["'self'"]);
    });

    it('strips cookies on the interaction page, as on every /ui/* answer', async () => {
      if (!prerequisites) return;
      const response = await send(INTERACTION_PAGE, {
        headers: {
          cookie: QAUTH_COOKIES,
          'x-stub-set-cookie': 'theme=dark; Path=/',
        },
      });

      expect(echoOf(response).headers.cookie).toBeUndefined();
      expect(response.headers['set-cookie']).toBeUndefined();
    });

    it('gives the interaction page the challenge host as its one frame source, and no script host', async () => {
      if (!prerequisites || stack === undefined) return;
      const port = stack.hostedChallengePort;
      const page = await send(INTERACTION_PAGE, { port });

      expect(echoOf(page)).toMatchObject({
        upstream: 'ceremony-app',
        url: INTERACTION_PAGE,
      });
      expect(headerValues(page, 'content-security-policy')).toEqual([
        HOSTED_INTERACTION_CSP,
      ]);
      expect(directivesOf(page).get('script-src')).toEqual(["'self'"]);
      expect(directivesOf(page).get('frame-ancestors')).toEqual(["'none'"]);
      expect(headerValues(page, 'cache-control')).toEqual(['no-store']);

      // No realm answer names a provider host: not the sign-in and sign-up page, nor a password
      // reset, consent or the logout confirmation, which share its path, nor any other page.
      for (const path of [
        INTERACTION_PAGE,
        '/ui/login',
        '/ui/assets/index-BxY2abcd.js',
        '/ui/interactions/x',
      ]) {
        const answer = await send(path, { port });
        const [policy] = headerValues(answer, 'content-security-policy');
        for (const host of providerHosts)
          expect(policy, path).not.toContain(host);
        if (path !== INTERACTION_PAGE) expect(policy, path).toBe(REFERENCE_CSP);
      }
      const server = await send('/oauth/authorize', { port });
      expect(headerValues(server, 'content-security-policy')).toEqual([
        "script-src * 'unsafe-inline' 'unsafe-eval'",
      ]);
    });

    it('drops a challenge origin that would add a directive, leaving the strict CSP', async () => {
      if (!prerequisites || stack === undefined) return;
      const page = await send(INTERACTION_PAGE, {
        port: stack.hostedChallengePort,
        host: REALM_HOSTS[1],
      });

      expect(headerValues(page, 'content-security-policy')).toEqual([
        REFERENCE_CSP,
      ]);
    });

    it('refuses the challenge document on a realm host, before the ceremony app', async () => {
      if (!prerequisites || stack === undefined) return;
      for (const port of [stack.port, stack.hostedChallengePort]) {
        for (const path of [CHALLENGE_FRAME, `${CHALLENGE_FRAME}x`]) {
          const response = await send(path, {
            port,
            headers: { 'sec-fetch-dest': 'iframe' },
          });
          expect(response.status, `${port} ${path}`).toBe(404);
          await expectReachedNeitherStub(response);
        }
      }
    });

    it('serves the challenge document on the challenge host, with the provider’s hosts in its CSP alone', async () => {
      if (!prerequisites || stack === undefined) return;
      const response = await send(CHALLENGE_FRAME, {
        port: stack.hostedChallengePort,
        host: CHALLENGE_HOST,
        headers: {
          cookie: QAUTH_COOKIES,
          'sec-fetch-dest': 'iframe',
          'x-stub-set-cookie': 'theme=dark; Path=/',
        },
      });

      const echo = echoOf(response);
      expect(echo).toMatchObject({
        upstream: 'ceremony-app',
        url: CHALLENGE_FRAME,
      });
      expect(echo.headers.host).toBe(CHALLENGE_HOST);
      expect(echo.headers.cookie).toBeUndefined();
      expect(response.headers['set-cookie']).toBeUndefined();
      expect(headerValues(response, 'content-security-policy')).toEqual([
        CHALLENGE_CSP,
      ]);
      expect(headerValues(response, 'referrer-policy')).toEqual([
        'strict-origin',
      ]);
      expect(headerValues(response, 'cache-control')).toEqual(['no-store']);
    });

    it('serves the ceremony app’s static files on the challenge host, for the frame’s script', async () => {
      if (!prerequisites || stack === undefined) return;
      const response = await send('/ui/assets/challenge-frame-Fr4m3abc.js', {
        port: stack.hostedChallengePort,
        host: CHALLENGE_HOST,
      });

      expect(echoOf(response)).toMatchObject({
        upstream: 'ceremony-app',
        url: '/ui/assets/challenge-frame-Fr4m3abc.js',
      });
      expect(headerValues(response, 'content-security-policy')).toEqual([
        CHALLENGE_ASSET_CSP,
      ]);
      expect(headerValues(response, 'referrer-policy')).toEqual([
        'no-referrer',
      ]);
      expect(headerValues(response, 'cache-control')).toEqual([IMMUTABLE]);
    });

    it('answers nothing else on the challenge host', async () => {
      if (!prerequisites || stack === undefined) return;
      for (const path of [
        '/',
        '/health',
        '/oauth/authorize',
        '/.well-known/openid-configuration',
        '/ui/login',
        INTERACTION_PAGE,
        '/ui/challenge',
        '/ui/assets',
        '/ui/challenge/x',
        '/UI/challenge/',
        '/ui%2Fchallenge/',
        '/ui/assets/..%2Fchallenge/',
      ]) {
        const response = await send(path, {
          port: stack.hostedChallengePort,
          host: CHALLENGE_HOST,
        });
        expect(response.status, path).toBe(404);
        await expectReachedNeitherStub(response);
      }
    });

    it('refuses the challenge document when its provider hosts or realm origins are dropped or missing', async () => {
      if (!prerequisites || stack === undefined) return;
      for (const host of BROKEN_CHALLENGE_HOSTS) {
        const response = await send(CHALLENGE_FRAME, {
          port: stack.hostedChallengePort,
          host,
          headers: { 'sec-fetch-dest': 'iframe' },
        });
        expect(response.status, host).toBe(404);
        await expectReachedNeitherStub(response);
      }
    });

    it('serves no challenge host while nothing is set up', async () => {
      if (!prerequisites) return;
      const response = await send(CHALLENGE_FRAME, { host: CHALLENGE_HOST });

      expect(response.status).toBe(421);
      await expectReachedNeitherStub(response);
    });
  });

  describe('the logs', () => {
    it('hold the path of a request, and never its query or its Referer', async () => {
      if (!prerequisites || stack === undefined) return;
      const query = 'pass=p4ss-in-the-url&login_hint=alice%40example.com';
      const headers = {
        referer: `https://${REALM_HOST}/auth/pass?pass=p4ss-in-the-referer`,
      };
      const answered = await send(`/auth/pass?${query}`, { headers });
      expect(echoOf(answered).url).toBe(`/auth/pass?${query}`);
      // No answer from the upstream: nginx logs an error of its own as well.
      const failed = await send(`/auth/pass?${query}`, {
        headers: { ...headers, 'x-stub-hang-up': '1' },
      });
      expect(failed.status).toBe(502);

      const { proxy } = stack.containers;
      await until('the access log', async () =>
        / 502 /.test(await logsOf(proxy))
      );
      const logs = await logsOf(proxy);
      expect(logs).toMatch(/"GET \/auth\/pass HTTP\/1\.1" 200 /);
      expect(logs).toMatch(/"GET \/auth\/pass HTTP\/1\.1" 502 /);
      expect(logs).not.toContain('p4ss-in');
      expect(logs).not.toContain('alice');
    });

    it('censor the id of an interaction and the handle of a wallet request', async () => {
      if (!prerequisites || stack === undefined) return;
      await send('/oid4vp/request/wallet-handle-in-path');
      await send('/interaction/v1-rc.0/interaction-id-in-path/answer');
      await send('/ui/interaction/interaction-id-in-path');
      await send('/interaction/v1-rc.0/openapi.json');

      const { proxy } = stack.containers;
      await until('the access log', async () =>
        /openapi\.json/.test(await logsOf(proxy))
      );
      const logs = await logsOf(proxy);
      expect(logs).toContain('"GET /oid4vp/request/[Redacted] HTTP/1.1"');
      expect(logs).toContain(
        '"GET /interaction/v1-rc.0/[Redacted]/answer HTTP/1.1"'
      );
      expect(logs).toContain('"GET /ui/interaction/[Redacted] HTTP/1.1"');
      expect(logs).not.toContain('-in-path');
    });
  });

  describe('forwarded headers', () => {
    it.each([
      ['the auth server', '/oauth/token', 'auth-server'],
      ['the ceremony app', '/ui/login', 'ceremony-app'],
    ] as const)(
      'replaces what the client sent, on the way to %s',
      async (_side, path, upstream) => {
        if (!prerequisites) return;
        const echo = echoOf(
          await send(path, {
            headers: {
              'x-forwarded-for': '203.0.113.9',
              'x-forwarded-host': 'evil.example.net',
              'x-forwarded-proto': 'http',
              forwarded: 'for=203.0.113.9;host=evil.example.net;proto=http',
              'x-real-ip': '203.0.113.9',
              'x-forwarded-port': '8443',
              'x-forwarded-prefix': '/evil',
              'x-original-url': '/internal/signer/v1/sign',
              'x-rewrite-url': '/metrics',
            },
          })
        );

        expect(echo.upstream).toBe(upstream);
        // One address: the one the proxy accepted the connection from.
        const forwardedFor = String(echo.headers['x-forwarded-for']);
        expect(isIP(forwardedFor)).not.toBe(0);
        expect(forwardedFor).not.toBe('203.0.113.9');
        expect(echo.headers['x-forwarded-host']).toBe(REALM_HOST);
        expect(echo.headers['x-forwarded-proto']).toBe('https');
        for (const name of [
          'forwarded',
          'x-real-ip',
          'x-forwarded-port',
          'x-forwarded-prefix',
          'x-original-url',
          'x-rewrite-url',
        ]) {
          expect(echo.headers, name).not.toHaveProperty(name);
        }
        expect(echo.headers.host).toBe(REALM_HOST);
      }
    );
  });

  describe('hosts and public paths', () => {
    it.each([UNKNOWN_HOST, '127.0.0.1'])(
      'answers 421 for %s, reaching neither stub',
      async (host) => {
        if (!prerequisites) return;
        for (const path of [
          '/oauth/token',
          '/ui/login',
          '/',
          '/.well-known/openid-configuration',
        ]) {
          const response = await send(path, {
            host,
            headers: { cookie: QAUTH_COOKIES },
          });

          expect(response.status, path).toBe(421);
          await expectReachedNeitherStub(response);
        }
      }
    );

    it.each(['/health', '/ready'])(
      'passes %s through on an unknown host',
      async (path) => {
        if (!prerequisites) return;
        for (const host of [UNKNOWN_HOST, '127.0.0.1']) {
          const echo = echoOf(await send(path, { host }));

          expect(echo.upstream).toBe('auth-server');
          expect(echo.url).toBe(path);
        }
      }
    );

    it.each([
      '/metrics',
      '/internal/signer/v1/sign',
      '/METRICS',
      '/metrics/',
      '/metrics;x',
      '/%6Detrics',
      '/internal',
      '/Internal/signer/v1/sign',
    ])(
      'answers %s with 404 on a realm host, reaching neither stub',
      async (path) => {
        if (!prerequisites) return;
        const response = await send(path, { method: 'POST' });

        expect(response.status).toBe(404);
        await expectReachedNeitherStub(response);
      }
    );
  });

  describe('the limits of one client (#1861)', () => {
    it('answers 429 above the limit, serves a client at another address meanwhile, and the first one again once its requests end', async () => {
      if (!prerequisites || stack === undefined) return;
      const { proxy } = stack.containers;
      const hold = randomUUID();
      const open = Array.from({ length: CLIENT_LIMIT }, () =>
        send('/oauth/token', { headers: { 'x-stub-hold': hold } })
      );
      await untilHeld(hold, CLIENT_LIMIT);
      // Every realm host shares the count.
      const refused = await send('/oauth/token', { host: REALM_HOSTS[1] });
      const refusedPage = await send('/ui/login');
      const health = await send('/health', { host: UNKNOWN_HOST });
      // Sent while the first client is at its limit, this one also has the
      // stub answer the requests it holds.
      const other = await statusFromAnotherAddress(proxy, '/oauth/token', {
        'x-stub-release': hold,
      });
      const answered = await Promise.all(open);

      expect(refused.status).toBe(429);
      await expectReachedNeitherStub(refused);
      // As every /ui/* answer the proxy makes itself.
      expect(refusedPage.status).toBe(429);
      await expectReachedNeitherStub(refusedPage);
      expect(headerValues(refusedPage, 'content-security-policy')).toEqual([
        REFERENCE_CSP,
      ]);
      expect(headerValues(refusedPage, 'cache-control')).toEqual(['no-store']);
      // A health check at the same address counts apart.
      expect(health.status).toBe(200);
      expect(other).toBe(200);
      expect(new Set(answered.map(({ status }) => status))).toEqual(
        new Set([200])
      );

      // nginx takes a request off the count just after its answer's last byte.
      await until(
        'the first client to be served again',
        async () => (await send('/oauth/token')).status === 200,
        5_000
      );
    }, 90_000);

    it('counts each stream of an HTTP/2 connection, up to the limit site/realms.conf sets in place of the default', async () => {
      if (!prerequisites || stack === undefined) return;
      const { siteLimitProxy } = stack.containers;
      const hold = randomUUID();
      const session = openHttp2(stack.siteLimitPort);
      const open = Array.from({ length: SITE_LIMIT }, () =>
        sendOver(session, '/oauth/token', { 'x-stub-hold': hold })
      );
      await untilHeld(hold, SITE_LIMIT);
      const refused = await sendOver(session, '/oauth/token');
      const other = await statusFromAnotherAddress(
        siteLimitProxy,
        '/oauth/token',
        { 'x-stub-release': hold }
      );
      const answered = await Promise.all(open);
      session.close();

      expect(refused.status).toBe(429);
      await expectReachedNeitherStub(refused);
      expect(other).toBe(200);
      for (const { status } of answered) expect(status).toBe(200);
    }, 90_000);

    it.each([
      ['2001:db8:1:2::1', '2001:db8:1:2:ffff::9', 'the same client', 429],
      ['2001:db8:1:2::1', '2001:db8:1:3::1', 'another client', 200],
      ['::ffff:192.0.2.1', '192.0.2.1', 'the same client', 429],
      ['::ffff:192.0.2.1', '::ffff:192.0.2.2', 'another client', 200],
      ['64:ff9b::c000:201', '64:ff9b::c000:202', 'another client', 200],
    ])(
      'counts %s and %s as %s: %i',
      async (address, second, _client, status) => {
        if (!prerequisites || stack === undefined) return;
        const port = stack.siteLimitPort;
        const hold = randomUUID();
        const open = Array.from({ length: SITE_LIMIT }, () =>
          send('/oauth/token', {
            port,
            headers: { 'x-forwarded-for': address, 'x-stub-hold': hold },
          })
        );
        await untilHeld(hold, SITE_LIMIT);
        // The hop appends the address it saw; what the client wrote is first.
        const response = await send('/oauth/token', {
          port,
          headers: { 'x-forwarded-for': `198.51.100.1, ${second}` },
        });
        const released = await send('/oauth/token', {
          port,
          headers: {
            'x-forwarded-for': '198.51.100.2',
            'x-stub-release': hold,
          },
        });
        await Promise.all(open);

        expect(response.status).toBe(status);
        expect(released.status).toBe(200);
      },
      90_000
    );

    it('closes a connection whose header or body does not arrive in time, before the auth server sees the request', async () => {
      if (!prerequisites || stack === undefined) return;
      const headerMarker = randomUUID();
      const bodyMarker = randomUUID();
      const [header, body] = await Promise.all([
        // A header that never ends, though a line of it arrives every three
        // seconds: the time is for the whole of it.
        sendSlowly(
          `GET /oauth/token HTTP/1.1\r\nhost: ${REALM_HOST}\r\nx-test-marker: ${headerMarker}\r\n`,
          'x-slow: 1\r\n'
        ),
        // A body that stops after its first bytes.
        sendSlowly(
          `POST /oauth/token HTTP/1.1\r\nhost: ${REALM_HOST}\r\nx-test-marker: ${bodyMarker}\r\ncontent-length: 100\r\n\r\ngrant_type=`
        ),
      ]);

      for (const { seconds, received } of [header, body]) {
        expect(received).not.toContain(' 200 ');
        // nginx's own default is 60 seconds.
        expect(seconds).toBeGreaterThan(CLIENT_TIMEOUT_S - 1);
        expect(seconds).toBeLessThan(CLIENT_TIMEOUT_S + 15);
      }
      const logs = await logsOf(stack.containers.authServer);
      expect(logs).not.toContain(headerMarker);
      expect(logs).not.toContain(bodyMarker);
    }, 60_000);

    it('starts with the site/ directory that 0.4.0 shipped', async () => {
      if (!prerequisites || network === undefined || workDir === undefined)
        return;
      const { stderr } = await run('docker', [
        'run',
        '--rm',
        '--label',
        'qauth-test=reference-proxy',
        '--network',
        network,
        '--volume',
        `${join(PROXY_ROOT, 'nginx.conf')}:/etc/nginx/nginx.conf:ro`,
        '--volume',
        `${join(PROXY_ROOT, 'qauth')}:/etc/nginx/qauth:ro`,
        '--volume',
        `${join(PROXY_ROOT, 'test', 'site-0.4.0')}:/etc/nginx/site:ro`,
        '--volume',
        `${join(workDir, 'certs')}:/etc/nginx/certs:ro`,
        NGINX_IMAGE,
        'nginx',
        '-t',
      ]);

      expect(stderr).toContain('test is successful');
      expect(stderr).not.toContain('[warn]');
    }, 60_000);
  });

  // The `realm-origin` service of docker-compose.yml, http://localhost:3000:
  // these rules over plain http, with deploy/local in place of the TLS servers.
  describe('the local stack’s realm origin (deploy/local, #709)', () => {
    const LOCAL_ROOT = join(PROXY_ROOT, '..', '..', 'local');
    let origin: string | undefined;
    let stepReads: string | undefined;

    beforeAll(async () => {
      if (!prerequisites || network === undefined) return;
      const container = await docker(
        'run',
        '--detach',
        '--label',
        'qauth-test=reference-proxy',
        '--network',
        network,
        '--publish',
        '127.0.0.1::3000',
        '--publish',
        '127.0.0.1::3001',
        // The mounts of docker-compose.yml.
        ...[
          [join(PROXY_ROOT, 'nginx.conf'), 'nginx.conf'],
          [join(PROXY_ROOT, 'qauth'), 'qauth'],
          [
            join(LOCAL_ROOT, 'default-server.conf'),
            'qauth/default-server.conf',
          ],
          [join(PROXY_ROOT, 'site', 'upstreams.conf'), 'site/upstreams.conf'],
          [
            join(PROXY_ROOT, 'site', 'bot-challenge.conf'),
            'site/bot-challenge.conf',
          ],
          [join(LOCAL_ROOT, 'realm-origin.conf'), 'site/realms.conf'],
        ].flatMap(([from, to]) => ['--volume', `${from}:/etc/nginx/${to}:ro`]),
        NGINX_IMAGE
      );
      started.push(container);
      const published = async (port: number) =>
        `http://127.0.0.1:${(await docker('port', container, `${port}/tcp`)).split('\n')[0]?.split(':').pop()}`;
      origin = await published(3000);
      stepReads = await published(3001);
      await until(
        'the local realm origin',
        async () => (await fetch(`${origin}/health`)).ok
      );
    }, 90_000);

    it('sends /ui/* to the ceremony app with no cookie, and every other path to the auth server', async () => {
      if (!prerequisites) return;
      const page = await fetch(`${origin}${INTERACTION_PAGE}`, {
        headers: { cookie: QAUTH_COOKIES },
      });
      const ui = (await page.json()) as Echo;
      expect(ui.upstream).toBe('ceremony-app');
      expect(ui.headers.cookie).toBeUndefined();
      expect(page.headers.get('content-security-policy')).toBe(REFERENCE_CSP);
      expect(page.headers.get('cache-control')).toBe('no-store');

      const authorize = (await (
        await fetch(`${origin}/oauth/authorize?x=1`, {
          headers: { cookie: QAUTH_COOKIES },
        })
      ).json()) as Echo;
      expect(authorize).toMatchObject({
        upstream: 'auth-server',
        url: '/oauth/authorize?x=1',
      });
      expect(authorize.headers.cookie).toBe(QAUTH_COOKIES);

      for (const path of ['/UI/login', '/ui%2Flogin', '/ui', '/metrics']) {
        const refused = await fetch(`${origin}${path}`);
        expect(refused.status, path).toBe(404);
        expect(refused.headers.get('x-stub-upstream'), path).toBeNull();
      }
    });

    it('passes the ceremony app’s step reads on as localhost, and nothing else', async () => {
      if (!prerequisites) return;
      const path = `/interaction/v1-rc.0/${'A'.repeat(43)}`;
      const read = (await (
        await fetch(`${stepReads}${path}`, {
          headers: { cookie: QAUTH_COOKIES },
        })
      ).json()) as Echo;
      expect(read).toMatchObject({ upstream: 'auth-server', url: path });
      expect(read.headers).toMatchObject({
        host: 'localhost',
        'x-forwarded-host': 'localhost',
      });
      expect(read.headers.cookie).toBeUndefined();

      for (const [method, refusedPath] of [
        ['GET', '/oauth/authorize'],
        ['GET', `${path}/personal`],
        ['GET', '/ui/login'],
        ['POST', path],
        ['POST', `${path}/answer`],
      ] as const) {
        const refused = await fetch(`${stepReads}${refusedPath}`, { method });
        expect([403, 404], `${method} ${refusedPath}`).toContain(
          refused.status
        );
        expect(refused.headers.get('x-stub-upstream'), refusedPath).toBeNull();
      }
    });
  });
});
