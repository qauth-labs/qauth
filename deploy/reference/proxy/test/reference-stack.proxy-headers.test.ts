/**
 * The reference proxy in front of the real ceremony app (#575, ADR-019
 * Decisions 5 and 6, ADR-020 §1): CI's `proxy-headers` job.
 *
 * `reference-proxy.integration.test.ts` (#482) proves each rule of the shipped
 * nginx configuration against two stubs. This suite runs the same
 * configuration, unchanged but for the one rule a stack below takes out, in
 * front of the ceremony-app image, and shows the rules hold end to end
 * whatever the app sends:
 *
 * - **The reference stack**: the shipped rules in front of the image, which
 *   reads its step from the stub Interaction API of its own checks
 *   (`apps/ceremony-app/checks/interaction-stub.mts`), and of a stub auth
 *   server (`stub-upstream.mjs`) that echoes and logs every request.
 * - **A hostile app**: the same rules, with a copy of `site/` whose
 *   `upstreams.conf` points the ceremony upstream at a second stub. It sends
 *   a weak Content-Security-Policy, `Cache-Control: public` and a leaky
 *   Referrer-Policy on every answer. Both stubs log each request, so a path
 *   variant is shown to reach the side it belongs to, or neither.
 * - **One rule taken out** of `qauth/realm.conf`, a stack each. Without the
 *   cookie strip the app itself refuses the request (its `400`, the
 *   behaviour that makes a proxy that does not strip fail at once).
 *   `scripts/check-proxy.mjs`, which passes against the reference stack,
 *   fails against every one of them. The `Cache-Control` rule is not among
 *   them: the reference app sends the same values itself, so from outside a
 *   stack without it looks the same (the hostile app shows the rule).
 *
 * Needs Docker and openssl. It runs the image `QAUTH_CEREMONY_APP_IMAGE` names,
 * which CI builds first, or builds one from the checkout. Locally the suite
 * skips without Docker; on CI it fails instead.
 */
import { execFile, spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import type { IncomingHttpHeaders } from 'node:http';
import { type ClientHttp2Session, connect as http2Connect } from 'node:http2';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { NGINX_IMAGE, NODE_IMAGE } from './images';

const run = promisify(execFile);

/** The image built from the checkout when `QAUTH_CEREMONY_APP_IMAGE` names none. */
const LOCAL_IMAGE = 'qauth/ceremony-app:proxy-headers-local';

/** A realm host `site/realms.conf` names. */
const REALM_HOST = 'auth.example.com';

/** The policy every /ui/* answer carries, exactly (`qauth/realm.conf`). */
const CEREMONY_POLICY =
  "default-src 'self'; base-uri 'self'; script-src 'self'; style-src 'self'; " +
  "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'self'; " +
  "object-src 'none'; frame-ancestors 'none'";
const IMMUTABLE = 'public, max-age=31536000, immutable';

/** The interaction the stub Interaction API holds, at its identifier step. */
const INTERACTION_ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;

/** The issue's cookie: a QAuth session cookie beside a cookie of another site. */
const COOKIE = '__Host-qauth_session=x; other=y';

const PROXY_ROOT = join(import.meta.dirname, '..');
const WORKSPACE_ROOT = join(PROXY_ROOT, '..', '..', '..');
const CHECK_PROXY = join(WORKSPACE_ROOT, 'scripts', 'check-proxy.mjs');
const CEREMONY_CHECKS = join(WORKSPACE_ROOT, 'apps', 'ceremony-app', 'checks');

/** The stacks with one rule of `qauth/realm.conf` taken out, and the check that must fail. */
const RULES_TAKEN_OUT = [
  {
    stack: 'no-cookie-strip',
    rule: 'the cookie strip',
    remove: ['    proxy_set_header Cookie "";\n'],
    fails: '__Host-qauth_session stripped from GET /ui/error',
  },
  {
    stack: 'no-policy',
    rule: 'the Content-Security-Policy',
    remove: [
      '    add_header Content-Security-Policy $qauth_interaction_csp always;\n',
      `    add_header Content-Security-Policy "${CEREMONY_POLICY}" always;\n`,
    ],
    fails: 'ceremony headers on GET /ui/error',
  },
  {
    stack: 'no-referrer-policy',
    rule: 'the Referrer-Policy',
    remove: ['    add_header Referrer-Policy "no-referrer" always;\n'],
    fails: 'ceremony headers on GET /ui/error',
  },
  {
    stack: 'no-separator-refusal',
    rule: 'the refusal of an encoded slash or a backslash',
    remove: ['if ($qauth_disguised_separator) {\n    return 404;\n}\n'],
    fails: '/ui%2Ferror refused with 404',
  },
  {
    stack: 'no-look-alike-refusal',
    rule: 'the refusal of a path that looks like /ui',
    remove: ['location ~* ^/ui(?:$|[^a-z0-9_-]) {\n    return 404;\n}\n'],
    fails: '/UI/error refused with 404',
  },
] as const;

type StackName =
  | 'reference'
  | 'hostile'
  | (typeof RULES_TAKEN_OUT)[number]['stack'];

/**
 * The issue's path variants (#575), sent through the hostile stack with a
 * QAuth cookie: the stub that must answer and the path it must receive, or
 * `refused` for a `404` from the proxy that neither stub sees.
 */
const PATH_VARIANTS: readonly {
  path: string;
  side: 'auth-server' | 'hostile-app' | 'refused';
  url?: string;
}[] = [
  { path: '/ui/../oauth/token', side: 'auth-server', url: '/oauth/token' },
  { path: '/%75i/login', side: 'hostile-app', url: '/ui/login' },
  { path: '//ui/x', side: 'hostile-app', url: '/ui/x' },
  { path: '/ui%2f..%2foauth', side: 'refused' },
  { path: '/UI/login', side: 'refused' },
  { path: '/ui/./x', side: 'hostile-app', url: '/ui/x' },
];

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
      `The proxy-headers suite needs ${missing.join(' and ')}, and must never skip on CI.`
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
  timeoutMs = 90_000
) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await check().catch(() => false)) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

/** True once `url` answers inside `container`, from its own Node. */
async function answersInside(container: string, url: string): Promise<boolean> {
  await docker(
    'exec',
    container,
    'node',
    '-e',
    `fetch(${JSON.stringify(url)}).then(() => process.exit(0), () => process.exit(1))`
  );
  return true;
}

/** The ceremony-app image: the one CI built, or one built from the checkout now. */
async function ceremonyAppImage(): Promise<string> {
  const named = process.env['QAUTH_CEREMONY_APP_IMAGE'];
  if (named !== undefined && named !== '') return named;
  await new Promise<void>((resolve, reject) => {
    const build = spawn(
      'docker',
      ['build', '-f', 'apps/ceremony-app/Dockerfile', '-t', LOCAL_IMAGE, '.'],
      {
        cwd: WORKSPACE_ROOT,
        stdio: 'inherit',
        env: { ...process.env, DOCKER_BUILDKIT: '1' },
      }
    );
    build.on('error', reject);
    build.on('close', (code) =>
      code === 0 ? resolve() : reject(new Error(`docker build exited ${code}`))
    );
  });
  return LOCAL_IMAGE;
}

/** `text` with every occurrence of each piece taken out; each must be there. */
function without(text: string, pieces: readonly string[]): string {
  let out = text;
  for (const piece of pieces) {
    const parts = out.split(piece);
    if (parts.length < 2) {
      throw new Error(
        `qauth/realm.conf no longer holds ${JSON.stringify(piece)}`
      );
    }
    out = parts.join('');
  }
  return out;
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
  upstream: 'auth-server' | 'hostile-app';
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
}

interface Stack {
  ca: string;
  caFile: string;
  ports: Record<StackName, number>;
  containers: { authServer: string; hostileApp: string; ceremonyApp: string };
}

let stack: Stack | undefined;
let prerequisites = false;
let workDir: string | undefined;
let network: string | undefined;
const started: string[] = [];

/** One GET through a stack's proxy over TLS, the request target sent exactly as given. */
function send(
  name: StackName,
  path: string,
  options: { headers?: Record<string, string> } = {}
): Promise<ProxyResponse> {
  if (stack === undefined) throw new Error('the stack is not running');
  const { ca, ports } = stack;
  const marker = randomUUID();
  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      {
        host: '127.0.0.1',
        port: ports[name],
        method: 'GET',
        path,
        servername: REALM_HOST,
        ca,
        agent: false,
        headers: {
          host: REALM_HOST,
          'x-test-marker': marker,
          ...options.headers,
        },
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

/** One GET over an open HTTP/2 connection, as a stream of its own: its status and body. */
function getOver(
  session: ClientHttp2Session,
  path: string
): Promise<{ path: string; status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const stream = session.request({
      ':path': path,
      ':authority': REALM_HOST,
    });
    let status = 0;
    const chunks: Buffer[] = [];
    stream.on('response', (headers) => (status = Number(headers[':status'])));
    stream.on('data', (chunk: Buffer) => chunks.push(chunk));
    stream.on('end', () =>
      resolve({ path, status, body: Buffer.concat(chunks).toString('utf8') })
    );
    stream.on('error', reject);
    stream.end();
  });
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

/** The ceremony headers, each exactly once and exactly so. */
function expectCeremonyHeaders(
  response: ProxyResponse,
  cacheControl: string
): void {
  expect(headerValues(response, 'content-security-policy')).toEqual([
    CEREMONY_POLICY,
  ]);
  expect(headerValues(response, 'referrer-policy')).toEqual(['no-referrer']);
  expect(headerValues(response, 'cache-control')).toEqual([cacheControl]);
  expect(headerValues(response, 'set-cookie')).toEqual([]);
}

/** The stub's echo; fails when the answer did not come from a stub. */
function echoOf(response: ProxyResponse): Echo {
  expect(response.headers['x-stub-upstream'], response.body).toBeDefined();
  return JSON.parse(response.body) as Echo;
}

/** Runs `scripts/check-proxy.mjs` against a stack, as an operator would; its exit code and output. */
function checkProxy(
  name: StackName
): Promise<{ code: number; output: string }> {
  if (stack === undefined) throw new Error('the stack is not running');
  const { caFile, ports } = stack;
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [
        CHECK_PROXY,
        `https://${REALM_HOST}`,
        '--connect',
        `127.0.0.1:${ports[name]}`,
        '--ca',
        caFile,
      ],
      (error, stdout, stderr) => {
        const code =
          error === null ? 0 : typeof error.code === 'number' ? error.code : -1;
        resolve({ code, output: stdout + stderr });
      }
    );
  });
}

async function startContainer(
  alias: string,
  ...args: string[]
): Promise<string> {
  if (network === undefined) throw new Error('no network');
  const container = await docker(
    'run',
    '--detach',
    '--label',
    'qauth-test=proxy-headers',
    '--network',
    network,
    '--network-alias',
    alias,
    ...args
  );
  started.push(container);
  return container;
}

/** A stub upstream that echoes and logs every request, sending weak headers. */
async function startStub(
  alias: 'auth-server' | 'hostile-app'
): Promise<string> {
  const container = await startContainer(
    alias,
    '--env',
    `STUB_NAME=${alias}`,
    '--env',
    'STUB_WEAK=1',
    '--volume',
    `${join(PROXY_ROOT, 'test', 'stub-upstream.mjs')}:/stub/stub-upstream.mjs:ro`,
    NODE_IMAGE,
    'node',
    '/stub/stub-upstream.mjs'
  );
  await until(`the ${alias} stub`, async () =>
    (await logsOf(container)).includes('"listening"')
  );
  return container;
}

beforeAll(async () => {
  prerequisites = await prerequisitesOrSkip();
  if (!prerequisites) return;

  const image = await ceremonyAppImage();

  workDir = await mkdtemp(join(tmpdir(), 'qauth-proxy-headers-'));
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
    `subjectAltName=DNS:${REALM_HOST}`,
    '-keyout',
    join(certs, 'privkey.pem'),
    '-out',
    join(certs, 'fullchain.pem'),
  ]);

  network = `qauth-proxy-headers-${randomBytes(4).toString('hex')}`;
  await docker(
    'network',
    'create',
    '--label',
    'qauth-test=proxy-headers',
    network
  );

  // nginx resolves the upstream names once, at start, so the upstreams come first.
  const interactionApi = await startContainer(
    'interaction-api',
    '--volume',
    `${CEREMONY_CHECKS}:/checks:ro`,
    '--env',
    'HOST=0.0.0.0',
    '--env',
    'PORT=4431',
    NODE_IMAGE,
    'node',
    '/checks/interaction-stub.mts'
  );
  const ceremonyApp = await startContainer(
    'ceremony-app',
    '--env',
    'INTERACTION_API_URL=http://interaction-api:4431',
    image
  );
  const [authServer, hostileApp] = await Promise.all([
    startStub('auth-server'),
    startStub('hostile-app'),
    until('the stub Interaction API', () =>
      answersInside(interactionApi, 'http://127.0.0.1:4431/')
    ),
    until('the ceremony app', () =>
      answersInside(ceremonyApp, 'http://127.0.0.1:3000/health')
    ),
  ]);

  // The hostile stack's site: the shipped one, its ceremony upstream the stub.
  const hostileSite = join(workDir, 'site-hostile');
  await cp(join(PROXY_ROOT, 'site'), hostileSite, { recursive: true });
  const upstreams = await readFile(join(hostileSite, 'upstreams.conf'), 'utf8');
  if (!upstreams.includes('server ceremony-app:3000;')) {
    throw new Error('site/upstreams.conf no longer names ceremony-app:3000');
  }
  await writeFile(
    join(hostileSite, 'upstreams.conf'),
    upstreams.replace('server ceremony-app:3000;', 'server hostile-app:3000;')
  );

  // One copy of qauth/ for each rule taken out.
  const realm = await readFile(join(PROXY_ROOT, 'qauth', 'realm.conf'), 'utf8');
  const rulesDirs = await Promise.all(
    RULES_TAKEN_OUT.map(async ({ stack: name, remove }) => {
      const dir = join(workDir ?? '', `qauth-${name}`);
      await cp(join(PROXY_ROOT, 'qauth'), dir, { recursive: true });
      await writeFile(join(dir, 'realm.conf'), without(realm, remove));
      return [name, dir] as const;
    })
  );

  /** The shipped nginx.conf in front of the upstreams, with these rules and site files. */
  const startProxy = async (
    qauth: string,
    site: string
  ): Promise<[string, number]> => {
    if (network === undefined) throw new Error('no network');
    const container = await docker(
      'run',
      '--detach',
      '--label',
      'qauth-test=proxy-headers',
      '--network',
      network,
      '--publish',
      '127.0.0.1::443',
      '--volume',
      `${join(PROXY_ROOT, 'nginx.conf')}:/etc/nginx/nginx.conf:ro`,
      '--volume',
      `${qauth}:/etc/nginx/qauth:ro`,
      '--volume',
      `${site}:/etc/nginx/site:ro`,
      '--volume',
      `${certs}:/etc/nginx/certs:ro`,
      NGINX_IMAGE
    );
    started.push(container);
    const published = await docker('port', container, '443/tcp');
    return [container, Number(published.split('\n')[0]?.split(':').pop())];
  };

  const shippedSite = join(PROXY_ROOT, 'site');
  const shippedRules = join(PROXY_ROOT, 'qauth');
  const proxies = await Promise.all([
    startProxy(shippedRules, shippedSite).then(
      (proxy) => ['reference', proxy] as const
    ),
    startProxy(shippedRules, hostileSite).then(
      (proxy) => ['hostile', proxy] as const
    ),
    ...rulesDirs.map(([name, dir]) =>
      startProxy(dir, shippedSite).then((proxy) => [name, proxy] as const)
    ),
  ]);

  const caFile = join(certs, 'fullchain.pem');
  stack = {
    ca: await readFile(caFile, 'utf8'),
    caFile,
    ports: Object.fromEntries(
      proxies.map(([name, [, port]]) => [name, port])
    ) as Record<StackName, number>,
    containers: { authServer, hostileApp, ceremonyApp },
  };

  for (const [name, [container]] of proxies) {
    try {
      await until(`the ${name} proxy`, async () => {
        const response = await send(name, '/health');
        return (
          response.status === 200 &&
          response.headers['x-stub-upstream'] === 'auth-server'
        );
      });
    } catch (error) {
      throw new Error(
        `${String(error)}\n--- ${name} proxy log ---\n${await logsOf(container)}`,
        {
          cause: error,
        }
      );
    }
  }
}, 1_200_000);

afterAll(async () => {
  if (started.length > 0)
    await docker('rm', '--force', ...started).catch(() => undefined);
  if (network !== undefined)
    await docker('network', 'rm', network).catch(() => undefined);
  if (workDir !== undefined)
    await rm(workDir, { recursive: true, force: true });
});

describe('the proxy-headers suite (#575)', () => {
  it('reads the interaction the stub Interaction API holds', async () => {
    const stub = await readFile(
      join(CEREMONY_CHECKS, 'interaction-stub.mts'),
      'utf8'
    );
    expect(stub).toContain(`'${INTERACTION_ID}'`);
  });

  describe('the reference stack: the shipped rules in front of the ceremony-app image', () => {
    it('serves the start page under the exact ceremony headers', async () => {
      if (!prerequisites) return;
      const page = await send('reference', START_PAGE);

      expect(page.status, page.body).toBe(200);
      expect(page.body).toContain('data-step="identifier"');
      expectCeremonyHeaders(page, 'no-store');
    });

    it('serves the stylesheet the page links as immutable, under the same policy', async () => {
      if (!prerequisites) return;
      const page = await send('reference', START_PAGE);
      const asset = /href="(\/ui\/assets\/[^"]+\.css)"/.exec(page.body)?.[1];
      if (asset === undefined)
        throw new Error(`the start page links no stylesheet:\n${page.body}`);

      const response = await send('reference', asset);

      expect(response.status).toBe(200);
      expectCeremonyHeaders(response, IMMUTABLE);
    });

    // The limit on the requests one client has open (#1861) counts each stream
    // of a browser's one connection, so all of a page's files must fit in it.
    it('serves the page and all its files over one HTTP/2 connection, refusing none', async () => {
      if (!prerequisites || stack === undefined) return;
      const session = http2Connect(
        `https://127.0.0.1:${stack.ports.reference}`,
        { servername: REALM_HOST, ca: stack.ca }
      );
      // A failed connection fails each of its requests, which report it.
      session.on('error', () => undefined);
      try {
        const page = await getOver(session, START_PAGE);
        expect(page.status, page.body).toBe(200);
        const linked = [
          ...new Set(
            [
              ...page.body.matchAll(
                /<(?:link|script)[^>]*? (?:href|src)="(\/ui\/[^"]+)"/g
              ),
            ].flatMap(([, path]) => path ?? [])
          ),
        ];
        expect(linked.filter((path) => path.endsWith('.css'))).not.toEqual([]);
        expect(linked.filter((path) => path.endsWith('.js'))).not.toEqual([]);

        const files = await Promise.all(
          linked.map((path) => getOver(session, path))
        );
        // More than a browser asks for: every font the stylesheets name.
        const fonts = files.flatMap(({ body }) =>
          [...body.matchAll(/url\(["']?(\/ui\/[^"')]+)["']?\)/g)].flatMap(
            ([, path]) => path ?? []
          )
        );
        expect(fonts).not.toEqual([]);
        files.push(
          ...(await Promise.all(
            [...new Set(fonts)].map((path) => getOver(session, path))
          ))
        );

        for (const { path, status } of files) expect(status, path).toBe(200);
      } finally {
        session.close();
      }
    });

    it('passes the app no QAuth cookie, so the app serves the page', async () => {
      if (!prerequisites) return;
      const page = await send('reference', START_PAGE, {
        headers: { cookie: COOKIE },
      });

      expect(page.status, page.body).toBe(200);
      expect(page.body).toContain('data-step="identifier"');
    });

    it('passes scripts/check-proxy.mjs', async () => {
      if (!prerequisites) return;
      const { code, output } = await checkProxy('reference');

      expect(output).not.toContain('FAIL');
      expect(code, output).toBe(0);
    });
  });

  describe('a hostile app that sends a weak CSP and Cache-Control: public', () => {
    it.each([
      ['/ui/login', '200'],
      ['/ui/login', '302'],
      ['/ui/login', '404'],
      ['/ui/login', '500'],
      [START_PAGE, '200'],
      ['/ui/assets/logo.svg', '200'],
    ])('has its headers replaced on %s answered %s', async (path, status) => {
      if (!prerequisites) return;
      const response = await send('hostile', path, {
        headers: { 'x-stub-status': status },
      });

      expect(response.status).toBe(Number(status));
      expect(response.headers['x-stub-upstream']).toBe('hostile-app');
      expectCeremonyHeaders(response, 'no-store');
    });

    it("has a content-hashed asset cached for the proxy's year, not the app's hour", async () => {
      if (!prerequisites) return;
      const response = await send('hostile', '/ui/assets/index-BxY2abcd.js');

      expect(response.headers['x-stub-upstream']).toBe('hostile-app');
      expectCeremonyHeaders(response, IMMUTABLE);
    });

    it('receives the request with no QAuth cookie', async () => {
      if (!prerequisites) return;
      const echo = echoOf(
        await send('hostile', '/ui/login', { headers: { cookie: COOKIE } })
      );

      expect(echo.upstream).toBe('hostile-app');
      expect(echo.headers.cookie ?? '').not.toMatch(/__host-qauth_/i);
    });

    it.each(PATH_VARIANTS)('$path: $side', async ({ path, side, url }) => {
      if (!prerequisites || stack === undefined) return;
      const response = await send('hostile', path, {
        headers: { cookie: COOKIE },
      });
      const { authServer, hostileApp } = stack.containers;

      if (side === 'refused') {
        expect(response.status).toBe(404);
        expect(response.headers['x-stub-upstream']).toBeUndefined();
        expect(await logsOf(authServer)).not.toContain(response.marker);
        expect(await logsOf(hostileApp)).not.toContain(response.marker);
        return;
      }
      const echo = echoOf(response);
      expect(echo.upstream).toBe(side);
      expect(echo.url).toBe(url);
      const other = side === 'auth-server' ? hostileApp : authServer;
      expect(await logsOf(other)).not.toContain(response.marker);
      if (side === 'hostile-app') {
        expect(echo.headers.cookie ?? '').not.toMatch(/__host-qauth_/i);
        expectCeremonyHeaders(response, 'no-store');
      } else {
        // The auth server keeps its cookies: its forms and API calls carry the flow cookie.
        expect(echo.headers.cookie).toBe(COOKIE);
      }
    });
  });

  describe('a proxy without the cookie strip', () => {
    it('meets the ceremony app refusing the request (400)', async () => {
      if (!prerequisites || stack === undefined) return;
      const response = await send('no-cookie-strip', START_PAGE, {
        headers: { cookie: COOKIE },
      });

      expect(response.status).toBe(400);
      expect(response.body).not.toContain('data-step=');
      expectCeremonyHeaders(response, 'no-store');
      expect(await logsOf(stack.containers.ceremonyApp)).toContain(
        '"cookies":"__Host-qauth_session"'
      );
    });
  });

  describe('scripts/check-proxy.mjs against a stack with one rule taken out', () => {
    it.each(RULES_TAKEN_OUT)(
      'fails without $rule',
      async ({ stack: name, fails }) => {
        if (!prerequisites) return;
        const { code, output } = await checkProxy(name);

        expect(output).toContain(`FAIL  ${fails}`);
        expect(code, output).toBe(1);
      }
    );
  });
});
