/**
 * Guard for `scripts/check-proxy.mjs` (#575): an operator's check of the
 * reverse proxy in front of a realm, from outside.
 *
 * The checks run against a fake deployment in this process: one HTTP server
 * that plays the proxy, a ceremony app that refuses a QAuth cookie as the
 * reference app does and sends weak headers of its own, and an auth server
 * that answers every path, as the stub of the container suite does. The
 * request's host picks a fault of the proxy, so each test names the rule it
 * breaks and the checks that must fail. The container suite
 * (`deploy/reference/proxy/test/reference-stack.proxy-headers.test.ts`) runs
 * the script against the reference nginx configuration and the real app.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  CEREMONY_POLICY,
  ceremonyHeaderProblems,
  CHALLENGE_ORIGIN,
  HASHED_ASSET,
  IMMUTABLE,
  INTERACTION,
  PAGE,
  QAUTH_COOKIES,
  runChecks,
  VARIANTS,
} from './check-proxy.mjs';

const SCRIPT = join(import.meta.dirname, 'check-proxy.mjs');
const PROXY_ROOT = join(
  import.meta.dirname,
  '..',
  'deploy',
  'reference',
  'proxy'
);

/** The hashed file the fake app's pages link. */
const ASSET = '/ui/assets/app-AbCd1234.css';

/** A hosted bot challenge's challenge host, as `site/bot-challenge.conf` names one (#1021). */
const CHALLENGE = 'https://challenge.example.net';

/** The interaction page's policy with {@link CHALLENGE} named, as `nginx.conf` builds it. */
const CHALLENGE_POLICY = CEREMONY_POLICY.replace(
  'frame-ancestors',
  `frame-src ${CHALLENGE}; frame-ancestors`
);

/**
 * The interaction page's policy as #643 built it: the provider's script hosts in its script and
 * frame sources, where a password is typed. No longer allowed (#1021).
 */
const SCRIPT_HOSTS_POLICY = CEREMONY_POLICY.replace(
  "script-src 'self'",
  "script-src 'self' https://challenges.example.com"
).replace(
  'frame-ancestors',
  "frame-src 'self' https://challenges.example.com; frame-ancestors"
);

/** The challenge host as a frame source, with `'self'` beside it: more than the one origin. */
const WIDE_FRAME_POLICY = CEREMONY_POLICY.replace(
  'frame-ancestors',
  `frame-src 'self' ${CHALLENGE}; frame-ancestors`
);

/** The ways the fake proxy breaks a rule, by the host a request names. */
type Fault =
  | 'follows-the-rules'
  | 'keeps-cookies'
  | 'strips-one-spelling'
  | 'passes-the-app-policy'
  | 'adds-a-second-policy'
  | 'repeats-a-directive'
  | 'frames-the-challenge-host'
  | 'frames-the-challenge-host-everywhere'
  | 'runs-the-provider-script'
  | 'frames-more-than-the-challenge-host'
  | 'forgets-the-interaction-page'
  | 'passes-the-app-cache-control'
  | 'passes-the-app-referrer-policy'
  | 'passes-set-cookie'
  | 'immutable-everywhere'
  | 'decodes-separators'
  | 'routes-look-alikes'
  | 'routes-the-raw-path';

interface Answer {
  status: number;
  /** Name and value in turn, as `writeHead` takes them. */
  headers: string[];
  body: string;
}

/** The weak headers a careless ceremony app sends, which the proxy must replace. */
const WEAK = [
  'content-security-policy',
  "script-src * 'unsafe-inline'",
  'referrer-policy',
  'unsafe-url',
];

/** The fake ceremony app: the reference app's cookie refusal and pages, weak headers. */
function ceremonyApp(path: string, cookie: string | undefined): Answer {
  const html = (
    status: number,
    body: string,
    cache = 'public, max-age=3600'
  ): Answer => ({
    status,
    headers: [...WEAK, 'content-type', 'text/html', 'cache-control', cache],
    body,
  });
  if (/(?:^|;)\s*__host-qauth_/i.test(cookie ?? ''))
    return html(400, '<h1>Refused</h1>');
  if (path === PAGE) {
    const page = html(
      200,
      `<link rel="stylesheet" href="${ASSET}"><h1>Error</h1>`
    );
    return {
      ...page,
      headers: [...page.headers, 'set-cookie', 'theme=dark; Path=/'],
    };
  }
  if (path === ASSET) return html(200, 'body{}', IMMUTABLE);
  // Like the reference app, an id that is not an interaction id is an ended sign-in.
  if (path.startsWith('/ui/interaction/')) return html(410, '<h1>Ended</h1>');
  if (path.startsWith('/ui/')) return html(404, '<h1>Not found</h1>');
  return {
    status: 404,
    headers: ['content-type', 'text/plain'],
    body: 'Not found.',
  };
}

/**
 * The fake auth server: like the container suite's stub, it answers every
 * path, with one body, since the script compares discovery by status and
 * content type alone.
 */
function authServer(): Answer {
  return {
    status: 200,
    headers: [
      'content-type',
      'application/json',
      'cache-control',
      'public, max-age=60',
    ],
    body: '{"upstream":"auth-server"}',
  };
}

/** Every percent-escape decoded, as nginx decodes `$uri`. */
function decodeAll(path: string): string {
  return path.replace(/%([0-9a-f]{2})/gi, (_, hex: string) =>
    String.fromCharCode(Number.parseInt(hex, 16))
  );
}

/** Repeated slashes merged, then `.` and `..` segments resolved, as nginx does. */
function normalise(path: string): string {
  const segments = path
    .replace(/\/{2,}/g, '/')
    .split('/')
    .slice(1);
  const out: string[] = [];
  segments.forEach((segment, index) => {
    const last = index === segments.length - 1;
    if (segment === '.' || segment === '..') {
      if (segment === '..') out.pop();
      if (last) out.push('');
    } else {
      out.push(segment);
    }
  });
  return `/${out.join('/')}`;
}

/** The fake proxy: the reference rules, less the one its fault breaks. */
function proxy(
  fault: Fault,
  target: string,
  headers: IncomingHttpHeaders
): Answer {
  const raw = target.split('?')[0];
  const refused: Answer = {
    status: 404,
    headers: ['content-type', 'text/plain'],
    body: 'No.',
  };
  if (fault !== 'decodes-separators' && /%2f|%5c|\\/i.test(raw)) return refused;
  const path =
    fault === 'routes-the-raw-path' ? raw : normalise(decodeAll(raw));
  if (!path.startsWith('/ui/')) {
    if (fault !== 'routes-look-alikes' && /^\/ui(?:$|[^a-z0-9_-])/i.test(path))
      return refused;
    return authServer();
  }

  const interactionPage = path.startsWith('/ui/interaction/');
  // A proxy whose separate rule for the interaction page forgets every rule there.
  if (fault === 'forgets-the-interaction-page' && interactionPage) {
    return ceremonyApp(path, headers.cookie);
  }

  let cookie = headers.cookie;
  if (fault === 'strips-one-spelling') {
    cookie = cookie
      ?.split(';')
      .filter((pair) => !pair.trim().startsWith('__Host-qauth_'))
      .join(';');
  } else if (fault !== 'keeps-cookies') {
    cookie = undefined;
  }
  const app = ceremonyApp(path, cookie);

  const kept: string[] = [];
  let setsCookie = false;
  for (let i = 0; i < app.headers.length; i += 2) {
    const [name, value] = [app.headers[i], app.headers[i + 1]];
    if (name === 'set-cookie') setsCookie = true;
    const replaced = {
      'content-security-policy': ![
        'passes-the-app-policy',
        'adds-a-second-policy',
      ].includes(fault),
      'referrer-policy': fault !== 'passes-the-app-referrer-policy',
      'cache-control': fault !== 'passes-the-app-cache-control',
      'set-cookie': fault !== 'passes-set-cookie',
    }[name];
    if (replaced !== true) kept.push(name, value);
  }
  const cacheable =
    app.status === 200 && !setsCookie && HASHED_ASSET.test(path);
  const set: string[] = [];
  if (fault !== 'passes-the-app-policy') {
    const policy =
      fault === 'repeats-a-directive'
        ? `script-src *; ${CEREMONY_POLICY}`
        : fault === 'frames-the-challenge-host-everywhere' ||
            (fault === 'frames-the-challenge-host' && interactionPage)
          ? CHALLENGE_POLICY
          : fault === 'runs-the-provider-script' && interactionPage
            ? SCRIPT_HOSTS_POLICY
            : fault === 'frames-more-than-the-challenge-host' && interactionPage
              ? WIDE_FRAME_POLICY
              : CEREMONY_POLICY;
    set.push('content-security-policy', policy);
  }
  if (fault !== 'passes-the-app-referrer-policy')
    set.push('referrer-policy', 'no-referrer');
  if (fault !== 'passes-the-app-cache-control') {
    set.push(
      'cache-control',
      cacheable || fault === 'immutable-everywhere' ? IMMUTABLE : 'no-store'
    );
  }
  return { status: app.status, headers: [...kept, ...set], body: app.body };
}

let server: Server;
let port: number;

beforeAll(async () => {
  server = createServer((request, response) => {
    const fault = (request.headers.host ?? '').split('.')[0] as Fault;
    const answer = proxy(fault, request.url ?? '/', request.headers);
    response.writeHead(answer.status, answer.headers);
    response.end(answer.body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
});

/** The target of a deployment whose proxy has `fault`, reached through `--connect`. */
function deployment(fault: Fault) {
  return {
    base: new URL(`http://${fault}.example.test`),
    connect: { host: '127.0.0.1', port },
  };
}

/** The names of the checks that fail against a deployment with `fault`, sorted. */
async function failing(fault: Fault): Promise<string[]> {
  const results = await runChecks(deployment(fault));
  return results
    .filter((result) => result.outcome === 'fail')
    .map((result) => result.name)
    .sort();
}

const variants = (expect: 'page' | 'discovery' | 'refused') =>
  VARIANTS.filter((variant) => variant.expect === expect).map(
    (variant) => variant.path
  );
const PAGE_VARIANTS = variants('page').map(
  (path) => `${path} routed as ${PAGE}`
);
const HEADER_CHECKS = [
  `ceremony headers on GET ${PAGE}`,
  'ceremony headers on a /ui/ path no page has',
  `ceremony headers on GET ${INTERACTION}`,
];
/** Every check that runs when the page links an asset. */
const TOTAL = 5 + 2 * QAUTH_COOKIES.length + VARIANTS.length;

describe('check-proxy', () => {
  it('passes a deployment whose proxy follows every rule', async () => {
    const results = await runChecks(deployment('follows-the-rules'));

    expect(results.filter((result) => result.outcome !== 'pass')).toEqual([]);
    expect(results.map((result) => result.name)).toEqual(
      expect.arrayContaining([
        `GET ${PAGE} answers 200`,
        ...HEADER_CHECKS,
        `ceremony headers on GET ${ASSET}`,
        `__Host-qauth_session stripped from GET ${PAGE}`,
        `__HOST-QAUTH_flow stripped from GET ${PAGE}`,
        `__Host-qauth_session stripped from GET ${INTERACTION}`,
        `__HOST-QAUTH_flow stripped from GET ${INTERACTION}`,
      ])
    );
    expect(results).toHaveLength(TOTAL);
  });

  it('passes an interaction page whose policy frames a bot challenge’s challenge host', async () => {
    expect(await failing('frames-the-challenge-host')).toEqual([]);
  });

  it.each<[Fault, string[]]>([
    [
      'keeps-cookies',
      [
        `__Host-qauth_session stripped from GET ${PAGE}`,
        `__HOST-QAUTH_flow stripped from GET ${PAGE}`,
        `__Host-qauth_session stripped from GET ${INTERACTION}`,
        `__HOST-QAUTH_flow stripped from GET ${INTERACTION}`,
        ...PAGE_VARIANTS,
      ],
    ],
    [
      'strips-one-spelling',
      [
        `__HOST-QAUTH_flow stripped from GET ${PAGE}`,
        `__HOST-QAUTH_flow stripped from GET ${INTERACTION}`,
      ],
    ],
    [
      'passes-the-app-policy',
      [...HEADER_CHECKS, `ceremony headers on GET ${ASSET}`, ...PAGE_VARIANTS],
    ],
    [
      'adds-a-second-policy',
      [...HEADER_CHECKS, `ceremony headers on GET ${ASSET}`, ...PAGE_VARIANTS],
    ],
    // A browser applies the first `script-src`, `*`, and ignores the ceremony one.
    [
      'repeats-a-directive',
      [...HEADER_CHECKS, `ceremony headers on GET ${ASSET}`, ...PAGE_VARIANTS],
    ],
    // Only the interaction page may frame the challenge host.
    [
      'frames-the-challenge-host-everywhere',
      [
        `ceremony headers on GET ${PAGE}`,
        'ceremony headers on a /ui/ path no page has',
        `ceremony headers on GET ${ASSET}`,
        ...PAGE_VARIANTS,
      ],
    ],
    // A provider's script never runs where a password is typed (#1021).
    ['runs-the-provider-script', [`ceremony headers on GET ${INTERACTION}`]],
    [
      'frames-more-than-the-challenge-host',
      [`ceremony headers on GET ${INTERACTION}`],
    ],
    [
      'forgets-the-interaction-page',
      [
        `ceremony headers on GET ${INTERACTION}`,
        `__Host-qauth_session stripped from GET ${INTERACTION}`,
        `__HOST-QAUTH_flow stripped from GET ${INTERACTION}`,
      ],
    ],
    // The app sends the asset `immutable` itself, which the rule allows there.
    ['passes-the-app-cache-control', [...HEADER_CHECKS, ...PAGE_VARIANTS]],
    [
      'passes-the-app-referrer-policy',
      [...HEADER_CHECKS, `ceremony headers on GET ${ASSET}`, ...PAGE_VARIANTS],
    ],
    // The app sets its cookie on the page alone.
    [
      'passes-set-cookie',
      [`ceremony headers on GET ${PAGE}`, ...PAGE_VARIANTS],
    ],
    ['immutable-everywhere', [...HEADER_CHECKS, ...PAGE_VARIANTS]],
    [
      'decodes-separators',
      [
        '/ui%2Ferror refused with 404',
        '/ui%2ferror refused with 404',
        '/ui%2f..%2f.well-known/openid-configuration refused with 404',
        '/ui/..%2F.well-known/openid-configuration refused with 404',
      ],
    ],
    [
      'routes-look-alikes',
      [
        '/UI/error refused with 404',
        '/Ui/error refused with 404',
        '/%55I/error refused with 404',
        '/ui;x/error refused with 404',
        '/ui refused with 404',
      ],
    ],
    [
      'routes-the-raw-path',
      [
        ...PAGE_VARIANTS,
        ...variants('discovery').map(
          (path) => `${path} routed as /.well-known/openid-configuration`
        ),
        '/%55I/error refused with 404',
      ],
    ],
  ])(
    'fails a proxy that %s, on exactly the checks that show it',
    async (fault, expected) => {
      expect(await failing(fault)).toEqual([...expected].sort());
    }
  );

  it('says why a check failed', async () => {
    const results = await runChecks(deployment('adds-a-second-policy'));
    const page = results.find(
      (result) => result.name === `ceremony headers on GET ${PAGE}`
    );

    expect(page?.detail).toContain('content-security-policy sent 2 times');

    const repeated = await runChecks(deployment('repeats-a-directive'));
    expect(
      repeated.find(
        (result) => result.name === `ceremony headers on GET ${PAGE}`
      )?.detail
    ).toContain('script-src given twice');
  });

  it('skips the asset check when the page links no asset', async () => {
    const noAsset = createServer((request, response) => {
      const answer = proxy(
        'follows-the-rules',
        request.url ?? '/',
        request.headers
      );
      response.writeHead(answer.status, answer.headers);
      response.end(
        answer.body.replace(`<link rel="stylesheet" href="${ASSET}">`, '')
      );
    });
    await new Promise<void>((resolve) =>
      noAsset.listen(0, '127.0.0.1', resolve)
    );
    try {
      const results = await runChecks({
        base: new URL('http://follows-the-rules.example.test'),
        connect: {
          host: '127.0.0.1',
          port: (noAsset.address() as AddressInfo).port,
        },
      });

      expect(results.find((result) => result.outcome === 'skip')).toMatchObject(
        {
          name: 'ceremony headers on an asset under /ui/assets/',
        }
      );
      expect(results.filter((result) => result.outcome === 'fail')).toEqual([]);
    } finally {
      noAsset.closeAllConnections();
      await new Promise((resolve) => noAsset.close(resolve));
    }
  });
});

describe('the policy and the asset pattern', () => {
  it('are the ones the reference configuration sets', () => {
    const realm = readFileSync(join(PROXY_ROOT, 'qauth', 'realm.conf'), 'utf8');
    const nginx = readFileSync(join(PROXY_ROOT, 'nginx.conf'), 'utf8');
    const ui = realm.slice(realm.indexOf('location ^~ /ui/ {'));

    expect(
      /add_header Content-Security-Policy "([^"]+)" always;/.exec(ui)?.[1]
    ).toBe(CEREMONY_POLICY);
    // The interaction page's policy while no bot challenge host is named.
    expect(/""\s+"([^"]+)";/.exec(nginx)?.[1]).toBe(CEREMONY_POLICY);
    // nginx ends the pattern in `\z`; a JavaScript `$` without the `m` flag
    // matches at the end of the input alone, as `\z` does.
    const pattern = /"~\^111(\/ui\/assets\/[^"]+)\\z"/.exec(nginx)?.[1];
    expect(`^${pattern}$`).toBe(HASHED_ASSET.source.replaceAll('\\/', '/'));
    expect(nginx).toContain(
      CHALLENGE_ORIGIN.source.replaceAll('\\/', '/').slice(1, -1)
    );
  });

  it('allow the interaction policy nginx builds with a challenge host, there alone', () => {
    const nginx = readFileSync(join(PROXY_ROOT, 'nginx.conf'), 'utf8');
    const built = /default\s+"([^"]+\$qauth_bot_challenge_frame_source[^"]+)";/
      .exec(nginx)?.[1]
      ?.replaceAll('$qauth_bot_challenge_frame_source', CHALLENGE);
    const answer = {
      status: 410,
      rawHeaders: [
        'Content-Security-Policy',
        built ?? '',
        'Referrer-Policy',
        'no-referrer',
        'Cache-Control',
        'no-store',
      ],
      body: '',
    };

    expect(built).toBe(CHALLENGE_POLICY);
    expect(ceremonyHeaderProblems(answer, INTERACTION)).toEqual([]);
    expect(ceremonyHeaderProblems(answer, PAGE)).toEqual([
      expect.stringContaining('an extra frame-src'),
    ]);
  });

  it('refuse any other frame source, or a script source, on the interaction page', () => {
    const answer = (policy: string) => ({
      status: 410,
      rawHeaders: [
        'Content-Security-Policy',
        policy,
        'Referrer-Policy',
        'no-referrer',
        'Cache-Control',
        'no-store',
      ],
      body: '',
    });
    for (const policy of [
      SCRIPT_HOSTS_POLICY,
      WIDE_FRAME_POLICY,
      CEREMONY_POLICY.replace(
        'frame-ancestors',
        'frame-src https://*.example.net; frame-ancestors'
      ),
      CEREMONY_POLICY.replace(
        'frame-ancestors',
        `frame-src ${CHALLENGE} https://b.example.net; frame-ancestors`
      ),
      CEREMONY_POLICY.replace(
        'frame-ancestors',
        'frame-src http://challenge.example.net; frame-ancestors'
      ),
      CEREMONY_POLICY.replace(
        'frame-ancestors',
        `frame-src ${CHALLENGE}/ui/; frame-ancestors`
      ),
      `${CHALLENGE_POLICY}; frame-src *`,
    ]) {
      expect(
        ceremonyHeaderProblems(answer(policy), INTERACTION),
        policy
      ).toHaveLength(1);
    }
    // The realm's own host is no challenge host: the provider's script would run on it.
    expect(
      ceremonyHeaderProblems(
        answer(CHALLENGE_POLICY),
        INTERACTION,
        'challenge.example.net'
      )
    ).toEqual([expect.stringContaining('an extra frame-src')]);
    expect(
      ceremonyHeaderProblems(
        answer(CHALLENGE_POLICY),
        INTERACTION,
        'auth.example.com'
      )
    ).toEqual([]);
  });
});

/** Runs the script as an operator does; its exit code and output. */
function cli(
  ...args: string[]
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SCRIPT, ...args], { stdio: 'pipe' });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString()));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

describe('the command', () => {
  it('exits 0 and prints every check when all pass', async () => {
    const run = await cli(
      'http://follows-the-rules.example.test',
      '--connect',
      `127.0.0.1:${port}`
    );

    expect(run.stderr).toBe('');
    expect(run.code).toBe(0);
    expect(run.stdout).toMatch(
      /^check-proxy: http:\/\/follows-the-rules\.example\.test\n/
    );
    expect(run.stdout).not.toContain('FAIL');
    expect(run.stdout).toContain(
      `${TOTAL} checks: ${TOTAL} passed, 0 failed, 0 skipped.`
    );
  });

  it('exits 1 and names each failed check when one fails', async () => {
    const run = await cli(
      'http://keeps-cookies.example.test',
      '--connect',
      `127.0.0.1:${port}`
    );

    expect(run.code).toBe(1);
    expect(run.stdout).toContain(
      `FAIL  __Host-qauth_session stripped from GET ${PAGE}: it answered 400 with the cookie and 200 without`
    );
  });

  it.each([
    [[], 'the base URL is missing'],
    [['ftp://auth.example.com'], 'is not an http or https URL'],
    [['https://auth.example.com/ui/'], 'must be an origin'],
    [['https://auth.example.com/?x=1'], 'must be an origin'],
    [
      ['https://auth.example.com', '--connect', 'nowhere'],
      '--connect takes <host>:<port>',
    ],
    [['https://auth.example.com', '--ca'], '--ca needs a value'],
    [['https://auth.example.com', '--insecure'], 'unknown option --insecure'],
    [
      ['https://auth.example.com', '--ca', '/nonexistent/ca.pem'],
      'cannot read /nonexistent/ca.pem',
    ],
  ])('exits 2 on the arguments %j', async (args, message) => {
    const run = await cli(...args);

    expect(run.code).toBe(2);
    expect(run.stderr).toContain(message);
    expect(run.stdout).toBe('');
  });

  it('exits 2 when the realm origin does not answer', async () => {
    const closed = createServer();
    await new Promise<void>((resolve) =>
      closed.listen(0, '127.0.0.1', resolve)
    );
    const closedPort = (closed.address() as AddressInfo).port;
    await new Promise((resolve) => closed.close(resolve));

    const run = await cli(
      'https://auth.example.com',
      '--connect',
      `127.0.0.1:${closedPort}`
    );

    expect(run.code).toBe(2);
    expect(run.stderr).toContain(`did not answer GET ${PAGE}`);
  });
});
