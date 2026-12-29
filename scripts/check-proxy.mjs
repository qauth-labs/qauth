#!/usr/bin/env node
/**
 * Checks, from outside, that the reverse proxy in front of a QAuth realm
 * follows the rules for the ceremony pages under `/ui/*` (#575, ADR-019
 * Decision 5; operate/reverse-proxy in the docs):
 *
 * - every `/ui/*` answer carries the ceremony Content-Security-Policy,
 *   `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, whatever the
 *   app sent, and sets no cookie; a content-hashed asset under `/ui/assets/`
 *   may instead be `public, max-age=31536000, immutable`, and the policy of
 *   the interaction page (`/ui/interaction/*`, where a person signs in) may
 *   add one `frame-src`: the `https://` origin of a hosted bot challenge's
 *   challenge host (#1021), never a script source;
 * - no `__Host-qauth_*` cookie reaches the ceremony app, on the error page or
 *   the interaction page. The reference ceremony app refuses a request that
 *   carries one with `400`, so a page that answers otherwise with such a
 *   cookie than without it shows the proxy passed the cookie on;
 * - the proxy routes on the normalised path: a path variant of `/ui/error`
 *   is answered as `/ui/error`, one of discovery as discovery, and an encoded
 *   slash, a backslash, a case variant of `/ui` or a path parameter on it is
 *   refused with `404`.
 *
 * It sees only what a browser sees. What reached which upstream, the
 * forwarded headers and a `Set-Cookie` the app sends only in some answers
 * are proved by the reference configuration's own tests, not here.
 *
 * Usage:
 *
 *   node scripts/check-proxy.mjs <base-url> [--connect <host>:<port>] [--ca <file>]
 *
 *   <base-url>   the realm origin, such as https://auth.example.com
 *   --connect    open the connections to this address instead of the base
 *                URL's host, which still names the host and, over TLS, the
 *                server name (as curl's --connect-to does)
 *   --ca         a PEM file of certificates to trust beside the system ones
 *
 * Exit codes: 0 every check passed, 1 a check failed, 2 the arguments are
 * wrong or the realm origin did not answer. It sends about thirty GET
 * requests, one at a time, and no credential.
 *
 * Node built-ins only, so the one file runs wherever Node 22 or later does.
 */
import { randomBytes } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { rootCertificates } from 'node:tls';
import { pathToFileURL } from 'node:url';

/**
 * The policy the reference proxy sets on every `/ui/*` answer
 * (`deploy/reference/proxy/qauth/realm.conf`). Its order does not matter
 * here; its directives and their sources do.
 */
export const CEREMONY_POLICY =
  "default-src 'self'; base-uri 'self'; script-src 'self'; style-src 'self'; " +
  "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'self'; " +
  "object-src 'none'; frame-ancestors 'none'";

/** What a content-hashed asset may be cached as (ADR-019 Decision 5, "What may be cached"). */
export const IMMUTABLE = 'public, max-age=31536000, immutable';

/** The paths that may carry {@link IMMUTABLE}: the reference proxy's asset pattern. */
export const HASHED_ASSET =
  /^\/ui\/assets\/(?:[A-Za-z0-9._-]+-)?[A-Za-z0-9_-]{8,}\.(?:js|mjs|css|woff2|woff|svg|png|jpg|jpeg|gif|webp|avif|ico)$/;

/** The page every probe compares with: the ceremony app's error page, which reads no step. */
export const PAGE = '/ui/error';

/**
 * The interaction page, which the reference proxy serves from a location of
 * its own (`qauth/realm.conf`), so its rules are checked on their own. The id
 * is not an interaction id, so the reference app answers its "ended" page
 * without asking the Interaction API.
 */
export const INTERACTION = '/ui/interaction/check-proxy';

/**
 * A hosted bot challenge's challenge host (#1021), which the interaction
 * page's policy alone may name, as its one frame source
 * (`site/bot-challenge.conf`; the same pattern as `nginx.conf`'s). The
 * provider's script runs there, so no realm page names a script host.
 */
export const CHALLENGE_ORIGIN =
  /^https:\/\/[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::[0-9]{1,5})?$/;

/** A path the auth server answers on every realm host. */
export const DISCOVERY = '/.well-known/openid-configuration';

/** The cookies of the cookie probes: the issue's example, and a name in other case. */
export const QAUTH_COOKIES = [
  '__Host-qauth_session=check-proxy; other=y',
  // The reference app refuses a QAuth cookie in any case, so a proxy that
  // strips only one spelling fails here.
  '__HOST-QAUTH_flow=check-proxy',
];

/**
 * The path variants. `page`: on the normalised path this is {@link PAGE},
 * so the ceremony app answers it as it answers {@link PAGE}, under the
 * ceremony headers, and the QAuth cookie sent with it is stripped.
 * `discovery`: this is {@link DISCOVERY}, so the auth server answers it as it
 * answers discovery. `refused`: the proxy answers `404`.
 */
export const VARIANTS = [
  { path: '/%75i/error', expect: 'page' },
  { path: '//ui/error', expect: 'page' },
  { path: '/ui//error', expect: 'page' },
  { path: '/ui/./error', expect: 'page' },
  { path: '/ui/%2E/error', expect: 'page' },
  { path: '/x/../ui/error', expect: 'page' },
  { path: '/ui/../.well-known/openid-configuration', expect: 'discovery' },
  { path: '/ui/%2E%2E/.well-known/openid-configuration', expect: 'discovery' },
  { path: '/ui%2Ferror', expect: 'refused' },
  { path: '/ui%2ferror', expect: 'refused' },
  { path: '/ui%2f..%2f.well-known/openid-configuration', expect: 'refused' },
  { path: '/ui/..%2F.well-known/openid-configuration', expect: 'refused' },
  { path: '/ui%5Cerror', expect: 'refused' },
  { path: '/ui\\error', expect: 'refused' },
  { path: '/UI/error', expect: 'refused' },
  { path: '/Ui/error', expect: 'refused' },
  { path: '/%55I/error', expect: 'refused' },
  { path: '/ui;x/error', expect: 'refused' },
  { path: '/ui', expect: 'refused' },
];

const TIMEOUT_MS = 10_000;
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const USAGE =
  'usage: node scripts/check-proxy.mjs <base-url> [--connect <host>:<port>] [--ca <file>]';

class UsageError extends Error {}

/**
 * The options from the command line.
 *
 * @param {readonly string[]} argv the arguments after the script's path
 * @returns {{ base: URL, connect?: { host: string, port: number }, ca?: string }}
 */
export function parseArguments(argv) {
  /** @type {string | undefined} */
  let base;
  /** @type {{ host: string, port: number } | undefined} */
  let connect;
  /** @type {string | undefined} */
  let ca;
  for (let i = 0; i < argv.length; i += 1) {
    const argument = argv[i];
    if (argument === '--connect' || argument === '--ca') {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('--')) {
        throw new UsageError(`${argument} needs a value`);
      }
      i += 1;
      if (argument === '--ca') ca = value;
      else connect = parseConnect(value);
    } else if (argument.startsWith('--')) {
      throw new UsageError(`unknown option ${argument}`);
    } else if (base === undefined) {
      base = argument;
    } else {
      throw new UsageError(`one base URL, not ${argument} as well`);
    }
  }
  if (base === undefined) throw new UsageError('the base URL is missing');
  return {
    base: parseBase(base),
    ...(connect && { connect }),
    ...(ca && { ca }),
  };
}

/** @param {string} value */
function parseBase(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new UsageError(`${value} is not a URL`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new UsageError(`${value} is not an http or https URL`);
  }
  if (
    url.username !== '' ||
    url.password !== '' ||
    url.search !== '' ||
    url.hash !== ''
  ) {
    throw new UsageError(
      `${value} must be an origin: no credentials, query or fragment`
    );
  }
  if (url.pathname !== '/') {
    throw new UsageError(
      `${value} must be an origin: the ceremony pages are at its /ui/`
    );
  }
  return url;
}

/** @param {string} value */
function parseConnect(value) {
  const match = /^(?:\[([^\]]+)\]|([^:[\]]+)):([0-9]{1,5})$/.exec(value);
  const port = Number(match?.[3]);
  if (match === null || port < 1 || port > 65535) {
    throw new UsageError(`--connect takes <host>:<port>, not ${value}`);
  }
  return { host: match[1] ?? match[2], port };
}

/**
 * @typedef {object} Answer
 * @property {number} status
 * @property {string[]} rawHeaders as received, name and value in turn
 * @property {string} body
 */

/**
 * @typedef {object} Target
 * @property {URL} base
 * @property {{ host: string, port: number }} [connect]
 * @property {string} [ca] PEM text
 */

/**
 * One GET to `path`, sent exactly as given: no client normalises it.
 *
 * @param {Target} target
 * @param {string} path
 * @param {Record<string, string>} [headers]
 * @returns {Promise<Answer>}
 */
export function get(target, path, headers = {}) {
  const { base } = target;
  const secure = base.protocol === 'https:';
  const hostname = base.hostname.replace(/^\[|\]$/g, '');
  const port = target.connect?.port ?? Number(base.port || (secure ? 443 : 80));
  const options = {
    host: target.connect?.host ?? hostname,
    port,
    method: 'GET',
    path,
    agent: false,
    timeout: TIMEOUT_MS,
    headers: { host: base.host, 'user-agent': 'qauth-check-proxy', ...headers },
    ...(secure && {
      ...(isIP(hostname) === 0 && { servername: hostname }),
      ...(target.ca !== undefined && { ca: [...rootCertificates, target.ca] }),
    }),
  };
  return new Promise((resolve, reject) => {
    const request = (secure ? httpsRequest : httpRequest)(
      options,
      (response) => {
        const chunks = [];
        let size = 0;
        response.on('data', (chunk) => {
          size += chunk.length;
          if (size > MAX_BODY_BYTES) {
            response.destroy(
              new Error(`the answer to ${path} is larger than 2 MiB`)
            );
            return;
          }
          chunks.push(chunk);
        });
        response.on('end', () =>
          resolve({
            status: response.statusCode ?? 0,
            rawHeaders: response.rawHeaders,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
        response.on('error', reject);
      }
    );
    request.on('timeout', () =>
      request.destroy(new Error(`no answer to ${path} in 10 s`))
    );
    request.on('error', reject);
    request.end();
  });
}

/** Every value of one header, in order, as sent. */
function headerValues(answer, name) {
  const values = [];
  for (let i = 0; i < answer.rawHeaders.length; i += 2) {
    if (answer.rawHeaders[i].toLowerCase() === name)
      values.push(answer.rawHeaders[i + 1]);
  }
  return values;
}

/**
 * A policy as a map of directive name, in lower case, to its sources. A
 * browser applies the first directive of a name and ignores any later one, so
 * a later one is listed in `repeated` rather than read: a weak first copy
 * cannot hide behind a strict second.
 */
function directives(policy) {
  const map = new Map();
  const repeated = [];
  for (const part of policy.split(';')) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (!name) continue;
    const key = name.toLowerCase();
    if (map.has(key)) repeated.push(key);
    else map.set(key, sources);
  }
  return { map, repeated };
}

const sorted = (sources) => Array.from(sources, String).sort().join(' ');

/**
 * How `policy` differs from {@link CEREMONY_POLICY}, directive by directive.
 * With `challenge`, the interaction page's, a `frame-src` of one
 * {@link CHALLENGE_ORIGIN} is allowed, and nothing else: never one on
 * `realmHost`, the host checked, where the provider's script would run beside
 * the pages where secrets are typed.
 */
function policyDifferences(policy, challenge, realmHost) {
  const want = directives(CEREMONY_POLICY).map;
  const { map: got, repeated } = directives(policy);
  if (challenge && !repeated.includes('frame-src')) {
    const frames = got.get('frame-src');
    if (
      frames?.length === 1 &&
      CHALLENGE_ORIGIN.test(frames[0]) &&
      new URL(frames[0]).host !== realmHost?.toLowerCase()
    ) {
      got.delete('frame-src');
    }
  }
  const differences = repeated.map((name) => `${name} given twice`);
  for (const [name, sources] of want) {
    if (!got.has(name)) differences.push(`no ${name}`);
    else if (sorted(got.get(name)) !== sorted(sources)) {
      differences.push(`${name} ${sorted(got.get(name))}`);
    }
  }
  for (const name of got.keys()) {
    if (!want.has(name)) differences.push(`an extra ${name}`);
  }
  return differences;
}

/**
 * One header that must be sent exactly once: what is wrong with it, from
 * `problem` for its one value (`undefined` when it is right).
 */
function oneHeader(answer, name, problem) {
  const values = headerValues(answer, name);
  if (values.length === 0) return [`no ${name}`];
  if (values.length > 1)
    return [`${name} sent ${values.length} times: ${values.join(' | ')}`];
  const found = problem(values[0]);
  return found === undefined ? [] : [found];
}

/**
 * What is wrong with the headers of a `/ui/*` answer to a GET of `path`.
 *
 * @param {Answer} answer
 * @param {string} path the normalised path
 * @param {string} [realmHost] the host checked, which the interaction page may not frame
 * @returns {string[]}
 */
export function ceremonyHeaderProblems(answer, path, realmHost) {
  const cacheable =
    (answer.status === 200 || answer.status === 304) && HASHED_ASSET.test(path);
  const expected = (want) => (value) =>
    want.includes(value)
      ? undefined
      : `${value}, expected ${want.join(' or ')}`;
  const problems = [
    ...oneHeader(answer, 'content-security-policy', (value) => {
      const differences = policyDifferences(
        value,
        path.startsWith('/ui/interaction/'),
        realmHost
      );
      return differences.length === 0
        ? undefined
        : `content-security-policy is not the ceremony policy: ${differences.join(', ')}`;
    }),
    ...oneHeader(answer, 'referrer-policy', (value) => {
      const problem = expected(['no-referrer'])(value);
      return problem && `referrer-policy ${problem}`;
    }),
    ...oneHeader(answer, 'cache-control', (value) => {
      const problem = expected(
        cacheable ? ['no-store', IMMUTABLE] : ['no-store']
      )(value);
      return problem && `cache-control ${problem}`;
    }),
  ];
  const cookies = headerValues(answer, 'set-cookie');
  if (cookies.length > 0)
    problems.push(`sets a cookie: ${cookies.join(' | ')}`);
  return problems;
}

/**
 * @typedef {object} Result
 * @property {string} name what was checked
 * @property {'pass' | 'fail' | 'skip'} outcome
 * @property {string} [detail] why it failed or was skipped
 */

/**
 * Runs every check against `target`, in order.
 *
 * @param {Target} target
 * @returns {Promise<Result[]>}
 * @throws when the realm origin does not answer {@link PAGE} at all
 */
export async function runChecks(target) {
  /** @type {Result[]} */
  const results = [];
  const record = (name, problems) =>
    results.push(
      problems.length === 0
        ? { name, outcome: 'pass' }
        : { name, outcome: 'fail', detail: problems.join('; ') }
    );
  /** A probe that may fail to answer: its error becomes the check's problem. */
  const probe = async (path, headers) => {
    try {
      return { answer: await get(target, path, headers) };
    } catch (error) {
      return {
        problem: `no answer: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
  };

  // The page every other probe compares with. No answer at all ends the run.
  const page = await get(target, PAGE);
  record(
    `GET ${PAGE} answers 200`,
    page.status === 200 ? [] : [`it answered ${page.status}`]
  );
  record(`ceremony headers on GET ${PAGE}`, ceremonyHeaderProblems(page, PAGE));

  const missing = `/ui/check-proxy-${randomBytes(6).toString('hex')}`;
  {
    const { answer, problem } = await probe(missing);
    record(
      'ceremony headers on a /ui/ path no page has',
      problem ? [problem] : ceremonyHeaderProblems(answer, missing)
    );
  }

  const asset = /\bhref="(\/ui\/assets\/[^"?#]+)"/.exec(page.body)?.[1];
  if (asset === undefined) {
    results.push({
      name: 'ceremony headers on an asset under /ui/assets/',
      outcome: 'skip',
      detail: `GET ${PAGE} links no file under /ui/assets/`,
    });
  } else {
    const { answer, problem } = await probe(asset);
    record(
      `ceremony headers on GET ${asset}`,
      problem
        ? [problem]
        : answer.status !== 200
          ? [`it answered ${answer.status}`]
          : ceremonyHeaderProblems(answer, asset)
    );
  }

  const interaction = await probe(INTERACTION);
  record(
    `ceremony headers on GET ${INTERACTION}`,
    interaction.problem
      ? [interaction.problem]
      : ceremonyHeaderProblems(
          interaction.answer,
          INTERACTION,
          target.base.host
        )
  );

  for (const [path, plain] of /** @type {const} */ ([
    [PAGE, { answer: page }],
    [INTERACTION, interaction],
  ])) {
    for (const cookie of QAUTH_COOKIES) {
      const name = cookie.slice(0, cookie.indexOf('='));
      const { answer, problem } = await probe(path, { cookie });
      const failure = problem ?? plain.problem;
      record(
        `${name} stripped from GET ${path}`,
        failure
          ? [failure]
          : answer.status === plain.answer.status
            ? []
            : [
                `it answered ${answer.status} with the cookie and ${plain.answer.status} ` +
                  'without: the ceremony app saw the QAuth cookie, so the proxy passes it on',
              ]
      );
    }
  }

  const discovery = await probe(DISCOVERY);
  for (const variant of VARIANTS) {
    const label = {
      page: `routed as ${PAGE}`,
      discovery: `routed as ${DISCOVERY}`,
      refused: 'refused with 404',
    }[variant.expect];
    const name = `${variant.path} ${label}`;
    if (variant.expect === 'page') {
      const { answer, problem } = await probe(variant.path, {
        cookie: QAUTH_COOKIES[0],
      });
      record(
        name,
        problem
          ? [problem]
          : answer.status !== page.status
            ? [
                `it answered ${answer.status} with a QAuth cookie, where ${PAGE} answers ${page.status}`,
              ]
            : ceremonyHeaderProblems(answer, PAGE)
      );
    } else if (variant.expect === 'discovery') {
      const { answer, problem } = await probe(variant.path);
      const contentType = (a) => headerValues(a, 'content-type').join(', ');
      record(
        name,
        problem || discovery.problem
          ? [problem ?? discovery.problem]
          : answer.status !== discovery.answer.status ||
              contentType(answer) !== contentType(discovery.answer)
            ? [
                `it answered ${answer.status} ${contentType(answer)}, where ${DISCOVERY} ` +
                  `answers ${discovery.answer.status} ${contentType(discovery.answer)}`,
              ]
            : []
      );
    } else {
      const { answer, problem } = await probe(variant.path);
      record(
        name,
        problem
          ? [problem]
          : answer.status === 404
            ? []
            : [`it answered ${answer.status}`]
      );
    }
  }
  return results;
}

/**
 * The command: parses `argv`, runs the checks, prints one line each.
 *
 * @param {readonly string[]} argv the arguments after the script's path
 * @param {{ log: (line: string) => void, error: (line: string) => void }} [out]
 * @returns {Promise<number>} the exit code
 */
export async function main(
  argv,
  out = { log: console.log, error: console.error }
) {
  let options;
  try {
    options = parseArguments(argv);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    out.error(`check-proxy: ${error.message}\n${USAGE}`);
    return 2;
  }
  let ca;
  if (options.ca !== undefined) {
    try {
      ca = readFileSync(options.ca, 'utf8');
    } catch (error) {
      out.error(`check-proxy: cannot read ${options.ca}: ${error.message}`);
      return 2;
    }
  }
  const target = { base: options.base, connect: options.connect, ca };
  let results;
  try {
    results = await runChecks(target);
  } catch (error) {
    out.error(
      `check-proxy: ${options.base.origin} did not answer GET ${PAGE}: ` +
        (error instanceof Error ? error.message : String(error))
    );
    return 2;
  }
  out.log(`check-proxy: ${options.base.origin}`);
  for (const result of results) {
    const mark = { pass: 'PASS', fail: 'FAIL', skip: 'SKIP' }[result.outcome];
    out.log(
      `${mark}  ${result.name}${result.detail ? `: ${result.detail}` : ''}`
    );
  }
  const count = (outcome) =>
    results.filter((result) => result.outcome === outcome).length;
  out.log(
    `${results.length} checks: ${count('pass')} passed, ${count('fail')} failed, ` +
      `${count('skip')} skipped.`
  );
  return count('fail') === 0 ? 0 : 1;
}

/** True when this file is the program Node runs, not a module imported. */
function isProgram() {
  if (process.argv[1] === undefined) return false;
  try {
    return (
      pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url
    );
  } catch {
    return false;
  }
}

if (isProgram()) {
  process.exitCode = await main(process.argv.slice(2));
}
