/**
 * Waits until the site shows a release. The site serves the status feed it was
 * built from, and the feed's `version` is the release it states, so a build
 * that failed or never started keeps the version of the release before.
 * `site-rebuild.yml` runs this once it has asked the site to rebuild.
 *
 *   node scripts/site-status/wait.mts <version> <address> <limit> <pause>
 *
 * `<address>` is the feed on the site; `<limit>` and `<pause>` are seconds: how
 * long to wait in all, and between two requests.
 *
 * Exit codes:
 *   0  the site shows the release
 *   1  it did not within the limit; the message says what it shows and what to
 *      do
 *   2  the arguments are wrong
 *
 * Only `version` is read. A site that still shows an older release may serve a
 * format this commit no longer knows, and the message has to name that release
 * all the same.
 */
import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { VERSION_RE } from './export.mts';

const REQUEST_TIMEOUT_MS = 10_000;
const MAX_REDIRECTS = 3;

const WHAT_TO_DO =
  "Look at the site's latest build and add the text it misses, then run this job again: it asks for a new build and waits again.";

/**
 * The release the site says it was built from, or what its address did instead,
 * worded to follow the address.
 */
export type SiteAnswer = { version: string } | { problem: string };

export interface WaitOptions {
  version: string;
  /** The address of the feed on the site. */
  address: string;
  limitMs: number;
  pauseMs: number;
  /** The longest one request may take, 10 seconds unless given. */
  requestTimeoutMs?: number;
  log?: (line: string) => void;
}

/** The version a feed names, or `undefined`. */
function versionOf(text: string): string | undefined {
  let feed: unknown;
  try {
    feed = JSON.parse(text);
  } catch {
    return undefined;
  }
  const version = (feed as { version?: unknown } | null)?.version;
  return typeof version === 'string' && VERSION_RE.test(version)
    ? version
    : undefined;
}

/** The network's error code, such as `ECONNREFUSED`, or the error's name. */
function failure(error: unknown): string {
  const { name, cause } = error as Error & { cause?: { code?: unknown } };
  return typeof cause?.code === 'string' ? cause.code : name;
}

/**
 * Asks the site once, past every cache. A redirect is followed on the site's
 * own origin only: what another host serves says nothing about the site.
 */
async function askSite(
  address: string,
  timeoutMs: number
): Promise<SiteAnswer> {
  const signal = AbortSignal.timeout(timeoutMs);
  let url = new URL(address);
  for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects += 1) {
    let response: Response;
    let text: string;
    try {
      response = await fetch(url, {
        cache: 'no-store',
        redirect: 'manual',
        signal,
      });
      text = await response.text();
    } catch (error) {
      return { problem: `does not answer (${failure(error)})` };
    }

    const location = response.headers.get('location');
    if (response.status >= 300 && response.status < 400 && location) {
      const target = URL.parse(location, url);
      if (target?.origin !== url.origin)
        return { problem: 'redirects to another host' };
      url = target;
      continue;
    }
    if (!response.ok) return { problem: `answers ${response.status}` };
    const version = versionOf(text);
    return version === undefined
      ? { problem: 'answers with no feed that names a version' }
      : { version };
  }
  return { problem: 'redirects too often' };
}

/**
 * Asks until the site shows `version` or the limit is over, and returns the
 * last answer.
 */
export async function waitForSite({
  version,
  address,
  limitMs,
  pauseMs,
  requestTimeoutMs = REQUEST_TIMEOUT_MS,
  log = () => undefined,
}: WaitOptions): Promise<SiteAnswer> {
  const end = performance.now() + limitMs;
  let logged = '';
  for (;;) {
    const answer = await askSite(address, requestTimeoutMs);
    if ('version' in answer && answer.version === version) return answer;
    const seen =
      'version' in answer ? `names ${answer.version}` : answer.problem;
    if (seen !== logged) log(`waiting for ${version}: ${address} ${seen}`);
    logged = seen;
    if (performance.now() + pauseMs > end) return answer;
    await sleep(pauseMs);
  }
}

/** Why the wait ended red, and what to do about it, on one line. */
export function failureMessage(
  answer: SiteAnswer,
  { version, address }: Pick<WaitOptions, 'version' | 'address'>
): string {
  const { host } = new URL(address);
  const saw =
    'version' in answer
      ? `${host} still shows release ${answer.version}, not ${version}.`
      : `${host} does not say which release it shows, so it may not be ${version}: ${address} ${answer.problem}.`;
  return `${saw} ${WHAT_TO_DO}`;
}

/** The options from the command line, or `undefined` when they are wrong. */
function options(argv: string[]): WaitOptions | undefined {
  const [version = '', address = '', limit, pause] = argv;
  const limitMs = Number(limit) * 1000;
  const pauseMs = Number(pause) * 1000;
  return argv.length === 4 &&
    VERSION_RE.test(version) &&
    /^https?:$/.test(URL.parse(address)?.protocol ?? '') &&
    Number.isFinite(limitMs) &&
    limitMs > 0 &&
    Number.isFinite(pauseMs) &&
    pauseMs > 0
    ? { version, address, limitMs, pauseMs }
    : undefined;
}

async function main(argv: string[]): Promise<number> {
  const wait = options(argv);
  if (!wait) {
    process.stderr.write(
      'usage: node scripts/site-status/wait.mts <version> <address> <limit in seconds> <pause in seconds>\n'
    );
    return 2;
  }
  const answer = await waitForSite({
    ...wait,
    log: (line) => process.stdout.write(`${line}\n`),
  });
  if ('version' in answer && answer.version === wait.version) {
    process.stdout.write(
      `${new URL(wait.address).host} shows ${wait.version}.\n`
    );
    return 0;
  }
  process.stderr.write(`::error::${failureMessage(answer, wait)}\n`);
  return 1;
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  process.exitCode = await main(process.argv.slice(2));
}
