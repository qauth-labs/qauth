import { lookup } from 'node:dns/promises';
import type { IncomingMessage } from 'node:http';
import { request } from 'node:https';
import type { LookupFunction } from 'node:net';

import type { CimdFetchProblem } from '@qauth-labs/shared-validation';

import { isPublicAddress } from './public-address';

/**
 * THE CLI'S OWN FETCH OF A CLIENT METADATA DOCUMENT (#604), for
 * `qauth cimd validate` without a server. It keeps the rules QAuth's egress
 * client keeps for a client's URL (ADR-019 Decision 8), so it reaches the
 * finding the server would:
 *
 * - The host is resolved first, and every address it has must be public
 *   (`./public-address.ts`); one that is not, the whole host is refused and
 *   nothing is sent. The connection then goes to an address that was checked,
 *   never to a second resolution of the name.
 * - No redirect is followed, as authorization follows none.
 * - The whole fetch, from resolution to the last byte, has the server's
 *   default deadline (`CIMD_FETCH_TIMEOUT_MS`), and the document its default
 *   size limit (`CIMD_MAX_DOCUMENT_BYTES`).
 *
 * Its answer is the document's JSON, or the problem `cimdFetchFinding` turns
 * into a finding. The document is not written anywhere.
 */

/** The server's default `CIMD_FETCH_TIMEOUT_MS`. */
export const CIMD_FETCH_TIMEOUT_MS = 5000;

/** The server's default `CIMD_MAX_DOCUMENT_BYTES`. */
export const CIMD_MAX_DOCUMENT_BYTES = 64 * 1024;

/** One address of a host. */
export interface ResolvedAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

/** What a fetch of the document gives: its JSON, or what kept the CLI from it. */
export type DocumentFetch =
  | { readonly ok: true; readonly json: unknown }
  | { readonly ok: false; readonly problem: CimdFetchProblem };

/** What a GET of the document answered, before its body is read as JSON. */
export type FetchAnswer =
  | { readonly status: number; readonly body: string }
  | { readonly problem: CimdFetchProblem };

/** What the fetch reaches outside itself, so a test runs it without a network. */
export interface FetchDependencies {
  /** Every address of `hostname`. */
  resolve(hostname: string): Promise<readonly ResolvedAddress[]>;
  /** GET `url` from `address`, the one the resolution gave and the CLI checked. */
  get(
    url: URL,
    address: ResolvedAddress,
    limits: { readonly maxBytes: number; readonly signal: AbortSignal }
  ): Promise<FetchAnswer>;
}

/** A host name as `lookup` takes it: an IPv6 literal without its brackets. */
function bareHost(url: URL): string {
  return url.hostname.startsWith('[')
    ? url.hostname.slice(1, -1)
    : url.hostname;
}

/**
 * Fetch the document at `url`, a URL whose form `cimdUrlFindings` took.
 * Never throws: every failure is a problem.
 */
export async function fetchCimdDocument(
  url: string,
  dependencies: FetchDependencies = NODE_FETCH
): Promise<DocumentFetch> {
  const target = new URL(url);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CIMD_FETCH_TIMEOUT_MS);
  const timedOut = new Promise<FetchAnswer>((resolve) => {
    controller.signal.addEventListener('abort', () =>
      resolve({ problem: { kind: 'timeout' } })
    );
  });
  try {
    const answer = await Promise.race([
      timedOut,
      fetchFromPublicAddress(target, dependencies, controller.signal),
    ]);
    if ('problem' in answer) return { ok: false, problem: answer.problem };
    if (answer.status !== 200) {
      return { ok: false, problem: { kind: 'status', status: answer.status } };
    }
    try {
      return { ok: true, json: JSON.parse(answer.body) };
    } catch {
      return { ok: false, problem: { kind: 'not_json' } };
    }
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

async function fetchFromPublicAddress(
  url: URL,
  dependencies: FetchDependencies,
  signal: AbortSignal
): Promise<FetchAnswer> {
  let addresses: readonly ResolvedAddress[];
  try {
    addresses = await dependencies.resolve(bareHost(url));
  } catch {
    return { problem: { kind: 'network' } };
  }
  const first = addresses[0];
  if (first === undefined) return { problem: { kind: 'network' } };
  if (!addresses.every((entry) => isPublicAddress(entry.address))) {
    return { problem: { kind: 'address' } };
  }
  if (signal.aborted) return { problem: { kind: 'timeout' } };
  return dependencies.get(url, first, {
    maxBytes: CIMD_MAX_DOCUMENT_BYTES,
    signal,
  });
}

/** Every address of `hostname`, as the system resolver gives them. */
async function resolveWithSystem(
  hostname: string
): Promise<readonly ResolvedAddress[]> {
  const entries = await lookup(hostname, { all: true, verbatim: true });
  return entries.map((entry) => ({
    address: entry.address,
    family: entry.family === 6 ? 6 : 4,
  }));
}

/**
 * GET `url` over TLS from `address`: the name stays the request's host, its
 * TLS server name and the name its certificate is checked against, but the
 * connection goes to `address` alone.
 */
function getFromAddress(
  url: URL,
  address: ResolvedAddress,
  {
    maxBytes,
    signal,
  }: { readonly maxBytes: number; readonly signal: AbortSignal }
): Promise<FetchAnswer> {
  const pinned: LookupFunction = (_hostname, options, callback) => {
    if (options.all === true) {
      callback(null, [{ address: address.address, family: address.family }]);
    } else {
      callback(null, address.address, address.family);
    }
  };
  return new Promise((resolve) => {
    const settle = (answer: FetchAnswer) => resolve(answer);
    const sent = request(
      url,
      {
        method: 'GET',
        headers: { accept: 'application/json' },
        lookup: pinned,
        agent: false,
        signal,
      },
      (response: IncomingMessage) => readAnswer(response, maxBytes, settle)
    );
    sent.on('error', () =>
      settle({ problem: { kind: signal.aborted ? 'timeout' : 'network' } })
    );
    sent.end();
  });
}

/** Read the answer's body, up to `maxBytes`. */
function readAnswer(
  response: IncomingMessage,
  maxBytes: number,
  settle: (answer: FetchAnswer) => void
): void {
  const status = response.statusCode ?? 0;
  if (status >= 300 && status < 400) {
    response.destroy();
    settle({ problem: { kind: 'redirect' } });
    return;
  }
  if (status !== 200) {
    response.destroy();
    settle({ status, body: '' });
    return;
  }
  const declared = Number(response.headers['content-length']);
  if (Number.isFinite(declared) && declared > maxBytes) {
    response.destroy();
    settle({ problem: { kind: 'size', maxBytes } });
    return;
  }
  const chunks: Buffer[] = [];
  let size = 0;
  response.on('data', (chunk: Buffer) => {
    size += chunk.length;
    if (size > maxBytes) {
      response.destroy();
      settle({ problem: { kind: 'size', maxBytes } });
      return;
    }
    chunks.push(chunk);
  });
  response.on('end', () =>
    settle({ status, body: Buffer.concat(chunks).toString('utf8') })
  );
  response.on('error', () => settle({ problem: { kind: 'network' } }));
}

/** The fetch on this machine's resolver and network. */
const NODE_FETCH: FetchDependencies = {
  resolve: resolveWithSystem,
  get: getFromAddress,
};
