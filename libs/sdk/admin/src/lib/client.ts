import {
  type AdminOperationFunctions,
  operationFunctions,
  OPERATIONS,
  STREAM_OPERATIONS,
} from '../generated/admin-api.js';
import { type AdminAuth, tokenSourceOf } from './auth.js';
import {
  type DpopKey,
  DpopNonces,
  generateDpopKey,
  isDpopKey,
} from './dpop.js';
import {
  AdminApiError,
  AdminConfigurationError,
  AdminResponseError,
  ApprovalError,
  type ApprovalErrorReason,
  problemOf,
} from './errors.js';
import { type HttpContext, sendWithProof } from './http.js';
import { markStream } from './pagination.js';
import type {
  AdminOperationId,
  AdminResult,
  Approval,
  CallInit,
  FetchLike,
  FiledApproval,
  OperationCaller,
  OperationInfo,
  OperationOutcome,
  OperationRequest,
  PendingApproval,
  SecurityCallInit,
} from './types.js';
import { baseUrlOf, expandPath, queryEntries, queryString } from './urls.js';

/**
 * `createAdminClient` (#669, ADR-018 §6): the generated operations of the
 * admin API, on a client that authenticates as a service account, binds its
 * token to a DPoP key and sends a proof with each call, throws typed errors,
 * and answers a security operation that waits for a human approval with a
 * `pendingApproval` result.
 *
 * The flow of a security operation (ADR-019 Decision 7):
 *
 * 1. The call is answered `403 approval_required`. The client files an
 *    approval for exactly that request (`approvals.create`: the operation,
 *    its path parameters but the realm, its query and its body) and answers
 *    `{ kind: 'pendingApproval', approval }`. Nothing ran.
 * 2. A human admin approves it at `approval.approvalUrl`; a service account
 *    never can. `waitForApproval` reads the approval until then.
 * 3. `retry()` sends the same request with `QAuth-Approval`, and the
 *    operation runs once.
 */

/** How long each HTTP request may take, by default, in milliseconds. */
const DEFAULT_TIMEOUT_MS = 30_000;

/** How long `waitForApproval` waits by default: an approval expires 5 minutes after it is filed. */
const DEFAULT_APPROVAL_TIMEOUT_MS = 5 * 60_000;

/** How often `waitForApproval` reads the approval by default. */
const DEFAULT_APPROVAL_INTERVAL_MS = 5_000;

export interface AdminClientOptions {
  /**
   * The admin API's base URL, as the server's `ADMIN_API_BASE_URL` names it,
   * such as `https://admin.auth.example.com`. Each proof's `htu` is this URL
   * followed by the operation's path. `https`, or `http` on a loopback host.
   */
  readonly baseUrl: string;
  /**
   * How the client gets its admin token: a service account's key, a CI
   * workload token, or a token a signed-in admin's session holds.
   */
  readonly auth: AdminAuth;
  /** How to send a request; `globalThis.fetch` by default. */
  readonly fetch?: FetchLike;
  /**
   * The DPoP key every token is bound to and every proof is made with. By
   * default the client makes a P-256 key of its own, in memory and not
   * extractable, when it first needs one. Required with the `access_token`
   * method: the given token is bound to it.
   */
  readonly dpopKey?: DpopKey;
  /** How long each HTTP request may take, in milliseconds: 30 seconds by default. */
  readonly timeoutMs?: number;
}

export interface WaitForApprovalOptions {
  /** The realm the approval was filed in: the `realmId` of the operation's path. */
  readonly realmId: string;
  /**
   * How long to wait, in milliseconds: 5 minutes by default, as long as an
   * approval lives. Still pending then, the wait rejects with an
   * {@link ApprovalError} whose `reason` is `timeout`.
   */
  readonly timeoutMs?: number;
  /** How often to read the approval, in milliseconds: every 5 seconds by default. */
  readonly intervalMs?: number;
  readonly signal?: AbortSignal;
}

/** A client of the admin API: one function per operation, grouped by its id, and the helpers. */
export type AdminClient = AdminOperationFunctions & {
  /** Call an operation by its id, such as `realms.list`. */
  readonly call: OperationCaller;
  /**
   * Read the approval `approvalId` until a human approves it, and answer it
   * then.
   *
   * @throws ApprovalError when it is still pending after `timeoutMs`
   *   (`timeout`), or is declined, withdrawn, used or expires first
   */
  readonly waitForApproval: (
    approvalId: string,
    options: WaitForApprovalOptions
  ) => Promise<Approval>;
};

/** The approval statuses that let nothing run, and how an error names each. */
const CLOSED: Readonly<
  Record<string, { reason: ApprovalErrorReason; said: string }>
> = {
  denied: { reason: 'denied', said: 'was declined' },
  cancelled: { reason: 'cancelled', said: 'was withdrawn' },
  expired: { reason: 'expired', said: 'expired before it was approved' },
  consumed: { reason: 'consumed', said: 'was used by an earlier request' },
};

const isJson = (contentType: string | null) =>
  contentType !== null &&
  /^application\/(?:[a-z0-9.+-]+\+)?json(?:\s*;|$)/i.test(contentType);

function positive(value: unknown, what: string, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new AdminConfigurationError(
      'invalid_config',
      `${what} is a positive number`
    );
  }
  return value;
}

/** Wait `ms`, or until `signal` aborts. */
function sleep(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/** What `promise` settles to, or the abort of `signal` first: the work behind `promise` goes on for whoever else waits on it. */
function untilAborted<T>(
  promise: Promise<T>,
  signal: AbortSignal | undefined
): Promise<T> {
  if (signal === undefined) return promise;
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener('abort', onAbort);
        reject(error);
      }
    );
  });
}

/** The longest delay a timer takes (2^31 - 1 ms): a longer one fires at once. */
const MAX_TIMER_MS = 2_147_483_647;

/** The request members a call reads. */
interface LooseRequest {
  readonly path?: Record<string, unknown>;
  readonly query?: Record<string, unknown>;
  readonly headers?: Record<string, unknown>;
  readonly body?: unknown;
}

/**
 * A client of the admin API.
 *
 * @throws AdminConfigurationError when an option cannot work: nothing is sent then
 */
/**
 * Whether `id` names a security operation of the admin API: one that waits
 * for a human approval before it runs (ADR-019 Decision 7). `false` for any
 * other operation, and for an id that is no operation at all.
 */
export function isSecurityOperation(id: string): id is AdminOperationId {
  if (!Object.hasOwn(OPERATIONS, id)) return false;
  return (
    (OPERATIONS as Readonly<Record<string, OperationInfo>>)[id]?.security ===
    true
  );
}

export function createAdminClient(options: AdminClientOptions): AdminClient {
  if (typeof options !== 'object' || options === null) {
    throw new AdminConfigurationError(
      'invalid_config',
      'createAdminClient needs its options'
    );
  }
  const baseUrl = baseUrlOf(options.baseUrl, 'baseUrl');
  const timeoutMs = positive(
    options.timeoutMs,
    'timeoutMs',
    DEFAULT_TIMEOUT_MS
  );
  if (options.dpopKey !== undefined && !isDpopKey(options.dpopKey)) {
    throw new AdminConfigurationError(
      'invalid_config',
      'dpopKey is a key made with generateDpopKey or importDpopKey'
    );
  }
  if (
    typeof options.auth === 'object' &&
    options.auth !== null &&
    options.auth.method === 'access_token' &&
    options.dpopKey === undefined
  ) {
    // The token is bound to the caller's key: a key of the client's own would
    // make proofs the API refuses.
    throw new AdminConfigurationError(
      'invalid_config',
      'auth access_token needs dpopKey, the key its token is bound to'
    );
  }
  if (options.fetch !== undefined && typeof options.fetch !== 'function') {
    throw new AdminConfigurationError('invalid_config', 'fetch is a function');
  }
  const send: FetchLike =
    options.fetch ?? ((url, init) => globalThis.fetch(url, init));
  let key: Promise<DpopKey> | undefined =
    options.dpopKey === undefined
      ? undefined
      : Promise.resolve(options.dpopKey);
  const http: HttpContext = {
    fetch: send,
    nonces: new DpopNonces(),
    timeoutMs,
    dpopKey: () => {
      key ??= generateDpopKey('ES256');
      return key;
    },
  };
  const tokens = tokenSourceOf(options.auth, http);

  /** One operation, sent and read; files an approval when `fileApprovals` and the API asks for one. */
  async function perform<K extends AdminOperationId>(
    id: K,
    request: OperationRequest<K>,
    init: SecurityCallInit | undefined,
    fileApprovals: boolean
  ): Promise<OperationOutcome<K>> {
    const info = (OPERATIONS as Readonly<Record<string, OperationInfo>>)[id];
    if (info === undefined)
      throw new TypeError(`${String(id)} is not an operation of the admin API`);
    const loose = (request ?? {}) as LooseRequest;
    const target = `${baseUrl}${expandPath(info.path, loose.path, info.pathPatterns)}`;
    const url = `${target}${queryString(queryEntries(info.query, loose.query))}`;
    const headers: Record<string, string> = {
      accept: 'application/json, application/problem+json',
    };
    for (const name of info.headers) {
      const value = loose.headers?.[name];
      if (value === undefined) continue;
      if (typeof value !== 'string')
        throw new TypeError(`the header ${name} is not a string`);
      headers[name.toLowerCase()] = value;
    }
    const hasBody =
      info.bodyMediaType !== undefined && loose.body !== undefined;
    if (hasBody) headers['content-type'] = info.bodyMediaType as string;
    if (init?.approval !== undefined) {
      if (!info.security)
        throw new TypeError(
          `${id} is no security operation: it takes no approval`
        );
      if (
        typeof init.approval !== 'string' ||
        !/^[0-9A-Za-z-]{1,64}$/.test(init.approval)
      ) {
        throw new TypeError('the approval is an approval id');
      }
      headers['qauth-approval'] = init.approval;
    }
    const body = hasBody ? JSON.stringify(loose.body) : undefined;

    for (let attempt = 0; ; attempt += 1) {
      // The token is shared: a caller's abort ends its own wait, not the request.
      const accessToken = await untilAborted(tokens.current(), init?.signal);
      const { response, secrets } = await sendWithProof(http, {
        method: info.method,
        url,
        headers,
        ...(body === undefined ? {} : { body: () => ({ text: body }) }),
        accessToken,
        ...(init?.signal === undefined ? {} : { signal: init.signal }),
      });
      const { status } = response;
      if (status >= 200 && status < 300) {
        return (await resultOf(id, info, response)) as OperationOutcome<K>;
      }
      if (status >= 300 && status < 400) {
        await response.body?.cancel();
        throw new AdminResponseError(
          id,
          status,
          'a redirect, which the client does not follow'
        );
      }
      const problem = problemOf(
        status,
        await response.text(),
        response.headers,
        secrets
      );
      if (
        attempt === 0 &&
        status === 401 &&
        problem.code === 'access_token_expired'
      ) {
        // The token ran out between the client's clock and the server's: once more with a new one.
        tokens.forget(accessToken);
        continue;
      }
      if (
        status === 403 &&
        problem.code === 'approval_required' &&
        info.security &&
        fileApprovals
      ) {
        return (await pendingOf(id, request, init)) as OperationOutcome<K>;
      }
      throw new AdminApiError(id, problem);
    }
  }

  /** A successful answer, read as the document declares it. */
  async function resultOf(
    id: string,
    info: OperationInfo,
    response: Response
  ): Promise<AdminResult<unknown>> {
    const { status } = response;
    const etag = response.headers.get('etag') ?? undefined;
    if (!info.success.includes(status)) {
      await response.body?.cancel();
      throw new AdminResponseError(
        id,
        status,
        'a status the document does not declare'
      );
    }
    if (info.empty.includes(status)) {
      await response.body?.cancel();
      return { kind: 'done', status, data: undefined, etag };
    }
    if (!isJson(response.headers.get('content-type'))) {
      await response.body?.cancel();
      throw new AdminResponseError(id, status, 'a body that is not JSON');
    }
    let data: unknown;
    try {
      data = await response.json();
    } catch {
      throw new AdminResponseError(
        id,
        status,
        'a JSON body that does not parse'
      );
    }
    return { kind: 'done', status, data, etag };
  }

  /** An approval that lets nothing run, as an error. */
  function closed(approval: {
    id: string;
    realmId: string;
    status: string;
  }): ApprovalError {
    const known = CLOSED[approval.status];
    return new ApprovalError(
      known?.reason ?? 'mismatch',
      approval.id,
      approval.realmId,
      `the approval ${approval.id} ${known?.said ?? `is ${approval.status}`}: nothing ran`
    );
  }

  /** The approval `approvalId` of `realmId`, as it stands. */
  async function readApproval(
    realmId: string,
    approvalId: string,
    signal: AbortSignal | undefined
  ): Promise<Approval> {
    const read = await perform(
      'approvals.get',
      { path: { realmId, approvalId } },
      signal === undefined ? undefined : { signal },
      false
    );
    return read.data;
  }

  /**
   * The answer to `403 approval_required`: file the approval of this request,
   * or, when the call named one, read it: pending, the call waits; approved,
   * it approves another request.
   */
  async function pendingOf<K extends AdminOperationId>(
    id: K,
    request: OperationRequest<K>,
    init: SecurityCallInit | undefined
  ): Promise<PendingApproval<unknown>> {
    const info = (OPERATIONS as Readonly<Record<string, OperationInfo>>)[
      id
    ] as OperationInfo;
    const loose = request as LooseRequest;
    const realmId = loose.path?.['realmId'] as string;
    const signal = init?.signal;
    let approval: Approval | FiledApproval;
    if (init?.approval === undefined) {
      const params = Object.fromEntries(
        info.pathParameters
          .filter((name) => name !== 'realmId')
          .map((name) => [name, String(loose.path?.[name])])
      );
      const query = Object.fromEntries(
        queryEntries(info.query, loose.query).map(([name, values]) => [
          name,
          Array.isArray(loose.query?.[name]) ? values : (values[0] as string),
        ])
      );
      const filed = await perform(
        'approvals.create',
        {
          path: { realmId },
          body: {
            operation: id,
            ...(Object.keys(params).length === 0 ? {} : { params }),
            ...(Object.keys(query).length === 0 ? {} : { query }),
            ...(loose.body === undefined ? {} : { body: loose.body }),
            ...(init?.reason === undefined ? {} : { reason: init.reason }),
          },
        },
        signal === undefined ? undefined : { signal },
        false
      );
      if (filed.kind !== 'done')
        throw new AdminResponseError(id, 403, 'no approval it could file');
      approval = filed.data;
    } else {
      approval = await readApproval(realmId, init.approval, signal);
      if (approval.status === 'approved') {
        throw new ApprovalError(
          'mismatch',
          approval.id,
          approval.realmId,
          `the approval ${approval.id} is approved, but not for this request: the request changed, or the state it read moved; file a new approval`
        );
      }
    }
    if (approval.status !== 'pending') throw closed(approval);
    const pendingId = approval.id;
    return {
      kind: 'pendingApproval',
      operationId: id,
      approval,
      retry: (retryInit?: CallInit) =>
        perform(
          id,
          request,
          {
            approval: pendingId,
            ...(retryInit?.signal === undefined
              ? {}
              : { signal: retryInit.signal }),
          },
          true
        ) as Promise<AdminResult<unknown> | PendingApproval<unknown>>,
    };
  }

  const call: OperationCaller = (id, request, init) =>
    perform(id, request, init, true);

  async function waitForApproval(
    approvalId: string,
    waitOptions: WaitForApprovalOptions
  ): Promise<Approval> {
    if (typeof waitOptions !== 'object' || waitOptions === null) {
      throw new AdminConfigurationError(
        'invalid_config',
        'waitForApproval needs the realmId'
      );
    }
    const timeout = positive(
      waitOptions.timeoutMs,
      'timeoutMs',
      DEFAULT_APPROVAL_TIMEOUT_MS
    );
    const interval = positive(
      waitOptions.intervalMs,
      'intervalMs',
      DEFAULT_APPROVAL_INTERVAL_MS
    );
    const { realmId, signal } = waitOptions;
    const deadline = Date.now() + timeout;
    const timedOut = () =>
      new ApprovalError(
        'timeout',
        approvalId,
        realmId,
        `the approval ${approvalId} was not approved within ${timeout} ms: nothing ran`
      );
    for (;;) {
      const remaining = Math.ceil(deadline - Date.now());
      if (remaining <= 0) throw timedOut();
      // Each read, and its wait for a token, ends at the deadline too.
      const limit = AbortSignal.timeout(Math.min(remaining, MAX_TIMER_MS));
      let approval: Approval;
      try {
        approval = await readApproval(
          realmId,
          approvalId,
          signal === undefined ? limit : AbortSignal.any([signal, limit])
        );
      } catch (error) {
        if (limit.aborted && !signal?.aborted) throw timedOut();
        throw error;
      }
      if (approval.status === 'approved') return approval;
      if (approval.status !== 'pending') throw closed(approval);
      const left = deadline - Date.now();
      if (left <= 0) throw timedOut();
      await sleep(Math.min(interval, left, MAX_TIMER_MS), signal);
    }
  }

  const functions = operationFunctions(call);
  for (const id of STREAM_OPERATIONS) {
    let node: unknown = functions;
    for (const segment of id.split('.'))
      node = (node as Record<string, unknown>)[segment];
    if (typeof node === 'function') markStream(node);
  }
  return Object.freeze({ ...functions, call, waitForApproval });
}
