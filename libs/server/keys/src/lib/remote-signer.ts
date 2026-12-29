import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';

import { BoundedCache } from './bounded-cache';
import { isKeyPurpose } from './key-purposes';
import type { PublishedKeyReader } from './published-keys';
import { createRealmTurns, RealmTurnRefusedError } from './realm-turns';
import type {
  DecryptRequest,
  EncryptRequest,
  RealmJwks,
  Signer,
  SignerOperation,
  SignHybridRequest,
  SignJwsRequest,
} from './signer';
import {
  isSignerError,
  SignerAccessDeniedError,
  SignerRequestRefusedError,
} from './signer-errors';
import {
  hasSignerGrant,
  isSignerCallAllowed,
  isSignerCaller,
  type SignerCaller,
} from './signer-policy';
import { JWS_TYPS } from './signer-typ';
import {
  decodeSignerError,
  decodeSignerResult,
  encodeSignerRequest,
  SIGNER_REQUEST_BODY_LIMITS,
  SIGNER_SERVICE_PATH,
  SIGNER_SERVICE_ROUTES,
  type SignerOperationArgs,
  type SignerOperationResult,
} from './signer-wire';

/**
 * THE REMOTE SIGNER (ADR-019 Decision 9, issue #497): the {@link Signer} of
 * a process that does not hold the signer role. It holds no KEK and no key;
 * every operation that needs one is a call to the signer service over mutual
 * TLS, through a {@link SignerTransport} the auth server builds on its
 * internal client.
 *
 * - **Public reads stay local.** `getVerificationKeys` and `getJwks` answer
 *   from the realm's published keys (`realm_public_keys`) through
 *   `publishedKeys`, which caches each realm's list for 60 seconds: a signer
 *   outage stops neither token verification nor the JWKS.
 * - **The certificate decides.** The signer takes the caller's role from
 *   this process's client certificate. The `caller` each call names is
 *   checked here first, against the same policy table, so a call the
 *   in-process signer would refuse for its caller is refused here too, with
 *   no request sent; the signer then holds the call to its own role. A call
 *   the signer still refuses for its role took this process for another
 *   role than the call's (INTERNAL_PEER_ROLES on the signer, or a process
 *   that holds two roles with one certificate): it ends in a 503
 *   (`role_refused`), never in a refusal its caller would take for its own.
 * - **Bounded requests.** A request larger than the signer service takes
 *   (`SIGNER_REQUEST_BODY_LIMITS`) is refused here, before it is sent, as
 *   `REQUEST_TOO_LARGE`, and so is one the service answers `413` to: neither
 *   counts as an outage.
 * - **Fail closed.** No answer, an answer of another shape, or the signer's
 *   own trouble ends the call with a `TemporarilyUnavailableError` (503):
 *   nothing is signed with anything else, and nothing is retried past the
 *   limits below. The signer's own trouble (`SIGNER_UNAVAILABLE`, such as a
 *   key one realm cannot unwrap, or `SIGNER_FAULT`) is an answer, not an
 *   outage: it fails that call and is not tried again, but the signer is up,
 *   so it never opens the circuit for the other realms and operations. Nor
 *   does a `400` the service gave before its signer read the request.
 * - **The realms take turns.** At most `maxInFlight` calls run at once, one
 *   per connection of the internal client, and at most `maxInFlightPerRealm`
 *   of one realm; the others wait here, and a free place goes to the realms
 *   in turn (`./realm-turns.ts`), as the signer's own pool of hash-based
 *   signatures takes them. A call whose realm has too many waiting, or that
 *   waits longer than `maxWaitMs`, is refused as `busy` (503): it was never
 *   sent, so it says nothing of the signer.
 * - **Short deadlines, one retry.** Each attempt has `attemptTimeoutMs`,
 *   counted from its place, not from its wait for one.
 *   The calls whose repeat changes nothing and answers the same
 *   ({@link IDEMPOTENT_SIGNER_OPERATIONS}) are tried once more after an
 *   outage; a call the signer's listener refused before it reached the
 *   service (a `403` with no signer error, which closes the connection, such
 *   as after the signer reloaded its TLS files) is tried once more whatever
 *   it is, as it never ran.
 * - **A circuit breaker.** After `failureThreshold` calls in a row end in an
 *   outage, calls fail at once for `openMs`; then one call at a time probes
 *   the signer, and the first that gets an answer closes the circuit. So a
 *   restarted signer is used again with no restart of this process. A call
 *   that met its deadline counts for its own realm's circuit: one realm's
 *   slow calls are no sign that the others' would be. It counts for every
 *   realm's once calls of two realms met theirs with no answer in between, as
 *   when the signer hangs.
 * - **The upstream JWKS is cached** for `upstreamJwksCacheMs` per realm and
 *   provider. The cookie secrets and the keys derived from them are not:
 *   their callers, the auth server's cookie key ring and its derived key
 *   cache, keep them for 60 seconds as key objects, and a second cache here
 *   would keep the raw secrets on the heap and delay a rotation twice.
 *
 * Errors name the operation and a reason. They never carry a claim value,
 * a plaintext, a ciphertext or key material: the request's body is not read
 * back, and the signer's error is rebuilt from its public fields
 * (`decodeSignerError`).
 */

/** One call to the signer service: a `POST` of a JSON body. */
export interface SignerTransportRequest {
  /** The route's path, {@link SIGNER_SERVICE_PATH} followed by the operation's route. */
  readonly path: string;
  /** The JSON body. */
  readonly body: string;
  /** Aborts the call at the attempt's deadline. */
  readonly signal: AbortSignal;
}

/** The signer service's answer, whatever its status. */
export interface SignerTransportResponse {
  readonly status: number;
  readonly body: Uint8Array;
}

/**
 * How the remote signer reaches the signer service: the auth server's
 * internal client over mutual TLS. It rejects when no answer came (no
 * connection, a refused handshake, the deadline): the remote signer treats
 * every rejection alike and reads nothing of it but its `code`.
 */
export interface SignerTransport {
  send(request: SignerTransportRequest): Promise<SignerTransportResponse>;
}

/** What the remote signer reports, for the auth server's log. Never a value of a request. */
export type RemoteSignerEvent =
  | {
      readonly type: 'call_failed';
      readonly operation: SignerOperation;
      readonly reason: RemoteSignerFailure;
      /** The answer's status, when there was one. */
      readonly status?: number;
      /** The transport's error code, such as `unreachable` or `timeout`. */
      readonly code?: string;
    }
  | {
      readonly type: 'circuit_opened';
      readonly failures: number;
      readonly openMs: number;
      /** The realm whose calls alone fail at once; absent when every realm's do. */
      readonly realmId?: string;
    }
  | { readonly type: 'circuit_closed'; readonly realmId?: string };

/**
 * Why a remote call has no answer:
 *
 * - `unreachable`: the transport failed (no connection, the handshake, the deadline);
 * - `signer_failed`: the signer answered that it cannot do its work now, or failed;
 * - `malformed_answer`: the answer is not one the signer service gives;
 * - `not_served`: the signer answered that it serves no route for the
 *   operation, such as a signer of another version during a rolling upgrade;
 * - `peer_refused`: the signer's listener refused this process, twice: its
 *   certificate maps to no role the signer service admits;
 * - `role_refused`: the signer refused the call for the role this process's
 *   certificate maps to, which is not the call's own;
 * - `rate_limited`: the signer refused the call for this peer's rate;
 * - `busy`: the realm has too many calls running or waiting: this one was not sent;
 * - `circuit_open`: calls fail at once after repeated outages.
 */
export type RemoteSignerFailure =
  | 'unreachable'
  | 'signer_failed'
  | 'malformed_answer'
  | 'not_served'
  | 'peer_refused'
  | 'role_refused'
  | 'rate_limited'
  | 'busy'
  | 'circuit_open';

/** Options of {@link createRemoteSigner}. */
export interface RemoteSignerOptions {
  /** How the signer service is reached. */
  readonly transport: SignerTransport;
  /** The realms' published keys, which answer `getVerificationKeys` and `getJwks`. */
  readonly publishedKeys: PublishedKeyReader;
  /** One attempt's deadline, in ms. {@link DEFAULT_REMOTE_SIGNER_ATTEMPT_TIMEOUT_MS}. */
  readonly attemptTimeoutMs?: number;
  /** The pause before an idempotent call's second attempt, in ms. {@link DEFAULT_REMOTE_SIGNER_RETRY_DELAY_MS}. */
  readonly retryDelayMs?: number;
  /** The outages in a row that open the circuit. {@link DEFAULT_REMOTE_SIGNER_FAILURE_THRESHOLD}. */
  readonly failureThreshold?: number;
  /** How long an open circuit fails calls at once, in ms. {@link DEFAULT_REMOTE_SIGNER_OPEN_MS}. */
  readonly openMs?: number;
  /** Calls that run at once, over every realm. {@link DEFAULT_REMOTE_SIGNER_MAX_IN_FLIGHT}. */
  readonly maxInFlight?: number;
  /** Calls of one realm that run at once. {@link DEFAULT_REMOTE_SIGNER_MAX_IN_FLIGHT_PER_REALM}. */
  readonly maxInFlightPerRealm?: number;
  /** Calls of one realm that wait for a place. {@link DEFAULT_REMOTE_SIGNER_QUEUE_PER_REALM}. */
  readonly queuePerRealm?: number;
  /** The longest a call waits for a place, in ms. {@link DEFAULT_REMOTE_SIGNER_MAX_WAIT_MS}. */
  readonly maxWaitMs?: number;
  /** How long an upstream provider's JWKS is kept, in ms. {@link DEFAULT_REMOTE_SIGNER_CACHE_MS}. */
  readonly upstreamJwksCacheMs?: number;
  /** The most upstream JWKS kept at once. */
  readonly upstreamJwksCacheSize?: number;
  /** Receives what the auth server logs. */
  readonly onEvent?: (event: RemoteSignerEvent) => void;
  /** The clock, in epoch ms. */
  readonly now?: () => number;
}

/** One attempt's deadline: the signer answers in milliseconds, so a longer wait is an outage. */
export const DEFAULT_REMOTE_SIGNER_ATTEMPT_TIMEOUT_MS = 2_000;

/** The pause before an idempotent call is tried again. */
export const DEFAULT_REMOTE_SIGNER_RETRY_DELAY_MS = 50;

/** The outages in a row after which calls fail at once. */
export const DEFAULT_REMOTE_SIGNER_FAILURE_THRESHOLD = 5;

/** How long calls fail at once once the circuit opened, before one probes the signer. */
export const DEFAULT_REMOTE_SIGNER_OPEN_MS = 5_000;

/** The calls that run at once: the connections the internal client opens at most. */
export const DEFAULT_REMOTE_SIGNER_MAX_IN_FLIGHT = 32;

/** The calls of one realm that run at once: a quarter of the connections. */
export const DEFAULT_REMOTE_SIGNER_MAX_IN_FLIGHT_PER_REALM = 8;

/** The calls of one realm that wait for a place. */
export const DEFAULT_REMOTE_SIGNER_QUEUE_PER_REALM = 128;

/** The longest a call waits for a place: as long as a hash-based signature waits for a thread. */
export const DEFAULT_REMOTE_SIGNER_MAX_WAIT_MS = 1_000;

/** How long a public answer is kept: the published keys' own interval. */
export const DEFAULT_REMOTE_SIGNER_CACHE_MS = 60_000;

const DEFAULT_UPSTREAM_JWKS_CACHE_SIZE = 256;

/**
 * The operations a remote signer tries a second time after an outage: each
 * changes nothing on the signer and answers the same when repeated. A
 * signature or an encryption is not tried again after a deadline, so a
 * token request waits one attempt at most before it answers 503.
 */
export const IDEMPOTENT_SIGNER_OPERATIONS: readonly SignerOperation[] =
  Object.freeze([
    'getCookieSecrets',
    'getCookieDerivedKey',
    'verifyCookieMac',
    'getUpstreamJwks',
    'getVerificationKeys',
    'getJwks',
    'decrypt',
  ]);

function positive(
  value: number | undefined,
  fallback: number,
  name: string
): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError(
      `createRemoteSigner: ${name} must be a positive integer`
    );
  }
  return value;
}

function nonNegative(
  value: number | undefined,
  fallback: number,
  name: string
): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(
      `createRemoteSigner: ${name} must be a whole number of ms`
    );
  }
  return value;
}

/** How one attempt ended. */
type Attempt<T> =
  | { readonly kind: 'answered'; readonly value: T }
  /** The signer answered with a refusal or an error of the request: thrown to the caller. */
  | { readonly kind: 'refused'; readonly error: Error }
  | {
      readonly kind: 'outage';
      readonly reason: RemoteSignerFailure;
      readonly status?: number;
      readonly code?: string;
      /** The attempt met its deadline: nothing says the signer is down. */
      readonly late?: true;
    }
  /**
   * The signer answered, but could not do the work (`SIGNER_UNAVAILABLE`,
   * `SIGNER_FAULT`): the call fails closed, and the circuit counts the signer
   * as up.
   */
  | {
      readonly kind: 'signer_trouble';
      readonly status: number;
      readonly reason: 'signer_failed' | 'not_served';
    }
  /** The signer's listener refused the call before the service read it. */
  | { readonly kind: 'not_run'; readonly status: number }
  /** The signer refused the call for this process's certificate's role. */
  | { readonly kind: 'role_refused' }
  | { readonly kind: 'rate_limited' };

const TEXT = new TextDecoder('utf-8', { fatal: true });

function parseJson(body: Uint8Array): unknown {
  try {
    return JSON.parse(TEXT.decode(body)) as unknown;
  } catch {
    return undefined;
  }
}

/** A request larger than the signer service takes for `operation`. */
function tooLarge(operation: SignerOperation): SignerRequestRefusedError {
  return new SignerRequestRefusedError(
    'REQUEST_TOO_LARGE',
    `The '${operation}' request is larger than the signer service takes`
  );
}

/** The member `name` of `value` when it is a plain object that has it. */
function member(value: unknown, name: string): unknown {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)[name]
    : undefined;
}

/** The realms whose circuits are kept at once; one dropped starts closed again. */
const REALM_CIRCUITS = 1024;

/** A circuit breaker: see the module's comment. */
interface Circuit {
  /** How long, in ms, a call is refused for now; `undefined` when it may go out. */
  refusedFor(): number | undefined;
  /** Let a call out: whether it is the probe of an open circuit, which the caller settles. */
  enter(): boolean;
  succeeded(probe: boolean): void;
  failed(probe: boolean): void;
  /** The call says nothing of the signer. */
  dropped(probe: boolean): void;
}

function createCircuit(options: {
  readonly failureThreshold: number;
  readonly openMs: number;
  readonly now: () => number;
  readonly report: (event: RemoteSignerEvent) => void;
  readonly realmId?: string;
}): Circuit {
  const { failureThreshold, openMs, now, report } = options;
  const whose =
    options.realmId === undefined ? {} : { realmId: options.realmId };
  let failures = 0;
  let openUntil = 0;
  let open = false;
  let probing = false;
  return {
    refusedFor() {
      if (!open) return undefined;
      const remaining = openUntil - now();
      return remaining <= 0 && !probing ? undefined : Math.max(remaining, 0);
    },
    enter() {
      if (!open) return false;
      probing = true;
      return true;
    },
    succeeded(probe) {
      if (probe) probing = false;
      failures = 0;
      if (open) {
        open = false;
        report({ type: 'circuit_closed', ...whose });
      }
    },
    failed(probe) {
      if (probe) probing = false;
      failures += 1;
      if (probe || (!open && failures >= failureThreshold)) {
        open = true;
        openUntil = now() + openMs;
        report({ type: 'circuit_opened', failures, openMs, ...whose });
      }
    },
    dropped(probe) {
      if (probe) probing = false;
    },
  };
}

/**
 * Make the remote signer over `options.transport`. The returned object is
 * the {@link Signer} of a process without the signer role.
 */
export function createRemoteSigner(options: RemoteSignerOptions): Signer {
  const { transport, publishedKeys } = options;
  const now = options.now ?? (() => Date.now());
  const attemptTimeoutMs = positive(
    options.attemptTimeoutMs,
    DEFAULT_REMOTE_SIGNER_ATTEMPT_TIMEOUT_MS,
    'attemptTimeoutMs'
  );
  const retryDelayMs = nonNegative(
    options.retryDelayMs,
    DEFAULT_REMOTE_SIGNER_RETRY_DELAY_MS,
    'retryDelayMs'
  );
  const failureThreshold = positive(
    options.failureThreshold,
    DEFAULT_REMOTE_SIGNER_FAILURE_THRESHOLD,
    'failureThreshold'
  );
  const openMs = positive(
    options.openMs,
    DEFAULT_REMOTE_SIGNER_OPEN_MS,
    'openMs'
  );
  const upstreamJwksCacheMs = positive(
    options.upstreamJwksCacheMs,
    DEFAULT_REMOTE_SIGNER_CACHE_MS,
    'upstreamJwksCacheMs'
  );
  const report = (event: RemoteSignerEvent): void => {
    try {
      options.onEvent?.(event);
    } catch {
      // A log sink that throws must not change a call's outcome.
    }
  };

  const turns = createRealmTurns({
    total: positive(
      options.maxInFlight,
      DEFAULT_REMOTE_SIGNER_MAX_IN_FLIGHT,
      'maxInFlight'
    ),
    perRealm: positive(
      options.maxInFlightPerRealm,
      DEFAULT_REMOTE_SIGNER_MAX_IN_FLIGHT_PER_REALM,
      'maxInFlightPerRealm'
    ),
    queuePerRealm: positive(
      options.queuePerRealm,
      DEFAULT_REMOTE_SIGNER_QUEUE_PER_REALM,
      'queuePerRealm'
    ),
    maxWaitMs: positive(
      options.maxWaitMs,
      DEFAULT_REMOTE_SIGNER_MAX_WAIT_MS,
      'maxWaitMs'
    ),
  });

  // The circuit breakers: every realm's, and one per realm for the calls
  // that met their deadline.
  const circuit = createCircuit({ failureThreshold, openMs, now, report });
  const realmCircuits = new BoundedCache<string, Circuit>(REALM_CIRCUITS);

  function circuitOf(realm: string): Circuit {
    let own = realmCircuits.get(realm);
    if (own === undefined) {
      own = createCircuit({
        failureThreshold,
        openMs,
        now,
        report,
        realmId: realm,
      });
      realmCircuits.set(realm, own);
    }
    return own;
  }

  /**
   * The realms with a call that met its deadline since the signer last
   * answered anyone. With one, the realm is slow; with more, the signer is.
   */
  const unanswered = new Set<string>();

  /** What a call tells the circuits once it ends, whether it was a probe of one. */
  interface Admission {
    /** The signer answered. */
    succeeded(): void;
    /** It did not; `late` when the call met its deadline. */
    failed(late: boolean): void;
    /** The call says nothing of the signer. */
    dropped(): void;
  }

  /** Let a call of `realm` out, unless a circuit is open. */
  function admit(operation: SignerOperation, realm: string): Admission {
    const own = circuitOf(realm);
    const refuse = (remainingMs: number): never => {
      report({ type: 'call_failed', operation, reason: 'circuit_open' });
      throw unavailable(operation, 'circuit_open', Math.max(remainingMs, 1));
    };
    // Each asked before either starts its probe, so a call one refuses does
    // not hold the other's.
    const waits = [circuit.refusedFor(), own.refusedFor()].filter(
      (ms) => ms !== undefined
    );
    if (waits.length > 0) return refuse(Math.max(...waits));
    const probe = circuit.enter();
    const ownProbe = own.enter();
    return {
      succeeded() {
        unanswered.clear();
        circuit.succeeded(probe);
        own.succeeded(ownProbe);
      },
      failed(late) {
        if (late) {
          own.failed(ownProbe);
          if (unanswered.size < 2) unanswered.add(realm);
          // A probe of an open circuit that got no answer keeps it open.
          if (probe || unanswered.size > 1) circuit.failed(probe);
        } else {
          circuit.failed(probe);
          own.dropped(ownProbe);
        }
      },
      dropped() {
        unanswered.clear();
        circuit.dropped(probe);
        own.dropped(ownProbe);
      },
    };
  }

  /** A call that did not get its answer, as its caller sees it. */
  function unavailable(
    operation: SignerOperation,
    reason: RemoteSignerFailure,
    retryAfterMs: number
  ): TemporarilyUnavailableError {
    return new TemporarilyUnavailableError(
      Math.max(1, Math.ceil(retryAfterMs / 1000)),
      {
        reason: `signer_${reason}`,
        operation,
      }
    );
  }

  async function attempt<O extends SignerOperation>(
    operation: O,
    body: string,
    realmId: unknown
  ): Promise<Attempt<SignerOperationResult<O>>> {
    const controller = new AbortController();
    const deadline = setTimeout(() => controller.abort(), attemptTimeoutMs);
    deadline.unref?.();
    let response: SignerTransportResponse;
    try {
      response = await transport.send({
        path: `${SIGNER_SERVICE_PATH}${SIGNER_SERVICE_ROUTES[operation]}`,
        body,
        signal: controller.signal,
      });
    } catch (error) {
      const code = member(error, 'code');
      return {
        kind: 'outage',
        reason: 'unreachable',
        ...(controller.signal.aborted || code === 'timeout'
          ? { late: true as const }
          : {}),
        ...(typeof code === 'string' && /^[a-z_]{1,32}$/.test(code)
          ? { code }
          : {}),
      };
    } finally {
      clearTimeout(deadline);
    }
    const json = parseJson(response.body);
    if (response.status === 200) {
      try {
        return {
          kind: 'answered',
          value: decodeSignerResult(operation, member(json, 'result')),
        };
      } catch {
        return { kind: 'outage', reason: 'malformed_answer', status: 200 };
      }
    }
    const wire = member(json, 'error');
    if (wire !== undefined) {
      const error = decodeSignerError(wire, { operation, realmId });
      if (error === undefined) {
        const code = member(wire, 'code');
        // The signer answered: a key it cannot use (one realm's, maybe) or a
        // fault of its own is no sign that it is down.
        if (code === 'SIGNER_UNAVAILABLE' || code === 'SIGNER_FAULT') {
          return {
            kind: 'signer_trouble',
            status: response.status,
            reason: 'signer_failed',
          };
        }
        return {
          kind: 'outage',
          reason: 'signer_failed',
          status: response.status,
        };
      }
      // The call's own role passed the same table here (`authorize`): the
      // signer refused the role this process's certificate maps to.
      if (isSignerError(error, 'SIGNER_ACCESS_DENIED'))
        return { kind: 'role_refused' };
      return { kind: 'refused', error };
    }
    // The service's own cap on the request's size: the signer is up, and the
    // request cannot succeed as it is.
    if (response.status === 413)
      return { kind: 'refused', error: tooLarge(operation) };
    // The service's body parser refused the request before the signer read
    // it, such as claims with an own `__proto__` key: the signer is up.
    if (response.status === 400 || response.status === 415) {
      return {
        kind: 'refused',
        error: new SignerRequestRefusedError(
          'INVALID_CLAIMS',
          `The signer service could not read the '${operation}' request`
        ),
      };
    }
    // The listener's own refusal: no peer role, a role the service does not
    // admit, a certificate that expired or files reloaded since the
    // connection was made. The service never read the call.
    if (response.status === 403) return { kind: 'not_run', status: 403 };
    if (response.status === 429) return { kind: 'rate_limited' };
    // No route for the operation: the signer is up, and serves the others.
    // Counted as an outage, one operation a signer of another version does
    // not serve would open the circuit for every operation.
    if (response.status === 404 || response.status === 405) {
      return {
        kind: 'signer_trouble',
        status: response.status,
        reason: 'not_served',
      };
    }
    return {
      kind: 'outage',
      reason: response.status >= 500 ? 'signer_failed' : 'malformed_answer',
      status: response.status,
    };
  }

  async function call<O extends SignerOperation>(
    operation: O,
    args: SignerOperationArgs<O>,
    realmId: unknown
  ): Promise<SignerOperationResult<O>> {
    const body = encodeSignerRequest(operation, args);
    if (
      Buffer.byteLength(body, 'utf8') > SIGNER_REQUEST_BODY_LIMITS[operation]
    ) {
      throw tooLarge(operation);
    }
    const realm = String(realmId).toLowerCase();
    let leave: () => void;
    try {
      leave = await turns.enter(realm);
    } catch (error) {
      if (!(error instanceof RealmTurnRefusedError)) throw error;
      report({ type: 'call_failed', operation, reason: 'busy' });
      throw unavailable(operation, 'busy', 1000);
    }
    try {
      return await send(operation, body, realmId, admit(operation, realm));
    } finally {
      leave();
    }
  }

  /** Send a call that has its place, and tell the circuits how it ended. */
  async function send<O extends SignerOperation>(
    operation: O,
    body: string,
    realmId: unknown,
    admission: Admission
  ): Promise<SignerOperationResult<O>> {
    const idempotent = IDEMPOTENT_SIGNER_OPERATIONS.includes(operation);
    let outcome = await attempt(operation, body, realmId);
    if (
      outcome.kind === 'not_run' ||
      (outcome.kind === 'outage' && idempotent)
    ) {
      if (outcome.kind === 'outage' && retryDelayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
      }
      outcome = await attempt(operation, body, realmId);
    }
    switch (outcome.kind) {
      case 'answered':
        admission.succeeded();
        return outcome.value;
      case 'refused':
        // The signer answered: it is up, whatever it answered.
        admission.succeeded();
        throw outcome.error;
      case 'signer_trouble':
        admission.succeeded();
        report({
          type: 'call_failed',
          operation,
          reason: outcome.reason,
          status: outcome.status,
        });
        throw unavailable(operation, outcome.reason, openMs);
      case 'role_refused':
        admission.succeeded();
        report({
          type: 'call_failed',
          operation,
          reason: 'role_refused',
          status: 403,
        });
        throw unavailable(operation, 'role_refused', openMs);
      case 'rate_limited':
        // The signer is up and asks this peer to slow down: neither an
        // outage nor a success for the circuit.
        admission.dropped();
        report({
          type: 'call_failed',
          operation,
          reason: 'rate_limited',
          status: 429,
        });
        throw unavailable(operation, 'rate_limited', 1000);
      case 'not_run':
        admission.failed(false);
        report({
          type: 'call_failed',
          operation,
          reason: 'peer_refused',
          status: outcome.status,
        });
        throw unavailable(operation, 'peer_refused', openMs);
      case 'outage':
        admission.failed(outcome.late === true);
        report({
          type: 'call_failed',
          operation,
          reason: outcome.reason,
          ...(outcome.status === undefined ? {} : { status: outcome.status }),
          ...(outcome.code === undefined ? {} : { code: outcome.code }),
        });
        throw unavailable(operation, outcome.reason, openMs);
    }
  }

  /**
   * Refuse a call the in-process signer would refuse for `caller`, before
   * anything is sent: the role's grant names no such call, or not the token
   * type or the context it asks for. A malformed request goes on, and the
   * signer refuses it with its reason.
   */
  function authorize(
    caller: unknown,
    operation: SignerOperation,
    request?: unknown
  ): void {
    const deny = (purpose?: string): never => {
      throw new SignerAccessDeniedError(
        isSignerCaller(caller) ? caller : undefined,
        operation,
        purpose
      );
    };
    if (!hasSignerGrant(caller, operation)) deny();
    if (operation === 'signJws' || operation === 'signHybrid') {
      const typ = member(request, 'typ');
      // signHybrid signs with `token_signing` unless the request names
      // `event_signing` (#1235).
      const purposeField =
        operation === 'signHybrid'
          ? (member(request, 'purpose') ?? 'token_signing')
          : member(request, 'purpose');
      const purpose =
        typeof purposeField === 'string' && isKeyPurpose(purposeField)
          ? purposeField
          : undefined;
      if (
        typeof typ === 'string' &&
        (JWS_TYPS as readonly string[]).includes(typ) &&
        !isSignerCallAllowed(caller, 'signJws', typ)
      ) {
        deny(purpose);
      }
    }
    if (operation === 'encrypt' || operation === 'decrypt') {
      const context = member(request, 'context');
      if (
        (context === undefined || typeof context === 'string') &&
        !isSignerCallAllowed(caller, operation, context ?? '')
      ) {
        deny();
      }
    }
  }

  const upstreamJwks = new BoundedCache<
    string,
    { value: RealmJwks; readAt: number }
  >(options.upstreamJwksCacheSize ?? DEFAULT_UPSTREAM_JWKS_CACHE_SIZE);
  const upstreamReads = new Map<string, Promise<RealmJwks>>();

  return Object.freeze({
    async signJws(caller: SignerCaller, request: SignJwsRequest) {
      authorize(caller, 'signJws', request);
      return call('signJws', [request], member(request, 'realmId'));
    },
    async signHybrid(caller: SignerCaller, request: SignHybridRequest) {
      authorize(caller, 'signHybrid', request);
      return call('signHybrid', [request], member(request, 'realmId'));
    },
    async signWebhook(caller, request) {
      authorize(caller, 'signWebhook');
      return call('signWebhook', [request], member(request, 'realmId'));
    },
    async signClientAssertion(caller, request) {
      authorize(caller, 'signClientAssertion');
      return call('signClientAssertion', [request], member(request, 'realmId'));
    },
    async signRequestObject(caller, request) {
      authorize(caller, 'signRequestObject');
      return call('signRequestObject', [request], member(request, 'realmId'));
    },
    async getCookieSecrets(caller, realmId, cookieOptions) {
      authorize(caller, 'getCookieSecrets');
      return call('getCookieSecrets', [realmId, cookieOptions], realmId);
    },
    async getCookieDerivedKey(caller, request) {
      authorize(caller, 'getCookieDerivedKey');
      return call('getCookieDerivedKey', [request], member(request, 'realmId'));
    },
    async verifyCookieMac(caller, request) {
      authorize(caller, 'verifyCookieMac');
      return call('verifyCookieMac', [request], member(request, 'realmId'));
    },
    async encrypt(caller: SignerCaller, request: EncryptRequest) {
      authorize(caller, 'encrypt', request);
      return call('encrypt', [request], member(request, 'realmId'));
    },
    async decrypt(caller: SignerCaller, request: DecryptRequest) {
      authorize(caller, 'decrypt', request);
      return call('decrypt', [request], member(request, 'realmId'));
    },
    getVerificationKeys(caller, realmId, purpose) {
      return publishedKeys.getVerificationKeys(caller, realmId, purpose);
    },
    getJwks(caller, realmId, purpose) {
      return publishedKeys.getJwks(caller, realmId, purpose);
    },
    async getUpstreamJwks(caller, realmId, providerId) {
      authorize(caller, 'getUpstreamJwks');
      const key = `${String(realmId).toLowerCase()}\u0000${String(providerId)}`;
      const cached = upstreamJwks.get(key);
      if (cached !== undefined && now() - cached.readAt < upstreamJwksCacheMs) {
        return cached.value;
      }
      let read = upstreamReads.get(key);
      if (read === undefined) {
        const readAt = now();
        read = call('getUpstreamJwks', [realmId, providerId], realmId)
          .then((value) => {
            upstreamJwks.set(key, { value, readAt });
            return value;
          })
          .finally(() => upstreamReads.delete(key));
        upstreamReads.set(key, read);
      }
      return read;
    },
  } satisfies Signer);
}
