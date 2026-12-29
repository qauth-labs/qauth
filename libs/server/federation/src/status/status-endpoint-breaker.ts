/**
 * The circuit breaker in front of the status endpoint (issue #297).
 *
 * ## What it protects against
 *
 * A status endpoint that is down does not fail fast. It hangs until the request
 * timeout, and it does so for EVERY login, so an outage at one credential
 * issuer converts into saturated outbound sockets, exhausted request-handler
 * concurrency, and a login path that is slow for users of every OTHER issuer
 * too. The breaker turns the second and subsequent failures into an immediate
 * refusal, so the blast radius of someone else's outage is bounded by the
 * failure threshold rather than by traffic volume.
 *
 * ## Opening the circuit is NOT a fallback to "assume valid"
 *
 * This is the trap a breaker invites — the usual pattern is "trip, then serve
 * degraded", and degraded here would mean accepting credentials whose status is
 * unknown. It does the opposite: an open circuit is an immediate REJECTION, the
 * same one a failed fetch produces. It makes the failure cheaper, never more
 * permissive. Availability of the login path is deliberately traded away in
 * favour of not accepting revoked credentials, which is the whole point of
 * checking status.
 *
 * ## A circuit for each list, and one for the host
 *
 * A credential names its own list, so one broken list is something a single
 * holder can present again and again. It must not refuse the other lists of its
 * host, so every list has a circuit of its own: consecutive failures of a list
 * close off that list alone.
 *
 * What usually fails is a host, though. When several DIFFERENT lists of one
 * origin fail with no success between them, the whole origin is refused. That
 * also stops a varying path from keeping the circuit closed, and an outage seen
 * on some lists protects the logins that name others. Counters are bounded per
 * origin and in origins, so neither grows with what a wallet sends.
 */

/** Options for {@link createStatusEndpointBreaker}. */
export interface StatusEndpointBreakerOptions {
  /** Consecutive failures that open a list's or an origin's circuit. Defaults to 5. */
  readonly failureThreshold?: number;
  /** How long the circuit stays open, in milliseconds. Defaults to 30 000. */
  readonly openDurationMs?: number;
  /** Hard cap on tracked origins; least-recently-touched is dropped. */
  readonly maxTrackedOrigins?: number;
  /** Epoch-millisecond clock; injectable for deterministic tests. */
  readonly now?: () => number;
}

/** The breaker seam. */
export interface StatusEndpointBreaker {
  /**
   * @param uri - the status list URI about to be fetched.
   * @returns whether a request may be attempted right now.
   */
  allows(uri: string): boolean;
  /** Record a successful fetch; closes the circuits of that list and its origin. */
  recordSuccess(uri: string): void;
  /** Record a failed fetch; may open the circuit of that list or of its origin. */
  recordFailure(uri: string): void;
}

const DEFAULT_FAILURE_THRESHOLD = 5;
const DEFAULT_OPEN_DURATION_MS = 30_000;
const DEFAULT_MAX_TRACKED_ORIGINS = 256;

/**
 * How many different lists of an origin must fail in a row before the origin
 * itself is refused (or `failureThreshold`, when that is lower), and how many
 * lists may probe an origin that is due for one.
 */
const FAILING_LISTS_PER_ORIGIN = 3;

/** Hard cap on the lists tracked per origin; the least recently touched is dropped. */
const MAX_TRACKED_LISTS = 64;

/** One circuit. */
interface CircuitState {
  consecutiveFailures: number;
  /** Epoch ms until which the circuit is open; 0 when closed. */
  openUntilMs: number;
}

/** Per-origin breaker state. */
interface OriginState extends CircuitState {
  /** The lists that failed since the origin's last success; bounded by the threshold. */
  readonly failing: Set<string>;
  /** The lists that probe the origin in this open window. */
  readonly probes: Set<string>;
  /** The circuit of each list that failed. */
  readonly lists: Map<string, CircuitState>;
}

/** Reduce a URI to the origin the breaker counts against. */
function originOf(uri: string): string | undefined {
  try {
    return new URL(uri).origin;
  } catch {
    return undefined;
  }
}

/** Move `key` to the end of `map`, adding `create()` when absent, and drop the oldest past `max`. */
function touch<T>(
  map: Map<string, T>,
  key: string,
  max: number,
  create: () => T
): T {
  const value = map.get(key) ?? create();
  map.delete(key);
  map.set(key, value);
  while (map.size > max) {
    const oldest = map.keys().next();
    if (oldest.done === true) break;
    map.delete(oldest.value);
  }
  return value;
}

/**
 * Build a circuit breaker for status endpoints (#297).
 *
 * After `failureThreshold` consecutive failures a list is refused for
 * `openDurationMs`; so is a whole origin, once the failures are of several
 * different lists. When that elapses the circuit is half-open: a list gets ONE
 * probe, and an origin one probe for each of a few lists, so that a list that is
 * broken for good can neither take the only probe of a host that recovered nor
 * close it off again. A success closes the circuit, and the probes' failures
 * open it for another full duration. Bounding the probes is what stops recovery
 * from arriving as a thundering herd.
 *
 * A URI that does not parse is refused rather than tracked: it cannot be
 * fetched anyway, and creating a counter for it would let an attacker allocate
 * one map entry per malformed string.
 *
 * @param options - see {@link StatusEndpointBreakerOptions}.
 * @returns a breaker with bounded state.
 */
export function createStatusEndpointBreaker(
  options: StatusEndpointBreakerOptions = {}
): StatusEndpointBreaker {
  const failureThreshold =
    options.failureThreshold !== undefined &&
    Number.isSafeInteger(options.failureThreshold) &&
    options.failureThreshold > 0
      ? options.failureThreshold
      : DEFAULT_FAILURE_THRESHOLD;
  const openDurationMs =
    options.openDurationMs !== undefined &&
    Number.isFinite(options.openDurationMs) &&
    options.openDurationMs > 0
      ? options.openDurationMs
      : DEFAULT_OPEN_DURATION_MS;
  const maxTrackedOrigins =
    options.maxTrackedOrigins !== undefined &&
    Number.isSafeInteger(options.maxTrackedOrigins) &&
    options.maxTrackedOrigins > 0
      ? options.maxTrackedOrigins
      : DEFAULT_MAX_TRACKED_ORIGINS;
  const now = options.now ?? ((): number => Date.now());
  const failingLists = Math.min(FAILING_LISTS_PER_ORIGIN, failureThreshold);
  const states = new Map<string, OriginState>();

  const originState = (origin: string): OriginState =>
    touch(states, origin, maxTrackedOrigins, () => ({
      consecutiveFailures: 0,
      openUntilMs: 0,
      failing: new Set(),
      probes: new Set(),
      lists: new Map(),
    }));

  /** Whether the list's own circuit lets it through; takes its probe when one is due. */
  const listAllows = (list: CircuitState | undefined): boolean => {
    if (list === undefined || list.openUntilMs === 0) return true;
    if (now() < list.openUntilMs) return false;
    // Half-open. The window is RE-ARMED rather than cleared, which is what
    // makes "exactly one probe" true, and what keeps a probe that never
    // reports back from leaving the circuit closed.
    list.openUntilMs = now() + openDurationMs;
    return true;
  };

  return {
    allows(uri: string): boolean {
      const origin = originOf(uri);
      if (origin === undefined) return false;

      const state = states.get(origin);
      if (state === undefined) return true;
      const list = state.lists.get(uri);
      if (state.openUntilMs === 0) return listAllows(list);

      if (now() >= state.openUntilMs) {
        // The origin is due for its probes. Its window is re-armed, as a list's is.
        state.openUntilMs = now() + openDurationMs;
        state.probes.clear();
        state.failing.clear();
      } else if (
        state.probes.size === 0 ||
        state.probes.size >= failingLists ||
        state.probes.has(uri)
      ) {
        return false;
      }
      state.probes.add(uri);
      return true;
    },

    recordSuccess(uri: string): void {
      const origin = originOf(uri);
      if (origin === undefined) return;
      const state = states.get(origin);
      if (state === undefined) return;
      state.consecutiveFailures = 0;
      state.openUntilMs = 0;
      state.failing.clear();
      state.probes.clear();
      state.lists.delete(uri);
    },

    recordFailure(uri: string): void {
      const origin = originOf(uri);
      if (origin === undefined) return;
      const state = originState(origin);

      const list = touch(state.lists, uri, MAX_TRACKED_LISTS, () => ({
        consecutiveFailures: 0,
        openUntilMs: 0,
      }));
      list.consecutiveFailures += 1;
      if (list.consecutiveFailures >= failureThreshold) {
        list.openUntilMs = now() + openDurationMs;
      }

      state.consecutiveFailures += 1;
      if (state.failing.size < failingLists) state.failing.add(uri);
      if (
        state.consecutiveFailures >= failureThreshold &&
        state.failing.size >= failingLists
      ) {
        state.openUntilMs = now() + openDurationMs;
        state.probes.clear();
      }
    },
  };
}

/** A breaker that never intervenes. For tests and single-issuer deployments. */
export const ALWAYS_CLOSED_STATUS_ENDPOINT_BREAKER: StatusEndpointBreaker =
  Object.freeze({
    allows: (): boolean => true,
    recordSuccess: (): void => undefined,
    recordFailure: (): void => undefined,
  });
