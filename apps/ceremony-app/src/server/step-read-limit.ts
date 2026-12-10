/**
 * The ceremony app's own limit on the step reads it makes for each browser
 * (ADR-019 Decision 6, amended 2026-11-04 with #982).
 *
 * The auth server counts the reads of a ceremony app server listed in
 * `CEREMONY_APP_PEERS` per interaction, and cannot tell apart the browsers
 * behind that one address. So the app counts them itself, by the browser's
 * address: a browser that hands it random interaction ids gets the
 * rate-limited page once it has spent its reads, and costs the auth server no
 * more reads that minute. Only reads the app sends are counted: an id that is
 * not an interaction id is answered without one.
 *
 * The browser's address is the one srvx reports: the TCP peer, or the
 * `X-Forwarded-For` of a proxy named in `CEREMONY_TRUST_PROXY`. Behind a
 * proxy the app does not trust, every browser has the proxy's address and
 * shares one count, so a deployment behind the reference proxy names it there.
 *
 * The counts live in this process's memory: each replica of the app counts
 * its own requests.
 */

/** The reads a browser may make in a window: the authorization endpoint's default budget. */
export const STEP_READS_PER_WINDOW = 60;

/** The window: one minute. */
export const STEP_READ_WINDOW_MS = 60_000;

/** How many browsers the counts hold at once; the oldest window goes first. */
export const MAX_COUNTED_BROWSERS = 10_000;

/** The key of a request whose address the server does not know. */
const UNKNOWN_ADDRESS = 'unknown';

export type StepReadDecision =
  | { readonly allowed: true }
  | {
      readonly allowed: false;
      /** Seconds until the browser's window ends, for `Retry-After`. */
      readonly retryAfterSeconds: number;
      /** Whether this is the first refusal of the window, which is logged. */
      readonly firstRefusal: boolean;
    };

export interface StepReadLimitOptions {
  readonly limit?: number;
  readonly windowMs?: number;
  readonly maxBrowsers?: number;
  /** The clock, in milliseconds. Default `Date.now`. */
  readonly now?: () => number;
}

interface Window {
  readonly start: number;
  count: number;
  refused: boolean;
}

/** Counts one step read of the browser at `address`, and says whether it may be made. */
export type StepReadLimit = (address: string | undefined) => StepReadDecision;

/**
 * A fixed-window count per browser address. A `Map` keeps insertion order, so
 * when it holds `maxBrowsers` windows the oldest-started one is dropped first:
 * memory stays bounded whatever addresses arrive.
 */
export function createStepReadLimit(options: StepReadLimitOptions = {}): StepReadLimit {
  const limit = options.limit ?? STEP_READS_PER_WINDOW;
  const windowMs = options.windowMs ?? STEP_READ_WINDOW_MS;
  const maxBrowsers = options.maxBrowsers ?? MAX_COUNTED_BROWSERS;
  const now = options.now ?? Date.now;
  const windows = new Map<string, Window>();

  return (address) => {
    const key = address === undefined || address === '' ? UNKNOWN_ADDRESS : address;
    const time = now();
    let window = windows.get(key);
    if (window === undefined || time - window.start >= windowMs) {
      windows.delete(key);
      while (windows.size >= maxBrowsers) {
        const oldest = windows.keys().next().value;
        if (oldest === undefined) break;
        windows.delete(oldest);
      }
      window = { start: time, count: 0, refused: false };
      windows.set(key, window);
    }
    if (window.count < limit) {
      window.count += 1;
      return { allowed: true };
    }
    const firstRefusal = !window.refused;
    window.refused = true;
    return {
      allowed: false,
      retryAfterSeconds: Math.max(1, Math.ceil((window.start + windowMs - time) / 1000)),
      firstRefusal,
    };
  };
}
