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
 * An IPv6 address counts by its /64, which one subscriber holds whole: a
 * client that steps through its own addresses still has one count and cannot
 * push other browsers' counts out (`browserKey`).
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

/**
 * The key a browser's reads count under: an IPv4 address as it is (an
 * IPv4-mapped IPv6 one in its IPv4 form), an IPv6 address by its first 64
 * bits, anything else as it is.
 */
export function browserKey(address: string | undefined): string {
  if (address === undefined || address === '') return UNKNOWN_ADDRESS;
  const lower = address.toLowerCase();
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(lower);
  if (mapped?.[1] !== undefined) return mapped[1];
  if (!lower.includes(':')) return lower;
  const prefix = ipv6Prefix(lower.split('%')[0] ?? lower);
  return prefix === undefined ? lower : `${prefix}::/64`;
}

/** The first four groups of an IPv6 address, written short, or none if it is not one. */
function ipv6Prefix(address: string): string | undefined {
  const halves = address.split('::');
  if (halves.length > 2) return undefined;
  const groups = (part: string | undefined) =>
    part === undefined || part === '' ? [] : part.split(':');
  const head = groups(halves[0]);
  const tail = groups(halves[1]);
  // A dotted IPv4 tail, at the end of either half, fills the last two groups.
  const last = (tail.length > 0 ? tail : head).at(-1);
  const missing = 8 - head.length - tail.length - (last?.includes('.') ? 1 : 0);
  if (halves.length === 1 ? missing !== 0 : missing < 1) return undefined;
  const all = [...head, ...Array<string>(halves.length === 1 ? 0 : missing).fill('0'), ...tail];
  const first = all.slice(0, 4);
  if (first.length < 4 || !first.every((group) => /^[0-9a-f]{1,4}$/.test(group))) return undefined;
  return first.map((group) => group.replace(/^0+(?=.)/, '')).join(':');
}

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
    const key = browserKey(address);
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
