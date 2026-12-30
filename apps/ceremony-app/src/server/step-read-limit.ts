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
 * A page another site opened (`openedByAnotherSite`) counts apart from those
 * the person opened: any site can make a browser open them, and would
 * otherwise spend the reads the person's own sign-in needs. A sign-in an app
 * starts arrives that way too, so it is not refused outright: past that count
 * the page links to itself, and following the link is the person's own.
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
import { canonicalAddress } from './ip-address';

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
 * IPv4-mapped IPv6 one, in either written form, as its IPv4 address), an IPv6
 * address by its first 64 bits, anything else as it is.
 */
export function browserKey(address: string | undefined): string {
  if (address === undefined || address === '') return UNKNOWN_ADDRESS;
  const lower = address.toLowerCase();
  // A zone id (`fe80::1%eth0`) names an interface of this host, not the browser.
  const canonical = canonicalAddress(lower.split('%')[0] ?? lower);
  if (canonical === undefined) return lower;
  if (!canonical.includes(':')) return canonical;
  return `${ipv6Prefix(canonical)}::/64`;
}

/** The first four groups of an IPv6 address in canonical form (`canonicalAddress`). */
function ipv6Prefix(canonical: string): string {
  const groups = (part: string | undefined) =>
    part === undefined || part === '' ? [] : part.split(':');
  const [head, tail] = canonical.split('::');
  const headGroups = groups(head);
  const tailGroups = groups(tail);
  const zeros =
    tail === undefined ? 0 : 8 - headGroups.length - tailGroups.length;
  return [...headGroups, ...Array<string>(zeros).fill('0'), ...tailGroups]
    .slice(0, 4)
    .join(':');
}

/**
 * Whether another site opened the page: the browser says so in
 * `Sec-Fetch-Site`, which no page can set. A browser that sends none is
 * counted as the person's own.
 */
export function openedByAnotherSite(headers: Headers): boolean {
  const site = headers.get('sec-fetch-site');
  return site !== null && site !== 'same-origin' && site !== 'none';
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
export function createStepReadLimit(
  options: StepReadLimitOptions = {}
): StepReadLimit {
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
      retryAfterSeconds: Math.max(
        1,
        Math.ceil((window.start + windowMs - time) / 1000)
      ),
      firstRefusal,
    };
  };
}
