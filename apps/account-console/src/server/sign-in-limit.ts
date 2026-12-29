import { canonicalAddress } from './ip-address';

/**
 * The console's limit on the sign-ins a browser starts (`GET /auth/login`),
 * and, in a count apart, on those it finishes (`GET /auth/callback`).
 *
 * Each start keeps a pending login in the node SDK's store, which holds
 * 10 000 and drops the oldest when full: a client that starts sign-ins
 * without end would push the people's own pending logins out, and their
 * callbacks would fail. So the console counts the starts of each browser
 * address in a fixed window, as the ceremony app counts its step reads
 * (apps/ceremony-app/src/server/step-read-limit.ts, whose address key this
 * follows).
 *
 * The browser's address is the one srvx reports: the TCP peer, or the
 * `X-Forwarded-For` of a proxy named in `ACCOUNT_CONSOLE_TRUST_PROXY`. Behind a
 * proxy the console does not trust, every browser has the proxy's address and
 * shares one count, so a deployment behind a proxy names it there. An IPv6
 * address counts by its /64, which one subscriber holds whole.
 *
 * The counts live in this process's memory: each replica counts its own.
 */

/** The sign-ins a browser may start in a window. */
export const SIGN_IN_STARTS_PER_WINDOW = 20;

/** The window: one minute. */
export const SIGN_IN_WINDOW_MS = 60_000;

/** How many browsers the counts hold at once; the oldest window goes first. */
export const MAX_COUNTED_BROWSERS = 10_000;

/** The key of a request whose address the server does not know. */
const UNKNOWN_ADDRESS = 'unknown';

/**
 * The key a browser's starts count under: an IPv4 address as it is (an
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

export type SignInDecision =
  | { readonly allowed: true }
  | {
      readonly allowed: false;
      /** Seconds until the browser's window ends, for `Retry-After`. */
      readonly retryAfterSeconds: number;
      /** Whether this is the first refusal of the window, which is logged. */
      readonly firstRefusal: boolean;
    };

export interface SignInLimitOptions {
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

/** Counts one sign-in start of the browser at `address`, and says whether it may be made. */
export type SignInLimit = (address: string | undefined) => SignInDecision;

/**
 * A fixed-window count per browser address. A `Map` keeps insertion order, so
 * when it holds `maxBrowsers` windows the oldest-started one is dropped first:
 * memory stays bounded whatever addresses arrive.
 */
export function createSignInLimit(
  options: SignInLimitOptions = {}
): SignInLimit {
  const limit = options.limit ?? SIGN_IN_STARTS_PER_WINDOW;
  const windowMs = options.windowMs ?? SIGN_IN_WINDOW_MS;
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
