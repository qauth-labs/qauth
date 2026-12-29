/**
 * Pending logins: what `login.start` keeps for `login.callback` to check the
 * response against (#598). A pending login is single use (`take` removes it)
 * and expires in minutes. It holds the PKCE verifier, so it stays on the
 * server; the browser holds only the random key it is stored under, in the
 * login cookie.
 */

/** One sign-in between `login.start` and its callback. */
export interface PendingLogin {
  /**
   * The issuer the sign-in was sent to. A client takes only the pending
   * logins of its own issuer and client id, so clients that share a store and
   * a cookie name never finish each other's.
   */
  readonly issuer: string;
  /** The client it was started for. */
  readonly clientId: string;
  /** The `state` sent with the authorization request. */
  readonly state: string;
  /** The `nonce` sent with it; absent when the scopes do not include `openid`. */
  readonly nonce?: string;
  /** The PKCE code verifier. */
  readonly codeVerifier: string;
  /** The `redirect_uri` sent with it. */
  readonly redirectUri: string;
  /** Where to send the user afterwards: a path on this site. */
  readonly returnTo: string;
  /** The scopes requested, space-separated. */
  readonly scope: string;
  /** The `max_age` sent with it, if any. */
  readonly maxAge?: number;
  /** The `resource` values sent with it, if any (RFC 8707). */
  readonly resource?: readonly string[];
  /** When it expires, in Unix seconds. */
  readonly expiresAt: number;
}

/**
 * Where pending logins live between `login.start` and the callback. A
 * deployment of several instances needs one they share, such as Redis:
 * `set` with an expiry, `take` as an atomic read-and-delete (`GETDEL`), so a
 * pending login can be used once only even when two callbacks race.
 */
export interface PendingLoginStore {
  /** Keep `login` under `key` for `ttlSeconds`. */
  set(
    key: string,
    login: PendingLogin,
    ttlSeconds: number
  ): Promise<void> | void;
  /**
   * Remove the pending login kept under `key` and return it, in one step:
   * any later call for the same key returns `undefined`.
   */
  take(
    key: string
  ): Promise<PendingLogin | undefined> | PendingLogin | undefined;
}

/** Options of {@link createMemoryPendingLoginStore}. */
export interface MemoryPendingLoginStoreOptions {
  /** The most pending logins kept at once; the oldest go first. Default 10 000. */
  readonly maxEntries?: number;
}

/**
 * A pending-login store in this process's memory, bounded in size and age.
 * It fits a single instance; behind a load balancer a callback may reach an
 * instance that never saw the start, so give such deployments a shared store.
 *
 * Starting a sign-in needs no credentials, so more than `maxEntries` starts
 * within a pending login's lifetime push the oldest out, and their callbacks
 * fail with `login_not_found`. Rate-limit the login route.
 */
export function createMemoryPendingLoginStore(
  options: MemoryPendingLoginStoreOptions = {}
): PendingLoginStore {
  const maxEntries = options.maxEntries ?? 10_000;
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new RangeError('maxEntries must be a positive integer');
  }
  const entries = new Map<string, { login: PendingLogin; until: number }>();
  // Entries are kept in the order they were set. With one lifetime per
  // client, the expired ones are at the front: drop them until the first
  // live one, so a set costs as many steps as entries it removes.
  const sweep = (now: number) => {
    for (const [key, entry] of entries) {
      if (entry.until > now) break;
      entries.delete(key);
    }
  };
  return {
    set(key, login, ttlSeconds) {
      const now = Date.now();
      sweep(now);
      entries.delete(key);
      while (entries.size >= maxEntries) {
        const oldest = entries.keys().next().value;
        if (oldest === undefined) break;
        entries.delete(oldest);
      }
      entries.set(key, { login, until: now + ttlSeconds * 1000 });
    },
    take(key) {
      const entry = entries.get(key);
      entries.delete(key);
      if (entry === undefined || entry.until <= Date.now()) return undefined;
      return entry.login;
    },
  };
}

const isString = (value: unknown): value is string => typeof value === 'string';

/**
 * `value` when it has the shape of a {@link PendingLogin}, otherwise
 * `undefined`: what a shared store hands back is read as untrusted.
 */
export function asPendingLogin(value: unknown): PendingLogin | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const login = value as Record<string, unknown>;
  if (
    !isString(login['issuer']) ||
    !isString(login['clientId']) ||
    !isString(login['state']) ||
    !isString(login['codeVerifier']) ||
    !isString(login['redirectUri']) ||
    !isString(login['returnTo']) ||
    !isString(login['scope']) ||
    typeof login['expiresAt'] !== 'number' ||
    !Number.isFinite(login['expiresAt'])
  ) {
    return undefined;
  }
  if (login['nonce'] !== undefined && !isString(login['nonce']))
    return undefined;
  if (
    login['maxAge'] !== undefined &&
    (typeof login['maxAge'] !== 'number' || !Number.isInteger(login['maxAge']))
  ) {
    return undefined;
  }
  if (
    login['resource'] !== undefined &&
    (!Array.isArray(login['resource']) || !login['resource'].every(isString))
  ) {
    return undefined;
  }
  return login as unknown as PendingLogin;
}
