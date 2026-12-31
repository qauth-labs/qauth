/**
 * Which addresses of the authorization server the guard calls without a word
 * (#1857): `https`, or plain `http` on this machine's loopback names. The guard
 * takes the token-signing keys from these addresses and sends them access
 * tokens and its own client secret, so whoever sits on a plain `http`
 * connection to another host can read those and replace the keys.
 *
 * An address an operator configured is warned about, not refused: inside a
 * container network the authorization server is often `http://auth-server:3000`.
 * `dangerouslyAllowPlainHttp` says that this is intended.
 */

import type { ResourceGuardLogger } from '../types.js';

/** The hosts on which plain `http` never leaves the machine. */
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  'localhost',
  '127.0.0.1',
  '[::1]',
]);

/**
 * Whether `url` keeps the rule: `https`, or `http` on a loopback name, or, with
 * `allowPlainHttp`, `http` on any host.
 */
export function keepsHttpsRule(url: URL, allowPlainHttp: boolean): boolean {
  return (
    url.protocol === 'https:' ||
    (url.protocol === 'http:' &&
      (allowPlainHttp || LOOPBACK_HOSTS.has(url.hostname)))
  );
}

/** The options of a guard or a validator that {@link warnOfPlainHttp} reads. */
export interface PlainHttpOptions {
  readonly dangerouslyAllowPlainHttp?: boolean;
  /** Defaults to `console`. */
  readonly logger?: ResourceGuardLogger;
}

/**
 * Log one warning for each address that breaks the rule. `addresses` holds them
 * under the names of the options that set them; an option left unset is
 * skipped, since its default lies under an address that is checked itself.
 */
export function warnOfPlainHttp(
  addresses: Readonly<Record<string, string | undefined>>,
  options: PlainHttpOptions
): void {
  const logger = options.logger ?? console;
  const allowPlainHttp = options.dangerouslyAllowPlainHttp === true;
  for (const [option, address] of Object.entries(addresses)) {
    if (address === undefined) continue;
    const url = URL.canParse(address) ? new URL(address) : undefined;
    if (url !== undefined && keepsHttpsRule(url, allowPlainHttp)) continue;
    if (url?.protocol === 'http:') {
      // `origin` has no user information. Only an `http` address is quoted: in
      // one without a scheme, such as `user:secret@host`, the URL parser takes
      // the user for the scheme.
      logger.warn(
        `resource-guard: \`${option}\` is a plain http address (${url.origin}). Anyone on the ` +
          'network between can read and change what passes there: the signing keys the guard ' +
          'trusts, or the access tokens and the client secret it sends. Use https, or set ' +
          '`dangerouslyAllowPlainHttp: true` if http is intended, on a private network.'
      );
    } else {
      logger.warn(
        `resource-guard: \`${option}\` is not an https URL. Set the authorization server's ` +
          'https address there.'
      );
    }
  }
}
