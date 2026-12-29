import { CliError } from '../errors';
import type { Runtime } from '../runtime';
import { DpopKey } from './dpop';
import { type NonceStore, sendWithProof } from './http';
import type { RemoteOptions } from './options';
import { AdminApiError, problemOf } from './problem';
import { type AdminToken, type TokenSource, tokenSourceOf } from './token';

/**
 * THE ADMIN API, AS THE CLI CALLS IT (#520, #532): plain `fetch`, the run's
 * DPoP key, and an admin token got on the first call. The CLI is one more
 * client of the admin API: every call is authorized, approved and audited
 * as any other caller's.
 *
 * - The run makes one DPoP key; every token it gets is bound to it, and
 *   every call carries a fresh proof of it for the call's method and URL.
 * - A token close to its expiry is renewed before a call when its source
 *   can renew it (a service account's key); a workload token's cannot.
 */

/** How long before its expiry a token is not sent any more, in milliseconds. */
const EXPIRY_MARGIN_MS = 30_000;

/** An answer of the admin API. */
export interface AdminResponse {
  readonly status: number;
  readonly headers: Headers;
  /** The body as sent. */
  readonly text: string;
}

/** One call to the admin API. */
export interface AdminCall {
  readonly method: 'GET' | 'POST';
  /** The path under the admin URL, such as `/admin/v1-rc.0/realms/<id>`. */
  readonly path: string;
  /** A JSON body, serialized as it is. */
  readonly body?: unknown;
  readonly headers?: Readonly<Record<string, string>>;
}

/** A client of the admin API for one run. */
export class AdminClient {
  private readonly runtime: Runtime;
  private readonly options: RemoteOptions;
  private readonly dpop = DpopKey.generate();
  private readonly nonces: NonceStore = new Map();
  private readonly tokens: TokenSource;
  private token: AdminToken | undefined;

  constructor(
    runtime: Runtime,
    options: RemoteOptions,
    /** The admin scopes the command needs, space-separated. */
    scope: string
  ) {
    this.runtime = runtime;
    this.options = options;
    this.tokens = tokenSourceOf(options.credentials, {
      runtime,
      issuer: options.issuer,
      dpop: this.dpop,
      nonces: this.nonces,
      scope,
    });
  }

  /**
   * The token to send now: the one held while it is fresh, else a new one.
   * A token that cannot be renewed is sent until it expires; then asking its
   * source again fails with the reason.
   */
  private async currentToken(): Promise<string> {
    const now = this.runtime.now();
    if (
      this.token === undefined ||
      now >= this.token.expiresAt ||
      (this.tokens.renewable && now >= this.token.expiresAt - EXPIRY_MARGIN_MS)
    ) {
      this.token = await this.tokens.acquire();
    }
    return this.token.accessToken;
  }

  /** Send `call`, and answer what the admin API answered, whatever its status. */
  async send(call: AdminCall): Promise<AdminResponse> {
    const accessToken = await this.currentToken();
    const response = await sendWithProof(this.runtime, this.dpop, this.nonces, {
      method: call.method,
      url: `${this.options.adminUrl}${call.path}`,
      headers: {
        accept: 'application/json, application/problem+json',
        ...(call.body === undefined
          ? {}
          : { 'content-type': 'application/json' }),
        ...call.headers,
      },
      ...(call.body === undefined ? {} : { body: JSON.stringify(call.body) }),
      accessToken,
    });
    return {
      status: response.status,
      headers: response.headers,
      text: await response.text(),
    };
  }

  /**
   * Send `call` and answer its body as JSON.
   *
   * @throws AdminApiError when the admin API refused it, named `what`
   */
  async json<T>(call: AdminCall, what: string): Promise<T> {
    const response = await this.send(call);
    if (response.status < 200 || response.status >= 300) {
      throw new AdminApiError(problemOf(response.status, response.text), what);
    }
    try {
      return JSON.parse(response.text) as T;
    } catch {
      throw new CliError(`${what} answered a body that is not JSON.`);
    }
  }
}
