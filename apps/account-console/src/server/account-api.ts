import type { Session } from '@qauth-labs/node';

/**
 * THE ACCOUNT API, AS THE CONSOLE CALLS IT (#684, ADR-020 §1). Every call
 * leaves from the console's server with the session's access token (the node
 * SDK's `Session.fetch` adds it, refreshing it first when it has expired), so
 * neither the token nor the API is ever in the browser. The API's problem
 * answers come back as {@link AccountApiError}, with the fresh-authentication
 * challenge's `max_age` read (ACC-02, RFC 9470 §3).
 */

/** An answer of the account API that is not a success. */
export class AccountApiError extends Error {
  readonly status: number;
  /** The problem's `code`, when it has one. */
  readonly code: string | undefined;
  /** The trace id the API logged the call under, for support. */
  readonly traceId: string | undefined;
  /**
   * The `max_age` of a fresh-authentication challenge (`401
   * insufficient_user_authentication`): how recent a sign-in the call needs,
   * in seconds. `0` asks for a sign-in now, with the strongest factor.
   */
  readonly maxAge: number | undefined;

  constructor(status: number, details: { code?: string; traceId?: string; maxAge?: number } = {}) {
    super(
      `The account API answered ${status}${details.code === undefined ? '' : ` ${details.code}`}.`
    );
    this.name = 'AccountApiError';
    this.status = status;
    this.code = details.code;
    this.traceId = details.traceId;
    this.maxAge = details.maxAge;
  }

  /** Whether this is the fresh-authentication challenge of ACC-02. */
  get isFreshAuthenticationChallenge(): boolean {
    return this.status === 401 && this.code === 'insufficient_user_authentication';
  }
}

/** What a successful call answered: its status and its JSON body (`undefined` for none). */
export interface AccountApiAnswer {
  readonly status: number;
  readonly data: unknown;
}

/** The account API for one signed-in person. */
export interface AccountApi {
  /**
   * Call `method path` with `body` as JSON. `path` is under the API's base
   * path, such as `/profile`.
   *
   * @throws AccountApiError for an answer that is not a success
   * @throws the node SDK's SessionError when the session has ended
   */
  call(method: string, path: string, body?: unknown): Promise<AccountApiAnswer>;
}

/** The `max_age` a `WWW-Authenticate` challenge names, if any. */
function maxAgeOfChallenge(header: string | null): number | undefined {
  const match = header === null ? null : /\bmax_age="?(\d{1,9})"?/i.exec(header);
  return match === null ? undefined : Number(match[1]);
}

/** A whole number of seconds, or `undefined`. */
function seconds(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : undefined;
}

/** A short string of the problem's, or `undefined`. */
function member(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 && value.length <= 200 ? value : undefined;
}

/** The error a refused answer stands for: the problem document's code, trace id and `max_age`. */
async function errorOf(response: Response): Promise<AccountApiError> {
  let problem: Record<string, unknown> = {};
  try {
    const parsed: unknown = await response.json();
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      problem = parsed as Record<string, unknown>;
    }
  } catch {
    // No problem document: the status alone says what happened.
  }
  const code = member(problem['code']);
  const traceId = member(problem['trace_id']) ?? member(problem['traceId']);
  const maxAge =
    seconds(problem['max_age']) ?? maxAgeOfChallenge(response.headers.get('www-authenticate'));
  return new AccountApiError(response.status, {
    ...(code === undefined ? {} : { code }),
    ...(traceId === undefined ? {} : { traceId }),
    ...(maxAge === undefined ? {} : { maxAge }),
  });
}

/**
 * Whether `path` stays under the account API's base path: one leading slash,
 * and no segment that is `.` or `..`, or holds a slash or a backslash, once
 * percent-decoded. An action that builds a path from what a page sent (an id)
 * can then never reach another route of the realm's origin with the person's
 * token.
 */
export function isAccountApiPath(path: string): boolean {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) return false;
  const [pathname = ''] = path.split(/[?#]/, 1);
  for (const segment of pathname.slice(1).split('/')) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      return false;
    }
    if (decoded === '.' || decoded === '..' || /[/\\]/.test(decoded)) return false;
  }
  return true;
}

/** The account API at `baseUrl`, as the person `session` signed in. */
export function accountApiOf(session: Session, baseUrl: string): AccountApi {
  const base = new URL(baseUrl);
  return {
    async call(method, path, body) {
      if (!isAccountApiPath(path)) {
        throw new TypeError('an account API path starts with one slash and stays under the API');
      }
      const url = new URL(`${baseUrl}${path}`);
      if (url.origin !== base.origin || !url.pathname.startsWith(`${base.pathname}/`)) {
        throw new TypeError('an account API path stays under the API');
      }
      const headers: Record<string, string> = { accept: 'application/json' };
      if (body !== undefined) headers['content-type'] = 'application/json';
      const response = await session.fetch(url.href, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        redirect: 'manual',
      });
      if (response.status < 200 || response.status >= 300) throw await errorOf(response);
      const text = await response.text();
      return {
        status: response.status,
        data: text === '' ? undefined : (JSON.parse(text) as unknown),
      };
    },
  };
}
