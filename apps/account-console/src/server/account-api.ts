import type { Session } from '@qauth-labs/node';

/**
 * THE ACCOUNT API, AS THE CONSOLE CALLS IT (#684, ADR-020 §1). Every call
 * leaves from the console's server with the session's access token (the node
 * SDK's `Session.fetch` adds it, refreshing it first when it has expired), so
 * neither the token nor the API is ever in the browser. The API's problem
 * answers come back as {@link AccountApiError}, with the fresh-authentication
 * challenge's `max_age` read (ACC-02, RFC 9470 §3).
 */

/** One field a change was refused for: where it is in the body (RFC 6901), and why. */
export interface FieldError {
  readonly pointer: string;
  readonly reason: string;
}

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
  /**
   * The `reasons` of a `weak_password` problem: why the new password was
   * refused, as the contract's codes (`too_short`, `breached`, …).
   */
  readonly reasons: readonly string[] | undefined;
  /**
   * The fields a refused change names, each with its reason: the entries of
   * the problem's `errors` that carry one, as a profile value's do (#698).
   */
  readonly fieldErrors: readonly FieldError[] | undefined;

  constructor(
    status: number,
    details: {
      code?: string;
      traceId?: string;
      maxAge?: number;
      reasons?: readonly string[];
      fieldErrors?: readonly FieldError[];
    } = {}
  ) {
    super(
      `The account API answered ${status}${details.code === undefined ? '' : ` ${details.code}`}.`
    );
    this.name = 'AccountApiError';
    this.status = status;
    this.code = details.code;
    this.traceId = details.traceId;
    this.maxAge = details.maxAge;
    this.reasons = details.reasons;
    this.fieldErrors = details.fieldErrors;
  }

  /** Whether this is the fresh-authentication challenge of ACC-02. */
  get isFreshAuthenticationChallenge(): boolean {
    return (
      this.status === 401 && this.code === 'insufficient_user_authentication'
    );
  }

  /** Whether the call needs the person's passkey approval and came without one that fits (#1665). */
  get isApprovalRequired(): boolean {
    return this.status === 403 && this.code === 'approval_required';
  }
}

/** What a successful call answered: its status and its JSON body (`undefined` for none). */
export interface AccountApiAnswer {
  readonly status: number;
  readonly data: unknown;
  /** The answer's `ETag`, which a conditional change names in `If-Match` (#686). */
  readonly etag?: string;
}

/** What a call sends besides its method, path and body. */
export interface AccountApiCallOptions {
  /**
   * The body's media type: `application/json` by default; a JSON Merge Patch
   * (RFC 7396) names `application/merge-patch+json` (#686).
   */
  readonly contentType?: 'application/json' | 'application/merge-patch+json';
  /** The `If-Match` of a conditional change: the `ETag` of the resource as it was read. */
  readonly ifMatch?: string;
  /**
   * The id of the approval the person gave for exactly this call (#1665): an
   * operation that asks for their passkey runs only with one, and uses it once.
   */
  readonly approval?: string;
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
  call(
    method: string,
    path: string,
    body?: unknown,
    options?: AccountApiCallOptions
  ): Promise<AccountApiAnswer>;
}

/** The `max_age` a `WWW-Authenticate` challenge names, if any. */
function maxAgeOfChallenge(header: string | null): number | undefined {
  const match =
    header === null ? null : /\bmax_age="?(\d{1,9})"?/i.exec(header);
  return match === null ? undefined : Number(match[1]);
}

/**
 * One entity tag, as the account API answers it in `ETag` (strong or weak, at most 200
 * characters), else `undefined`: nothing else of a header reaches a change.
 */
function entityTagOf(header: string | null): string | undefined {
  return header !== null &&
    header.length <= 200 &&
    /^(?:W\/)?"[\x21\x23-\x7e]*"$/.test(header)
    ? header
    : undefined;
}

/** Whether `value` is an approval's id: a UUID, and so nothing that adds to a header or a path. */
export function isApprovalId(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value)
  );
}

/** A whole number of seconds, or `undefined`. */
function seconds(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0
    ? value
    : undefined;
}

/** A short string of the problem's, or `undefined`. */
function member(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 && value.length <= 200
    ? value
    : undefined;
}

/** A problem's reason code, as the account contract bounds one. */
const REASON = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * The problem's `reasons`, when it is a list of one to eight reason codes,
 * else `undefined`: nothing else of the problem reaches the page.
 */
function reasonsOf(value: unknown): readonly string[] | undefined {
  if (!Array.isArray(value) || value.length === 0 || value.length > 8)
    return undefined;
  const reasons = value.filter(
    (reason): reason is string => typeof reason === 'string'
  );
  return reasons.length === value.length &&
    reasons.every((reason) => REASON.test(reason))
    ? [...new Set(reasons)]
    : undefined;
}

/** The most fields a refusal names: the account contract's `ProfilePatch.fields` holds 64. */
const MAX_FIELD_ERRORS = 64;

/**
 * The entries of the problem's `errors` that say why by a reason code, else
 * `undefined`: their `message` is the API's own English and stays here.
 */
function fieldErrorsOf(value: unknown): readonly FieldError[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const errors = value
    .slice(0, MAX_FIELD_ERRORS)
    .flatMap((entry: unknown): FieldError[] => {
      if (typeof entry !== 'object' || entry === null) return [];
      const { pointer, reason } = entry as Record<string, unknown>;
      const at = member(pointer);
      return at !== undefined &&
        typeof reason === 'string' &&
        REASON.test(reason)
        ? [{ pointer: at, reason }]
        : [];
    });
  return errors.length === 0 ? undefined : errors;
}

/** The error a refused answer stands for: the problem document's code, trace id, `max_age`, `reasons` and `errors`. */
async function errorOf(response: Response): Promise<AccountApiError> {
  let problem: Record<string, unknown> = {};
  try {
    const parsed: unknown = await response.json();
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      !Array.isArray(parsed)
    ) {
      problem = parsed as Record<string, unknown>;
    }
  } catch {
    // No problem document: the status alone says what happened.
  }
  const code = member(problem['code']);
  const traceId = member(problem['trace_id']) ?? member(problem['traceId']);
  const maxAge =
    seconds(problem['max_age']) ??
    maxAgeOfChallenge(response.headers.get('www-authenticate'));
  const reasons = reasonsOf(problem['reasons']);
  const fieldErrors = fieldErrorsOf(problem['errors']);
  return new AccountApiError(response.status, {
    ...(code === undefined ? {} : { code }),
    ...(traceId === undefined ? {} : { traceId }),
    ...(maxAge === undefined ? {} : { maxAge }),
    ...(reasons === undefined ? {} : { reasons }),
    ...(fieldErrors === undefined ? {} : { fieldErrors }),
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
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\'))
    return false;
  const [pathname = ''] = path.split(/[?#]/, 1);
  for (const segment of pathname.slice(1).split('/')) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      return false;
    }
    if (decoded === '.' || decoded === '..' || /[/\\]/.test(decoded))
      return false;
  }
  return true;
}

/** The account API at `baseUrl`, as the person `session` signed in. */
export function accountApiOf(session: Session, baseUrl: string): AccountApi {
  const base = new URL(baseUrl);
  return {
    async call(method, path, body, options = {}) {
      if (!isAccountApiPath(path)) {
        throw new TypeError(
          'an account API path starts with one slash and stays under the API'
        );
      }
      const url = new URL(`${baseUrl}${path}`);
      if (
        url.origin !== base.origin ||
        !url.pathname.startsWith(`${base.pathname}/`)
      ) {
        throw new TypeError('an account API path stays under the API');
      }
      const headers: Record<string, string> = { accept: 'application/json' };
      if (body !== undefined)
        headers['content-type'] = options.contentType ?? 'application/json';
      if (options.ifMatch !== undefined) {
        if (entityTagOf(options.ifMatch) === undefined) {
          throw new TypeError('an If-Match names one entity tag');
        }
        headers['if-match'] = options.ifMatch;
      }
      if (options.approval !== undefined) {
        if (!isApprovalId(options.approval)) {
          throw new TypeError('an approval is named by its UUID');
        }
        headers['qauth-approval'] = options.approval;
      }
      const response = await session.fetch(url.href, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        redirect: 'manual',
      });
      if (response.status < 200 || response.status >= 300)
        throw await errorOf(response);
      const text = await response.text();
      const etag = entityTagOf(response.headers.get('etag'));
      return {
        status: response.status,
        data: text === '' ? undefined : (JSON.parse(text) as unknown),
        ...(etag === undefined ? {} : { etag }),
      };
    },
  };
}
