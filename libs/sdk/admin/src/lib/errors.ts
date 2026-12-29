/**
 * The errors of `@qauth-labs/admin` (#669). Each is typed, names what failed
 * and, for an answer of the admin API, carries its `code` and `trace_id`
 * (RFC 9457, ADR-019 Decision 7), by which an operator finds the request in
 * the server's log.
 *
 * No error carries a token, a DPoP proof, a client assertion or a key. The
 * client never puts one into a message, and text it takes from a server (a
 * problem's `detail`, a token endpoint's `error_description`) is cleaned
 * first: every credential the request carried, and anything shaped like a
 * compact JWS, is replaced with `[redacted]`, and control characters are
 * escaped so the text cannot rewrite a log line.
 */

/** The longest text the client takes from a server into an error. */
const MAX_SERVER_TEXT = 1_000;

/** The start of a compact JWS or JWT: its protected header is base64url JSON, `{"`. */
const JWS_START = 'eyJ';

/** A run of base64url segments with dots between them, in which a compact JWS lies. */
const DOTTED_RUN = /[A-Za-z0-9_.-]+/g;

/** Controls, line and paragraph separators, and bidirectional overrides and isolates. */
const UNPRINTABLE =
  // eslint-disable-next-line no-control-regex
  /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/gu;

const REDACTED = '[redacted]';

/**
 * `run` with every compact JWS in it replaced: three segments, the first from
 * its `eyJ` on, as every token, proof and assertion of QAuth is. Each segment
 * is searched once, so the work grows with the text and no faster.
 */
function withoutJws(run: string): string {
  const segments = run.split('.');
  const kept: string[] = [];
  for (let i = 0; i < segments.length; i++) {
    const segment = segments[i] ?? '';
    const start = i + 2 < segments.length ? segment.indexOf(JWS_START) : -1;
    if (start === -1) {
      kept.push(segment);
      continue;
    }
    kept.push(segment.slice(0, start) + REDACTED);
    i += 2;
  }
  return kept.join('.');
}

/**
 * `text` as an error may hold it: every value of `secrets` and every compact
 * JWS replaced, control characters escaped, and cut to a bounded length.
 */
export function cleanServerText(
  text: string,
  secrets: readonly string[] = []
): string {
  let clean = text;
  for (const secret of secrets) {
    if (secret.length >= 8) clean = clean.split(secret).join(REDACTED);
  }
  clean = clean
    .replace(DOTTED_RUN, withoutJws)
    .replace(
      UNPRINTABLE,
      (char) => `\\u{${(char.codePointAt(0) ?? 0).toString(16)}}`
    );
  return clean.length > MAX_SERVER_TEXT
    ? `${clean.slice(0, MAX_SERVER_TEXT)}…`
    : clean;
}

/** The base of every error this package throws. */
export class AdminError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** Why the client's configuration cannot work. */
export type ConfigurationErrorCode =
  /** A required option is missing or malformed. */
  | 'invalid_config'
  /** A key's algorithm is not one the client signs with: never `none` or an HMAC algorithm. */
  | 'unsupported_alg'
  /** A URL a credential would go to is not `https` (plain `http` only on a loopback host). */
  | 'insecure_url';

/** A configuration that cannot work, refused before anything is sent. */
export class AdminConfigurationError extends AdminError {
  readonly code: ConfigurationErrorCode;

  constructor(code: ConfigurationErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

/** Why no admin token could be had. */
export type TokenErrorCode =
  /** The token endpoint refused the request; `error` holds the OAuth error code it answered. */
  | 'token_refused'
  /** The issuer's discovery document could not be read, or names another issuer or no token endpoint. */
  | 'discovery_failed'
  /** The token endpoint answered something that is not a DPoP-bound access token. */
  | 'invalid_token_response'
  /** A workload token given as a string was exchanged already; give a function that gets a fresh one. */
  | 'workload_token_spent'
  /** The function given as `auth.workloadToken` gave no token within the client's `timeoutMs`. */
  | 'workload_token_timeout'
  /** The function given as `auth.accessToken` answered no token. */
  | 'access_token_missing'
  /** The function given as `auth.accessToken` gave no token within the client's `timeoutMs`. */
  | 'access_token_timeout';

/** The admin token could not be had: discovery, the token endpoint, or its answer. */
export class AdminTokenError extends AdminError {
  readonly code: TokenErrorCode;
  /** The HTTP status the token endpoint answered, when it answered. */
  readonly status: number | undefined;
  /** The OAuth error code the token endpoint answered (RFC 6749 §5.2), such as `invalid_client`. */
  readonly error: string | undefined;
  /** Its `error_description`, cleaned of credentials. */
  readonly errorDescription: string | undefined;

  constructor(
    code: TokenErrorCode,
    message: string,
    details: { status?: number; error?: string; errorDescription?: string } = {}
  ) {
    super(message);
    this.code = code;
    this.status = details.status;
    this.error = details.error;
    this.errorDescription = details.errorDescription;
  }
}

/** One member of a request the API found at fault: a JSON Pointer and the reason. */
export interface ProblemField {
  readonly pointer: string;
  readonly message: string;
}

/** What an error answer of the admin API said (RFC 9457). */
export interface Problem {
  /** The HTTP status. */
  readonly status: number;
  /** The stable, machine-readable code, such as `forbidden` or `approval_required`. */
  readonly code?: string;
  readonly type?: string;
  readonly title?: string;
  readonly detail?: string;
  /** The id under which the server logged the request. */
  readonly traceId?: string;
  /** The members of the request at fault. */
  readonly errors: readonly ProblemField[];
}

const stringOf = (
  value: unknown,
  secrets: readonly string[]
): string | undefined =>
  typeof value === 'string' && value !== ''
    ? cleanServerText(value, secrets)
    : undefined;

/**
 * The problem an error answer describes. A body that is not a problem
 * document, such as a proxy's page, gives the status alone, and the trace id
 * of the `x-request-id` header when the server sent one.
 */
export function problemOf(
  status: number,
  body: string,
  headers: Headers,
  secrets: readonly string[]
): Problem {
  let parsed: Record<string, unknown> = {};
  try {
    const value: unknown = JSON.parse(body);
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      parsed = value as Record<string, unknown>;
    }
  } catch {
    // Not a problem document.
  }
  const errors = Array.isArray(parsed['errors'])
    ? (parsed['errors'] as unknown[]).flatMap((entry) => {
        if (typeof entry !== 'object' || entry === null) return [];
        const { pointer, message } = entry as Record<string, unknown>;
        const text = stringOf(message, secrets);
        return text === undefined
          ? []
          : [{ pointer: stringOf(pointer, secrets) ?? '', message: text }];
      })
    : [];
  const code = stringOf(parsed['code'], secrets);
  const type = stringOf(parsed['type'], secrets);
  const title = stringOf(parsed['title'], secrets);
  const detail = stringOf(parsed['detail'], secrets);
  const traceId =
    stringOf(parsed['trace_id'], secrets) ??
    stringOf(headers.get('x-request-id'), secrets);
  return {
    status,
    errors,
    ...(code === undefined ? {} : { code }),
    ...(type === undefined ? {} : { type }),
    ...(title === undefined ? {} : { title }),
    ...(detail === undefined ? {} : { detail }),
    ...(traceId === undefined ? {} : { traceId }),
  };
}

/** The admin API refused a call: any answer that is not a success. */
export class AdminApiError extends AdminError {
  /** The operation that was refused, such as `realms.get`. */
  readonly operationId: string;
  readonly status: number;
  /** The problem's stable code, such as `forbidden`; absent when the answer was no problem document. */
  readonly code: string | undefined;
  readonly title: string | undefined;
  readonly detail: string | undefined;
  /** The id under which the server logged the request. */
  readonly traceId: string | undefined;
  /** The members of the request at fault. */
  readonly errors: readonly ProblemField[];

  constructor(operationId: string, problem: Problem) {
    const said = problem.detail ?? problem.title ?? 'the server gave no reason';
    const tags = [
      `HTTP ${problem.status}`,
      ...(problem.code === undefined ? [] : [problem.code]),
      ...(problem.traceId === undefined ? [] : [`trace ${problem.traceId}`]),
    ];
    const fields = problem.errors.map(
      ({ pointer, message }) =>
        `${pointer === '' ? '(body)' : pointer}: ${message}`
    );
    super(
      `${operationId} was refused: ${said} (${tags.join(', ')})${
        fields.length === 0 ? '' : `; ${fields.join('; ')}`
      }`
    );
    this.operationId = operationId;
    this.status = problem.status;
    this.code = problem.code;
    this.title = problem.title;
    this.detail = problem.detail;
    this.traceId = problem.traceId;
    this.errors = problem.errors;
  }
}

/**
 * An answer the client cannot read: a redirect, which it never follows (the
 * token would go with it), a status the document does not declare, or a body
 * that is not the JSON the status promises.
 */
export class AdminResponseError extends AdminError {
  readonly operationId: string;
  readonly status: number;

  constructor(operationId: string, status: number, reason: string) {
    super(`${operationId} answered ${status} with ${reason}`);
    this.operationId = operationId;
    this.status = status;
  }
}

/** Why an approval lets the operation not run. */
export type ApprovalErrorReason =
  /** It was still pending when the wait's time ran out. */
  | 'timeout'
  /** An approver declined it. */
  | 'denied'
  /** Its requester withdrew it. */
  | 'cancelled'
  /** It expired before it was approved. */
  | 'expired'
  /** An earlier request used it. */
  | 'consumed'
  /** It is approved, but for another request: the request changed, or the state it read moved. */
  | 'mismatch';

/** An approval that will not let the operation run. */
export class ApprovalError extends AdminError {
  readonly reason: ApprovalErrorReason;
  readonly approvalId: string;
  readonly realmId: string;

  constructor(
    reason: ApprovalErrorReason,
    approvalId: string,
    realmId: string,
    message: string
  ) {
    super(message);
    this.reason = reason;
    this.approvalId = approvalId;
    this.realmId = realmId;
  }
}
