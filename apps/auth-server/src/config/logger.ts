import type { FastifyRequest, FastifyServerOptions } from 'fastify';
import type PinoPretty from 'pino-pretty';

import type { env as Env } from './env';

/** What every redacted value is replaced with, on paths and in the URL alike. */
export const LOG_REDACT_CENSOR = '[Redacted]';

/**
 * pino redaction paths. Any value at these paths is replaced with `[Redacted]`
 * in every log line, so secrets that ride along on the request/response (or are
 * accidentally logged inside an object) never reach the log sink (#122).
 *
 * Covers credentials, bearer/refresh tokens, client secrets, OAuth codes,
 * PKCE verifiers, `Authorization` headers, and cookies — across both request
 * (`req.*`) and response (`res.*`) serialised shapes that pino-http emits.
 *
 * Path redaction cannot reach INSIDE a string, which is why the request `url`
 * has its own treatment in {@link LOG_REDACTED_QUERY_PARAMETERS}.
 */
export const LOG_REDACT_PATHS = [
  // Request/response headers carrying credentials.
  'req.headers.authorization',
  'req.headers.cookie',
  'res.headers["set-cookie"]',
  // Common secret-bearing fields wherever they appear in a logged object.
  'password',
  '*.password',
  'newPassword',
  'currentPassword',
  'token',
  '*.token',
  'access_token',
  '*.access_token',
  'refresh_token',
  '*.refresh_token',
  'id_token',
  '*.id_token',
  'subject_token',
  'actor_token',
  // What starts an agent under a key of its own, good for one exchange (#1694).
  'spawn_assertion',
  'client_secret',
  '*.client_secret',
  'code',
  'code_verifier',
  // An emailed code, as an answer to the email_code step carries it (#638).
  'otp',
  '*.otp',
  // A bot challenge's answer, as the captcha step carries it (#643).
  'captcha_token',
  '*.captcha_token',
  // A recovery code, as an answer to the recovery_code step carries it, and
  // a new set, as the recovery_codes step's personal data holds it (#649).
  'recovery_code',
  '*.recovery_code',
  // A first-party sign-in round of the authorization challenge endpoint
  // (#647, ADR-017 Decision 6): its auth_session handle, and the answer
  // fields not named above, a new password and a passkey's assertion.
  'auth_session',
  '*.auth_session',
  'new_password',
  '*.new_password',
  'webauthn_response',
  '*.webauthn_response',
  'codes',
  '*.codes',
  'secret',
  '*.secret',
  'authorization',
  // A realm mail transport's secrets (#529), wherever a policy patch, a
  // representation sent back or a transport's settings are logged whole: the
  // SMTP password (`mail.smtp.password`, nodemailer's `auth.pass`) and the
  // Resend API key (`mail.resend.apiKey`).
  'apiKey',
  '*.apiKey',
  'pass',
  '*.pass',
  '*.auth.pass',
  '*.smtp.password',
  '*.*.smtp.password',
  '*.*.*.smtp.password',
  '*.resend.apiKey',
  '*.*.resend.apiKey',
  '*.*.*.resend.apiKey',
] as const;

/**
 * Query parameters whose VALUE is censored inside the logged request `url`.
 *
 * Fastify's request log line carries `req.url` verbatim — path AND query
 * string — and pino's path-based `redact` works on object keys, so a bearer
 * secret that arrives as a query parameter would reach the sink in the clear
 * even though `LOG_REDACT_PATHS` names it. QAuth puts these secrets, and one
 * piece of personal data, in a query string:
 *
 * - `code`: an upstream provider's authorization code, which the provider sends
 *   the browser back with to an AuthMethod's callback,
 *   `/upstream/<type>/callback?code=…&state=…` (#599), and which a `form_post`
 *   bounce carries there too. With the transaction it redeems a sign-in at the
 *   provider until it is spent or expires.
 * - `id_token` and `access_token`: tokens a provider may answer in a
 *   `form_post` (a hybrid or implicit response). An AuthMethod's bounce route
 *   chooses what it carries on to its `GET` callback, so either can land in a
 *   callback URL; each is a bearer credential until it expires.
 * - `response_code`: the same-device Response Code the wallet's browser brings
 *   back to `/interaction/v1-rc.0/wallet/return?response_code=…` (OID4VP 1.0
 *   §8.2 and §14.2, #405, ADR-013). The code is single-use and short-lived, but
 *   a log line outlives both, and a value that must "ensure only the receiver of the
 *   redirect can fetch and process the Authorization Response" has no
 *   business in a log shipper.
 * - `token`: a bearer value under its commonest name. No route reads one from
 *   the query, but a verification link mailed before #711 carries one,
 *   `<issuer>/auth/verify?token=…`, and opening it is still a logged request,
 *   now answered 404. Censored on every path, so a link pasted onto a wrong
 *   path is censored too.
 * - `login_hint`: the identifier a client may name in an authorization request
 *   (OpenID Connect Core 1.0 §3.1.2.1, #628), usually the person's email
 *   address. No bearer value, but personal data: the interaction that offers
 *   it as the identifier step's pre-fill keeps it in the step's personal data,
 *   readable only by the browser that holds the flow cookie, and the log is
 *   held to the same rule.
 * - `authorization_details`: what an agent says it wants to do (#1695). No
 *   secret, but up to 4096 bytes an agent wrote, the id it gives its own session
 *   among them. The authorization endpoint logs the purpose and the task label
 *   of a request it takes, each as a JSON value of its own (ADR-014 §5).
 *
 * Names are matched case-sensitively, as query parameter names are, and in
 * every spelling the route would accept: Fastify's querystring parser
 * percent-DECODES the key before the handler sees it, so a wallet or in-app
 * browser that re-encodes the `redirect_uri` QAuth issued into
 * `?response%5Fcode=…` (or `%5f`, or any other character of the name in its
 * `%XX` form) still lands on `request.query.response_code`, and the return
 * route burns and redeems that code exactly as it would the plain spelling.
 * The censor therefore tolerates a percent-encoded spelling of every character
 * of every listed name (see {@link percentEncodingTolerantPattern}); the plain
 * name is one of those spellings. The value is censored up to the next `&`.
 * Add to this list rather than to `LOG_REDACT_PATHS` when the next bearer
 * value has to ride in a URL.
 *
 * The boot adds to it the response members a loaded upstream OpenID Connect
 * preset's callback reads (#671, {@link censorLoggedQueryParameters}): its
 * `form_post` bounce carries them on to the GET callback in the query, and a
 * provider's own member may hold the person's name. The core names no such
 * member itself: they are the presets' (ADR-018 §3).
 *
 * Every consumer of a request-target that reaches the log must go through
 * {@link redactLoggedUrl}: Fastify's own request/response lines do via the
 * `req` serializer below, and the global error handler
 * (`plugins/error-handler.ts`) does on the plain `url` key of its own lines —
 * a 429 from `@fastify/rate-limit` is thrown from an `onRequest` hook BEFORE the
 * return route runs, so on that line the code is not even spent yet. So does
 * the unknown-route line (`helpers/request-bounds.ts`).
 */
export const LOG_REDACTED_QUERY_PARAMETERS = [
  'code',
  'id_token',
  'access_token',
  'response_code',
  'token',
  'login_hint',
  // The end-session endpoint (#675): the ID token an app sends as a hint
  // carries the person's claims, and logout_hint names the account, as
  // login_hint does.
  'id_token_hint',
  'logout_hint',
  // The mailed pass (#637): it takes one reset or registration start past
  // the per-address send tiers, so its link is a bearer value.
  'pass',
  // The handle of a first-party sign-in round (#647): it belongs in the
  // form body alone (ADR-017 Decision 6), and the endpoint never reads it
  // from a URL, but a client that puts it there does not get it logged.
  'auth_session',
  // The user code `verification_uri_complete` carries to the device
  // code-entry page (#660): until it expires or is used, whoever holds it
  // can approve the device's request as themselves, or be phished with it.
  'user_code',
  // The search box's query (#607): an address, a name or an id someone looked
  // for, or a token pasted where the inspector was meant. The search
  // operations refuse a token, but the request line is logged first.
  'q',
  // The value the admin API's account list filters an attribute by: an email
  // address, a name, or what any other profile field holds.
  'attributeValue',
  // What an agent wrote about its task (#1695).
  'authorization_details',
] as const;

/**
 * Query parameter names this module knows how to spell tolerantly: the RFC
 * 3986 §2.3 unreserved set, which is every character a QAuth query parameter
 * name uses and every character a client may equally send plain or
 * percent-encoded (the two are equivalent by that section, and Fastify treats
 * them so). Kept narrow so the per-character pattern below never has to
 * reason about multi-byte UTF-8 sequences.
 */
const REDACTABLE_QUERY_PARAMETER_NAME = /^[A-Za-z0-9\-._~]+$/;

/**
 * A regular-expression source that matches `name` whether each of its
 * characters arrives plain or percent-encoded, in either hex case: for
 * `response_code`, the spellings `response_code`, `response%5Fcode`,
 * `response%5fcode` and `%72esponse_code` alike.
 *
 * Built character by character — `(?:_|%5[Ff])` for `_`, `(?:r|%72)` for `r` —
 * rather than by decoding the URL first, because the logged URL is kept as the
 * client sent it (see {@link redactLoggedUrl}) and a decoder run over the whole
 * line would rewrite every request to redact one parameter on one route.
 * Only `=` and `&` are NOT tolerated in encoded form, deliberately: the parser
 * splits on the literal separators before it decodes anything, so an encoded
 * `%3D` or `%26` never delimits the parameter it would have named.
 *
 * @param name - a query parameter name from the unreserved set; anything else
 * throws at module load, where a bad entry in
 * {@link LOG_REDACTED_QUERY_PARAMETERS} is found by every test rather than by
 * the first log line that should have been censored.
 */
export function percentEncodingTolerantPattern(name: string): string {
  if (!REDACTABLE_QUERY_PARAMETER_NAME.test(name)) {
    throw new TypeError(
      `Redacted query parameter name ${JSON.stringify(name)} must use only RFC 3986 unreserved characters`
    );
  }

  return Array.from(name)
    .map((character) => {
      // `.` is the one unreserved character with a meaning inside a pattern.
      const literal = character === '.' ? '\\.' : character;
      const hex = character
        .charCodeAt(0)
        .toString(16)
        .toUpperCase()
        .padStart(2, '0');
      const encoded = Array.from(hex)
        .map((digit) =>
          /[A-F]/.test(digit) ? `[${digit}${digit.toLowerCase()}]` : digit
        )
        .join('');

      return `(?:${literal}|%${encoded})`;
    })
    .join('');
}

/**
 * The names the boot added to {@link LOG_REDACTED_QUERY_PARAMETERS}
 * ({@link censorLoggedQueryParameters}), in the order it added them.
 */
const bootRedactedQueryParameters: string[] = [];

/**
 * One regular expression over {@link LOG_REDACTED_QUERY_PARAMETERS} and the
 * names the boot added: the separator, the name (in any spelling
 * {@link percentEncodingTolerantPattern} admits) and the `=` captured (and
 * kept), then everything up to the next `&` (censored).
 *
 * Anchored on the `?` or `&` that precedes the name so `x_response_code=` is
 * left alone, and stopping at `&` so the parameters after the censored one
 * stay readable in the line.
 */
function redactedQueryValuePattern(): RegExp {
  const names = [
    ...LOG_REDACTED_QUERY_PARAMETERS,
    ...bootRedactedQueryParameters,
  ];
  return new RegExp(
    `([?&](?:${names.map(percentEncodingTolerantPattern).join('|')})=)[^&]*`,
    'g'
  );
}

/** Compiled at module load, and again each time the boot adds a name. */
let redactedQueryValues = redactedQueryValuePattern();

/**
 * Censor the values of the query parameters `names` in every logged URL from
 * now on, beside {@link LOG_REDACTED_QUERY_PARAMETERS}: the boot calls it with
 * the response members of the upstream OpenID Connect presets it loaded
 * (#671), which their `form_post` bounce carries in the callback's URL.
 *
 * Only ever adds, for the life of the process: a name censored once stays
 * censored, so a line is never less censored than an earlier one. A name
 * already censored is skipped. Every name is checked first, so a bad one
 * changes nothing.
 *
 * @throws TypeError for a name outside the RFC 3986 unreserved set
 *   ({@link percentEncodingTolerantPattern})
 */
export function censorLoggedQueryParameters(names: Iterable<string>): void {
  const known = new Set<string>([
    ...LOG_REDACTED_QUERY_PARAMETERS,
    ...bootRedactedQueryParameters,
  ]);
  const added: string[] = [];
  for (const name of names) {
    percentEncodingTolerantPattern(name);
    if (known.has(name)) continue;
    known.add(name);
    added.push(name);
  }
  if (added.length === 0) return;
  bootRedactedQueryParameters.push(...added);
  redactedQueryValues = redactedQueryValuePattern();
}

/**
 * An interaction id in a path of the Interaction API (#592, ADR-019 Decision
 * 6): the segment after `/interaction/<version>/`, as in
 * `/interaction/v1-rc.0/<id>/answer`, or after the ceremony page's
 * `/ui/interaction/`, where `/oauth/authorize` sends the browser (#628). The
 * id is a secret: with it the ceremony app's server reads the current step,
 * so it never reaches a log.
 *
 * The handle of a wallet request object, the segment after `/oid4vp/request/`,
 * is censored the same way: whoever holds it can fetch the signed request,
 * with the sign-in's `state` and `nonce`, until it expires.
 *
 * - Matched anywhere in the URL, so a path quoted inside a query value is
 *   censored too, and with each `/` plain or percent-encoded (`%2F`), as a
 *   `return_to` value carries one.
 * - Empty and `.` segments after the version (`//<id>`, `/./<id>`) are
 *   skipped, so the id behind them is censored.
 * - The document path (`openapi.json`) and the reserved wallet prefix
 *   (`wallet/`) are not ids and stay readable.
 */
const SLASH = '(?:/|%2[Ff])';
const INTERACTION_ID_IN_PATH_PATTERN = new RegExp(
  `(${SLASH}(?:interaction${SLASH}v[1-9][0-9]*(?:-rc\\.(?:0|[1-9][0-9]*))?|ui${SLASH}interaction|oid4vp${SLASH}request)${SLASH}(?:\\.?${SLASH})*)` +
    `(?!(?:openapi\\.json|wallet)(?:${SLASH}|[?#&]|$))` +
    `(?:(?!%2[Ff])[^/?#&])+`,
  'g'
);

/**
 * Censor the value of every {@link LOG_REDACTED_QUERY_PARAMETERS} entry in a
 * request URL, and the interaction id of an Interaction API path or the handle
 * of a wallet request object
 * ({@link INTERACTION_ID_IN_PATH_PATTERN}), leaving everything else
 * byte-for-byte as it was — including the spelling of the censored
 * parameter's name, encoded or not.
 *
 * A string rewrite rather than `new URL(...)` round-tripping deliberately: the
 * logged URL is the request-target as the client sent it, and re-serialising it
 * would normalise percent-encoding and case on EVERY request just to redact one
 * parameter on one route.
 *
 * Used by the `req` serializer for Fastify's request/response lines AND by the
 * global error handler for the `url` it logs beside every error, so a thrown
 * 429 / 5xx / validation 400 on the return route carries no more than the
 * request line does.
 *
 * @param url - the raw request-target (`req.url`), path plus query string.
 */
export function redactLoggedUrl(url: string): string {
  const redacted = url
    .replace(redactedQueryValues, `$1${LOG_REDACT_CENSOR}`)
    .replace(INTERACTION_ID_IN_PATH_PATTERN, `$1${LOG_REDACT_CENSOR}`);
  return keepsAnInteractionSegment(redacted) ? LOG_REDACT_CENSOR : redacted;
}

/** An Interaction API, ceremony page or wallet request-object path prefix in a decoded URL, wherever it is. */
const INTERACTION_PREFIX_ANYWHERE =
  /\/(?:interaction\/v[1-9][0-9]*(?:-rc\.(?:0|[1-9][0-9]*))?|ui\/interaction|oid4vp\/request)\//g;

/** The segments an Interaction API path may hold besides the censored id. */
const NAMED_INTERACTION_SEGMENTS: ReadonlySet<string> = new Set([
  '',
  '.',
  '..',
  LOG_REDACT_CENSOR,
  'personal',
  'answer',
  'cancel',
]);

/** How many times {@link percentDecodedForCheck} decodes a URL at most. */
const CHECK_DECODE_PASSES = 4;

/** One `%XX` escape, in either hex case. */
const PERCENT_ESCAPE = /%([0-9A-Fa-f]{2})/g;

/**
 * `url` with every `%XX` escape decoded on its own, as one byte, and again on
 * the result (a `return_to` value may carry its path encoded twice: `%252F`
 * → `%2F` → `/`), until nothing changes or after {@link CHECK_DECODE_PASSES}
 * passes, so the work stays linear in the URL.
 *
 * Never throws: what is not an escape (`%zz`, a lone `%`) is left as it is.
 * `decodeURIComponent` throws on the first malformed escape ANYWHERE in the
 * URL, and a check that fell back to the raw URL then would let one
 * `?x=%zz` keep an id in the clear. Only for the check: the decoded string
 * is never logged.
 */
function percentDecodedForCheck(url: string): string {
  let decoded = url;
  for (let pass = 0; pass < CHECK_DECODE_PASSES; pass += 1) {
    const next = decoded.replace(PERCENT_ESCAPE, (_escape, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16))
    );
    if (next === decoded) break;
    decoded = next;
  }
  return decoded;
}

/**
 * Whether a URL the id censor has seen still names an Interaction API path
 * with a segment it may not show: a spelling the censor does not know, such
 * as a percent-encoded letter (`/%69nteraction/…`), an encoded dot segment
 * (`/%2E/<id>`), a path encoded twice inside a query value, or a `..` that
 * leads to the id. The check reads the URL percent-decoded
 * ({@link percentDecodedForCheck}), as the router and the querystring parser
 * do, whatever else in the URL is malformed. Such a URL is logged as
 * `[Redacted]` whole: only a client that holds the id sends one, and the
 * method and status still say what happened. The document path
 * (`openapi.json`) and the reserved wallet prefix are not ids.
 */
function keepsAnInteractionSegment(url: string): boolean {
  const decoded = percentDecodedForCheck(url);
  // The end of the path a prefix starts. The prefixes come left to right, so
  // one search serves every prefix before it.
  let pathEnd = -1;
  for (const match of decoded.matchAll(INTERACTION_PREFIX_ANYWHERE)) {
    const start = match.index + match[0].length;
    if (pathEnd < start) pathEnd = interactionPathEnd(decoded, start);
    if (namesASegmentItMayNotShow(decoded, start, pathEnd)) return true;
  }
  return false;
}

/** `/`, as `charCodeAt` reads it. */
const SLASH_CODE = 0x2f;

/** What ends the path after an Interaction API prefix for the check. */
const INTERACTION_PATH_END = /[?#&\s]/g;

/** The index of the first {@link INTERACTION_PATH_END} at or after `from`, or the length. */
function interactionPathEnd(decoded: string, from: number): number {
  INTERACTION_PATH_END.lastIndex = from;
  return INTERACTION_PATH_END.exec(decoded)?.index ?? decoded.length;
}

/**
 * Whether the segments of `decoded` from `start` to `end` hold one that is
 * not in {@link NAMED_INTERACTION_SEGMENTS}, unless the first segment that is
 * neither empty nor `.` is the document path or the wallet prefix.
 *
 * Read in place, one segment at a time, and only as far as the answer needs,
 * never by slicing or splitting the rest of the URL: a URL that repeats a
 * prefix such as `/ui/interaction/wallet` thousands of times made that cost
 * the square of its length, about 60 ms for a 16 KB request line, before the
 * realm resolver or any rate limit ran. A prefix that the scan passes is a
 * segment it may not show, so the scan of one prefix never reaches the next,
 * and the whole check reads the URL about once.
 */
function namesASegmentItMayNotShow(
  decoded: string,
  start: number,
  end: number
): boolean {
  let first = true;
  let segmentStart = start;
  for (let index = start; index <= end; index += 1) {
    if (index < end && decoded.charCodeAt(index) !== SLASH_CODE) continue;
    const segment = decoded.slice(segmentStart, index);
    segmentStart = index + 1;
    if (first && segment !== '' && segment !== '.') {
      if (segment === 'openapi.json' || segment === 'wallet') return false;
      first = false;
    }
    if (!NAMED_INTERACTION_SEGMENTS.has(segment)) return true;
  }
  return false;
}

/**
 * The pino `req` serializer: Fastify's default shape with the `url` passed
 * through {@link redactLoggedUrl}.
 *
 * Fastify does not export its default serializer, so the six fields it logs
 * (`method`, `url`, `version`, `host`, `remoteAddress`, `remotePort` — the
 * pino-http shape it inlined) are reproduced here verbatim, and NOTHING else is
 * added: the request log line carries exactly what it carried before #405,
 * minus the one query value. Written defensively against a partial object
 * because `app.log.info({ req })` reaches this serializer too, and a hand-built
 * `req` in a test (or a stray log call) must not throw inside the logger.
 *
 * @param req - the request being logged; a `FastifyRequest` on Fastify's own
 * request/response lines.
 */
export function serializeRequestForLog(req: FastifyRequest): {
  method: string | undefined;
  url: string | undefined;
  version: string | undefined;
  host: string | undefined;
  remoteAddress: string | undefined;
  remotePort: number | undefined;
} {
  const partial = req as Partial<FastifyRequest>;
  const acceptVersion = partial.headers?.['accept-version'];

  return {
    method: partial.method,
    url:
      typeof partial.url === 'string'
        ? redactLoggedUrl(partial.url)
        : partial.url,
    version: typeof acceptVersion === 'string' ? acceptVersion : undefined,
    host: partial.host,
    remoteAddress: partial.ip,
    remotePort: partial.socket?.remotePort,
  };
}

/** What pino's own `err` serializer is willing to treat as an error. */
interface ErrorLike {
  message: string;
  name?: string;
  stack?: string;
  cause?: unknown;
}

function isErrorLike(value: unknown): value is ErrorLike {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as Partial<ErrorLike>).message === 'string'
  );
}

/**
 * drizzle-orm's `DrizzleQueryError`: the SQL that failed and the values bound
 * to its placeholders, which it ALSO spells out in its `message` — `Failed
 * query: <sql>\nparams: <values>` — and, through it, in its `stack`.
 */
interface FailedQueryErrorLike extends ErrorLike {
  query: string;
  params: unknown;
}

function isFailedQueryError(error: ErrorLike): error is FailedQueryErrorLike {
  return (
    'query' in error && typeof error.query === 'string' && 'params' in error
  );
}

/**
 * The `message` and `stack` of one link in a cause chain as they may be
 * logged: a failed query keeps its SQL and loses its bound parameters,
 * everything else is returned untouched.
 */
function loggableMessageAndStack(error: ErrorLike): {
  message: string;
  stack: string;
} {
  const stack = error.stack ?? '';
  if (!isFailedQueryError(error)) {
    return { message: error.message, stack };
  }
  const message = `Failed query: ${error.query}`;
  // The stack opens with the message, so the parameters sit there too. A
  // function replacement, because the SQL may contain `$1`-style sequences
  // that `String#replace` would otherwise interpret.
  return { message, stack: stack.replace(error.message, () => message) };
}

/** The shape Fastify declares for what an `err` serializer returns. */
interface SerializedErrorForLog {
  type: string;
  message: string;
  stack: string;
  [key: string]: unknown;
}

/**
 * The pino `err` serializer: what pino's own produces — `type`, `message` and
 * `stack` with the cause chain appended, the error's own enumerable fields —
 * minus the bound parameters of a failed database query.
 *
 * Every repository INSERT puts the row into the query parameters, and the
 * row is where the secrets live: `user_credentials.credential_data` carries
 * the Argon2id hash of the password just typed, `oauth_clients` the
 * `client_secret_hash`, `api_keys` the `key_hash`, beside the e-mail address
 * or client id the row is keyed by. drizzle-orm builds `DrizzleQueryError`'s
 * message from those parameters, the repositories keep it as the `cause` of
 * the `UniqueConstraintError` they throw (409), and an insert that fails for
 * any other reason reaches the error handler as the `DrizzleQueryError`
 * itself (500). Either way the global error handler logs `{ err }`, and
 * pino's default serializer flattens every message in the cause chain into
 * `err.message` and every stack into `err.stack`. `LOG_REDACT_PATHS` names
 * object keys and cannot reach inside those strings, for the same reason the
 * request `url` has {@link redactLoggedUrl}; `err.params` is dropped as well,
 * since on an unwrapped query error it is an own field and would be copied
 * verbatim.
 *
 * `err.rawPacket` is dropped for the same reason. Node's HTTP parser attaches
 * the bytes it could not parse to its client errors (`HPE_*`), and those
 * bytes are the request as sent: its `Cookie` and `Authorization` headers
 * included. Copied as an own field, a malformed request would put the
 * caller's session cookie or access token in the log.
 *
 * A Redis error's `command` keeps its name only, for the same reason: ioredis
 * puts the arguments of the failed command there, and those are the values
 * written, such as a whole interaction record (#592). The `previousErrors`
 * of a failed `MULTI` are serialized the same way, one by one.
 *
 * A credential insert that fails is the case that matters: it fails AFTER the
 * password was hashed, so its parameters hold a hash that verifies against the
 * person's real password.
 * The SQL text (with its `$n` placeholders) and the PostgreSQL message stay in
 * the line; an operator loses nothing they could not read from the schema.
 *
 * @param err - the value logged under `err`. Typed as Fastify types it, and
 * anything that is not error-like is passed through as pino's own serializer
 * does, so a stray `log.warn({ err: 'text' })` cannot throw inside the logger.
 */
export function serializeErrorForLog(err: Error): SerializedErrorForLog {
  if (!isErrorLike(err)) {
    return err as unknown as SerializedErrorForLog;
  }
  return serializeErrorLike(err, new Set<object>());
}

/**
 * What an error's `command` field may show: the command's name and nothing
 * else.
 *
 * ioredis attaches `command = { name, args }` to every error a command
 * replies with or is aborted by, and `args` are the values sent: the key and
 * the whole value of a `SET`, which for an interaction record is its personal
 * data, `login_hint`, `id_token_hint`, `state`, `nonce` and the browser
 * session's `sid`. Any other shape (a command line as a string, say) is left
 * out, since it may carry its arguments the same way.
 */
function loggableCommand(command: unknown): { name: string } | undefined {
  if (typeof command !== 'object' || command === null) return undefined;
  const { name } = command as { name?: unknown };
  return typeof name === 'string' ? { name } : undefined;
}

/**
 * A list of errors as it may be logged: each error-like entry serialized as
 * {@link serializeErrorLike} serializes the error it hangs from, anything else
 * as it is. An entry already serialized on this call is `[Circular]` rather
 * than copied out raw.
 */
function serializeErrorList(
  entries: readonly unknown[],
  visited: Set<object>
): unknown[] {
  return entries.map((entry) => {
    if (!isErrorLike(entry)) return entry;
    return visited.has(entry)
      ? '[Circular]'
      : serializeErrorLike(entry, visited);
  });
}

/**
 * {@link serializeErrorForLog} for one error. Mirrors pino-std-serializers'
 * `err`: it serializes `AggregateError#errors` into `aggregateErrors` and
 * error-valued fields recursively, so a failed query nested in either place
 * loses its parameters too, instead of being copied out raw. So are the
 * errors in any other list-valued field, such as the `previousErrors` that
 * ioredis gives the `EXECABORT` of a `MULTI` (one per command that failed to
 * queue, each with its own `command`). `visited` (errors already serialized
 * on this call) ends cycles, as pino's `seen` tag does.
 */
function serializeErrorLike(
  err: ErrorLike,
  visited: Set<object>
): SerializedErrorForLog {
  visited.add(err);

  const messages: string[] = [];
  const stacks: string[] = [];
  const chain = new Set<ErrorLike>();
  for (
    let link: unknown = err;
    isErrorLike(link) && !chain.has(link);
    link = link.cause
  ) {
    chain.add(link);
    const { message, stack } = loggableMessageAndStack(link);
    messages.push(message);
    stacks.push(stack);
  }

  const errors = (err as { errors?: unknown }).errors;
  const fields: Record<string, unknown> = {};
  if (Array.isArray(errors)) {
    fields['aggregateErrors'] = serializeErrorList(errors, visited);
  }
  for (const [key, value] of Object.entries(err)) {
    // `cause` is already folded into `message` and `stack`; `errors` into
    // `aggregateErrors`; a failed query's `params` are the secret, and so are
    // the raw request bytes a parser error carries in `rawPacket`.
    if (
      key === 'cause' ||
      key === 'rawPacket' ||
      (key === 'errors' && Array.isArray(errors)) ||
      (key === 'params' && isFailedQueryError(err))
    ) {
      continue;
    }
    // A Redis command's arguments are the values it wrote.
    if (key === 'command') {
      const command = loggableCommand(value);
      if (command !== undefined) fields[key] = command;
      continue;
    }
    if (isErrorLike(value)) {
      if (!visited.has(value)) {
        fields[key] = serializeErrorLike(value, visited);
      }
      continue;
    }
    fields[key] = Array.isArray(value)
      ? serializeErrorList(value, visited)
      : value;
  }

  return {
    ...fields,
    type:
      typeof err.constructor === 'function'
        ? err.constructor.name
        : (err.name ?? 'Error'),
    message: messages.join(': '),
    stack: stacks.join('\ncaused by: '),
  };
}

type ObservabilityEnvSubset = Pick<
  typeof Env,
  'LOG_LEVEL' | 'LOG_PRETTY' | 'NODE_ENV'
>;

/**
 * Build the pino logger options for the Fastify server.
 *
 * Honours `LOG_LEVEL`, always redacts secrets — by path through pino's
 * `redact`, inside the request `url` through the `req` serializer, and inside
 * a failed query's message through the `err` serializer — and, only when
 * `LOG_PRETTY` is enabled and not running in production, routes output through
 * `pino-pretty` for human-readable local development. Production emits
 * structured JSON for log shippers.
 *
 * `pino-pretty` formats in this process, not as a pino transport: a transport
 * runs in a worker thread, from files a bundle does not have. It is loaded
 * only when it is used, and only the development build holds it: the image
 * does not (`external` in project.json).
 *
 * Only `req` and `err` are overridden: Fastify merges these serializers OVER
 * its defaults, so `res` keeps theirs.
 *
 * @param env - Validated environment configuration.
 * @returns A pino logger options object for `Fastify({ logger })`.
 */
export function buildLoggerOptions(
  env: ObservabilityEnvSubset
): FastifyServerOptions['logger'] {
  const usePretty = env.LOG_PRETTY && env.NODE_ENV !== 'production';

  return {
    level: env.LOG_LEVEL,
    redact: {
      paths: [...LOG_REDACT_PATHS],
      censor: LOG_REDACT_CENSOR,
    },
    serializers: {
      req: serializeRequestForLog,
      err: serializeErrorForLog,
    },
    ...(usePretty
      ? {
          stream: (require('pino-pretty') as typeof PinoPretty)({
            colorize: true,
            translateTime: 'SYS:standard',
            ignore: 'pid,hostname',
            // Written at once, so a boot that fails prints why before it exits.
            sync: true,
          }),
        }
      : {}),
  };
}
