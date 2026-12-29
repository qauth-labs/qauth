import { randomBytes, timingSafeEqual } from 'node:crypto';

import {
  type AuthorizationServerMetadata,
  codeChallengeS256,
  type FetchLike,
  generateCodeVerifier,
} from '@qauth-labs/node';

import type { FlowTestFailure } from '../components/flow-test-errors';
import {
  FLOW_TEST_RUN_TTL_SECONDS,
  type FlowTestRun,
  type FlowTestRunClient,
  type FlowTestRuns,
  flowTestRuns,
  type FlowTestStep,
} from './flow-test-runs';
import { isOwnOriginPost, type Logger, portalLogger } from './portal-auth';

/**
 * THE FLOW TEST CONSOLE'S SERVER (#715; ADR-020 §3, ADR-008, ADR-019
 * Decision 11).
 *
 * The console runs a real authorization code flow with PKCE (S256) against
 * one of the developer's own clients, a step at a time, and shows the
 * realm's answers. The portal's server is the client in it:
 *
 * 1. **Start** ({@link FlowTestConsole.start}). The client and the realm are
 *    read from the developer API with the developer's own token, and the run
 *    is refused unless the client may run here ({@link admitClient}): its
 *    effective environment is one the realm lets the console run
 *    (`flowTestEnvironments`: never a live realm's production client, whose
 *    tokens that realm's resource servers accept), it is turned on, takes the
 *    authorization code grant, authenticates with no secret or a client
 *    secret, and lists the console's redirect URI. The `state` and the code
 *    verifier are made here and kept in the run, beside the portal session
 *    (`flow-test-runs.ts`); the page gets the authorization request to send
 *    the browser to, which carries `state` and the code challenge only.
 * 2. **Callback** ({@link FlowTestConsole.callback}): the realm sends the
 *    browser to `/flow-test/callback`. The answer must carry the run's
 *    `state` and the realm's issuer as `iss` (rfc9207@rfc9207 §2.4), or the
 *    run stops and its code is never used. The code stays in the run, and
 *    the browser goes on to `/flow-test` with nothing in its address.
 * 3. **Exchange** ({@link FlowTestConsole.exchange}): the code and the
 *    verifier leave the run and go to the realm's token endpoint once, with
 *    the client secret the developer pasted for this run, which is used for
 *    that one request and never kept or logged. The client and the realm are
 *    checked again first. The token response goes to the page, which decodes
 *    its tokens in the browser; nothing of it is kept.
 *
 * The environment rule is the auth server's (`GET /developer/v1-rc.1/realm`,
 * `flowTestEnvironments`); the effective environment is the client's, as the
 * developer API resolves it. This server enforces both on every start and
 * every exchange: the page only shows them.
 *
 * No log line holds a code, a `state`, a verifier, a secret or a token: a
 * stopped run logs its stage and its error code alone.
 */

/** Where the realm sends the browser back with the code. */
export const FLOW_TEST_CALLBACK_PATH = '/flow-test/callback';

/** The console's page. */
export const FLOW_TEST_PATH = '/flow-test';

/** The longest `error_description` of the realm the page shows. */
const DESCRIPTION_MAX = 300;

/** The longest token endpoint answer read, in bytes. */
const TOKEN_RESPONSE_MAX_BYTES = 64 * 1024;

/** How long the token request may take. */
const TOKEN_REQUEST_TIMEOUT_MS = 10_000;

/** An OAuth error code: printable ASCII without `"` and `\` (rfc6749@rfc6749 §5.2). */
const OAUTH_ERROR_CODE = /^[\x20\x21\x23-\x5B\x5D-\x7E]{1,64}$/;

/** A scope token (rfc6749@rfc6749 §3.3). */
export const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]{1,200}$/;

/** The most scopes a run asks for. */
export const FLOW_TEST_SCOPES_MAX = 50;

/** The client authentication methods the console can run. */
const RUNNABLE_AUTH_METHODS: ReadonlySet<string> = new Set([
  'none',
  'client_secret_basic',
  'client_secret_post',
]);

/** The longest client secret the console takes. */
export const FLOW_TEST_SECRET_MAX = 512;

/** A client as the console reads it from the developer API. */
export interface FlowTestClient {
  /** The row's UUID: the developer API's `{clientId}`. */
  readonly id: string;
  /** The OAuth `client_id`. */
  readonly clientId: string;
  readonly name: string;
  readonly redirectUris: readonly string[];
  readonly scopes: readonly string[];
  readonly grantTypes: readonly string[];
  readonly responseTypes: readonly string[];
  readonly tokenEndpointAuthMethod: string;
  readonly enabled: boolean;
  readonly suspended: boolean;
  /** The effective environment (ADR-008), as the auth server resolves it. */
  readonly environment: string;
}

/** The realm as the developer API describes it (`GET /developer/v1-rc.1/realm`). */
export interface FlowTestRealm {
  readonly name: string;
  readonly issuer: string;
  readonly environmentCeiling: string;
  /** Whether the realm is a paired sandbox (ADR-019 Decision 11). */
  readonly sandbox: boolean;
  /** The other realm of the pair, or `null`. */
  readonly pairedRealm: {
    readonly name: string;
    readonly issuer: string | null;
  } | null;
  /** The effective environments whose clients the console runs in this realm. */
  readonly flowTestEnvironments: readonly string[];
}

/** An answer of the developer API: the value, or why there is none. */
export type DeveloperApiAnswer<T> =
  | { readonly ok: true; readonly data: T }
  | {
      readonly ok: false;
      /** `unauthenticated` (401), `not_found` (404), or `unavailable` for every other failure. */
      readonly reason: 'unauthenticated' | 'not_found' | 'unavailable';
    };

/** The two reads of the developer API the console needs, with the developer's token. */
export interface FlowTestDeveloperApi {
  realm(): Promise<DeveloperApiAnswer<FlowTestRealm>>;
  client(id: string): Promise<DeveloperApiAnswer<FlowTestClient>>;
}

/** What the page shows of a run: never its code, its verifier or a token. */
export interface FlowTestRunView {
  readonly client: FlowTestRunClient;
  readonly scope: string;
  readonly issuer: string;
  readonly redirectUri: string;
  /** The authorization request the browser is sent to. */
  readonly authorizationUrl: string;
  /** Its parameters, for the page to list. */
  readonly parameters: readonly {
    readonly name: string;
    readonly value: string;
  }[];
  readonly step: FlowTestStep;
  /**
   * The checks of the realm's answer, once it came back with a code: `state`
   * matched, and `iss` matched or the realm does not send it.
   */
  readonly checks: {
    readonly state: 'matched';
    readonly iss: 'matched' | 'not-sent';
  } | null;
  readonly failure: FlowTestFailure | null;
  /** Whether the exchange needs a client secret pasted for this run. */
  readonly needsSecret: boolean;
  /** Unix seconds. */
  readonly expiresAt: number;
}

/** A member of the token response the page shows: its top-level strings, numbers and booleans. */
export type TokenResponseMember = string | number | boolean;

/** The answers of {@link FlowTestConsole.start}. */
export type FlowTestStartAnswer =
  | { readonly kind: 'unauthenticated' }
  | { readonly kind: 'forbidden' }
  | { readonly kind: 'refused'; readonly failure: FlowTestFailure }
  | { readonly kind: 'started'; readonly run: FlowTestRunView };

/** The answers of {@link FlowTestConsole.exchange}. */
export type FlowTestExchangeAnswer =
  | { readonly kind: 'unauthenticated' }
  | { readonly kind: 'forbidden' }
  /** No run waits with a code: it never started, expired, stopped or was exchanged. */
  | { readonly kind: 'no-code'; readonly run: FlowTestRunView | null }
  /** A confidential client, and no secret: the run still waits, its code unused. */
  | { readonly kind: 'needs-secret'; readonly run: FlowTestRunView }
  | { readonly kind: 'failed'; readonly run: FlowTestRunView }
  | {
      readonly kind: 'exchanged';
      readonly run: FlowTestRunView;
      /** The token response's members, sent to this page once and kept nowhere. */
      readonly response: Readonly<Record<string, TokenResponseMember>>;
    };

export interface FlowTestConsoleOptions {
  /** The issuer of the realm the portal signs in to (`PORTAL_ISSUER`). */
  readonly issuer: string;
  /** The portal's public origin (`PORTAL_URL`): the callback is on it. */
  readonly publicOrigin: string;
  /** The realm's discovery document, cached (`@qauth-labs/node`'s `client.metadata()`). */
  readonly metadata: () => Promise<AuthorizationServerMetadata>;
  /** The id of the live portal session a request's cookie names, or `undefined`. */
  readonly sessionId: (request: Request) => Promise<string | undefined>;
  readonly runs?: FlowTestRuns;
  /** What the token request is sent with; the platform's `fetch` by default. */
  readonly fetch?: FetchLike;
  /** The time in Unix seconds. */
  readonly now?: () => number;
  readonly log?: Logger;
}

export interface FlowTestConsole {
  /** The redirect URI a client lists for the console: `<PORTAL_URL>/flow-test/callback`. */
  readonly callbackUrl: string;
  /** The current run of the request's session, as the page shows it. */
  view(request: Request): Promise<FlowTestRunView | null>;
  /** Start a run of `clientId` with `scopes`; it replaces the session's last run. */
  start(
    request: Request,
    api: FlowTestDeveloperApi,
    input: { readonly clientId: string; readonly scopes: readonly string[] }
  ): Promise<FlowTestStartAnswer>;
  /** `GET /flow-test/callback`: the realm's answer checked and kept, the browser sent to the page. */
  callback(request: Request): Promise<Response>;
  /** Exchange the run's code, with `secret` for a confidential client. */
  exchange(
    request: Request,
    api: FlowTestDeveloperApi,
    secret: string | undefined
  ): Promise<FlowTestExchangeAnswer>;
  /** Drop the session's run. */
  discard(
    request: Request
  ): Promise<'discarded' | 'unauthenticated' | 'forbidden'>;
}

/**
 * Whether `client` may run in the console in `realm`, with `scopes`, for
 * `callbackUrl`: `undefined` when it may, or the first refusal. The
 * environment rule comes first: no change of the client's settings in a live
 * realm lifts it.
 */
export function admitClient(
  client: FlowTestClient,
  realm: FlowTestRealm,
  callbackUrl: string,
  scopes: readonly string[] = []
): FlowTestFailure | undefined {
  const refuse = (error: string): FlowTestFailure => ({
    stage: 'console',
    error,
  });
  if (!realm.flowTestEnvironments.includes(client.environment)) {
    return refuse('environment_refused');
  }
  if (!client.enabled || client.suspended) return refuse('client_disabled');
  if (
    !client.grantTypes.includes('authorization_code') ||
    !client.responseTypes.includes('code')
  ) {
    return refuse('grant_missing');
  }
  if (!RUNNABLE_AUTH_METHODS.has(client.tokenEndpointAuthMethod)) {
    return refuse('client_authentication_unsupported');
  }
  if (!client.redirectUris.includes(callbackUrl))
    return refuse('redirect_uri_missing');
  if (scopes.some((scope) => !client.scopes.includes(scope))) {
    return refuse('scope_not_registered');
  }
  return undefined;
}

/** 32 random bytes as base64url: a `state` no one guesses. */
function randomState(): string {
  return randomBytes(32).toString('base64url');
}

/** Whether two strings are equal, compared in constant time for equal lengths. */
function sameText(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  return left.length === right.length && timingSafeEqual(left, right);
}

/** A `303` to `location`, never cached. */
function seeOther(location: string): Response {
  return new Response(null, {
    status: 303,
    headers: {
      location,
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    },
  });
}

/** A value `application/x-www-form-urlencoded` (rfc6749@rfc6749 §2.3.1, Appendix B). */
function formEncoded(value: string): string {
  return new URLSearchParams([['v', value]]).toString().slice(2);
}

/** The realm's `error_description`, cut to what the page shows; only printable text. */
function descriptionOf(value: unknown): string | undefined {
  if (typeof value !== 'string' || value === '') return undefined;
  const printable = value.replace(/[^\x20-\x7E]/g, '');
  return printable === '' ? undefined : printable.slice(0, DESCRIPTION_MAX);
}

/** The run as the page shows it. */
function viewOf(run: FlowTestRun): FlowTestRunView {
  const parameters = [...new URL(run.authorizationUrl).searchParams].map(
    ([name, value]) => ({
      name,
      value,
    })
  );
  const answered =
    run.step === 'code_received' ||
    run.step === 'exchanging' ||
    run.step === 'finished';
  return {
    client: run.client,
    scope: run.scope,
    issuer: run.issuer,
    redirectUri: run.redirectUri,
    authorizationUrl: run.authorizationUrl,
    parameters,
    step: run.step,
    checks: answered
      ? { state: 'matched', iss: run.issChecked ? 'matched' : 'not-sent' }
      : null,
    failure: run.failure ?? null,
    needsSecret: run.client.authMethod !== 'none',
    expiresAt: run.expiresAt,
  };
}

/** The console's server, as `options` configure it. */
export function createFlowTestConsole(
  options: FlowTestConsoleOptions
): FlowTestConsole {
  const runs = options.runs ?? flowTestRuns;
  const log = options.log ?? portalLogger;
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const send: FetchLike =
    options.fetch ?? ((input, init) => fetch(input, init));
  const callbackUrl = `${options.publicOrigin}${FLOW_TEST_CALLBACK_PATH}`;

  /** Stop `run` with `failure`: its code and verifier go, and the stage and error are logged. */
  function fail(run: FlowTestRun, failure: FlowTestFailure): void {
    run.step = 'failed';
    run.code = undefined;
    run.codeVerifier = undefined;
    run.failure = failure;
    log('warn', 'a flow test run stopped', {
      stage: failure.stage,
      error: failure.error,
    });
  }

  /** The client and the realm, read together; a failure of either as the console names it. */
  async function readClientAndRealm(
    api: FlowTestDeveloperApi,
    clientId: string
  ): Promise<
    | { ok: true; client: FlowTestClient; realm: FlowTestRealm }
    | { ok: false; unauthenticated: true }
    | { ok: false; unauthenticated: false; failure: FlowTestFailure }
  > {
    const [client, realm] = await Promise.all([
      api.client(clientId),
      api.realm(),
    ]);
    for (const answer of [client, realm]) {
      if (!answer.ok && answer.reason === 'unauthenticated') {
        return { ok: false, unauthenticated: true };
      }
    }
    if (!client.ok) {
      return {
        ok: false,
        unauthenticated: false,
        failure: {
          stage: 'console',
          error:
            client.reason === 'not_found'
              ? 'client_not_found'
              : 'realm_unavailable',
        },
      };
    }
    if (!realm.ok) {
      return {
        ok: false,
        unauthenticated: false,
        failure: { stage: 'console', error: 'realm_unavailable' },
      };
    }
    // The developer API's realm must be the realm the portal signs in to, and
    // whose authorization endpoint the run uses: another one's rule would
    // judge a client of the wrong realm.
    if (realm.data.issuer !== options.issuer) {
      return {
        ok: false,
        unauthenticated: false,
        failure: { stage: 'console', error: 'realm_mismatch' },
      };
    }
    return { ok: true, client: client.data, realm: realm.data };
  }

  return {
    callbackUrl,

    async view(request) {
      const sessionId = await options.sessionId(request);
      if (sessionId === undefined) return null;
      const run = runs.get(sessionId);
      return run === undefined ? null : viewOf(run);
    },

    async start(request, api, input) {
      if (!isOwnOriginPost(request, options.publicOrigin))
        return { kind: 'forbidden' };
      const sessionId = await options.sessionId(request);
      if (sessionId === undefined) return { kind: 'unauthenticated' };

      const read = await readClientAndRealm(api, input.clientId);
      if (!read.ok) {
        if (read.unauthenticated) return { kind: 'unauthenticated' };
        log('warn', 'a flow test run was refused', {
          error: read.failure.error,
        });
        return { kind: 'refused', failure: read.failure };
      }
      const { client, realm } = read;
      const refusal = admitClient(client, realm, callbackUrl, input.scopes);
      if (refusal !== undefined) {
        log('warn', 'a flow test run was refused', { error: refusal.error });
        return { kind: 'refused', failure: refusal };
      }

      let metadata: AuthorizationServerMetadata;
      try {
        metadata = await options.metadata();
      } catch {
        return {
          kind: 'refused',
          failure: { stage: 'console', error: 'realm_unavailable' },
        };
      }

      const state = randomState();
      const codeVerifier = generateCodeVerifier();
      const authorization = new URL(metadata.authorization_endpoint);
      const parameters: [string, string][] = [
        ['response_type', 'code'],
        ['client_id', client.clientId],
        ['redirect_uri', callbackUrl],
        ...(input.scopes.length > 0
          ? [['scope', input.scopes.join(' ')] as [string, string]]
          : []),
        ['state', state],
        ['code_challenge', await codeChallengeS256(codeVerifier)],
        ['code_challenge_method', 'S256'],
      ];
      for (const [name, value] of parameters)
        authorization.searchParams.set(name, value);

      const startedAt = now();
      const run: FlowTestRun = {
        client: {
          id: client.id,
          clientId: client.clientId,
          name: client.name,
          authMethod:
            client.tokenEndpointAuthMethod as FlowTestRunClient['authMethod'],
          environment: client.environment,
        },
        scope: input.scopes.join(' '),
        issuer: metadata.issuer,
        issRequired:
          metadata.authorization_response_iss_parameter_supported === true,
        tokenEndpoint: metadata.token_endpoint,
        redirectUri: callbackUrl,
        authorizationUrl: authorization.href,
        state,
        startedAt,
        expiresAt: startedAt + FLOW_TEST_RUN_TTL_SECONDS,
        step: 'authorizing',
        codeVerifier,
        code: undefined,
        issChecked: false,
        failure: undefined,
      };
      runs.set(sessionId, run);
      return { kind: 'started', run: viewOf(run) };
    },

    async callback(request) {
      const sessionId = await options.sessionId(request);
      const run = sessionId === undefined ? undefined : runs.get(sessionId);
      if (run === undefined || run.step !== 'authorizing') {
        log('warn', 'a flow test answer came back with no run waiting');
        return seeOther(`${FLOW_TEST_PATH}?returned=no_run`);
      }
      const query = new URL(request.url).searchParams;

      // The answer must be the one to this run's request: its state first,
      // so nothing else of a forged answer is read.
      if (!sameText(query.get('state') ?? '', run.state)) {
        fail(run, { stage: 'callback', error: 'state_mismatch' });
        return seeOther(FLOW_TEST_PATH);
      }
      // Then the issuer (rfc9207@rfc9207 §2.4): an answer naming another
      // one, or none from a realm that names itself, is rejected, an error
      // answer included, whose error then never reaches the page.
      const iss = query.get('iss');
      if (iss === null) {
        if (run.issRequired) {
          fail(run, { stage: 'callback', error: 'iss_missing' });
          return seeOther(FLOW_TEST_PATH);
        }
      } else if (iss !== run.issuer) {
        fail(run, { stage: 'callback', error: 'iss_mismatch' });
        return seeOther(FLOW_TEST_PATH);
      }
      run.issChecked = iss !== null;

      const error = query.get('error');
      if (error !== null) {
        const description = descriptionOf(query.get('error_description'));
        fail(run, {
          stage: 'authorization',
          error: OAUTH_ERROR_CODE.test(error) ? error : 'invalid_request',
          ...(description === undefined ? {} : { description }),
        });
        return seeOther(FLOW_TEST_PATH);
      }
      const code = query.get('code');
      if (code === null || code === '') {
        fail(run, { stage: 'callback', error: 'code_missing' });
        return seeOther(FLOW_TEST_PATH);
      }
      run.code = code;
      run.step = 'code_received';
      return seeOther(FLOW_TEST_PATH);
    },

    async exchange(request, api, secret) {
      if (!isOwnOriginPost(request, options.publicOrigin))
        return { kind: 'forbidden' };
      const sessionId = await options.sessionId(request);
      if (sessionId === undefined) return { kind: 'unauthenticated' };
      const run = runs.get(sessionId);
      if (run === undefined) return { kind: 'no-code', run: null };
      if (
        run.step !== 'code_received' ||
        run.code === undefined ||
        run.codeVerifier === undefined
      ) {
        return { kind: 'no-code', run: viewOf(run) };
      }
      const confidential = run.client.authMethod !== 'none';
      const pasted = secret ?? '';
      if (confidential && pasted === '')
        return { kind: 'needs-secret', run: viewOf(run) };

      // The code and the verifier leave the run before anything is awaited,
      // so a second exchange finds neither: each is sent once.
      const { code, codeVerifier } = run;
      run.step = 'exchanging';
      run.code = undefined;
      run.codeVerifier = undefined;

      // The client and the realm are checked again: the rule holds at the
      // exchange, where the tokens are made, whatever changed since the start.
      const read = await readClientAndRealm(api, run.client.id);
      if (!read.ok) {
        if (read.unauthenticated) {
          fail(run, { stage: 'console', error: 'realm_unavailable' });
          return { kind: 'unauthenticated' };
        }
        fail(run, read.failure);
        return { kind: 'failed', run: viewOf(run) };
      }
      const refusal = admitClient(read.client, read.realm, callbackUrl);
      if (refusal !== undefined) {
        fail(run, refusal);
        return { kind: 'failed', run: viewOf(run) };
      }
      if (read.client.clientId !== run.client.clientId) {
        fail(run, { stage: 'console', error: 'client_not_found' });
        return { kind: 'failed', run: viewOf(run) };
      }

      const body = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: run.redirectUri,
        code_verifier: codeVerifier,
      });
      const headers: Record<string, string> = {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      };
      if (run.client.authMethod === 'client_secret_basic') {
        // rfc6749@rfc6749 §2.3.1: each part form-encoded, then Basic.
        const credentials = `${formEncoded(run.client.clientId)}:${formEncoded(pasted)}`;
        headers['authorization'] =
          `Basic ${Buffer.from(credentials, 'utf8').toString('base64')}`;
      } else {
        body.set('client_id', run.client.clientId);
        if (run.client.authMethod === 'client_secret_post')
          body.set('client_secret', pasted);
      }

      let answer: Response;
      try {
        answer = await send(run.tokenEndpoint, {
          method: 'POST',
          headers,
          body: body.toString(),
          redirect: 'manual',
          signal: AbortSignal.timeout(TOKEN_REQUEST_TIMEOUT_MS),
        });
      } catch {
        fail(run, { stage: 'token', error: 'token_unreachable' });
        return { kind: 'failed', run: viewOf(run) };
      }

      const parsed = await readJsonObject(answer);
      if (!answer.ok) {
        const error = parsed?.['error'];
        if (typeof error === 'string' && OAUTH_ERROR_CODE.test(error)) {
          const description = descriptionOf(parsed?.['error_description']);
          fail(run, {
            stage: 'token',
            error,
            ...(description === undefined ? {} : { description }),
          });
        } else {
          fail(run, { stage: 'token', error: 'token_unreadable' });
        }
        return { kind: 'failed', run: viewOf(run) };
      }
      if (
        parsed === undefined ||
        typeof parsed['access_token'] !== 'string' ||
        typeof parsed['token_type'] !== 'string'
      ) {
        fail(run, { stage: 'token', error: 'token_unreadable' });
        return { kind: 'failed', run: viewOf(run) };
      }
      const response: Record<string, TokenResponseMember> = {};
      for (const [name, value] of Object.entries(parsed)) {
        if (
          typeof value === 'string' ||
          typeof value === 'number' ||
          typeof value === 'boolean'
        ) {
          response[name] = value;
        }
      }
      run.step = 'finished';
      return { kind: 'exchanged', run: viewOf(run), response };
    },

    async discard(request) {
      if (!isOwnOriginPost(request, options.publicOrigin)) return 'forbidden';
      const sessionId = await options.sessionId(request);
      if (sessionId === undefined) return 'unauthenticated';
      runs.drop(sessionId);
      return 'discarded';
    },
  };
}

/** The JSON object an answer holds, read up to its limit, or `undefined`. */
async function readJsonObject(
  answer: Response
): Promise<Record<string, unknown> | undefined> {
  const reader = answer.body?.getReader();
  if (reader === undefined) return undefined;
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > TOKEN_RESPONSE_MAX_BYTES) {
        await reader.cancel();
        return undefined;
      }
      chunks.push(value);
    }
  } catch {
    return undefined;
  }
  try {
    const value: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    return typeof value === 'object' && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

// ── The developer API's two reads ──────────────────────────────────────────

const strings = (value: unknown): string[] | undefined =>
  Array.isArray(value) && value.every((item) => typeof item === 'string')
    ? (value as string[])
    : undefined;

/** A client of the developer API's representation, or `undefined` when it is not one. */
export function flowTestClientOf(wire: unknown): FlowTestClient | undefined {
  if (typeof wire !== 'object' || wire === null) return undefined;
  const w = wire as Record<string, unknown>;
  const redirectUris = strings(w['redirect_uris']);
  const scopes = strings(w['scopes']);
  const grantTypes = strings(w['grant_types']);
  const responseTypes = strings(w['response_types']);
  if (
    typeof w['id'] !== 'string' ||
    typeof w['client_id'] !== 'string' ||
    typeof w['client_name'] !== 'string' ||
    typeof w['token_endpoint_auth_method'] !== 'string' ||
    typeof w['enabled'] !== 'boolean' ||
    typeof w['environment'] !== 'string' ||
    redirectUris === undefined ||
    scopes === undefined ||
    grantTypes === undefined ||
    responseTypes === undefined
  ) {
    return undefined;
  }
  return {
    id: w['id'],
    clientId: w['client_id'],
    name: w['client_name'],
    redirectUris,
    scopes,
    grantTypes,
    responseTypes,
    tokenEndpointAuthMethod: w['token_endpoint_auth_method'],
    enabled: w['enabled'],
    // An auth server that predates the operator's switch has none: not suspended.
    suspended: w['suspended'] === true,
    environment: w['environment'],
  };
}

/** The realm of `GET /developer/v1-rc.1/realm`, or `undefined` when the answer is not one. */
export function flowTestRealmOf(wire: unknown): FlowTestRealm | undefined {
  if (typeof wire !== 'object' || wire === null) return undefined;
  const w = wire as Record<string, unknown>;
  const environments = strings(w['flowTestEnvironments']);
  const paired = w['pairedRealm'];
  let pairedRealm: FlowTestRealm['pairedRealm'];
  if (paired === null) {
    pairedRealm = null;
  } else if (
    typeof paired === 'object' &&
    typeof (paired as Record<string, unknown>)['name'] === 'string'
  ) {
    const issuer = (paired as Record<string, unknown>)['issuer'];
    pairedRealm = {
      name: (paired as Record<string, string>)['name'] as string,
      issuer: typeof issuer === 'string' ? issuer : null,
    };
  } else {
    return undefined;
  }
  if (
    typeof w['name'] !== 'string' ||
    typeof w['issuer'] !== 'string' ||
    typeof w['environmentCeiling'] !== 'string' ||
    typeof w['sandbox'] !== 'boolean' ||
    environments === undefined
  ) {
    return undefined;
  }
  return {
    name: w['name'],
    issuer: w['issuer'],
    environmentCeiling: w['environmentCeiling'],
    sandbox: w['sandbox'],
    pairedRealm,
    flowTestEnvironments: environments,
  };
}

/** Where the developer API is served. */
const DEVELOPER_API = '/developer/v1-rc.1';

/**
 * The console's two reads, sent with `send` to the developer API at
 * `baseUrl` with the developer's `accessToken`. A 401 is `unauthenticated`, a
 * 404 `not_found`, and every other failure, an answer that is not the
 * representation included, `unavailable`.
 */
export function developerApiOver(
  send: FetchLike,
  baseUrl: string,
  accessToken: string,
  headers: Readonly<Record<string, string>> = {}
): FlowTestDeveloperApi {
  async function read<T>(
    path: string,
    parse: (wire: unknown) => T | undefined
  ): Promise<DeveloperApiAnswer<T>> {
    let answer: Response;
    try {
      answer = await send(`${baseUrl}${DEVELOPER_API}${path}`, {
        method: 'GET',
        headers: {
          ...headers,
          authorization: `Bearer ${accessToken}`,
          accept: 'application/json',
        },
        redirect: 'manual',
      });
    } catch {
      return { ok: false, reason: 'unavailable' };
    }
    if (answer.status === 401) return { ok: false, reason: 'unauthenticated' };
    if (answer.status === 404) return { ok: false, reason: 'not_found' };
    if (!answer.ok) return { ok: false, reason: 'unavailable' };
    let wire: unknown;
    try {
      wire = await answer.json();
    } catch {
      return { ok: false, reason: 'unavailable' };
    }
    const data = parse(wire);
    return data === undefined
      ? { ok: false, reason: 'unavailable' }
      : { ok: true, data };
  }
  return {
    realm: () => read('/realm', flowTestRealmOf),
    client: (id) =>
      read(`/clients/${encodeURIComponent(id)}`, flowTestClientOf),
  };
}
