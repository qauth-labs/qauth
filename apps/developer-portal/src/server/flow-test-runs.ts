import type { FlowTestFailure } from '../components/flow-test-errors';

/**
 * THE FLOW TEST CONSOLE'S RUNS (#715), kept on the portal's server beside the
 * developer's session: one run per portal session at a time, a new one in
 * place of the last.
 *
 * A run holds what the browser must never see or carry: the PKCE
 * `code_verifier` (rfc7636@rfc7636 §4.1), the `state` it sent, and once the
 * realm answers, the authorization code until it is exchanged. None of it is
 * ever in a portal URL, a page or a log line, and the store keeps it only in
 * this process's memory:
 *
 * - a run is found only by the id of a live portal session, which the
 *   session cookie names and the session store vouches for;
 * - it lasts {@link FLOW_TEST_RUN_TTL_SECONDS} from its start, then is gone;
 * - it is dropped when its session signs out or is replaced by a new sign-in
 *   (`portal-auth.ts`);
 * - the code and the verifier leave it as the exchange starts, so neither is
 *   ever sent twice; the tokens the exchange gets are never put in it.
 *
 * A portal of more than one instance already needs sticky sessions
 * (README): a run lives where its session does.
 */

/** How long a run waits, from its start, for the realm's answer and the exchange. */
export const FLOW_TEST_RUN_TTL_SECONDS = 600;

/** The most runs kept at once: past it the oldest is dropped, so the store's memory is bounded. */
export const FLOW_TEST_RUNS_MAX = 10_000;

/** Where a run is. */
export type FlowTestStep =
  /** The request is built; the browser is on its way to the realm, or about to go. */
  | 'authorizing'
  /** The realm answered with a code, and `state` and `iss` were checked. */
  | 'code_received'
  /** The exchange started: the code and the verifier left the run. */
  | 'exchanging'
  /** The exchange answered tokens, which went to the page once. */
  | 'finished'
  /** The run stopped: `failure` says where and why. */
  | 'failed';

/** The client a run tests, as the page names it. */
export interface FlowTestRunClient {
  /** The developer API's id of the client: its row's UUID. */
  readonly id: string;
  /** Its OAuth `client_id`. */
  readonly clientId: string;
  readonly name: string;
  /** How it authenticates at the token endpoint: `none`, `client_secret_basic` or `client_secret_post`. */
  readonly authMethod: 'none' | 'client_secret_basic' | 'client_secret_post';
  /** Its effective environment (ADR-008) when the run started. */
  readonly environment: string;
}

/** One run of the console. */
export interface FlowTestRun {
  readonly client: FlowTestRunClient;
  /** The scopes asked for, space-separated (rfc6749@rfc6749 §3.3); empty for none. */
  readonly scope: string;
  /** The issuer the request went to: `iss` of the answer must be it (rfc9207@rfc9207 §2.4). */
  readonly issuer: string;
  /** Whether the realm says it sends `iss` in every authorization answer. */
  readonly issRequired: boolean;
  /** The realm's token endpoint, from its discovery document. */
  readonly tokenEndpoint: string;
  /** The redirect URI the request named: the console's callback. */
  readonly redirectUri: string;
  /** The authorization request, as the browser is sent to it. */
  readonly authorizationUrl: string;
  readonly state: string;
  /** Unix seconds. */
  readonly startedAt: number;
  readonly expiresAt: number;
  step: FlowTestStep;
  /** Never sent anywhere but the realm's token endpoint, once. Gone once the exchange starts. */
  codeVerifier: string | undefined;
  /** The code the realm answered, until the exchange starts. */
  code: string | undefined;
  /** Whether the answer named the issuer (`true`), or the realm does not send it (`false`). */
  issChecked: boolean;
  failure: FlowTestFailure | undefined;
}

export interface FlowTestRuns {
  /** The run of session `sessionId`, unless it expired. */
  get(sessionId: string): FlowTestRun | undefined;
  /** Keep `run` as session `sessionId`'s run, in place of its last one. */
  set(sessionId: string, run: FlowTestRun): void;
  /** Drop session `sessionId`'s run, if it has one. */
  drop(sessionId: string): void;
  /** How many runs are kept: for tests. */
  size(): number;
}

export interface FlowTestRunsOptions {
  /** The time in Unix seconds; the clock's by default. */
  readonly now?: () => number;
  readonly max?: number;
}

/** A store of runs in this process's memory. */
export function createFlowTestRuns(
  options: FlowTestRunsOptions = {}
): FlowTestRuns {
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const max = options.max ?? FLOW_TEST_RUNS_MAX;
  // Insertion order is age order: a run set again moves to the end.
  const runs = new Map<string, FlowTestRun>();

  function sweep(): void {
    const time = now();
    for (const [id, run] of runs) {
      if (run.expiresAt <= time) runs.delete(id);
    }
  }

  return {
    get(sessionId) {
      const run = runs.get(sessionId);
      if (run === undefined) return undefined;
      if (run.expiresAt <= now()) {
        runs.delete(sessionId);
        return undefined;
      }
      return run;
    },
    set(sessionId, run) {
      runs.delete(sessionId);
      if (runs.size >= max) sweep();
      while (runs.size >= max) {
        const oldest = runs.keys().next().value;
        if (oldest === undefined) break;
        runs.delete(oldest);
      }
      runs.set(sessionId, run);
    },
    drop(sessionId) {
      runs.delete(sessionId);
    },
    size() {
      return runs.size;
    },
  };
}

/** The runs of this process: the console's server and the sign-out share them. */
export const flowTestRuns: FlowTestRuns = createFlowTestRuns();
