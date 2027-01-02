import { randomBytes } from 'node:crypto';

import type {
  AppAssertionRequest,
  CredentialAdapterContext,
  CredentialAdapterEgressRequest,
  CredentialAdapterEgressResponse,
} from '../../credential-adapter/adapter.js';
import { MAX_APP_ASSERTION_LIFETIME_SECONDS } from '../../credential-adapter/contract.js';
import { kitLogger, secretForms } from '../contract-kit.js';
import type { NetworkGuard } from './network-guard.js';
import type {
  CredentialAdapterKitAnswerOptions,
  CredentialAdapterKitCredentialRequest,
  CredentialAdapterKitScenario,
} from './scenario.js';

/**
 * One run of the credential adapter kit (#1657): the contexts an adapter is
 * handed, what the platform does to its calls, and what the run saw.
 *
 * @experimental
 */

/** The other host the kit's redirects name. No request with a secret may reach it. */
const REDIRECT_ORIGIN = 'https://elsewhere.kit.invalid';

const METHODS: readonly string[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

/**
 * What the platform does to the requests of one call into the adapter, in place
 * of answering them or beside it.
 *
 * @experimental
 */
export interface PlatformBehaviour extends CredentialAdapterKitAnswerOptions {
  /** Fail each request after the first `failAfter` of the call (default 0). */
  readonly failure?: () => CredentialAdapterEgressResponse;
  readonly failAfter?: number;
  /** Answer each request that carries a secret with a redirect to another host. */
  readonly redirectSecrets?: boolean;
}

/**
 * What one call into the adapter came to, and the requests it made.
 *
 * @experimental
 */
export type CallOutcome<T> = (
  | { readonly kind: 'answered'; readonly value: T }
  | { readonly kind: 'failed'; readonly error: unknown }
) & {
  readonly requests: number;
  /** What those of them that ask for a credential name. */
  readonly credentialRequests: readonly CredentialAdapterKitCredentialRequest[];
  /** How many of its requests were answered with a redirect to another host. */
  readonly redirects: number;
  /** A request that carried a secret went to that host. */
  readonly sentSecretElsewhere: boolean;
};

/**
 * Ends a run that cannot go on; the problems so far are reported.
 *
 * @experimental
 */
export class KitStop extends Error {}

/**
 * The state of one run.
 *
 * @experimental
 */
export class KitRun {
  /** Every problem once, each behind the name of the rule it breaks. */
  readonly problems = new Set<string>();
  readonly checks: string[] = [];
  readonly #scenario: CredentialAdapterKitScenario;
  readonly #guard: NetworkGuard;
  readonly #logLines: string[] = [];
  /** Every assertion the run signed and every credential it was answered. */
  readonly #secrets = new Set<string>();
  #config: unknown;

  constructor(scenario: CredentialAdapterKitScenario, guard: NetworkGuard) {
    this.#scenario = scenario;
    this.#guard = guard;
  }

  fail(rule: string, problem: string): void {
    this.problems.add(`${rule}: ${problem}`);
  }

  stop(rule: string, problem: string): never {
    this.fail(rule, problem);
    throw new KitStop(problem);
  }

  /** The config every later context holds: a frozen copy. */
  useConfig(config: unknown): void {
    this.#config = frozen(structuredClone(config));
  }

  /** Look for `credential` in every log line and behind every redirect. */
  keepSecret(credential: string): void {
    this.#secrets.add(credential);
  }

  /** Whether a log line carries a secret of the run, in any of its usual forms. */
  loggedSecret(): boolean {
    return this.#logLines.some((line) => this.#holdsSecret(line));
  }

  /** Call into the adapter once, while the platform behaves as `behaviour` says. */
  async call<T>(
    work: (context: CredentialAdapterContext) => Promise<T>,
    behaviour: PlatformBehaviour = {}
  ): Promise<CallOutcome<T>> {
    const seen = {
      requests: 0,
      credentialRequests: [] as CredentialAdapterKitCredentialRequest[],
      redirects: 0,
      sentSecretElsewhere: false,
    };
    const request = async (
      sent: CredentialAdapterEgressRequest
    ): Promise<CredentialAdapterEgressResponse> => {
      // Each member read once: what is checked is what the platform gets.
      const { method, url, headers, body } = sent;
      const call: CredentialAdapterEgressRequest = {
        method,
        url,
        ...(headers === undefined ? {} : { headers: { ...headers } }),
        ...(body === undefined ? {} : { body }),
      };
      refuseMalformed(call);
      seen.requests += 1;
      // Before the kit answers in the platform's place: a request for a
      // credential counts as one whatever comes of it.
      const asked = await this.#guard.exempt(async () =>
        this.#scenario.credentialRequest(call)
      );
      if (asked !== undefined) seen.credentialRequests.push(asked);
      const isSecret = this.#carriesSecret(call);
      if (new URL(url).origin === REDIRECT_ORIGIN) {
        seen.sentSecretElsewhere ||= isSecret;
        return answer(404);
      }
      if (behaviour.redirectSecrets === true && isSecret) {
        seen.redirects += 1;
        return answer(307, { location: `${REDIRECT_ORIGIN}/` });
      }
      if (
        behaviour.failure !== undefined &&
        seen.requests > (behaviour.failAfter ?? 0)
      ) {
        return behaviour.failure();
      }
      const { alsoGrant } = behaviour;
      return this.askPlatform(
        call,
        alsoGrant === undefined ? {} : { alsoGrant }
      );
    };
    const context: CredentialAdapterContext = Object.freeze({
      config: this.#config,
      egress: Object.freeze({ request }),
      signAppAssertion: (asked: AppAssertionRequest) => this.#sign(asked),
      log: Object.freeze(kitLogger(this.#logLines)),
    });
    try {
      // A synchronous throw is a rejection, as the host's `await` reads it.
      const value = await Promise.resolve().then(() => work(context));
      return { kind: 'answered', value, ...seen };
    } catch (error) {
      return { kind: 'failed', error, ...seen };
    }
  }

  /** Send `call` to the author's platform, which may use the network itself. */
  askPlatform(
    call: CredentialAdapterEgressRequest,
    options: CredentialAdapterKitAnswerOptions = {}
  ): Promise<CredentialAdapterEgressResponse> {
    return this.#guard.exempt(async () => this.#scenario.egress(call, options));
  }

  /** The assertion QAuth would sign: its three claims, for the one identity. */
  async #sign(request: AppAssertionRequest): Promise<string> {
    const { lifetimeSeconds, ...others } = request;
    if (Object.keys(others).length > 0) {
      throw new TypeError(
        `signAppAssertion takes lifetimeSeconds alone, not ${Object.keys(others).join(', ')}: QAuth writes the claims`
      );
    }
    if (
      !Number.isInteger(lifetimeSeconds) ||
      lifetimeSeconds < 1 ||
      lifetimeSeconds > MAX_APP_ASSERTION_LIFETIME_SECONDS
    ) {
      throw new RangeError(
        `lifetimeSeconds must be from 1 to ${MAX_APP_ASSERTION_LIFETIME_SECONDS}`
      );
    }
    const iat = Math.floor(Date.now() / 1000);
    const claims = {
      iss: this.#scenario.identity.upstreamId,
      iat,
      exp: iat + lifetimeSeconds,
    };
    const assertion = await this.#guard.exempt(
      async () =>
        this.#scenario.signAppAssertion?.(claims) ?? unsignedAssertion(claims)
    );
    this.#secrets.add(assertion);
    return assertion;
  }

  #carriesSecret({
    url,
    headers,
    body,
  }: CredentialAdapterEgressRequest): boolean {
    const values = Object.values(headers ?? {});
    return [
      url,
      ...values,
      ...values.map(basicCredentials),
      typeof body === 'string' || body === undefined
        ? (body ?? '')
        : Buffer.from(body).toString('utf8'),
    ].some((text) => this.#holdsSecret(text));
  }

  #holdsSecret(text: string): boolean {
    return secretForms([...this.#secrets], []).some((form) =>
      text.includes(form)
    );
  }
}

/** Refuse what QAuth's egress client would refuse too, before it is sent. */
function refuseMalformed({
  method,
  url,
  body,
}: CredentialAdapterEgressRequest): void {
  if (!METHODS.includes(method))
    throw new TypeError(`egress sends no ${method} request`);
  if (method === 'GET' && body !== undefined)
    throw new TypeError('an egress GET request has no body');
  const { protocol, username, password } = new URL(url);
  if (protocol !== 'https:' || username !== '' || password !== '') {
    throw new TypeError(
      'an egress URL is an https URL without a user name or a password'
    );
  }
}

/**
 * An answer of the kit's own, in place of the platform's.
 *
 * @experimental
 */
export function answer(
  status: number,
  headers: Readonly<Record<string, string>> = {}
): CredentialAdapterEgressResponse {
  return {
    status,
    headers: { 'content-type': 'application/json', ...headers },
    body: new TextEncoder().encode('{}'),
  };
}

/** A JWT with `claims` and a signature that is nobody's: new each time. */
function unsignedAssertion(claims: Readonly<Record<string, unknown>>): string {
  const part = (value: unknown) =>
    Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
  return [
    part({ alg: 'RS256', typ: 'JWT' }),
    part(claims),
    randomBytes(32).toString('base64url'),
  ].join('.');
}

/** What an HTTP Basic `authorization` holds, or `''`. */
function basicCredentials(header: string): string {
  const [, encoded] = /^basic (.+)$/i.exec(header) ?? [];
  return encoded === undefined
    ? ''
    : Buffer.from(encoded, 'base64').toString('utf8');
}

/** `value`, plain data, frozen at every depth. */
function frozen<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    Object.values(value).forEach(frozen);
  }
  return value;
}
