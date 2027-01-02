import { randomBytes } from 'node:crypto';

import type {
  AppAssertionRequest,
  CredentialAdapterContext,
  CredentialAdapterEgressRequest,
  CredentialAdapterEgressResponse,
  CredentialAdapterLogger,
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

/**
 * A host that is no platform's: where the kit's redirects and its foreign
 * locations point.
 *
 * @experimental
 */
export const FOREIGN_HOST = 'elsewhere.kit.invalid';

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
  /** Answer each request that carries a secret with a redirect to another origin. */
  readonly redirect?: {
    readonly status: number;
    readonly location: (from: URL) => string;
  };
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
  /** How many of its requests were answered with a redirect to another origin. */
  readonly redirects: number;
  /** A request that carried a secret went to an origin `origins()` does not name. */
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
  readonly #texts: { readonly where: string; readonly text: string }[] = [];
  /**
   * Every assertion the run signed, every credential it was answered, and
   * everything the adapter sent as `authorization`: a credential it got for
   * itself is one too.
   */
  readonly #secrets = new Set<string>();
  #config: unknown;
  #origins: ReadonlySet<string> = new Set();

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

  /** The config every later context holds, and the origins it may call. */
  use(config: unknown, origins: readonly string[]): void {
    this.#config = frozen(config);
    this.#origins = new Set(origins);
  }

  /** Whether the adapter may call `url`. */
  isOwnOrigin(url: string): boolean {
    return this.#origins.has(new URL(url).origin);
  }

  /** Look for `credential` in every log line and behind every redirect. */
  keepSecret(credential: string): void {
    this.#secrets.add(credential);
  }

  /** Note where else a secret turned up. Read at the end, when all are known. */
  noteText(where: string, value: unknown): void {
    const lines: string[] = [];
    kitLogger(lines).info({ value, bytes: bytesIn(value) }, '');
    this.#texts.push(...lines.map((text) => ({ where, text })));
  }

  /** Each kind of place a secret of the run turned up in, in any of its usual forms. */
  leaks(): readonly string[] {
    const forms = this.#secretForms();
    const found = this.#texts.filter(({ text }) =>
      forms.some((form) => text.includes(form))
    );
    return [...new Set(found.map(({ where }) => where))];
  }

  /** `text` without a secret of the run: what the kit itself says is logged too. */
  withoutSecrets(text: string): string {
    return this.#secretForms().reduce(
      (left, form) => left.replaceAll(form, '[secret]'),
      text
    );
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
      foreignOrigins: new Set<string>(),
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
      for (const credential of authorizations(call))
        this.#secrets.add(credential);
      this.noteText('a URL it called', url);
      const isSecret = this.#carriesSecret(call);
      if (!this.isOwnOrigin(url)) {
        seen.sentSecretElsewhere ||= isSecret;
        seen.foreignOrigins.add(new URL(url).origin);
        throw new Error(
          `egress refused: origins() does not name ${new URL(url).origin}`
        );
      }
      if (behaviour.redirect !== undefined && isSecret) {
        const { status, location } = behaviour.redirect;
        seen.redirects += 1;
        return answer(status, { location: location(new URL(url)) });
      }
      if (
        behaviour.failure !== undefined &&
        seen.requests > (behaviour.failAfter ?? 0)
      ) {
        return behaviour.failure();
      }
      const { alsoGrant, withoutLists } = behaviour;
      return this.askPlatform(call, {
        ...(alsoGrant === undefined ? {} : { alsoGrant }),
        ...(withoutLists === undefined ? {} : { withoutLists }),
      });
    };
    const context: CredentialAdapterContext = Object.freeze({
      config: this.#config,
      egress: Object.freeze({ request }),
      signAppAssertion: (asked: AppAssertionRequest) => this.#sign(asked),
      log: Object.freeze(this.#logger()),
    });
    try {
      // A synchronous throw is a rejection, as the host's `await` reads it.
      const value = await Promise.resolve().then(() => work(context));
      return { kind: 'answered', value, ...seen };
    } catch (error) {
      this.noteText('an error it rejected with', error);
      return { kind: 'failed', error, ...seen };
    } finally {
      // Where the kit itself sent the adapter elsewhere, `no-redirect` tells.
      if (behaviour.redirect === undefined) {
        for (const origin of seen.foreignOrigins) {
          this.fail(
            'own-origins',
            `the adapter called ${origin}, which origins() does not name${seen.sentSecretElsewhere ? ', with an app assertion or a credential' : ''}`
          );
        }
      }
    }
  }

  #logger(): CredentialAdapterLogger {
    const write = (fields: Record<string, unknown>, message: string): void =>
      this.noteText('a log line', { message, fields });
    return { debug: write, info: write, warn: write, error: write };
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

  #carriesSecret(call: CredentialAdapterEgressRequest): boolean {
    const { url, headers, body } = call;
    const texts = [
      url,
      ...Object.values(headers ?? {}),
      ...authorizations(call),
      typeof body === 'string' || body === undefined
        ? (body ?? '')
        : Buffer.from(body).toString('utf8'),
    ];
    return this.#secretForms().some((form) =>
      texts.some((text) => text.includes(form))
    );
  }

  #secretForms(): readonly string[] {
    return secretForms([...this.#secrets], []);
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

/** What a request proves who it is from with: the password of HTTP Basic, or the token. */
function authorizations({
  headers,
}: CredentialAdapterEgressRequest): readonly string[] {
  return Object.entries(headers ?? {})
    .filter(([name]) => name.toLowerCase() === 'authorization')
    .map(([, value]) => {
      const [, scheme = '', credentials = value] =
        /^(\S+) +(.+)$/.exec(value) ?? [];
      return scheme.toLowerCase() === 'basic'
        ? Buffer.from(credentials, 'base64')
            .toString('utf8')
            .replace(/^[^:]*:/, '')
        : credentials;
    })
    .filter((credentials) => credentials !== '');
}

/** The binary data inside `value`, as the text it may be: an answer's body, logged whole. */
function bytesIn(value: unknown, seen = new Set<unknown>()): readonly string[] {
  if (typeof value !== 'object' || value === null || seen.has(value)) return [];
  seen.add(value);
  if (ArrayBuffer.isView(value)) {
    return [
      Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString(
        'utf8'
      ),
    ];
  }
  return [
    ...Object.values(value),
    value instanceof Error && value.cause,
  ].flatMap((member) => bytesIn(member, seen));
}

/** `value`, plain data, frozen at every depth. */
function frozen<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    Object.values(value).forEach(frozen);
  }
  return value;
}
