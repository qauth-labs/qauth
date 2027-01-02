import type {
  AppAssertionRequest,
  CredentialAdapter,
  CredentialAdapterContext,
  CredentialAdapterEgressRequest,
  CredentialAdapterEgressResponse,
  CredentialAdapterLogger,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import { MAX_APP_ASSERTION_LIFETIME_SECONDS } from '@qauth-labs/plugin-sdk/credential-adapter';
import { readCredentialAdapterAnswer } from '@qauth-labs/plugin-sdk/host';
import type { EgressClient } from '@qauth-labs/server-egress';
import { isSecretShaped } from '@qauth-labs/shared-events';

import type { UpstreamIdentity } from './upstream-identity';

/**
 * WHAT AN ADAPTER IS HANDED (#1657, #1716): the four members of the contract, each
 * over what the server has, and nothing else of it. No key, no database handle and
 * no token of the agent.
 */

/** What the calls of an adapter are counted and logged as. */
const EGRESS_PURPOSE = 'credential-adapter';

/** The key an adapter's log fields are under, so they never pass for the server's. */
const LOG_FIELDS_KEY = 'credentialAdapter';
const LOG_CENSOR = '[Redacted]';
/** How deep an adapter's log fields are copied; anything deeper is cut. */
const MAX_LOG_DEPTH = 6;

const EGRESS_METHODS: readonly string[] = [
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
];

/** What a context is built over. */
export interface AdapterContextParts {
  readonly identity: UpstreamIdentity;
  readonly egress: Pick<EgressClient, 'request'>;
  /** The realm's name: the entries of the egress allowlist that name it apply. */
  readonly realmName: string;
  readonly log: CredentialAdapterLogger;
  /** Epoch milliseconds. */
  readonly now: () => number;
}

/** A context, and what the server needs beside it. */
export interface AdapterContext {
  readonly context: CredentialAdapterContext;
  /** The origins the adapter may call. */
  readonly origins: ReadonlySet<string>;
  /** `text` for a log line: without what is kept out of it, and what looks like a secret. */
  censored(text: string): string;
  /** Keep `secret` out of every later log line, the adapter's own among them. */
  keepOut(secret: string): void;
}

/** What the adapter of an identity cannot work with, in words that hold no value of it. */
export class AdapterSetupError extends Error {
  override readonly name = 'AdapterSetupError';
}

/** The context of `adapter` for one identity. @throws {AdapterSetupError} */
export function createAdapterContext(
  adapter: CredentialAdapter,
  { identity, egress, realmName, log, now }: AdapterContextParts
): AdapterContext {
  const config = configOf(adapter, identity.config);
  const origins = originsOf(adapter, config);
  /** What this context signed, and what {@link AdapterContext.keepOut} was told. */
  const secrets = new Set<string>();

  const censored = (text: string): string =>
    isSecretShaped(text) || [...secrets].some((secret) => text.includes(secret))
      ? LOG_CENSOR
      : text;
  const line =
    (level: keyof CredentialAdapterLogger) =>
    (fields: Record<string, unknown>, message: string): void =>
      log[level](
        { [LOG_FIELDS_KEY]: censoredCopy(fields, censored) },
        censored(String(message))
      );

  return {
    origins,
    censored,
    keepOut: (secret) => void (secret === '' || secrets.add(secret)),
    context: Object.freeze({
      config,
      egress: Object.freeze({
        request: (request: CredentialAdapterEgressRequest) =>
          callPlatform(request, { egress, origins, realmName }),
      }),
      async signAppAssertion(request: AppAssertionRequest): Promise<string> {
        const lifetimeSeconds = lifetimeOf(request);
        const iat = Math.floor(now() / 1000);
        const assertion = await identity.signAppAssertion({
          iss: identity.upstreamId,
          iat,
          exp: iat + lifetimeSeconds,
        });
        secrets.add(assertion);
        return assertion;
      },
      log: Object.freeze({
        debug: line('debug'),
        info: line('info'),
        warn: line('warn'),
        error: line('error'),
      }),
    }),
  };
}

/** The config, parsed by the adapter's schema and frozen at every depth. */
function configOf(adapter: CredentialAdapter, written: unknown): unknown {
  const parsed = adapter.configSchema.safeParse(written);
  if (!parsed.success)
    throw new AdapterSetupError(
      `the config of the identity is not one the adapter ${adapter.name} takes: ${parsed.error.issues
        .map(({ path }) => (path.length === 0 ? 'the whole' : path.join('.')))
        .join(', ')}`
    );
  // A copy, as the schema may hand out the same default each time.
  return frozen(structuredClone(parsed.data));
}

function originsOf(
  adapter: CredentialAdapter,
  config: unknown
): ReadonlySet<string> {
  const read = readCredentialAdapterAnswer('origins', adapter.origins(config));
  if ('problems' in read) throw new AdapterSetupError(read.problems.join('; '));
  return new Set(read.answer);
}

/**
 * Send one request of an adapter. The origin has to be one the adapter named for its
 * config, which an operator wrote, and never one that an agent or an answer did: an
 * assertion or a credential is in the headers. So a redirect is not followed either.
 */
async function callPlatform(
  request: CredentialAdapterEgressRequest,
  {
    egress,
    origins,
    realmName,
  }: Pick<AdapterContextParts, 'egress' | 'realmName'> &
    Pick<AdapterContext, 'origins'>
): Promise<CredentialAdapterEgressResponse> {
  // Each member read once: what is checked is what is sent.
  const { method, url, headers, body } = request;
  if (!EGRESS_METHODS.includes(method))
    throw new TypeError(`egress method must be ${EGRESS_METHODS.join(', ')}`);
  const target = URL.canParse(url) ? new URL(url) : undefined;
  if (target === undefined || !origins.has(target.origin))
    throw new TypeError(
      'egress url must be on one of the origins the adapter names'
    );
  const answer = await egress.request({
    method,
    url: target.href,
    ...(headers === undefined ? {} : { headers: { ...headers } }),
    ...(body === undefined ? {} : { body }),
    purpose: EGRESS_PURPOSE,
    source: 'operator',
    realm: realmName,
    redirect: 'manual',
  });
  return { status: answer.status, headers: answer.headers, body: answer.body };
}

/** The lifetime of an assertion, from a request that asks for nothing else. */
function lifetimeOf(request: AppAssertionRequest): number {
  const { lifetimeSeconds, ...others } = request;
  if (Object.keys(others).length > 0)
    throw new TypeError(
      'an app assertion takes lifetimeSeconds alone: QAuth writes its claims'
    );
  if (
    !Number.isInteger(lifetimeSeconds) ||
    lifetimeSeconds < 1 ||
    lifetimeSeconds > MAX_APP_ASSERTION_LIFETIME_SECONDS
  )
    throw new TypeError(
      `lifetimeSeconds must be a whole number from 1 to ${MAX_APP_ASSERTION_LIFETIME_SECONDS}`
    );
  return lifetimeSeconds;
}

function frozen<T>(value: T): T {
  if (typeof value === 'object' && value !== null) {
    for (const item of Object.values(value)) frozen(item);
    Object.freeze(value);
  }
  return value;
}

/** A copy of `value` as plain data, with every string censored. */
function censoredCopy(
  value: unknown,
  censored: (text: string) => string,
  depth = 0
): unknown {
  if (typeof value === 'string') return censored(value);
  if (typeof value !== 'object' || value === null) return value;
  if (depth >= MAX_LOG_DEPTH) return LOG_CENSOR;
  if (value instanceof Error)
    return { name: value.name, message: censored(value.message) };
  if (Array.isArray(value))
    return value.map((item) => censoredCopy(item, censored, depth + 1));
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [
      key,
      censoredCopy(item, censored, depth + 1),
    ])
  );
}
