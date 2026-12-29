import type {
  AuthMethodEgress,
  AuthMethodEgressResponse,
} from '@qauth-labs/server-federation';

import { upstreamOidcSettingsSchema } from './config';
import { UpstreamOidcError } from './errors';
import {
  documentNamesIssuer,
  fetchDiscoveryDocument,
  resolveProviderMetadata,
  type UpstreamProviderMetadata,
} from './metadata';
import { UPSTREAM_OIDC_PURPOSES } from './upstream-call';

/**
 * The test of a provider's settings (#714; ADR-019 Decision 8): discovery, as
 * the method runs it, and then every endpoint URL through the egress
 * client's address checks, without calling it. The admin API's
 * `upstreamProviders.test` runs it; it signs nobody in, sends no client
 * credential and needs no client secret. The method checks again at each
 * use, since every call goes through the egress client.
 *
 * It takes the host's whole egress client, with `validateDestination`, which
 * a method's context never holds.
 */

/** The parts of the egress client of `@qauth-labs/server-egress` the check uses. */
export interface UpstreamRegistrationEgress {
  request(request: {
    method: 'GET' | 'POST';
    url: string;
    headers?: Record<string, string>;
    body?: string | Uint8Array;
    purpose: string;
    source: 'operator' | 'admin' | 'remote_document';
    realm?: string;
    limits?: { maxRedirects: 0 };
  }): Promise<AuthMethodEgressResponse>;
  validateDestination(
    url: string,
    options: {
      purpose: string;
      source: 'admin' | 'remote_document';
      realm?: string;
    }
  ): Promise<unknown>;
}

/** The URL of the provider a finding is about. */
export type UpstreamProviderCheckTarget =
  | 'issuer'
  | 'authorization'
  | 'token'
  | 'jwks'
  | 'userinfo';

/**
 * What the check found, each with its own way to put it right:
 *
 * - `invalid_config`: the settings do not parse (`detail` names members);
 * - `address_refused`: the egress client refuses the host, which is or
 *   resolves to an address that is not public. For a URL an admin set, an
 *   allowlist entry may open it; for one discovery named, none does;
 * - `host_unreachable`: the host does not resolve, or gives no answer: its
 *   name, its network or its certificate;
 * - `discovery_failed`: the issuer's host answered, and not with a discovery
 *   document: another status, a redirect, or no JSON object;
 * - `issuer_mismatch`: the document names another issuer than the settings;
 * - `invalid_document`: the document fails another check, such as an
 *   endpoint that is missing or a method the provider does not support.
 */
export type UpstreamProviderFinding =
  | 'invalid_config'
  | 'address_refused'
  | 'host_unreachable'
  | 'discovery_failed'
  | 'issuer_mismatch'
  | 'invalid_document';

export type UpstreamProviderCheck =
  | { readonly ok: true; readonly metadata: UpstreamProviderMetadata }
  | {
      readonly ok: false;
      readonly finding: UpstreamProviderFinding;
      /** The URL the finding is about; `null` for one of the settings as a whole. */
      readonly target: UpstreamProviderCheckTarget | null;
      readonly detail: string;
    };

/**
 * The egress client had no room for a call of the check: it says nothing of
 * the provider, so it is no finding. Try again.
 */
export class UpstreamProviderCheckBusyError extends Error {
  constructor() {
    super('the egress client had no room for the check');
    this.name = 'UpstreamProviderCheckBusyError';
    Object.setPrototypeOf(this, UpstreamProviderCheckBusyError.prototype);
  }
}

/** The reason of an egress client's error (`EgressError.reason`), if `error` is one. */
function egressReasonOf(error: unknown): string | undefined {
  const reason = (error as { readonly reason?: unknown } | null | undefined)
    ?.reason;
  return typeof reason === 'string' ? reason : undefined;
}

/** What a call the egress client refused or failed says of `target`. */
function callFinding(
  target: UpstreamProviderCheckTarget,
  what: string,
  error: unknown,
  discovered = false
): UpstreamProviderCheck {
  switch (egressReasonOf(error)) {
    case 'busy':
      throw new UpstreamProviderCheckBusyError();
    case 'address':
      return {
        ok: false,
        finding: 'address_refused',
        target,
        detail: `the host of the ${what} is not a public address${discovered ? '; the discovery document named it, and the egress allowlist never opens such a one' : ', and the egress allowlist does not open it for this realm'}`,
      };
    case 'redirect':
    case 'size':
      return {
        ok: false,
        finding: 'discovery_failed',
        target,
        detail: `the host of the ${what} answered with a redirect or with too much`,
      };
    default:
      return {
        ok: false,
        finding: 'host_unreachable',
        target,
        detail: `the host of the ${what} does not resolve, or did not answer`,
      };
  }
}

/**
 * Check a provider's settings for `realm` (by name: the allowlist entries
 * that name it apply to the `admin` destinations). Never throws for a
 * finding.
 *
 * @param settings - the config without its client secret
 *   (`upstreamOidcSettingsSchema`)
 * @throws UpstreamProviderCheckBusyError when the egress client had no room
 */
export async function checkUpstreamOidcProvider(
  egress: UpstreamRegistrationEgress,
  realm: string,
  settings: unknown
): Promise<UpstreamProviderCheck> {
  const parsed = upstreamOidcSettingsSchema.safeParse(settings);
  if (!parsed.success) {
    return {
      ok: false,
      finding: 'invalid_config',
      target: null,
      detail: parsed.error.issues
        .map((issue) => `${issue.path.join('.') || '(root)'}: ${issue.code}`)
        .join('; '),
    };
  }
  const config = parsed.data;
  // The same adapter as a method's context: this realm, and the zero
  // redirect cap when a call asks for it.
  const methodEgress: AuthMethodEgress = {
    request: ({ redirect, ...call }) =>
      egress.request({
        ...call,
        ...(call.headers === undefined ? {} : { headers: { ...call.headers } }),
        realm,
        ...(redirect === 'error'
          ? { limits: { maxRedirects: 0 as const } }
          : {}),
      }),
  };

  let document: Record<string, unknown> | undefined;
  if (config.endpoints === undefined) {
    try {
      document = await fetchDiscoveryDocument(methodEgress, config.issuer);
    } catch (error) {
      if (!(error instanceof UpstreamOidcError)) throw error;
      return error.reason === 'upstream_unavailable'
        ? callFinding('issuer', 'issuer', error.cause)
        : {
            ok: false,
            finding: 'discovery_failed',
            target: 'issuer',
            detail: error.message,
          };
    }
    if (!documentNamesIssuer(document, config)) {
      return {
        ok: false,
        finding: 'issuer_mismatch',
        target: 'issuer',
        detail:
          'the discovery document names another issuer than the configured one',
      };
    }
  }

  let metadata: UpstreamProviderMetadata;
  try {
    metadata = await resolveProviderMetadata(
      config,
      async () => document ?? {}
    );
  } catch (error) {
    if (!(error instanceof UpstreamOidcError)) throw error;
    return {
      ok: false,
      finding: 'invalid_document',
      target: 'issuer',
      detail: error.message,
    };
  }

  const discovered = metadata.endpointSource === 'remote_document';
  const endpoints: [
    UpstreamProviderCheckTarget,
    string,
    string | undefined,
    string,
  ][] = [
    [
      'authorization',
      'authorization endpoint',
      metadata.authorizationEndpoint,
      UPSTREAM_OIDC_PURPOSES.authorization,
    ],
    [
      'token',
      'token endpoint',
      metadata.tokenEndpoint,
      UPSTREAM_OIDC_PURPOSES.token,
    ],
    ['jwks', 'key set', metadata.jwksUri, UPSTREAM_OIDC_PURPOSES.jwks],
    [
      'userinfo',
      'userinfo endpoint',
      metadata.userinfoEndpoint,
      UPSTREAM_OIDC_PURPOSES.userinfo,
    ],
  ];
  for (const [target, name, url, purpose] of endpoints) {
    if (url === undefined) continue;
    try {
      await egress.validateDestination(url, {
        purpose,
        source: metadata.endpointSource,
        realm,
      });
    } catch (error) {
      return callFinding(target, name, error, discovered);
    }
  }
  return { ok: true, metadata };
}
