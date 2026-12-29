import type { AuthMethodEgress } from '@qauth-labs/server-federation';

import {
  discoveryUrl,
  UPSTREAM_SIGNED_CLIENT_SECRET,
  type UpstreamIdTokenAlgorithm,
  type UpstreamOidcMetadataConfig,
  upstreamUrlProblem,
} from './config';
import { invalidResponse } from './errors';
import {
  jsonObjectBody,
  UPSTREAM_OIDC_CALL_CAPS,
  UPSTREAM_OIDC_PURPOSES,
  upstreamCall,
} from './upstream-call';

/**
 * What the client knows of a provider: its endpoints and the few facts of
 * its metadata the client acts on, from the discovery document or from the
 * endpoints set by hand.
 */
export interface UpstreamProviderMetadata {
  /** The configured issuer, which the discovery document matched. */
  readonly issuer: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly jwksUri: string;
  readonly userinfoEndpoint?: string;
  /**
   * The provider's reference endpoint of detached signatures (ADR-022 §2,
   * #1235), when its discovery document names one: `pqc_signature_endpoint`.
   * Without it, a hybrid ID token's signatures are read from
   * `<issuer>/pqc/signature`, where QAuth serves them.
   */
  readonly pqcSignatureEndpoint?: string;
  /** Whether a response without `iss` is refused (RFC 9207 §2.4). */
  readonly issParameterSupported: boolean;
  /**
   * The ID token algorithms to accept: the config's, narrowed to those the
   * provider says it signs with when its metadata lists them.
   */
  readonly idTokenSigningAlgorithms: readonly UpstreamIdTokenAlgorithm[];
  /**
   * The egress source of every endpoint above: `admin` for endpoints the
   * config names, `remote_document` for discovered ones, which the egress
   * allowlist never opens (ADR-019 Decision 8).
   */
  readonly endpointSource: 'admin' | 'remote_document';
}

/** The discovery document's URL members the client calls. */
const DISCOVERED_URL_MEMBERS = [
  'authorization_endpoint',
  'token_endpoint',
  'jwks_uri',
  'userinfo_endpoint',
  'pqc_signature_endpoint',
] as const;

/** The URL members a discovery document may leave out. */
const OPTIONAL_URL_MEMBERS: ReadonlySet<string> = new Set([
  'userinfo_endpoint',
  'pqc_signature_endpoint',
]);

/**
 * The provider's metadata for `config`: from its endpoints when the config
 * sets them by hand, else from its discovery document, which `loadDocument`
 * reads ({@link fetchDiscoveryDocument}, or a cached copy of what it read).
 * The document is checked against the config at every use, so a config
 * change applies at once.
 *
 * @throws UpstreamOidcError when discovery fails or the document fails a check
 */
export async function resolveProviderMetadata(
  config: UpstreamOidcMetadataConfig,
  loadDocument: () => Promise<Record<string, unknown>>
): Promise<UpstreamProviderMetadata> {
  const metadata =
    config.endpoints === undefined
      ? parseDiscoveryDocument(await loadDocument(), config)
      : configuredProviderMetadata(config);
  return checkedForConfig(metadata, config);
}

/** The metadata of a provider whose endpoints the config sets by hand. */
function configuredProviderMetadata(
  config: UpstreamOidcMetadataConfig
): UpstreamProviderMetadata {
  // The schema has checked every URL; `endpoints` is set on this path.
  const endpoints = config.endpoints as NonNullable<
    UpstreamOidcMetadataConfig['endpoints']
  >;
  return Object.freeze({
    issuer: config.issuer,
    authorizationEndpoint: endpoints.authorization,
    tokenEndpoint: endpoints.token,
    jwksUri: endpoints.jwks,
    ...(endpoints.userinfo === undefined
      ? {}
      : { userinfoEndpoint: endpoints.userinfo }),
    issParameterSupported: endpoints.issParameterSupported,
    idTokenSigningAlgorithms: Object.freeze([
      ...config.idTokenSigningAlgorithms,
    ]),
    endpointSource: 'admin',
  });
}

/**
 * Read the provider's discovery document (OpenID Connect Discovery 1.0 §4):
 * a `200` answer with a JSON object, within its caps. Its URL is built from
 * the configured issuer, so it is an `admin` destination; every URL the
 * document names is a `remote_document` one ({@link parseDiscoveryDocument}).
 *
 * @throws UpstreamOidcError `upstream_unavailable` when the document cannot
 *   be read, `invalid_response` when the answer is not a JSON object
 */
export async function fetchDiscoveryDocument(
  egress: AuthMethodEgress,
  issuer: string
): Promise<Record<string, unknown>> {
  const purpose = UPSTREAM_OIDC_PURPOSES.discovery;
  const response = await upstreamCall(egress, {
    method: 'GET',
    url: discoveryUrl(issuer),
    headers: { accept: 'application/json' },
    purpose,
    source: 'admin',
    caps: UPSTREAM_OIDC_CALL_CAPS.discovery,
  });
  if (response.status !== 200) {
    throw invalidResponse(
      `${purpose}: the provider answered ${response.status}`
    );
  }
  return jsonObjectBody(response, purpose);
}

/**
 * Check a discovery document against `config` and take what the client
 * needs from it. Every URL it names is a `remote_document` destination,
 * which the egress allowlist never opens (ADR-019 Decision 8).
 *
 * The checks:
 *
 * - `issuer` equals the configured issuer byte for byte (Discovery §4.3),
 *   which also stops one provider's document answering for another; for a
 *   multi-tenant provider, the configured issuer template (`tenantIssuer`),
 *   which the document names in place of an issuer;
 * - `authorization_endpoint`, `token_endpoint` and `jwks_uri` are present,
 *   and every URL the client calls is an absolute `https` URL with no
 *   credentials and no fragment; the egress client checks its addresses at
 *   each call;
 * - when the document lists `code_challenge_methods_supported`, it holds
 *   `S256`: QAuth sends PKCE with S256 only;
 * - when it lists `token_endpoint_auth_methods_supported`, it holds the
 *   configured method (`client_secret_post` for a signed client secret,
 *   which goes as one); when it lists `response_modes_supported`, it holds
 *   the configured mode;
 * - for `private_key_jwt`, when it lists
 *   `token_endpoint_auth_signing_alg_values_supported`, it holds the
 *   configured `signingAlgorithm`: the provider would refuse every
 *   assertion otherwise.
 *
 * @throws UpstreamOidcError `invalid_response` when the document fails a check
 */
export function parseDiscoveryDocument(
  document: Record<string, unknown>,
  config: UpstreamOidcMetadataConfig
): UpstreamProviderMetadata {
  const purpose = UPSTREAM_OIDC_PURPOSES.discovery;
  const member = (name: string): unknown =>
    Object.hasOwn(document, name) ? document[name] : undefined;

  if (!documentNamesIssuer(document, config)) {
    throw invalidResponse(
      `${purpose}: the document's issuer is not the configured issuer`
    );
  }
  for (const name of DISCOVERED_URL_MEMBERS) {
    const value = member(name);
    if (value === undefined && OPTIONAL_URL_MEMBERS.has(name)) continue;
    const problem = upstreamUrlProblem(value);
    if (problem !== undefined) {
      throw invalidResponse(`${purpose}: the document's ${name} ${problem}`);
    }
  }
  const listed = (name: string): readonly string[] | undefined => {
    const value = member(name);
    if (value === undefined) return undefined;
    if (
      !Array.isArray(value) ||
      !value.every((item) => typeof item === 'string')
    ) {
      throw invalidResponse(
        `${purpose}: the document's ${name} is not a list of strings`
      );
    }
    return value as string[];
  };
  const responseTypes = listed('response_types_supported');
  if (responseTypes !== undefined && !responseTypes.includes('code')) {
    throw invalidResponse(
      `${purpose}: the provider does not support response_type=code`
    );
  }
  const challengeMethods = listed('code_challenge_methods_supported');
  if (challengeMethods !== undefined && !challengeMethods.includes('S256')) {
    throw invalidResponse(
      `${purpose}: the provider does not support PKCE with S256`
    );
  }
  const authMethods = listed('token_endpoint_auth_methods_supported');
  // A signed client secret reaches the provider as a client_secret_post one.
  const authMethod =
    config.clientAuthentication.method === UPSTREAM_SIGNED_CLIENT_SECRET
      ? 'client_secret_post'
      : config.clientAuthentication.method;
  if (authMethods !== undefined && !authMethods.includes(authMethod)) {
    throw invalidResponse(
      `${purpose}: the provider does not support ${authMethod}`
    );
  }
  const authentication = config.clientAuthentication;
  if (authentication.method === 'private_key_jwt') {
    const assertionAlgorithms = listed(
      'token_endpoint_auth_signing_alg_values_supported'
    );
    if (
      assertionAlgorithms !== undefined &&
      !assertionAlgorithms.includes(authentication.signingAlgorithm)
    ) {
      throw invalidResponse(
        `${purpose}: the provider does not take client assertions signed with ${authentication.signingAlgorithm}`
      );
    }
  }
  const responseModes = listed('response_modes_supported');
  if (
    responseModes !== undefined &&
    !responseModes.includes(config.responseMode)
  ) {
    throw invalidResponse(
      `${purpose}: the provider does not support ${config.responseMode}`
    );
  }
  const signingAlgorithms = listed('id_token_signing_alg_values_supported');
  const issParameter = member('authorization_response_iss_parameter_supported');
  if (issParameter !== undefined && typeof issParameter !== 'boolean') {
    throw invalidResponse(
      `${purpose}: the document's authorization_response_iss_parameter_supported is not a boolean`
    );
  }
  const userinfo = member('userinfo_endpoint') as string | undefined;
  const pqcSignatureEndpoint = member('pqc_signature_endpoint') as
    | string
    | undefined;
  return Object.freeze({
    issuer: config.issuer,
    authorizationEndpoint: member('authorization_endpoint') as string,
    tokenEndpoint: member('token_endpoint') as string,
    jwksUri: member('jwks_uri') as string,
    ...(userinfo === undefined ? {} : { userinfoEndpoint: userinfo }),
    ...(pqcSignatureEndpoint === undefined ? {} : { pqcSignatureEndpoint }),
    issParameterSupported: issParameter === true,
    idTokenSigningAlgorithms: Object.freeze(
      signingAlgorithms === undefined
        ? [...config.idTokenSigningAlgorithms]
        : config.idTokenSigningAlgorithms.filter((algorithm) =>
            signingAlgorithms.includes(algorithm)
          )
    ),
    endpointSource: 'remote_document',
  });
}

/**
 * Whether the discovery document names the configured issuer, byte for byte
 * (Discovery §4.3), or a multi-tenant provider's configured template.
 */
export function documentNamesIssuer(
  document: Record<string, unknown>,
  config: Pick<UpstreamOidcMetadataConfig, 'issuer' | 'tenantIssuer'>
): boolean {
  const issuer = Object.hasOwn(document, 'issuer')
    ? document['issuer']
    : undefined;
  return issuer === (config.tenantIssuer?.template ?? config.issuer);
}

/** The checks between the metadata and the rest of the config. */
function checkedForConfig(
  metadata: UpstreamProviderMetadata,
  config: UpstreamOidcMetadataConfig
): UpstreamProviderMetadata {
  if (metadata.idTokenSigningAlgorithms.length === 0) {
    throw invalidResponse(
      'the provider signs ID tokens with none of the algorithms the config allows'
    );
  }
  if (config.fetchUserinfo && metadata.userinfoEndpoint === undefined) {
    throw invalidResponse(
      'the config reads userinfo, and the provider names no userinfo endpoint'
    );
  }
  return metadata;
}
