import {
  type UpstreamAssertionAlgorithm,
  type UpstreamClientAssertion,
  upstreamClientAssertionOf,
} from '@qauth-labs/server-federation';

import {
  upstreamAssertionIssuerProblem,
  upstreamClientIdProblem,
} from './config';

/**
 * WHOSE CLIENT A PROVIDER'S CLIENT ASSERTIONS SPEAK FOR (#1073): the client
 * id QAuth is registered under at the provider, the `iss` of its signed
 * client secret when that is not the client id, and the algorithm of the key
 * registered there.
 *
 * The signer role signs a client assertion (`private_key_jwt`) or a signed
 * client secret with the realm's `upstream_client_assertion` key for the
 * provider, and sets `iss` and `sub` itself, from the realm's stored record
 * of the provider, never from the signing request. A preset makes its
 * provider config with its own code, which neither the signer's process nor
 * the admin API runs, so the preset says in its manifest which members of its
 * config name the client (#950). The admin API reads the record from them
 * with {@link declaredUpstreamAssertionClient} when it writes the realm's
 * configuration of the preset, and stores it beside it, where the signer
 * reads it.
 */
export interface UpstreamAssertionClient {
  /** The client id at the provider: the assertion's `sub`, and its `iss` unless {@link assertionIssuer} is set. */
  readonly clientId: string;
  /** The `iss` of a signed client secret that is not the client id, such as Sign in with Apple's Team ID. */
  readonly assertionIssuer?: string;
  /** The algorithm of the key registered with the provider: the key the signer signs with. */
  readonly algorithm: UpstreamAssertionAlgorithm;
}

/**
 * The assertion client of a parsed provider config, or `undefined` for one
 * that authenticates with a client secret, and so has the signer sign
 * nothing.
 */
export function upstreamAssertionClientOf(config: {
  readonly clientId: string;
  readonly clientAuthentication:
    | { readonly method: 'client_secret_basic' | 'client_secret_post' }
    | {
        readonly method: 'private_key_jwt';
        readonly signingAlgorithm: UpstreamAssertionAlgorithm;
      }
    | {
        readonly method: 'signed_client_secret';
        readonly signingAlgorithm: UpstreamAssertionAlgorithm;
        readonly assertionIssuer?: string | undefined;
      };
}): UpstreamAssertionClient | undefined {
  const authentication = config.clientAuthentication;
  switch (authentication.method) {
    case 'private_key_jwt':
      return Object.freeze({
        clientId: config.clientId,
        algorithm: authentication.signingAlgorithm,
      });
    case 'signed_client_secret':
      return Object.freeze({
        clientId: config.clientId,
        ...(authentication.assertionIssuer === undefined
          ? {}
          : { assertionIssuer: authentication.assertionIssuer }),
        algorithm: authentication.signingAlgorithm,
      });
    default:
      return undefined;
  }
}

/**
 * The assertion client that the `clientAssertions` of a preset's manifest
 * name for one realm's `config` (#950), or `undefined` when none is for it: a
 * config whose client authenticates with a client secret. The config is the
 * one the admin sends, with the defaults of its schema filled in.
 *
 * @throws TypeError when a member it names holds no value the signer could
 *   sign for: the message names the entry's member and the problem, never the
 *   value
 */
export function declaredUpstreamAssertionClient(
  assertions: readonly UpstreamClientAssertion[],
  config: unknown
): UpstreamAssertionClient | undefined {
  const declared = upstreamClientAssertionOf(assertions, config);
  if (declared === undefined) return undefined;
  const { clientId, assertionIssuer, algorithm } = declared;
  if (clientId === undefined) throw new TypeError('the client id is not set');
  const clientIdProblem = upstreamClientIdProblem(clientId);
  if (clientIdProblem !== undefined)
    throw new TypeError(`the client id ${clientIdProblem}`);
  if (assertionIssuer !== undefined) {
    const problem = upstreamAssertionIssuerProblem(assertionIssuer);
    if (problem !== undefined)
      throw new TypeError(`the assertion issuer ${problem}`);
  }
  return Object.freeze({
    clientId,
    ...(assertionIssuer === undefined ? {} : { assertionIssuer }),
    algorithm,
  });
}
