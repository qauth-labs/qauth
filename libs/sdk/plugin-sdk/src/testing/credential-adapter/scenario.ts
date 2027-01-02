import type {
  CredentialAdapterAccount,
  CredentialAdapterEgressRequest,
  CredentialAdapterEgressResponse,
  CredentialAdapterIdentity,
  CredentialAdapterInstallation,
} from '../../credential-adapter/adapter.js';

/**
 * What the author of a credential adapter brings to the contract test kit
 * (#1657): the platform, played by a fake in the same process or by a server of
 * its own, and what there is on it.
 *
 * @experimental
 */

/**
 * The platform of the kit's run.
 *
 * @experimental
 */
export interface CredentialAdapterKitScenario {
  /** A config of the adapter, which its `configSchema` accepts. */
  readonly config: unknown;
  /** The identity the adapter acts for on the platform. */
  readonly identity: CredentialAdapterIdentity;
  /**
   * At least two places the identity reaches, as an agent's rights name them,
   * both of one installation.
   */
  readonly locations: readonly [string, string, ...string[]];
  /** The account that installation is on. */
  readonly account: CredentialAdapterAccount;
  /**
   * Other spellings of the first location that the platform takes for the same
   * place: in other letters, or under a former name.
   */
  readonly otherSpellings: readonly [string, ...string[]];
  /**
   * At least two permissions the identity has at each of them. None covers
   * another, as write covers read: a platform with one level for each permission
   * would be asked for the higher one alone.
   */
  readonly permissions: readonly [string, string, ...string[]];
  /** A place of the same form that the platform does not have. */
  readonly missingLocation: string;
  /** What there is for the checks of `ownIdentities`; needed by an adapter that has them. */
  readonly ownIdentities?: {
    /** An installation of the identity by a stranger, on another account. */
    readonly otherInstallation: CredentialAdapterInstallation;
    /**
     * Whether the platform gives the list of installations in pages. With `true`
     * the two installations of the run must not fit on one.
     */
    readonly isListPaged: boolean;
  };
  /**
   * Answer one call as the platform would. A request for a credential is
   * granted exactly what it asks for, or everything where it names no list, and
   * `options.alsoGrant` beside it.
   *
   * The kit deletes credentials and, with `ownIdentities`, removes the
   * installation of `locations`: the platform keeps track of both, and does not
   * take the deletion of a credential that is gone.
   */
  egress(
    request: CredentialAdapterEgressRequest,
    options: CredentialAdapterKitAnswerOptions
  ): CredentialAdapterEgressResponse | Promise<CredentialAdapterEgressResponse>;
  /**
   * What `request` asks a credential for, in the contract's words, or
   * `undefined` for any other request. A list the request does not have stays
   * out of the answer: the kit fails an adapter that leaves one out. A request
   * that an adapter makes to read something, outside `vend()`, may name its
   * resources in another way than by id: answer what it says.
   */
  credentialRequest(
    request: CredentialAdapterEgressRequest
  ): CredentialAdapterKitCredentialRequest | undefined;
  /**
   * Sign the app assertion, for a platform that checks the signature. Without
   * it the kit hands out one with the right claims that nobody signed.
   */
  signAppAssertion?(claims: {
    readonly iss: string;
    readonly iat: number;
    readonly exp: number;
  }): string | Promise<string>;
}

/**
 * How the platform answers one call, beyond what the request says.
 *
 * @experimental
 */
export interface CredentialAdapterKitAnswerOptions {
  /**
   * What the platform grants beside what it was asked for, as one that reads a
   * request more widely than it was meant. Its answer says so. The permission is
   * one of the scenario's, or `kit:unknown-grant`, which stands for one of the
   * platform's that the adapter has no string for: give it any such name.
   */
  readonly alsoGrant?: {
    readonly resourceId: string;
    readonly permission: string;
  };
  /**
   * The answer to a request for a credential leaves out which resources and
   * which permissions were granted.
   */
  readonly withoutLists?: true;
}

/**
 * What one request asks the platform for a credential for.
 *
 * @experimental
 */
export interface CredentialAdapterKitCredentialRequest {
  /** The resources the request names: by the platform's ids, in `vend()`. */
  readonly resourceIds?: readonly string[] | undefined;
  /** The permissions the request names, in the adapter's strings. */
  readonly permissions?: readonly string[] | undefined;
}

/**
 * What a passing run checked, in order: the names of the rules.
 *
 * @experimental
 */
export interface CredentialAdapterKitReport {
  readonly checks: readonly string[];
}
