/**
 * The fixed values of the credential adapter contract (#1657, ADR-014 §9,
 * ADR-018 §3 and §4).
 *
 * EXPERIMENTAL. The credential adapter contract is the second contract of the
 * plugin API (ADR-018 §4, the experimental item `plugin-api`): public and
 * documented, outside the 1.0 stability promise, and free to change in a minor
 * release. It has a version of its own, apart from the AuthMethod contract's.
 *
 * @packageDocumentation
 */

/**
 * The contract's name, as it appears in {@link CREDENTIAL_ADAPTER_CONTRACT}.
 *
 * @experimental
 */
export const CREDENTIAL_ADAPTER_CONTRACT_NAME = 'qauth-credential-adapter';

/**
 * The contract's version: a release candidate until QAuth 1.0.0
 * (ADR-018 §5). A breaking change raises the release-candidate number, so one
 * identifier never names two contracts.
 *
 * @experimental
 */
export const CREDENTIAL_ADAPTER_CONTRACT_VERSION = '1-rc.0';

/**
 * The contract an adapter declares it is written against, in its code and in
 * its package's manifest: `qauth-credential-adapter/1-rc.0`. QAuth does not
 * load a package that names another one.
 *
 * @experimental
 */
export const CREDENTIAL_ADAPTER_CONTRACT =
  `${CREDENTIAL_ADAPTER_CONTRACT_NAME}/${CREDENTIAL_ADAPTER_CONTRACT_VERSION}` as const;

/**
 * The export a package names its adapter by: `credentialAdapter`, a
 * `CredentialAdapter` object.
 *
 * @experimental
 */
export const CREDENTIAL_ADAPTER_EXPORT = 'credentialAdapter';

/**
 * The file a package ships its manifest in, at the package's root: the one
 * file of every QAuth plugin. Its `contract` says which contract it is of.
 *
 * @experimental
 */
export const CREDENTIAL_ADAPTER_MANIFEST_FILE = 'qauth-plugin.json';

/**
 * An adapter's `name`: 1 to 32 lower-case ASCII letters, digits and `-`, not
 * starting with `-`. An operator gives an agent type rights by this name, an
 * agent's binding names its platform by it, and it is a segment of the
 * credential service's route, so it is the same in every release of a package.
 *
 * @experimental
 */
export const CREDENTIAL_ADAPTER_NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,31}$/;

/**
 * Every reason an adapter may fail for; the list is closed:
 *
 * - `unknown_action`: a permission it was handed is none it knows. It asks the
 *   platform for no credential then: dropping the one it does not know would vend
 *   a credential other than the one that was asked for.
 * - `not_found`: the platform says that what was named does not exist, or that
 *   the identity does not reach it.
 * - `rate_limited`: the platform takes no more calls for now, whichever status it
 *   says so with. Some answer `403` with a header that tells it from a refusal.
 * - `unavailable`: the platform did not answer, or answered with an error of
 *   its own (a `5xx`) or with something the adapter cannot read.
 * - `refused`: the platform answered, and said no.
 *
 * QAuth vends nothing for any of them, nor for anything else an adapter throws.
 *
 * @experimental
 */
export const CREDENTIAL_ADAPTER_ERROR_CODES = Object.freeze([
  'unknown_action',
  'not_found',
  'rate_limited',
  'unavailable',
  'refused',
] as const);

/**
 * One of {@link CREDENTIAL_ADAPTER_ERROR_CODES}.
 *
 * @experimental
 */
export type CredentialAdapterErrorCode =
  (typeof CREDENTIAL_ADAPTER_ERROR_CODES)[number];

/**
 * The longest an app assertion may stay valid, in seconds. QAuth refuses to
 * sign a longer one.
 *
 * @experimental
 */
export const MAX_APP_ASSERTION_LIFETIME_SECONDS = 600;

/**
 * The largest `proof` an adapter may answer for an identity, in bytes of its
 * JSON form.
 *
 * @experimental
 */
export const MAX_CREDENTIAL_ADAPTER_PROOF_BYTES = 16 * 1024;
