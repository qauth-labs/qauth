import type { z } from 'zod';

import type { CREDENTIAL_ADAPTER_CONTRACT } from './contract.js';

/**
 * The credential adapter contract (#1657, ADR-014 §9, ADR-016 §2 and §3): what
 * teaches QAuth one outside platform, such as a code host.
 *
 * EXPERIMENTAL, like the AuthMethod contract: both are the plugin API of
 * ADR-018 §4.
 *
 * QAuth decides what a credential may do before it calls an adapter, and
 * compares what the adapter answers with what it asked for. So nothing here
 * names a tree, a node, an agent or a scope: an adapter maps places and
 * permissions to its platform's own, asks for exactly those, and says what it
 * got.
 *
 * Every id is text. Some platforms' numeric ids are past
 * `Number.MAX_SAFE_INTEGER`, and `JSON.parse` rounds those: read such an id
 * from the answer's text (the `source` a reviver is handed), never through a
 * number.
 *
 * Every function but `origins()` rejects with a `CredentialAdapterError` when it
 * cannot do what it was asked. None answers a guess, a part of a list or an old
 * answer.
 *
 * An adapter that needs a credential of its own to read something, such as the
 * id of a private repository, asks for one as `vend()` does, with a resource
 * list and a permission list, for no more than it reads, and deletes it before it
 * answers. One that got a credential and then cannot answer deletes it too: QAuth
 * never learns of either.
 *
 * @typeParam TConfig - the parsed config, the output of `configSchema`
 * @experimental
 */
export interface CredentialAdapter<TConfig = unknown> {
  /** The contract version the adapter is written against. */
  readonly contract: typeof CREDENTIAL_ADAPTER_CONTRACT;
  /** The adapter's name: `CREDENTIAL_ADAPTER_NAME_PATTERN`. */
  readonly name: string;
  /**
   * The schema of the adapter's config, such as the address of a platform that
   * people host themselves. An object that holds no secret: a member marked
   * `writeOnly` is refused. The keys an adapter's calls are signed with stay
   * with QAuth ({@link CredentialAdapterContext.signAppAssertion}).
   */
  readonly configSchema: z.ZodType<TConfig>;
  /**
   * Every origin of the platform the adapter calls, or names in a
   * {@link CredentialUsage.deletion}, for this config: 1 to 8 `https` origins,
   * such as `https://api.code.example`. QAuth refuses a call to any other, so an
   * assertion or a credential never goes to a host that an agent or an answer
   * named. It reads the config alone.
   */
  origins(config: TConfig): readonly string[];
  /**
   * Whether the platform has a call that deletes a credential. Where it has
   * none, a credential works until it expires, whatever is revoked at QAuth.
   */
  readonly deletable: boolean;
  /**
   * The permissions the platform adds to every credential and no request can
   * leave out, in the adapter's strings, such as `metadata:read`. `vend()`
   * answers them like any other, and QAuth takes them for granted.
   */
  readonly impliedPermissions?: readonly string[];
  /**
   * What the platform says `location` is: a place as an agent's rights name it,
   * such as a repository's web URL. Two spellings of one place, a former name
   * among them, answer the same `id`. An agent chose the text: one that is no
   * place of this platform, such as a URL of another host, rejects with
   * `not_found`.
   */
  resolveResource(
    location: string,
    context: CredentialAdapterContext<TConfig>
  ): Promise<CredentialAdapterResource>;
  /**
   * Ask the platform for one credential. The request to the platform always
   * names its resources and its permissions, exactly those of `request`: a
   * platform may read a missing list as everything. Where the platform has one
   * level for each permission, the request names the highest of those asked for.
   * Rejects with `unknown_action`, before it asks for a credential, when one of
   * the permissions is none the adapter knows.
   */
  vend(
    request: CredentialAdapterVendRequest,
    context: CredentialAdapterContext<TConfig>
  ): Promise<VendedCredential>;
  /**
   * Delete a credential at the platform. Resolves once the platform does not
   * take it any more, so for one that expired or was deleted before too. With
   * `deletable: false` it rejects with `refused`.
   */
  deleteCredential(
    credential: string,
    context: CredentialAdapterContext<TConfig>
  ): Promise<void>;
  /**
   * What QAuth needs before an agent can act on the platform under an identity
   * of its own (ADR-016 §1 and §2). Without it, the adapter serves only the
   * identity an operator configures for an organisation.
   */
  readonly ownIdentities?: CredentialAdapterOwnIdentities<TConfig>;
}

/**
 * What an adapter does for the identities that agents have of their own: all of
 * it, or none. Such an identity is public on some platforms, and anyone can
 * install it: QAuth finds and removes those installations.
 *
 * @experimental
 */
export interface CredentialAdapterOwnIdentities<TConfig = unknown> {
  /**
   * The identity the key behind `context.signAppAssertion` opens, as the
   * platform says it.
   */
  identify(
    context: CredentialAdapterContext<TConfig>
  ): Promise<CredentialAdapterIdentified>;
  /** The platform's account of this login, or of this id. */
  readAccount(
    account: CredentialAdapterAccountQuery,
    context: CredentialAdapterContext<TConfig>
  ): Promise<CredentialAdapterAccount>;
  /**
   * Every installation of the identity. Rejects when one page of the
   * platform's list cannot be read: a part of the list would hide the rest.
   */
  listInstallations(
    context: CredentialAdapterContext<TConfig>
  ): Promise<readonly CredentialAdapterInstallation[]>;
  /** Remove one installation. Resolves for one that is gone already. */
  removeInstallation(
    installationId: string,
    context: CredentialAdapterContext<TConfig>
  ): Promise<void>;
  /**
   * How the platform signs its notice of a new installation, where it sends
   * one. Without it QAuth finds new installations in `listInstallations()`
   * alone.
   */
  readonly installationNotice?: CredentialAdapterInstallationNotice;
}

/**
 * How a platform signs the notice of a new installation, as data: QAuth checks
 * the signature itself, and no code of the adapter sees the notice. A notice is
 * never evidence. QAuth reads the installation from the platform before it acts
 * on one.
 *
 * The signature is the HMAC of the request's raw body under a secret the
 * platform and QAuth share, in hexadecimal.
 *
 * @experimental
 */
export interface CredentialAdapterInstallationNotice {
  /** The header that carries the signature, in lower case. */
  readonly signatureHeader: string;
  /** What stands before the signature in the header: `sha256=`, or `''`. */
  readonly signaturePrefix: string;
  readonly algorithm: 'hmac-sha256';
  /**
   * The member of the JSON body that holds the installation's id, by path:
   * `installation.id`. The id may be a number there: QAuth reads its digits.
   */
  readonly installationIdMember: string;
}

/**
 * What an adapter is handed beside the arguments of a call: these four members.
 * Never a key, a database handle or a token of the agent.
 *
 * A context belongs to one identity on the platform: the one the credential is
 * vended from, or the one that is read.
 *
 * @experimental
 */
export interface CredentialAdapterContext<TConfig = unknown> {
  /**
   * The adapter's config, parsed by its `configSchema`: plain data (objects,
   * arrays and primitives), frozen.
   */
  readonly config: TConfig;
  /** Every call to the platform goes through here (ADR-019 Decision 8). */
  readonly egress: CredentialAdapterEgress;
  /**
   * Sign the platform's app assertion: a JWT that says, for a few minutes, that
   * its bearer is this context's identity. QAuth writes its claims: `iss`, the
   * identity's `upstreamId`, `iat` and `exp`, and no other. So an adapter signs
   * nothing else with the key, and nothing for another identity. A request with
   * a member that is not below is refused.
   *
   * It goes into a header or a body, never into a URL, a log line, the message
   * of an error or an answer.
   */
  signAppAssertion(request: AppAssertionRequest): Promise<string>;
  /** A logger. Never log an assertion, a credential or an answer that holds one. */
  readonly log: CredentialAdapterLogger;
}

/**
 * Input of {@link CredentialAdapterContext.signAppAssertion}.
 *
 * @experimental
 */
export interface AppAssertionRequest {
  /** From 1 to `MAX_APP_ASSERTION_LIFETIME_SECONDS`. */
  readonly lifetimeSeconds: number;
}

/**
 * The egress client as an adapter sees it.
 *
 * @experimental
 */
export interface CredentialAdapterEgress {
  /**
   * Send one request. Resolves with the platform's answer, whatever its status;
   * rejects when the call is refused (an origin that `origins()` does not name, a
   * private address no operator allowed, a cap) or fails.
   *
   * It follows no redirect: a redirect answer comes back like any other, with
   * its `location`. An adapter may send the request again to a `location` on the
   * origin it called, once, as a platform answers for a place with a new name. It
   * never sends an assertion or a credential to another origin.
   */
  request(
    request: CredentialAdapterEgressRequest
  ): Promise<CredentialAdapterEgressResponse>;
}

/**
 * One call to the platform.
 *
 * @experimental
 */
export interface CredentialAdapterEgressRequest {
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  /**
   * An absolute `https` URL on one of the adapter's `origins()`, without a user
   * name, a password, an assertion or a credential: a URL is logged.
   */
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
  /** Not allowed with `GET`. */
  readonly body?: string | Uint8Array;
}

/**
 * The platform's answer to one call.
 *
 * @experimental
 */
export interface CredentialAdapterEgressResponse {
  readonly status: number;
  /** Lower-case names. */
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Uint8Array;
}

/**
 * The part of a pino-style logger an adapter uses.
 *
 * @experimental
 */
export interface CredentialAdapterLogger {
  debug(fields: Record<string, unknown>, message: string): void;
  info(fields: Record<string, unknown>, message: string): void;
  warn(fields: Record<string, unknown>, message: string): void;
  error(fields: Record<string, unknown>, message: string): void;
}

/**
 * An account of the platform: a person's or an organisation's.
 *
 * Every id of this contract is 1 to 255 printable ASCII characters without
 * spaces, and a login 1 to 255 characters without a control or an invisible one.
 *
 * @experimental
 */
export interface CredentialAdapterAccount {
  /** The platform's id of the account, which no other account gets later. */
  readonly id: string;
  /** What the platform calls it now. For people to read: it can change hands. */
  readonly login: string;
}

/**
 * Which account to read: by login or by id, never a string that could be
 * either, since a login may be made of digits alone.
 *
 * @experimental
 */
export type CredentialAdapterAccountQuery =
  | { readonly login: string; readonly id?: never }
  | { readonly id: string; readonly login?: never };

/**
 * A place on the platform, as the platform says it.
 *
 * @experimental
 */
export interface CredentialAdapterResource {
  /**
   * The platform's immutable id of the place, which a new name leaves as it is.
   * Never made of the location: what an owner closed stays closed under it.
   */
  readonly id: string;
  /** The installation of the identity that reaches the place. */
  readonly installationId: string;
  /**
   * The account that installation is on, by which QAuth decides whether the
   * identity may act there. Where it reaches a place of another account, this is
   * still the installation's.
   */
  readonly account: CredentialAdapterAccount;
}

/**
 * One installation of an identity.
 *
 * @experimental
 */
export interface CredentialAdapterInstallation {
  readonly id: string;
  /**
   * The account the identity is installed on, or `null` where the platform names
   * none. The installation is in the list all the same: QAuth takes it for a
   * stranger's.
   */
  readonly account: CredentialAdapterAccount | null;
}

/**
 * The identity on the platform a credential is vended from: an app, where the
 * platform has apps.
 *
 * @experimental
 */
export interface CredentialAdapterIdentity {
  /** The platform's id of the app, as QAuth's configuration or its owner names it. */
  readonly upstreamId: string;
}

/**
 * The identity a key opens, as the platform says it.
 *
 * @experimental
 */
export interface CredentialAdapterIdentified extends CredentialAdapterIdentity {
  /**
   * The platform's id of the account that acts, which its commits and comments
   * are attributed to. Not the app's id, where the two differ.
   */
  readonly externalId: string;
  /** What the platform calls the account that acts, or `null`. */
  readonly login: string | null;
  /**
   * The address the platform attributes its work to, or `null`: at most 320
   * printable ASCII characters without spaces.
   */
  readonly email: string | null;
  /**
   * The platform's own answer, which QAuth keeps with the agent's binding: a
   * JSON object of at most `MAX_CREDENTIAL_ADAPTER_PROOF_BYTES`, without a
   * secret.
   */
  readonly proof: Readonly<Record<string, unknown>>;
}

/**
 * What a credential is asked for. Neither list is ever empty.
 *
 * @experimental
 */
export interface CredentialAdapterVendRequest {
  /** Where it may act: answers of `resolveResource()`, all of one installation. */
  readonly resources: readonly CredentialAdapterResource[];
  /**
   * What it may do there, in the strings an agent's rights use and the adapter
   * defines: `contents:read`. Each is 1 to 128 printable ASCII characters
   * without spaces.
   */
  readonly permissions: readonly string[];
  /** Whom it is vended from: the identity of the context. */
  readonly identity: CredentialAdapterIdentity;
}

/**
 * A credential, what it can do and how its holder uses it.
 *
 * `resourceIds` and `permissions` are what the platform says it granted, read
 * from its answer and never copied from the request, and also when it granted
 * more than was asked: QAuth compares the two, deletes a credential that can do
 * more, and hands out none. So nothing of the grant is left out:
 *
 * - a list the platform's answer does not have, or has as "all", is `'all'`;
 * - a granted permission the adapter has no string for is answered in the
 *   platform's own words;
 * - where a granted level covers another that was asked for too, as write covers
 *   read, both are answered.
 *
 * @experimental
 */
export interface VendedCredential {
  /** The credential itself: 1 to 8192 printable ASCII characters without spaces. */
  readonly credential: string;
  /** When the platform stops taking it, in epoch milliseconds, before the year 10000. */
  readonly expiresAt: number;
  /** The resources the platform granted, by `CredentialAdapterResource.id`. */
  readonly resourceIds: readonly string[] | 'all';
  /** The permissions the platform granted, in the strings of the request. */
  readonly permissions: readonly string[] | 'all';
  /**
   * Whom the platform shows as the author of what the credential does, or
   * `null` where it does not say.
   */
  readonly attribution: CredentialAttribution | null;
  readonly usage: CredentialUsage;
}

/**
 * The author the platform shows.
 *
 * @experimental
 */
export interface CredentialAttribution {
  readonly login: string;
  /** The address for a commit that the platform then shows as the author's. */
  readonly email: string;
}

/**
 * How the holder of a credential uses it.
 *
 * @experimental
 */
export interface CredentialUsage {
  /**
   * The user name that goes with the credential as the password for `git` over
   * https, or `null` for a platform without git: 1 to 255 printable ASCII
   * characters without spaces or `:`. Never the credential: a user name is
   * logged.
   */
  readonly gitUsername: string | null;
  /**
   * The call that deletes the credential, which its holder makes with the
   * credential as `Authorization: Bearer`; `null` exactly when the adapter is
   * not `deletable`.
   */
  readonly deletion: CredentialDeletion | null;
}

/**
 * The call that deletes a credential.
 *
 * @experimental
 */
export interface CredentialDeletion {
  readonly method: 'DELETE' | 'POST';
  /**
   * An absolute `https` URL on one of the adapter's `origins()`, of at most 2048
   * characters, without a user name, a password or the credential.
   */
  readonly url: string;
}
