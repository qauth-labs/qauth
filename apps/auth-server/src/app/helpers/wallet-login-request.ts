import {
  exportEncryptionPrivateJwk,
  exportEncryptionPublicJwk,
  generateEphemeralEncryptionKeyPair,
} from '@qauth-labs/core-crypto';
import {
  buildOid4vpAuthorizationRequest,
  type CredentialRequestSpec,
  DIRECT_POST_JWT_RESPONSE_MODE,
  encodeOid4vpRequestUri,
  generateOid4vpRequestSecrets,
  hashOid4vpState,
  isSignedOid4vpRequest,
  type Oid4vpAuthorizationRequest,
  resolveOid4vpExpiry,
  resolveVerifierProfile,
  SD_JWT_VC_FORMAT,
  selectOid4vpResponseMode,
  signOid4vpRequestObject,
  UNSIGNED_CLIENT_ID_PREFIX,
  verifierKeyMatchesLeaf,
  verifierMaterialProvisionedBy,
  type VerifierProfile,
  type VerifierSigningMaterial,
} from '@qauth-labs/fastify-plugin-federation';
import { WALLET_RETURN_PATH } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance } from 'fastify';
import type { JWK } from 'jose';

import { env } from '../../config/env';
import { sealOid4vpResponseKey } from './oid4vp-response-key';
import { buildRealmUrl, type RealmUrlSource } from './realm-url';
import type { RealmRow } from './request-realm';
import { walletSignInAllowed } from './sign-in-policy';
import {
  provisionedVerifierMaterial,
  verifierSigningMaterial,
} from './verifier-identity';
import { storeWalletRequestObject } from './wallet-login-flow';

/**
 * Wallet-login request construction and the FAIL-CLOSED availability gate
 * (issue #239, ADR-004).
 *
 * ## The gate is the feature
 *
 * #296 is LOCKED on this: *"There is never a permissive fallback to the more
 * capable profile."* A deployment that has not selected a `VerifierProfile`
 * (#299) does not get a degraded wallet login — it gets no wallet login, and no
 * button offering one. {@link resolveWalletLoginCapability} is where that is
 * decided, and it answers `undefined` for every reason a wallet flow could not
 * be served correctly:
 *
 * - wallet federation is switched off (`WALLET_FEDERATION_ENABLED`, #232);
 * - no profile is selected, or the selected one is not provisioned (#299);
 * - the profile's posture needs capabilities this deployment does not have —
 *   a signed request on a deployment that provisioned no verifier identity
 *   (#377), or a response mode its own table contradicts;
 * - the profile does not permit the one credential format QAuth ships an
 *   adapter for (`dc+sd-jwt`; `mso_mdoc` needs ISO/IEC 18013-5, epic #231);
 * - the operator has not said WHICH credential to ask for
 *   (`OID4VP_REQUESTED_VCT`) — a query with no type constraint asks a wallet for
 *   any credential it holds, which OID4VP 1.0 §15.6 warns against.
 *
 * The posture checks duplicate refusals that `buildOid4vpAuthorizationRequest`
 * makes anyway, and that duplication is deliberate: the builder throwing is the
 * correct behaviour at request time, but a login page must not RENDER a button
 * whose only possible outcome is a 500. The builder remains the authority — it
 * is called with the same profile and re-asks every question — so the two cannot
 * drift into disagreement about what is permitted, only about when it is
 * noticed.
 *
 * ## The encrypted response (#377 Phase C)
 *
 * Under a profile that requires encryption (`haip-1.0`, HAIP §5.1) the request
 * asks for `direct_post.jwt`, and this helper MINTS the per-request ECDH-ES
 * pair the wallet encrypts to — HAIP §5: *"ephemeral encryption public keys
 * specific to each Authorization Request"*. The public half goes to the builder
 * for `client_metadata`; the private half is serialized, sealed for the row by
 * the signer with the realm's `data_at_rest` key (#546) and returned on
 * {@link WalletLoginInvocation.responseEncryption} for the caller to PERSIST
 * beside the state hash — it has to be, because the response arrives on a
 * different HTTP request than the one that minted it. Nothing about it is
 * operator material, which is why the gate above has no clause for it: a
 * deployment can always encrypt, so encryption never makes the button vanish.
 *
 * ## The signed request (#377, #546)
 *
 * The request object is signed by the signer, as the `web` role, with the
 * request realm's `oid4vp_request_signing` key (`signRequestObject`). This
 * process holds the certificate chain, which is public, and never the PEM.
 * The key boot step imports `OID4VP_VERIFIER_SIGNING_KEY` into the default
 * realm, and two realms never share a key (ADR-019 Decision 9), so under a
 * profile that signs its requests another realm offers no wallet login:
 * {@link resolveWalletLoginCapabilityIn} answers `undefined` for a realm whose
 * store holds no active request key the chain names.
 *
 * ## The same-device return leg (#405, ADR-013)
 *
 * The third wallet-facing URL lives here too: the absolute `redirect_uri` the
 * Response Endpoint hands a wallet on a same-device flow (OID4VP 1.0 §8.2,
 * HAIP 1.0 §5.1), built by {@link buildWalletLoginReturnUri} from the SAME
 * issuer base as the `response_uri` and the `request_uri`. It is the one URL
 * of the three that a browser, not a wallet, ends up fetching — so its shape
 * (a query parameter, never a fragment) is decided here once: the return leg
 * works without JavaScript.
 *
 * ## Whose issuer (#490)
 *
 * All three start at the issuer of the realm the request was resolved to
 * (`buildRealmUrl`, ADR-019 Decision 1), passed in by the caller. Never
 * `JWT_ISSUER`, the `Host` header or `X-Forwarded-*`. The capability itself
 * holds no URL: it is the deployment's wallet posture, the same for every
 * realm, and the wallet verification path resolves it with no request realm.
 */

/** Path of the `direct_post` Response Endpoint (`routes/oid4vp/response.ts`). */
export const OID4VP_RESPONSE_PATH = '/oid4vp/response';

/**
 * Path PREFIX of the JAR Request Object Endpoint
 * (`routes/oid4vp/request-object.ts`, #377).
 *
 * A prefix rather than a whole path because the handle is minted per request.
 * Written here beside the response path so both wallet-facing URLs are built
 * from one place and neither can drift from the route that serves it.
 */
export const OID4VP_REQUEST_OBJECT_PATH_PREFIX = '/oid4vp/request/';

/**
 * Path of the same-device return leg (`routes/interaction-wallet.ts`, #405),
 * in the Interaction API's identifiers (#620).
 *
 * Where the `redirect_uri` a wallet is handed after a `direct_post` points
 * (OID4VP 1.0 §8.2), carrying the Response Code as its `response_code` query
 * parameter. Written here beside the two paths above for the same reason they
 * are together: every wallet-facing URL is built from one place, on one origin,
 * and none can drift from the route that serves it. The route registers the
 * path as a literal because the docs-site endpoint-coverage invariant reads
 * route literals, not constants; this constant is the EMITTING side's one
 * spelling, and the same-device E2E suite, which follows a real `redirect_uri`
 * back into the app, is what proves the two meet.
 */
export const WALLET_LOGIN_RETURN_PATH = WALLET_RETURN_PATH;

/**
 * DCQL Credential Query id used by the login flow.
 *
 * One query, one id: the `vp_token` a wallet returns is a map keyed by these
 * ids (OID4VP 1.0 §8.1), and a stable id keeps the correlation trivial for #234.
 */
export const WALLET_LOGIN_CREDENTIAL_QUERY_ID = 'qauth_wallet_login';

/** Everything needed to build a wallet-login request, once the gate has passed. */
export interface WalletLoginCapability {
  /** The resolved active profile (#299). */
  readonly profile: VerifierProfile;
  /** Wallet Authorization Endpoint the QR/deep link targets (§5). */
  readonly walletInvocationEndpoint: string;
  /** What the Verifier asks for — derived from `OID4VP_REQUESTED_VCT`. */
  readonly credentials: readonly CredentialRequestSpec[];
  /**
   * The verifier's validated certificate chain (#377), or `undefined` when the
   * deployment provisioned none. The key it names is in the key store (#546).
   *
   * Carried on the CAPABILITY rather than looked up at build time so the gate
   * and the builder read one value: a page that offered a wallet login because
   * signing material existed must not then build a request without it.
   */
  readonly signingMaterial: VerifierSigningMaterial | undefined;
}

/** One built presentation request, plus everything the flow has to persist. */
export interface WalletLoginInvocation {
  /**
   * The wallet invocation URI — OPAQUE to the UI layer. Under
   * `oid4vp-1.0-base` it carries the request parameters inline; under a profile
   * that mandates signed requests it is a `request_uri` reference to a signed
   * JAR (RFC 9101, HAIP §5.1, #377). The page renders whatever this is without
   * interpreting it.
   */
  readonly invocationUri: string;
  /**
   * Handle addressing the parked request object, when the request was signed.
   *
   * Returned so the flow that owns it can delete it on a terminal outcome, the
   * way it already deletes its own record. `undefined` for an unsigned request,
   * where there is no request object at all.
   */
  readonly requestObjectHandle?: string;
  /** The request as built, for persistence of its DCQL query. */
  readonly request: Oid4vpAuthorizationRequest;
  /** SHA-256 of the request `state` — the only form ever persisted to the DB. */
  readonly stateHash: string;
  /** The request `nonce`, stored in the clear for #234 to compare verbatim. */
  readonly nonce: string;
  /** Absolute expiry (epoch ms) of the request. */
  readonly expiresAt: number;
  /**
   * The per-request decryption key, PROTECTED for storage, when the request
   * asked for `direct_post.jwt` (#377 Phase C). `undefined` under the plain
   * mode, where there is nothing to decrypt.
   *
   * Three values that go into the row TOGETHER (the schema's CHECK insists):
   * the `kid` the wallet will echo in the JWE header and the intake will look
   * the row up by, the sealed private half, and the `kid` of the
   * `data_at_rest` key that sealed it (#546). The caller copies them onto the request-state row and
   * nowhere else — not onto the browser's flow record, which is read under a
   * cookie the wallet never holds and has no business carrying a private key.
   */
  readonly responseEncryption?: WalletLoginResponseEncryption;
}

/** The three encrypted-response columns, as {@link buildWalletLoginInvocation} fills them. */
export interface WalletLoginResponseEncryption {
  /** `response_encryption_kid` — the `kid` published in `client_metadata.jwks`. */
  readonly kid: string;
  /** `response_encryption_private_jwk` — the private half, sealed by the signer. */
  readonly privateJwk: string;
  /** `response_encryption_sealing_kid` — the `data_at_rest` key that sealed {@link privateJwk}. */
  readonly sealingKid: string;
}

/**
 * Decide whether this deployment can serve a wallet login at all.
 *
 * @param fastify - server instance, for logging.
 * @returns the capability, or `undefined` when no wallet flow may be offered.
 * Never throws: a half-provisioned profile (`resolveVerifierProfile` throwing)
 * is an operator error that must not take down the password login page that
 * calls this to decide whether to render one extra link.
 */
export function resolveWalletLoginCapability(
  fastify: FastifyInstance
): WalletLoginCapability | undefined {
  if (!env.WALLET_FEDERATION_ENABLED) return undefined;

  let profile: VerifierProfile | undefined;
  try {
    // The realm argument is null because `realms.verifier_profile` does not
    // exist yet (#299) — the same call shape `routes/oid4vp/response.ts` uses,
    // so per-realm selection lands in both places at once.
    //
    // The third argument is NOT optional in practice (#377). `resolveVerifierProfile`
    // folds in `assertVerifierIdentityProvisioned`, and omitting the material
    // defaults it to `NO_VERIFIER_MATERIAL` — so a profile whose Client
    // Identifier Prefixes need an X.509 identity throws here even on a
    // deployment that provisioned a validated chain and booted on it. That would
    // silently un-render the wallet link on the login page for exactly the
    // deployments that configured wallet login most carefully. Threaded from the
    // one helper `app.ts`'s boot gate reads, so the two cannot disagree.
    profile = resolveVerifierProfile(
      null,
      { OID4VP_VERIFIER_PROFILE: env.OID4VP_VERIFIER_PROFILE },
      provisionedVerifierMaterial()
    );
  } catch (error) {
    fastify.log.error(
      { err: error },
      'wallet login unavailable: the selected VerifierProfile is not provisioned'
    );
    return undefined;
  }

  if (profile === undefined) return undefined;

  const vctValues = env.OID4VP_REQUESTED_VCT;
  if (vctValues === undefined || vctValues.length === 0) {
    fastify.log.debug(
      'wallet login unavailable: OID4VP_REQUESTED_VCT is not configured'
    );
    return undefined;
  }

  if (!profile.credentialFormats.includes(SD_JWT_VC_FORMAT)) return undefined;

  // The response mode follows from the profile (#377 Phase C), and the ONE way
  // it can fail is a profile table that contradicts itself — a posture naming a
  // mode its own list forbids. That is a refusal, never a downgrade: a downgrade
  // is the "half-configured verifier" #299 forbids. Asked here with the same
  // function the builder uses, so the two cannot disagree about the answer.
  try {
    selectOid4vpResponseMode(profile);
  } catch (error) {
    fastify.log.error(
      { err: error },
      'wallet login unavailable: the selected VerifierProfile declares a response posture its permitted modes contradict'
    );
    return undefined;
  }

  // Signed requests are no longer a blanket refusal (#377): a deployment that
  // provisioned an ES256 key and a chain can sign one. What is still refused is
  // a profile that MANDATES signing on a deployment that provisioned nothing to
  // sign with — the builder would throw at request time, and a login page must
  // not render a button whose only possible outcome is a 500.
  const signingMaterial = resolveSigningMaterial(fastify);

  if (profile.requestSigning === 'required' && signingMaterial === undefined) {
    fastify.log.debug(
      'wallet login unavailable: the selected VerifierProfile requires signed Authorization Requests and no OID4VP verifier signing material is provisioned'
    );
    return undefined;
  }

  return {
    profile,
    walletInvocationEndpoint: env.OID4VP_WALLET_INVOCATION_ENDPOINT,
    credentials: [
      {
        id: WALLET_LOGIN_CREDENTIAL_QUERY_ID,
        format: SD_JWT_VC_FORMAT,
        typeValues: [...vctValues],
      },
    ],
    signingMaterial,
  };
}

/**
 * Decide whether the request realm can serve a wallet login (#546): the
 * deployment's capability ({@link resolveWalletLoginCapability}), the realm's
 * sign-in policy, which must allow wallets (`signIn.methods`, #1504), and, when
 * the profile signs requests, an active `oid4vp_request_signing` key in the
 * realm's key store that the configured certificate chain names.
 *
 * The chain is the deployment's, and the key boot step imports its key into
 * the default realm only. Another realm under a signing profile therefore has
 * no key to sign with, and its pages render no wallet entry rather than one
 * whose every attempt fails with the uniform refusal (#296: no button whose
 * only outcome is a failure). Read through the signer's published keys, which
 * every role may read.
 *
 * @param fastify - server instance, for the signer and logging.
 * @param realm - the realm the browser's request was resolved to.
 * @param clientId - the client the wallet would sign the person in to, whose
 * own policy must allow wallets too (#1511); absent for a link, and for a
 * sign-in to no client.
 * @returns the capability, or `undefined` when this realm may not offer a
 * wallet flow. A key list that cannot be read answers `undefined`, logged.
 * @throws when the realm's sign-in policy cannot be read.
 */
export async function resolveWalletLoginCapabilityIn(
  fastify: FastifyInstance,
  realm: Pick<RealmRow, 'id'>,
  clientId?: string
): Promise<WalletLoginCapability | undefined> {
  const capability = resolveWalletLoginCapability(fastify);
  // A deployment that serves no wallet flow reads no policy.
  if (capability === undefined) return undefined;
  if (!(await walletSignInAllowed(fastify, { realmId: realm.id, clientId })))
    return undefined;
  return walletLoginCapabilityInRealm(fastify, capability, realm);
}

/**
 * The realm half of {@link resolveWalletLoginCapabilityIn}, for a capability
 * already resolved: exported so its rule is provable with an explicit
 * capability, as the env-backed one is resolved once per process.
 */
export async function walletLoginCapabilityInRealm(
  fastify: FastifyInstance,
  capability: WalletLoginCapability | undefined,
  realm: Pick<RealmRow, 'id'>
): Promise<WalletLoginCapability | undefined> {
  if (capability === undefined || !signsRequests(capability.profile))
    return capability;

  const material = capability.signingMaterial;
  // Refused by the capability already when the profile requires signing; a
  // profile that only prefers a signed prefix cannot present it without one.
  if (material === undefined) return undefined;

  try {
    const keys = await fastify.signer.getVerificationKeys(
      'web',
      realm.id,
      'oid4vp_request_signing'
    );
    const named = keys.some(
      (key) =>
        key.status === 'active' &&
        verifierKeyMatchesLeaf(
          material,
          key.publicJwk as Readonly<Record<string, unknown>>
        )
    );
    if (named) return capability;
    fastify.log.debug(
      { realmId: realm.id },
      "wallet login unavailable in this realm: its key store holds no OID4VP request key the verifier's certificate chain names"
    );
    return undefined;
  } catch (error) {
    fastify.log.error(
      { err: error, realmId: realm.id },
      "wallet login unavailable: the realm's OID4VP request keys could not be read"
    );
    return undefined;
  }
}

/** Whether the request realm's sign-in page offers a wallet login (#546), to `clientId` when it is a client's. */
export async function walletLoginOfferedIn(
  fastify: FastifyInstance,
  realm: Pick<RealmRow, 'id'>,
  clientId?: string
): Promise<boolean> {
  return (
    (await resolveWalletLoginCapabilityIn(fastify, realm, clientId)) !==
    undefined
  );
}

/**
 * Whether a request built under `profile` is signed: its presented Client
 * Identifier Prefix, the one the builder uses, is any but `redirect_uri`,
 * which OID4VP 1.0 §5.9.3 never signs (`isSignedOid4vpRequest`).
 */
function signsRequests(profile: VerifierProfile): boolean {
  const prefix = profile.verifierIdentity.presentedPrefixes[0]?.prefix;
  return prefix !== undefined && prefix !== UNSIGNED_CLIENT_ID_PREFIX;
}

/**
 * The absolute `response_uri` the wallet posts to (OID4VP 1.0 §8.2, REQUIRED),
 * on the realm's issuer. Under `oid4vp-1.0-base` it is also the Verifier's
 * `client_id` (`redirect_uri:<response_uri>`).
 */
export function walletLoginResponseUri(realm: RealmUrlSource): string {
  return buildRealmUrl(realm, OID4VP_RESPONSE_PATH);
}

/**
 * Build the absolute `redirect_uri` the Response Endpoint returns to a wallet
 * on a same-device flow (OID4VP 1.0 §8.2, HAIP 1.0 §5.1, #405).
 *
 * The origin is the issuer of the realm the wallet's response was sent to
 * (#490) — the base {@link walletLoginResponseUri} and the `request_uri` are
 * built on too, and the ONLY sanctioned source of a public origin. Never the
 * `Host` header or `X-Forwarded-*`: `TRUST_PROXY` only lets named proxies
 * report the client address and name the realm host to the realm resolver,
 * nothing else in the app reads the host or protocol headers, and a redirect
 * target shaped by a request header would hand an attacker the host in the URL
 * a wallet is told to open.
 *
 * The code rides as a query parameter, not a fragment, though §8.2 permits
 * either (its fragment example is non-normative): a fragment never reaches the
 * server, which would make the landing JS-only. The exposure a query parameter adds — request logs, browser
 * history, `Referer` — is closed elsewhere: the code is single-use, lives for
 * `WALLET_RETURN_CODE_TTL_MS`, pino redacts it from the logged `url`
 * (`config/logger.ts`), and the landing answers `no-store` / `no-referrer`.
 *
 * `encodeURIComponent` is the identity for the base64url alphabet a Response
 * Code is minted from, so the result is byte-for-byte
 * `<issuer>/interaction/v1-rc.0/wallet/return?response_code=<code>`; it is applied anyway
 * because a function that builds a URL must not lean on its caller's alphabet.
 *
 * Standalone rather than a field of {@link WalletLoginCapability}: the caller
 * is `routes/oid4vp/response.ts`, which serves the wallet and resolves no
 * capability (that object is the browser-side gate for rendering a login
 * button).
 *
 * @param realm - the realm the Response Endpoint request was resolved to.
 * @param code - a Response Code minted by `generateOid4vpResponseCode`.
 */
export function buildWalletLoginReturnUri(
  realm: RealmUrlSource,
  code: string
): string {
  return buildRealmUrl(
    realm,
    `${WALLET_LOGIN_RETURN_PATH}?response_code=${encodeURIComponent(code)}`
  );
}

/**
 * Read the deployment's verifier signing material without ever throwing.
 *
 * {@link verifierSigningMaterial} throws on a partial or invalid configuration,
 * and at BOOT that is exactly right — `app.ts` calls it during registration and
 * the deployment refuses to start. Reaching it again from this function means
 * the boot already accepted the configuration, so a throw here would be a
 * different process's problem; it is caught anyway because
 * {@link resolveWalletLoginCapability} promises never to throw, and the password
 * login page calls it to decide whether to render one extra link.
 */
function resolveSigningMaterial(
  fastify: FastifyInstance
): VerifierSigningMaterial | undefined {
  try {
    return verifierSigningMaterial();
  } catch (error) {
    fastify.log.error(
      { err: error },
      'wallet login unavailable: the OID4VP verifier signing material is misconfigured'
    );
    return undefined;
  }
}

/**
 * Build one presentation request and its wallet invocation URI.
 *
 * Delegates every posture decision to `buildOid4vpAuthorizationRequest`, which
 * re-asks the profile about each capability it exercises — including WHETHER the
 * request is signed, which follows from the Client Identifier Prefix the profile
 * presents and is not decided here.
 *
 * Asynchronous since #377, for the signed path — producing a JWS is a signer
 * call (#546), and parking it for the wallet to fetch needs the session store —
 * and, since Phase C, for the encrypted one, where minting the ECDH-ES pair is a
 * key generation and sealing it a signer call. An unsigned, unencrypted request does neither and takes the same
 * shape it always had.
 *
 * @param fastify - server instance; the signed path parks the request object on
 * the session store this owns.
 * @param capability - the resolved capability, carrying the signing material.
 * @param realm - the realm the browser's request was resolved to; the
 * `response_uri` and the `request_uri` are built on its issuer (#490), and the
 * signer signs and seals with its keys (#546).
 * @param clientName - optional human-readable Verifier name.
 * @throws Error when the active profile forbids something the request needs, or
 * when the request object cannot be parked; the signer's errors when the realm
 * has no request key or `data_at_rest` key, or the leaf names another key. The
 * caller renders the uniform refusal — an operator misconfiguration must not be
 * spelled out to a user.
 */
export async function buildWalletLoginInvocation(
  fastify: FastifyInstance,
  capability: WalletLoginCapability,
  realm: WalletLoginRealm,
  clientName?: string
): Promise<WalletLoginInvocation> {
  const secrets = generateOid4vpRequestSecrets();
  const encryption = await mintResponseEncryption(
    fastify,
    capability.profile,
    realm.id
  );

  const request = buildOid4vpAuthorizationRequest({
    profile: capability.profile,
    responseUri: walletLoginResponseUri(realm),
    credentials: capability.credentials,
    state: secrets.state,
    nonce: secrets.nonce,
    provisioned: verifierMaterialProvisionedBy(capability.signingMaterial),
    ...(capability.signingMaterial === undefined
      ? {}
      : { signingMaterial: capability.signingMaterial }),
    ...(clientName === undefined ? {} : { clientName }),
    ...(encryption === undefined
      ? {}
      : { responseEncryptionKey: encryption.publicJwk }),
  });

  const delivery = await deliverRequest(fastify, capability, realm, request);

  return {
    invocationUri: delivery.invocationUri,
    ...(delivery.requestObjectHandle === undefined
      ? {}
      : { requestObjectHandle: delivery.requestObjectHandle }),
    request,
    // Re-digested from the value that actually went into the request rather than
    // copied from `secrets`, so the stored key can only ever be the hash of the
    // `state` on the wire.
    stateHash: hashOid4vpState(request.state),
    nonce: request.nonce,
    expiresAt: resolveOid4vpExpiry(),
    ...(encryption === undefined
      ? {}
      : { responseEncryption: encryption.stored }),
  };
}

/** The realm a wallet-login request is built for: its issuer and its id. */
export type WalletLoginRealm = RealmUrlSource & Pick<RealmRow, 'id'>;

/** What {@link mintResponseEncryption} produced for one request. */
interface MintedResponseEncryption {
  /** The public half, `kid` stamped, for `client_metadata.jwks`. */
  readonly publicJwk: JWK;
  /** The private half, protected for the request-state row. */
  readonly stored: WalletLoginResponseEncryption;
}

/**
 * Mint the per-request encryption pair, when the profile's mode calls for one
 * (#377 Phase C, HAIP §5, OID4VP 1.0 §5.1).
 *
 * The decision is `selectOid4vpResponseMode`'s, made from the profile alone —
 * the same call the builder makes, so what is minted here and what the builder
 * expects cannot come apart. `undefined` under the plain mode: a pair minted
 * for a profile that forbids encryption would have to be thrown away, and the
 * builder refuses a key it did not ask for.
 *
 * The `kid` is the one `generateEphemeralEncryptionKeyPair` minted — 128 bits
 * of CSPRNG output, base64url — and it is used for THREE things that must
 * agree: the `kid` member of the published JWK (§5.1, the value the wallet
 * echoes per §8.3), the row's lookup column, and the context the signer seals
 * the private half under (#546). Stamped once and read three times, never
 * re-derived.
 *
 * `extractable: true` is required to serialize the private half at all. The
 * crypto layer defaults it to `false` and says why: a single-instance
 * deployment could keep the pair in memory. QAuth cannot — the response
 * arrives on a different HTTP request, possibly a different instance — so the
 * key leaves the runtime, sealed by the signer with the realm's `data_at_rest`
 * key (`sealOid4vpResponseKey`, #546).
 */
async function mintResponseEncryption(
  fastify: FastifyInstance,
  profile: VerifierProfile,
  realmId: string
): Promise<MintedResponseEncryption | undefined> {
  if (selectOid4vpResponseMode(profile) !== DIRECT_POST_JWT_RESPONSE_MODE)
    return undefined;

  const pair = await generateEphemeralEncryptionKeyPair({ extractable: true });
  const publicJwk = await exportEncryptionPublicJwk(pair);
  const privateJwk = await exportEncryptionPrivateJwk(pair);
  const sealed = await sealOid4vpResponseKey(
    fastify.signer,
    realmId,
    privateJwk,
    pair.kid
  );

  return {
    publicJwk,
    stored: {
      kid: pair.kid,
      privateJwk: sealed.value,
      sealingKid: sealed.sealingKid,
    },
  };
}

/** What {@link deliverRequest} produced. */
interface RequestDelivery {
  readonly invocationUri: string;
  readonly requestObjectHandle: string | undefined;
}

/**
 * Put the built request where the wallet can reach it (#377).
 *
 * Which form is used is decided by the REQUEST, via `isSignedOid4vpRequest` —
 * the same question `encodeOid4vpRequestUri` asks of the same value, so the two
 * cannot disagree. This function only does the WORK the chosen form needs:
 * signing and parking for the reference form, nothing for the inline one.
 *
 * Branching on "did the deployment provision signing material" instead would be
 * wrong, and wrong in a shipped configuration rather than a hypothetical one: a
 * deployment running `oid4vp-1.0-base` may perfectly well provision a verifier
 * identity — the boot validates it whatever profile is selected — and that
 * profile's preferred prefix is the unsigned one. The builder would emit an
 * unsigned request, this function would try to deliver it by reference, and
 * `encodeOid4vpRequestUri` would refuse. Every wallet login on the base profile
 * would break the moment an operator configured a chain.
 *
 * The request object is signed and parked BEFORE the URI is rendered, so a
 * failure to store is a failed sign-in attempt rather than a QR code pointing at
 * a handle that was never written.
 */
async function deliverRequest(
  fastify: FastifyInstance,
  capability: WalletLoginCapability,
  realm: WalletLoginRealm,
  request: Oid4vpAuthorizationRequest
): Promise<RequestDelivery> {
  if (!isSignedOid4vpRequest(request)) {
    return {
      invocationUri: encodeOid4vpRequestUri(
        capability.walletInvocationEndpoint,
        request
      ),
      requestObjectHandle: undefined,
    };
  }

  if (capability.signingMaterial === undefined) {
    // Unreachable through the builder, which refuses a signed prefix with no
    // material. Stated anyway rather than asserted away: it is the one place
    // where "the request says signed" and "we hold a key" could come apart, and
    // a narrowing cast here would be the thing that hid it.
    throw new Error(
      'A signed OID4VP Authorization Request was built without verifier signing material to sign it with (#377). This is a caller-wiring bug: the capability and the request disagree about whether this deployment can sign.'
    );
  }

  // Signed by the signer with the realm's request key, as the web role
  // (#546); it refuses a chain whose leaf names another key.
  const requestObject = await signOid4vpRequestObject({
    request,
    material: capability.signingMaterial,
    sign: ({ claims, certificateChain }) =>
      fastify.signer.signRequestObject('web', {
        realmId: realm.id,
        certificateChain,
        claims,
      }),
  });

  const handle = await storeWalletRequestObject(fastify, requestObject);

  return {
    invocationUri: encodeOid4vpRequestUri(
      capability.walletInvocationEndpoint,
      request,
      {
        mode: 'request-uri',
        requestUri: buildRealmUrl(
          realm,
          `${OID4VP_REQUEST_OBJECT_PATH_PREFIX}${handle}`
        ),
      }
    ),
    requestObjectHandle: handle,
  };
}
