import {
  InvalidClientError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import {
  createLocalJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  type JWTPayload,
  jwtVerify,
} from 'jose';

import { REDIS_KEYS } from '../constants/redis-keys';
import { hasOnlyClientIdCharacters } from '../schemas/common';
import {
  ASSERTION_SIGNING_ALG_VALUES_SUPPORTED,
  CLIENT_ASSERTION_TYPE_JWT_BEARER,
} from '../schemas/oauth';
import { isTreeAgentType } from './agent-type';
import type { OAuthClientLike } from './client-auth';
import { resolveClientKeySet } from './client-jwks';
import {
  cimdUnavailableError,
  isCimdClient,
  resolveClient,
} from './client-resolution';
import { isClientUsable } from './client-status';
import { realmIssuer } from './realm-url';
import type { RealmRow } from './request-realm';

/**
 * `private_key_jwt` client authentication — RFC 7523 §2.2 + RFC 7521 §6.
 *
 * A confidential client authenticates at the token, revocation and
 * introspection endpoints (#626) by presenting a
 * short-lived JWT it signed with a private key whose PUBLIC half the
 * authorization server already holds (`oauth_clients.jwks` inline, or
 * `oauth_clients.jwks_uri` by reference — RFC 7591 §2). No shared secret ever
 * crosses the wire, which is what makes this usable by a client the AS never
 * issued a secret to: a CIMD client identified by an https URL (CIMD §6.2),
 * which is the practical motivation for #384.
 *
 * ## Trust boundary
 *
 * The assertion is entirely attacker-controlled text until its signature
 * verifies. Every claim read before verification (`iss`, `sub`, the header
 * `alg`) is used ONLY to look up which registered key set to verify against —
 * never as an established fact. In particular:
 *
 *   - A `typ` other than none, `JWT` or `client-authentication+jwt` names
 *     another kind of JWT and is rejected (CIMD -03 §5, RFC 8725 §3.11).
 *   - Key material carried BY the assertion (`jwk`, `jku`, `x5u` headers) is
 *     rejected outright. Honouring it would let anyone sign their own
 *     credential and hand us the key to check it with.
 *   - `alg` is intersected with {@link ASSERTION_SIGNING_ALG_VALUES_SUPPORTED},
 *     the same list discovery advertises. That list is asymmetric-only, so
 *     `none` and every `HS*` MAC algorithm are impossible: an HS256 assertion
 *     verified against a public JWK is the classic algorithm-confusion attack,
 *     where the "signature" is an HMAC over a key the attacker can also read.
 *   - The client's registered `token_endpoint_auth_method` MUST be exactly
 *     `private_key_jwt`. A client provisioned for `client_secret_*` cannot be
 *     authenticated by assertion, and (enforced in `client-auth.ts`) a
 *     `private_key_jwt` client cannot fall back to its secret. Seeded clients
 *     carry a real `client_secret_hash` regardless of method, so this pairing
 *     check is what keeps the two methods from being interchangeable.
 *
 * ## Replay
 *
 * A bearer assertion that can be replayed is a bearer credential. RFC 7523 §3
 * therefore lets the AS require `jti`; we require it unconditionally and burn
 * it in Redis with `SET NX` for the remainder of the assertion's validity
 * window. Redis being unreachable FAILS THE REQUEST rather than skipping the
 * check — this is a security control, not a cache.
 *
 * ## Agent types
 *
 * While the Authority Tree is on, an agent type's assertion is held to more
 * (ADR-015 Decision 4, #1673; `isTreeAgentType`): it carries
 * `typ: client-authentication+jwt` and an `iat`, and it lives at most
 * {@link AGENT_TYPE_ASSERTION_MAX_LIFETIME_SECONDS}. The audience is the
 * issuer alone for every client already. When the store of used assertions
 * does not answer, an agent type is told to try again (`503`) instead of
 * `invalid_client`, which a program that runs unattended reads as final.
 */

/* -------------------------------------------------------------------------- */
/*                                   Bounds                                   */
/* -------------------------------------------------------------------------- */

/**
 * Clock-skew tolerance, in seconds, applied to the assertion's `exp` / `nbf` /
 * `iat`. Matches the ID-JAG default (`ID_JAG_CLOCK_SKEW_LEEWAY`) so the two
 * assertion verifiers behave identically, but is deliberately a constant rather
 * than that setting: tuning ID-JAG must not silently loosen client
 * authentication for every client on the deployment.
 */
export const CLIENT_ASSERTION_CLOCK_SKEW_LEEWAY_SECONDS = 60;

/**
 * Maximum permitted `exp - iat` of a client assertion, in seconds. RFC 7523 §3
 * requires `exp` but sets no ceiling; an assertion valid for a day is a
 * long-lived bearer credential in all but name. Bounding the lifetime also
 * bounds how long the `jti` replay entry must be retained.
 */
export const CLIENT_ASSERTION_MAX_LIFETIME_SECONDS = 300;

/**
 * The ceiling on `exp - iat` of an agent type's assertion while the Authority
 * Tree is on, in seconds (#1673). ADR-015 Decision 4 asks for a short life and
 * gives no number; this is the spawn assertion's (ADR-014 §4) and the
 * authorization challenge endpoint's.
 */
export const AGENT_TYPE_ASSERTION_MAX_LIFETIME_SECONDS = 60;

/**
 * `Retry-After`, in seconds, for an agent type while the store of used
 * assertions, or that of used DPoP proofs, does not answer.
 */
export const REPLAY_STORE_RETRY_AFTER_SECONDS = 5;

/** Maximum `jti` length accepted, in characters (bounds the hashed cache key input). */
const CLIENT_ASSERTION_MAX_JTI_LENGTH = 255;

/** Maximum `iss` / `sub` length accepted — a CIMD client_id is an URL, so this matches that cap. */
const CLIENT_ASSERTION_MAX_ISSUER_LENGTH = 2048;

/* -------------------------------------------------------------------------- */
/*                             Assertion verification                         */
/* -------------------------------------------------------------------------- */

/**
 * The realm a client assertion is presented in, its whole row: its id, where
 * the client is looked up, its issuer, the only audience, and its CIMD policy
 * (#534), which a CIMD client's resolution follows.
 */
export type ClientAssertionRealm = RealmRow;

/**
 * The `aud` a client assertion may name: the issuer identifier of the realm the
 * request was sent to (ADR-019 Decision 1, #490), and nothing else.
 *
 * RFC 7523 §3 and OIDC Core errata set 2 also allow the concrete token endpoint
 * URL, and this function used to accept it. The maintainer decided on
 * 2026-10-11 (ADR-011 §7) to refuse it for every client:
 * RFC 10070 and the OIDC Core errata set 3 draft both make the issuer
 * identifier the only audience. A client that names the token
 * endpoint URL is refused with `invalid_client`.
 *
 * The caller must also check that the issuer is the SOLE value of `aud`: `jose`
 * accepts an `aud` array that merely contains it.
 */
export function acceptedClientAssertionAudiences(
  realm: Pick<RealmRow, 'issuer'>
): string[] {
  return [realmIssuer(realm)];
}

function isPermittedAlg(alg: string | undefined): boolean {
  return (
    typeof alg === 'string' &&
    (ASSERTION_SIGNING_ALG_VALUES_SUPPORTED as readonly string[]).includes(alg)
  );
}

/** RFC 10070 §8.1's media type for a client authentication JWT, without its `application/` prefix. */
const CLIENT_AUTHENTICATION_JWT_TYPE = 'client-authentication+jwt';

/**
 * Whether the protected header's `typ` lets the JWT be a client assertion
 * (CIMD -03 §5 and RFC 8725 §3.11, #1178): absent, the generic `JWT`, or
 * `client-authentication+jwt`, the explicit type RFC 10070 §4 asks clients to
 * set. Compared as a media type (RFC 7515 §4.1.9): case-insensitively, with
 * the `application/` prefix optional.
 *
 * Any other explicit type names another kind of JWT, such as an access token
 * (`at+jwt`), a DPoP proof or a logout token, and is refused, so a JWT minted
 * for another purpose never authenticates a client. An assertion without a
 * `typ` stays accepted: RFC 10070 §4 calls refusing it NOT RECOMMENDED, since
 * the issuer-only audience above is what protects it.
 */
function isClientAssertionTyp(typ: unknown): boolean {
  return (
    typ === undefined ||
    mediaTypeOf(typ) === 'jwt' ||
    isClientAuthenticationTyp(typ)
  );
}

/**
 * Whether the protected header's `typ` is the explicit type of RFC 10070 §4
 * itself, compared as {@link isClientAssertionTyp} compares one. An agent
 * type's assertion must carry it (ADR-015 Decision 4): the machine that holds
 * the type's key signs other JWTs too, and the type tells them apart.
 */
function isClientAuthenticationTyp(typ: unknown): boolean {
  return mediaTypeOf(typ) === CLIENT_AUTHENTICATION_JWT_TYPE;
}

/** A `typ` as a media type (RFC 7515 §4.1.9): in lower case, without its `application/` prefix. */
function mediaTypeOf(typ: unknown): string | undefined {
  return typeof typ === 'string'
    ? typ.toLowerCase().replace(/^application\//, '')
    : undefined;
}

/**
 * The unverified `iss` of a client assertion, used ONLY to look up the client
 * record. Returns null when the assertion is not a decodable JWT or its
 * `iss`/`sub` do not both name the same client.
 *
 * RFC 7523 §3 requires `iss` to be the issuer of the assertion and, for client
 * authentication (§2.2 / RFC 7521 §6.1), `sub` to be the client_id. When the
 * client authenticates itself the two are the same principal, so a mismatch
 * means the assertion is either malformed or an attempt to have one client's
 * key vouch for another client's identity.
 */
export function readAssertionSubject(assertion: string): string | null {
  let payload;
  try {
    payload = decodeJwt(assertion);
  } catch {
    return null;
  }
  const iss = payload.iss;
  const sub = payload.sub;
  if (typeof iss !== 'string' || typeof sub !== 'string') return null;
  if (iss.length === 0 || iss.length > CLIENT_ASSERTION_MAX_ISSUER_LENGTH)
    return null;
  if (iss !== sub) return null;
  // The characters the body's `client_id` is held to.
  if (!hasOnlyClientIdCharacters(iss)) return null;
  return iss;
}

/**
 * A usable client stored by registration or by the operator, never a CIMD
 * one: a materialised CIMD row is only a cache of its document, which is not
 * fetched here. `null` for any other `client_id`, which the caller refuses as
 * `invalid_client`. The authorization challenge endpoint authenticates only
 * such clients (ADR-017 Decision 2, #646).
 */
export async function findStoredClient(
  fastify: FastifyInstance,
  realm: Pick<ClientAssertionRealm, 'id'>,
  clientId: string
): Promise<OAuthClientLike | null> {
  const stored = await fastify.repositories.oauthClients.findByClientId(
    realm.id,
    clientId
  );
  if (!stored || isCimdClient(stored) || !isClientUsable(stored)) return null;
  return stored;
}

/**
 * Look up the client an assertion claims to come from, through the shared
 * pre-registered → CIMD chain. A CIMD client (an https-URL `client_id`, CIMD
 * §6.2 — the case #384 exists to serve) is materialised on first use and
 * RE-resolved on every later one, as on the authorize, consent and
 * public-client paths (ADR-012 §3): the realm's CIMD switch and trust policy
 * (#534) and the document's current key set are applied only inside
 * `resolveClient`, so
 * reading the stored row directly would keep authenticating a client the
 * operator has switched off, or a key the client has rotated out
 * (ANT-2026-4V7HWAND).
 *
 * Returns null for an unknown, disabled or operator-suspended client. The caller maps that to the
 * same `invalid_client` every other failure produces, so this never becomes a
 * client-existence oracle. A CIMD client whose metadata document could not be
 * fetched now, with no valid copy kept, is a `503` instead (CIMD -03 §6.1,
 * #1178): an outage of the client's host is not a refused client.
 *
 * @throws TemporarilyUnavailableError for that transient failure
 */
async function findAssertionClient(
  fastify: FastifyInstance,
  realm: ClientAssertionRealm,
  clientId: string,
  storedClientsOnly: boolean
): Promise<OAuthClientLike | null> {
  if (storedClientsOnly) return findStoredClient(fastify, realm, clientId);
  const { client, failure } = await resolveClient(fastify, realm, clientId);
  if (failure === 'transient') throw cimdUnavailableError();
  if (!client || !isClientUsable(client)) return null;
  return client;
}

/**
 * Burn the assertion's `jti` so the same assertion cannot be presented twice.
 *
 * Runs AFTER signature verification on purpose: consuming a `jti` before the
 * signature is known good would let an unauthenticated caller invalidate
 * assertions a legitimate client is about to send.
 *
 * `SET NX` is the atomic primitive — a write that finds the key present means
 * this exact assertion was already accepted. Any Redis error rejects the
 * request: without a working store there is no replay protection, and silently
 * degrading to "accept" would turn every assertion into a reusable bearer
 * credential.
 *
 * @throws TemporarilyUnavailableError for an agent type of the Authority Tree
 *   when the store does not answer; every other client gets `invalid_client`
 */
async function consumeAssertionJti(
  fastify: FastifyInstance,
  clientId: string,
  jti: string,
  expSeconds: number,
  agentType: boolean
): Promise<void> {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const remaining = expSeconds - nowSeconds;
  // The entry must outlive the assertion. `jwtVerify` accepts it until
  // `exp + leeway`, and `exp` itself may be `max lifetime + leeway` away because
  // `iat` is allowed up to one leeway ahead of this clock. The ceiling therefore
  // counts the leeway TWICE; counting it once freed the `jti` while the
  // assertion of a client whose clock runs ahead was still acceptable
  // (ANT-2026-D8J0C6IS).
  const ttlSeconds = Math.min(
    Math.max(remaining, 1) + CLIENT_ASSERTION_CLOCK_SKEW_LEEWAY_SECONDS,
    CLIENT_ASSERTION_MAX_LIFETIME_SECONDS +
      2 * CLIENT_ASSERTION_CLOCK_SKEW_LEEWAY_SECONDS
  );

  const key = REDIS_KEYS.CLIENT_ASSERTION_JTI(clientId, jti);

  let stored: string | null;
  try {
    stored = await fastify.redis.set(key, '1', 'EX', ttlSeconds, 'NX');
  } catch {
    if (agentType) {
      throw new TemporarilyUnavailableError(REPLAY_STORE_RETRY_AFTER_SECONDS, {
        reason: 'client_assertion_replay_store_unavailable',
        clientId,
      });
    }
    throw new InvalidClientError(
      'client_assertion replay protection is unavailable'
    );
  }
  if (stored !== 'OK') {
    throw new InvalidClientError('client_assertion jti has already been used');
  }
}

/** Options for {@link authenticateClientAssertion}. */
export interface ClientAssertionOptions {
  /**
   * Runs with the client found, once it is registered for `private_key_jwt`,
   * and before its key set is read and the assertion's signature verified: a
   * caller refuses there what it would refuse after the check anyway, such as
   * a client past its introspection budget (#750), without paying for the
   * check or for a `jwks_uri` fetch. What it throws, the call throws.
   */
  readonly beforeSignatureCheck?: (client: OAuthClientLike) => Promise<void>;
  /**
   * Authenticate only a client stored by registration or by the operator. A
   * CIMD client (ADR-012), materialised or not, is refused as an unknown
   * client, and its metadata document is never fetched. The introspection
   * endpoint asks for this (#626): it limits per address only the requests
   * that fail, so a document fetch there would be bounded by nothing, and a
   * CIMD client never could introspect.
   */
  readonly storedClientsOnly?: boolean;
  /**
   * A stricter ceiling on `exp - iat`, in seconds, than
   * {@link CLIENT_ASSERTION_MAX_LIFETIME_SECONDS}. The authorization challenge
   * endpoint asks for 60 (ADR-017 Decision 2, #646). A value above that
   * default is ignored: an option never loosens the check.
   */
  readonly maxLifetimeSeconds?: number;
  /**
   * Refuse an assertion without `iat`, so its lifetime is measured from when
   * it was made rather than from now (ADR-017 Decision 2, #646). Without it an
   * assertion that has no `iat` is measured from the time of the check.
   */
  readonly requireIat?: boolean;
  /**
   * Called with the assertion's verified claims once every check has passed
   * and its `jti` is burned, before the client is returned: the authorization
   * challenge endpoint reads the end-user address a first-party backend
   * asserts there (`qauth_end_user_ip`, ADR-017 Decision 7, #646). Never
   * called for an assertion that is refused.
   */
  readonly onAccepted?: (claims: Readonly<JWTPayload>) => void;
}

/** Parameters carried by an RFC 7523 §2.2 client-authentication request. */
export interface ClientAssertionCredentials {
  /** RFC 7521 §4.2 — `client_id` MAY be omitted when an assertion is present. */
  clientId?: string;
  assertionType: string;
  assertion: string;
  method: 'private_key_jwt';
}

/**
 * Authenticate a client from an RFC 7523 §2.2 `client_assertion`.
 *
 * Every failure surfaces as {@link InvalidClientError} (RFC 6749 §5.2
 * `invalid_client`) with a reason attached for the caller's audit log — the
 * client itself learns only that authentication failed, so this cannot be used
 * to enumerate clients, key sets or registered auth methods. The exceptions are
 * the outages told as a 503: a CIMD client's document that cannot be fetched,
 * and the store of used assertions, for an agent type (#1673), which only a
 * caller whose signature verified is told.
 *
 * Order of checks is deliberate: everything cheap and purely structural runs
 * before the first database read, and the database read runs before the first
 * signature verification, so a forged-assertion flood costs an attacker more
 * than it costs the server.
 */
export async function authenticateClientAssertion(
  fastify: FastifyInstance,
  realm: ClientAssertionRealm,
  creds: ClientAssertionCredentials,
  options: ClientAssertionOptions = {}
): Promise<OAuthClientLike> {
  // 1. The assertion type URN. Exact match only — `...:grant-type:jwt-bearer`
  //    differs from `...:client-assertion-type:jwt-bearer` by one path segment
  //    and MUST NOT be accepted here.
  if (creds.assertionType !== CLIENT_ASSERTION_TYPE_JWT_BEARER) {
    throw new InvalidClientError('unsupported client_assertion_type');
  }

  // 2. Protected header. Pin the algorithm to the advertised asymmetric set
  //    (rejects `none` and every `HS*`) and refuse an assertion that tries to
  //    supply its own verification key.
  let header;
  try {
    header = decodeProtectedHeader(creds.assertion);
  } catch {
    throw new InvalidClientError('client_assertion header is not decodable');
  }
  if (!isPermittedAlg(header.alg)) {
    throw new InvalidClientError('client_assertion alg is not permitted');
  }
  if (!isClientAssertionTyp(header.typ)) {
    throw new InvalidClientError(
      'client_assertion typ names another kind of JWT'
    );
  }
  if (
    header.jwk !== undefined ||
    header.jku !== undefined ||
    header.x5u !== undefined
  ) {
    throw new InvalidClientError(
      'client_assertion must not carry its own key material'
    );
  }

  // 3. Which client does it claim to be? Unverified — used only for lookup.
  const claimedClientId = readAssertionSubject(creds.assertion);
  if (claimedClientId === null) {
    throw new InvalidClientError(
      'client_assertion iss and sub must both be the client_id'
    );
  }
  // RFC 7521 §4.2: when `client_id` is also sent it MUST identify the same
  // client. A disagreement is a mix-up attempt, not a tolerable redundancy.
  if (creds.clientId !== undefined && creds.clientId !== claimedClientId) {
    throw new InvalidClientError(
      'client_id does not match the client_assertion subject'
    );
  }

  // 4. Resolve the registered client and confirm it is provisioned for this
  //    authentication method. A `client_secret_*` client MUST NOT be
  //    authenticable by assertion.
  const client = await findAssertionClient(
    fastify,
    realm,
    claimedClientId,
    options.storedClientsOnly === true
  );
  if (!client) {
    throw new InvalidClientError();
  }
  if (client.tokenEndpointAuthMethod !== 'private_key_jwt') {
    throw new InvalidClientError(
      'client is not registered for private_key_jwt'
    );
  }
  // An agent type is held to stricter rules, whatever the endpoint asks for
  // (ADR-015 Decision 4, #1673). Known only now that the client is, so its
  // `typ` is checked here, before anything is spent on the assertion.
  const agentType = isTreeAgentType(client);
  if (agentType && !isClientAuthenticationTyp(header.typ)) {
    throw new InvalidClientError(
      `an agent type's client_assertion typ must be ${CLIENT_AUTHENTICATION_JWT_TYPE}`
    );
  }
  const requireIat = options.requireIat === true || agentType;
  const maxLifetimeSeconds = Math.min(
    options.maxLifetimeSeconds ?? CLIENT_ASSERTION_MAX_LIFETIME_SECONDS,
    agentType
      ? AGENT_TYPE_ASSERTION_MAX_LIFETIME_SECONDS
      : CLIENT_ASSERTION_MAX_LIFETIME_SECONDS
  );
  await options.beforeSignatureCheck?.(client);

  // 5. Verify the signature against the client's REGISTERED keys.
  const keySet = await resolveClientKeySet(fastify, client);
  const localJwks = createLocalJWKSet(keySet);

  let verified;
  try {
    verified = await jwtVerify(creds.assertion, localJwks, {
      algorithms: [...ASSERTION_SIGNING_ALG_VALUES_SUPPORTED],
      issuer: claimedClientId,
      subject: claimedClientId,
      audience: acceptedClientAssertionAudiences(realm),
      clockTolerance: CLIENT_ASSERTION_CLOCK_SKEW_LEEWAY_SECONDS,
      requiredClaims: requireIat
        ? ['iss', 'sub', 'aud', 'exp', 'iat', 'jti']
        : ['iss', 'sub', 'aud', 'exp', 'jti'],
    });
  } catch {
    throw new InvalidClientError(
      'client_assertion signature or claims are invalid'
    );
  }

  // Sole value (RFC 10070). `jose` has checked that the issuer is IN `aud`;
  // an assertion that also names another audience is one that other party could
  // redeem here, so it is refused.
  const { aud } = verified.payload;
  if (Array.isArray(aud) && aud.length !== 1) {
    throw new InvalidClientError(
      'client_assertion aud must be the issuer as its sole value'
    );
  }

  const { exp, iat, jti } = verified.payload;
  if (typeof exp !== 'number') {
    throw new InvalidClientError('client_assertion exp is missing');
  }

  // 6. Bound the assertion's lifetime. `jose` has already enforced `exp` and
  //    `nbf` with the skew leeway; what it cannot know is our ceiling on how
  //    long a client assertion may live, or that an `iat` far in the future is
  //    a malformed assertion rather than a valid one.
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (requireIat && typeof iat !== 'number') {
    throw new InvalidClientError('client_assertion iat is missing');
  }
  const issuedAt = typeof iat === 'number' ? iat : nowSeconds;
  if (
    typeof iat === 'number' &&
    iat > nowSeconds + CLIENT_ASSERTION_CLOCK_SKEW_LEEWAY_SECONDS
  ) {
    throw new InvalidClientError('client_assertion iat is in the future');
  }
  if (exp - issuedAt > maxLifetimeSeconds) {
    throw new InvalidClientError(
      'client_assertion lifetime exceeds the permitted maximum'
    );
  }

  // 7. The client as it is now. A key set at a `jwks_uri` came from the client's
  //    own host, which holds the request for as long as the fetch may take: an
  //    operator may have suspended the client, made it an agent type, whose
  //    stricter rules the assertion was then not held to, or its key set moved,
  //    since.
  let live = client;
  if (client.jwksUri) {
    const current = await fastify.repositories.oauthClients.findByClientId(
      realm.id,
      client.clientId
    );
    if (
      !current ||
      !isClientUsable(current) ||
      current.tokenEndpointAuthMethod !== 'private_key_jwt' ||
      current.jwksUri !== client.jwksUri ||
      isTreeAgentType(current) !== agentType
    ) {
      throw new InvalidClientError(
        'the client changed while its jwks_uri was fetched'
      );
    }
    live = current;
  }

  // 8. Single use.
  if (
    typeof jti !== 'string' ||
    jti.length === 0 ||
    jti.length > CLIENT_ASSERTION_MAX_JTI_LENGTH
  ) {
    throw new InvalidClientError(
      'client_assertion jti is missing or malformed'
    );
  }
  await consumeAssertionJti(fastify, client.clientId, jti, exp, agentType);

  options.onAccepted?.(verified.payload);
  return live;
}
