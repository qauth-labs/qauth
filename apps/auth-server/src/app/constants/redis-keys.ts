import { createHash } from 'node:crypto';

/**
 * Hash a variable-length, externally-influenced key component into a fixed-size
 * hex digest.
 *
 * Used for the ID-JAG namespaces below, whose components are URLs and JWT
 * `jti` values: all can be long
 * and can carry Redis-reserved characters, and an unbounded key is a
 * memory-amplification lever on a path an attacker can reach without an
 * account or with a forged assertion. Same technique `cimd.ts` applies to a CIMD
 * `client_id`. Not a security control — the digest is not a secret — purely a
 * key-shape bound.
 */
function digest(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

/**
 * Redis key generators for rate limiting and caching
 */
export const REDIS_KEYS = {
  /**
   * Access-token revocation denylist entry, keyed by the token's `jti`
   * (RFC 7009). Stored with a TTL equal to the token's remaining lifetime so
   * it self-evicts once the token would have expired.
   */
  REVOKED_ACCESS_TOKEN: (jti: string) => `revoked-access-token:${jti}`,
  /**
   * The access tokens issued by redeeming one authorization code (#627): a
   * hash of `jti` to `exp`, so a second redemption of the code can put them on
   * the {@link REDIS_KEYS.REVOKED_ACCESS_TOKEN} denylist (OAuth 2.1 §4.1.3).
   * Expires with the last token in it, and loses its expired ones whenever a
   * token is recorded (#1869). The component is the code row's UUID.
   */
  CODE_ACCESS_TOKENS: (authorizationCodeId: string) =>
    `code-access-tokens:${authorizationCodeId}`,
  /**
   * The access tokens issued in one refresh-token family, at the redemption
   * that started it and at every rotation (#627): a hash of `jti` to `exp`, so
   * a replay of the family's code or of one of its refresh tokens can put the
   * live ones on the denylist. Expires with the last token in it, and loses
   * its expired ones as {@link REDIS_KEYS.CODE_ACCESS_TOKENS} does. The
   * component is the family's UUID.
   */
  REFRESH_FAMILY_ACCESS_TOKENS: (familyId: string) =>
    `refresh-family-access-tokens:${familyId}`,
  /**
   * A browser session's side record (#488): a hash of the per-session values
   * that are not the session and never reach Postgres. The consent screen's
   * CSRF token and the scopes and resources it bound, the consent API's CSRF
   * token, and the identifier the user signed in with. Expires with the
   * session's absolute end; losing it costs the user one more screen, never
   * a session.
   */
  BROWSER_SESSION_SIDE_RECORD: (realmId: string, sid: string) =>
    `browser-session-side:${realmId}:${sid}`,
  /**
   * Detached ML-DSA-65 signature of a hybrid access token (ADR-005 / #275),
   * keyed by the base64url SHA-256 digest of the token's JWS Signing Input
   * (ADR-022 §2, #1232). The ~4.4 KB PQC component cannot ride in the bearer
   * token, so it is kept here and delivered by the reference endpoint
   * `GET /pqc/signature` and RFC 7662 introspection. Stored with the token's
   * remaining lifetime as TTL so it never outlives the credential it
   * describes. An entry written before #1232 is keyed by the token's `jti`;
   * introspection and the own check still read it until it expires
   * (`helpers/pqc-signature-store.ts`).
   */
  PQC_SIGNATURE: (digestOrJti: string) => `pqc-signature:${digestOrJti}`,
  /**
   * A resource server's first successful introspection of an access token:
   * while it exists, the `token.introspected` event for that token and that
   * caller is already recorded, and a repeat records none. Written with
   * `SET NX EX` with the token's remaining lifetime, so it never outlives the
   * token. Keyed by the realm, the token's `jti` and the introspecting
   * client's `client_id`; the last two are {@link digest}ed, since a
   * `client_id` may be a long CIMD URL.
   */
  INTROSPECTED: (realmId: string, jti: string, clientId: string) =>
    `introspected:${realmId}:${digest(jti)}:${digest(clientId)}`,
  /**
   * Single-use marker for an RFC 7523 §2.2 `private_key_jwt` client assertion
   * (#384), keyed by the presenting client and the assertion's `jti`.
   *
   * REPLAY PROTECTION, not a cache: the key is written with `SET NX` AFTER the
   * signature verifies, and a write that finds the key already present rejects
   * the request. Scoped by `clientId` so one client can never burn another
   * client's `jti` space.
   *
   * Both components are {@link digest}ed, so the key is fixed-length and free
   * of Redis-reserved characters regardless of what the (attacker-controlled)
   * `jti` contains. TTL is bounded by the assertion's own maximum permitted
   * lifetime plus twice the clock-skew leeway (once for a future `iat`, once
   * past `exp`), so an entry neither expires before nor outlives the window in
   * which the assertion could be reused.
   */
  CLIENT_ASSERTION_JTI: (clientId: string, jti: string) =>
    `client-assertion:jti:${digest(clientId)}:${digest(jti)}`,
  /**
   * Single-use `jti` of a spawn assertion (ADR-014 §4, #1694), by the thumbprint
   * of the key that signed it. REPLAY PROTECTION, not a cache: written with
   * `SET NX`, last of all checks, so a refused exchange spends nothing. TTL:
   * `SPAWN_ASSERTION_REPLAY_SECONDS`, longer than one could be taken again.
   */
  SPAWN_ASSERTION_JTI: (thumbprint: string, jti: string) =>
    `spawn-assertion:jti:${digest(thumbprint)}:${digest(jti)}`,
  /**
   * Cached JWK Set fetched from a client's registered `jwks_uri` (RFC 7591 §2),
   * keyed by the digest of the URL. Best-effort cache with a bounded TTL — a
   * miss simply re-fetches through the SSRF-guarded path.
   */
  CLIENT_JWKS: (jwksUri: string) => `client-jwks:${digest(jwksUri)}`,
  /**
   * Single-use marker for an inbound ID-JAG assertion (ADR-011 consume side),
   * keyed by the ASSERTING ISSUER and the assertion's `jti`.
   *
   * REPLAY PROTECTION, not a cache. Written with `SET NX` only AFTER the
   * signature, issuer, audience and temporal claims have all verified, so an
   * unauthenticated flood cannot fill the store. A write that finds the key
   * already present means the assertion was already redeemed and the request is
   * rejected — an ID-JAG is a single-use hand-off credential.
   *
   * Scoped by issuer so two trusted IdPs can never collide in `jti` space (and
   * so one can never burn the other's). TTL is bounded by
   * `ID_JAG_MAX_ASSERTION_LIFETIME + 2 * ID_JAG_CLOCK_SKEW_LEEWAY` — the
   * longest window in which a still-valid assertion could be replayed — which
   * is what keeps the store from growing without limit.
   */
  ID_JAG_JTI: (issuer: string, jti: string) =>
    `id-jag:jti:${digest(issuer)}:${digest(jti)}`,
  /**
   * Cached OIDC discovery document of an ALLOWLISTED ID-JAG issuer (ADR-011),
   * keyed by the canonical issuer identifier and the realm that fetched it:
   * the deployment egress allowlist may open the discovery URL for one realm
   * and not another (ADR-019 Decision 8), so one realm's document never
   * answers for another. Only the two members key resolution needs (`issuer`,
   * `jwks_uri`) are stored. Best-effort with a bounded TTL
   * (`ID_JAG_JWKS_CACHE_TTL`) — a miss re-fetches through the SSRF-guarded
   * path.
   */
  ID_JAG_DISCOVERY: (issuer: string, realm: string) =>
    `id-jag:discovery:${digest(issuer)}:${digest(realm)}`,
  /**
   * A realm's discovery fetch for an ID-JAG issuer that the egress address
   * check refused (#481): the issuer's discovery URL reaches a non-public
   * address no allowlist entry opens for the realm. Written for a short,
   * fixed time; while it exists the realm's requests fetch nothing, so they
   * stop resolving the name again. Per realm, since another realm's
   * allowlist entry may open the same address.
   */
  ID_JAG_FETCH_REFUSED: (issuer: string, realm: string) =>
    `id-jag:fetch-refused:${digest(issuer)}:${digest(realm)}`,
  /**
   * Cached JWK Set of an ALLOWLISTED ID-JAG issuer, fetched from the `jwks_uri`
   * that issuer's OWN discovery document names — never a URL taken from an
   * assertion. Same bounded TTL as the discovery entry; a `kid` miss forces a
   * refresh rather than waiting the TTL out, at most once per
   * {@link REDIS_KEYS.ID_JAG_KEY_REFRESH} cooldown, so a key rotation is picked
   * up promptly without turning every verification into a network fetch.
   *
   * `v2` since #1235: the entry keeps each AKP key's `pub` and each key's
   * `pqc_algs`, which decide the post-quantum signatures a token needs
   * (ADR-022 §4). An entry of an earlier release dropped them, and read here
   * it would require none, so it is never read: a node of either release
   * writes and reads its own key.
   */
  ID_JAG_JWKS: (issuer: string) => `id-jag:jwks:v2:${digest(issuer)}`,
  /**
   * Per-issuer cooldown marker on the refresh a `kid` miss forces (#433).
   *
   * Claimed with `SET NX EX ID_JAG_JWKS_REFRESH_COOLDOWN` before the refresh
   * fetches anything: the request that claims it refreshes, and every other
   * `kid` miss for that issuer until it expires fails closed without a fetch.
   * The refresh runs before any signature check, so this marker — not the
   * token endpoint's rate limit — is what bounds the outbound traffic a client
   * can drive with random `kid` values.
   */
  ID_JAG_KEY_REFRESH: (issuer: string) =>
    `id-jag:key-refresh:${digest(issuer)}`,
  /**
   * Negative cache entry for an ID-JAG issuer whose discovery document or JWK
   * Set could not be obtained (#433): transport error, timeout, non-200, a body
   * that fails validation. Written for `ID_JAG_JWKS_NEGATIVE_CACHE_TTL`; while
   * it exists no fetch is made for the issuer, so an outage costs one attempt
   * per window. Consulted only when a fetch would happen, so a key already in
   * the cache keeps verifying throughout.
   */
  ID_JAG_FETCH_FAILED: (issuer: string) =>
    `id-jag:fetch-failed:${digest(issuer)}`,
  /**
   * A burned `jti` of a CI workload token exchanged at the token endpoint
   * (#526): the first exchange wins (`SET NX EX`), a later one is refused.
   * Keyed by the issuer and the `jti`, both hashed. Lives as long as a token
   * can be presented: its age bound and twice the clock skew.
   */
  WORKLOAD_JTI: (issuer: string, jti: string) =>
    `workload:jti:${digest(issuer)}:${digest(jti)}`,
  /**
   * The discovery document of a trusted workload issuer (#526), as one realm
   * fetched it. Same rules as {@link REDIS_KEYS.ID_JAG_DISCOVERY}, in a
   * namespace of its own: a realm admin's allowlist never answers for the
   * operator's, nor the operator's for it.
   */
  WORKLOAD_DISCOVERY: (issuer: string, realm: string) =>
    `workload:discovery:${digest(issuer)}:${digest(realm)}`,
  /** As {@link REDIS_KEYS.ID_JAG_FETCH_REFUSED}, for a workload issuer (#526). */
  WORKLOAD_FETCH_REFUSED: (issuer: string, realm: string) =>
    `workload:fetch-refused:${digest(issuer)}:${digest(realm)}`,
  /** As {@link REDIS_KEYS.ID_JAG_JWKS}, for a workload issuer (#526). */
  WORKLOAD_JWKS: (issuer: string) => `workload:jwks:v2:${digest(issuer)}`,
  /** As {@link REDIS_KEYS.ID_JAG_KEY_REFRESH}, for a workload issuer (#526). */
  WORKLOAD_KEY_REFRESH: (issuer: string) =>
    `workload:key-refresh:${digest(issuer)}`,
  /** As {@link REDIS_KEYS.ID_JAG_FETCH_FAILED}, for a workload issuer (#526). */
  WORKLOAD_FETCH_FAILED: (issuer: string) =>
    `workload:fetch-failed:${digest(issuer)}`,
  /**
   * A receiver's last verification request (SSF 1.0 §8.1.4.2, #410): set for
   * the stream's `min_verification_interval`, so a request sooner is answered
   * 429. Keyed by the receiver's client row, not the stream, so deleting the
   * stream and creating another does not reset it; a receiver has one stream
   * per realm. Both components are UUIDs.
   */
  SSF_VERIFICATION: (realmId: string, receiverClientId: string) =>
    `ssf:verification:${realmId}:${receiverClientId}`,
  /**
   * One interaction of the Interaction API (#592, ADR-019 Decision 6): the
   * record of one browser ceremony, as JSON. Keyed by the realm and the
   * SHA-256 (hex) of the interaction id: the id itself is never stored, so
   * reading Redis gives no id a browser could present. Expires a short grace
   * (`INTERACTION_SWEEP_GRACE_MS`) after the interaction's deadline, which the
   * server checks on every read, so the expiry sweep still finds the record it
   * audits: ten minutes after creation while nobody has answered it
   * (`INTERACTION_UNANSWERED_TTL_MS`), its absolute expiry from the first
   * processed answer on.
   */
  INTERACTION: (realmId: string, idHash: string) =>
    `interaction:${realmId}:${idHash}`,
  /**
   * The turn of one interaction (#592): the revision of
   * {@link REDIS_KEYS.INTERACTION} that may be answered next, as a decimal
   * string. An answer, a cancel and a user switch take it with `GETDEL`
   * before they act, so of two concurrent requests only one acts; the answer
   * writes the next turn with the next state. Same components and deadline as
   * the record.
   */
  INTERACTION_TURN: (realmId: string, idHash: string) =>
    `interaction-turn:${realmId}:${idHash}`,
  /**
   * The one read of an interaction's restart notice (#1081): the revision of
   * {@link REDIS_KEYS.INTERACTION} whose `restartNotice` the next step read
   * shows, as a decimal string. The step read takes it with `GETDEL`, so the
   * notice is shown once; a record without a notice is never looked up here.
   * Same components and deadline as the record.
   */
  INTERACTION_NOTICE: (realmId: string, idHash: string) =>
    `interaction-notice:${realmId}:${idHash}`,
  /**
   * Every live interaction, by its deadline (#592): a sorted set whose score
   * is the deadline in epoch milliseconds (the short one of an unanswered
   * interaction, moved to the absolute expiry by the first processed answer)
   * and whose member is
   * `<realmId>:<reference>:<id hash>` ({@link REDIS_KEYS.INTERACTION}'s
   * components and the interaction's audit reference). An interaction leaves
   * it when it finishes or is cancelled; the expiry sweep takes the rest once
   * they expire and audits each. One set for the deployment, so the sweep
   * needs no list of realms.
   */
  INTERACTION_EXPIRY_INDEX: () => 'interaction-expiry',
  /**
   * The state of one WebAuthn ceremony between its options and its answer
   * (#651): what the answer must match (challenge, RP ID, origins), as JSON,
   * under the provider's transaction id (the realm and the sign-in engine's
   * ceremony key), {@link digest}ed. Written with `SET … PX` when a ceremony
   * starts, replacing any the transaction had, and taken with `GETDEL`
   * before an answer is checked, so a challenge answers once. Expires with
   * the ceremony's timeout.
   */
  WEBAUTHN_CEREMONY: (transactionId: string) =>
    `webauthn-ceremony:${digest(transactionId)}`,
  /**
   * When a user last changed their password (#844), in epoch
   * milliseconds, as a decimal string: a sign-in in progress that began no
   * later than it ends, as one that began before a reset does (#642). Written
   * with `SET … PX` once the change committed; expires when the longest
   * sign-in transaction could have, after which none that predates the
   * change is left. Both components are UUIDs.
   */
  PASSWORD_CHANGED: (realmId: string, userId: string) =>
    `password-changed:${realmId}:${userId}`,
  /**
   * An account's authenticator-app enrolment the account API started and
   * nobody confirmed yet (#1109): JSON of the secret sealed under the realm's
   * `data_at_rest` key for the account, never the secret, and when it lapses.
   * Written with `SET … PX` at the start, replacing one not yet confirmed,
   * and deleted by the confirmation that binds it, only while it still holds
   * what that confirmation checked. Both components are UUIDs.
   */
  ACCOUNT_TOTP_ENROLMENT: (realmId: string, userId: string) =>
    `account-totp-enrolment:${realmId}:${userId}`,
  /**
   * An account's address change the account API started and nobody
   * confirmed yet (#690): a hash whose `change` field is JSON of the new
   * address, the one it replaces, the code's salt and keyed HMAC (never the
   * code) and when it was issued, and whose `tries` field counts the answers
   * compared against it. Written by one script at the start, replacing one
   * not yet confirmed, with a `PX` of the code's ten minutes; each answer
   * takes a try before it is compared, and the confirmation that changes the
   * address, or the fifth wrong answer, deletes it, only while it still holds
   * the change it read. Both components are UUIDs.
   */
  ACCOUNT_ADDRESS_CHANGE: (realmId: string, userId: string) =>
    `account-address-change:${realmId}:${userId}`,
  /**
   * How many answers to its address changes an account had compared, over all
   * of them, as a counter that lapses a day after its first (`PEXPIRE`). A new
   * start leaves it as it is. Both components are UUIDs.
   */
  ACCOUNT_ADDRESS_CHANGE_ANSWERS: (realmId: string, userId: string) =>
    `account-address-change-answers:${realmId}:${userId}`,
  /**
   * How many new CIMD clients one registrable domain added to a realm in the
   * hour `hour` (hours since the epoch), as a counter that expires with it. The
   * domain is a host name or the fixed word `ip`, never raw input.
   */
  CIMD_NEW_CLIENTS_OF_DOMAIN: (realmId: string, domain: string, hour: number) =>
    `cimd:new:${realmId}:${hour}:domain:${domain}`,
  /** How many documents of unused CIMD clients a realm cached in the hour `hour`, as above. */
  CIMD_UNUSED_DOCUMENTS_CACHED: (realmId: string, hour: number) =>
    `cimd:unused-cached:${realmId}:${hour}`,
  /**
   * The state of one round of a first-party sign-in at the authorization
   * challenge endpoint (#647, ADR-017 Decision 6), as JSON, under the realm
   * and the SHA-256 (hex) of the round's `auth_session` handle: the handle
   * itself is stored nowhere. Written with `SET … PXAT` at the transaction's
   * absolute expiry when the handle is bound, and taken with `GETDEL` by the
   * round that presents it, so a handle is answered once.
   */
  AUTH_SESSION: (realmId: string, handleHash: string) =>
    `auth-session:${realmId}:${handleHash}`,
  /**
   * What one `auth_session` handle was bound to (#647): its transaction and
   * its client, as JSON, under the same components as
   * {@link REDIS_KEYS.AUTH_SESSION}. Written with the state and kept until
   * the transaction's absolute expiry, after the state is taken: the burn
   * marker, so a handle presented again is told from one never issued, and
   * the client binding, read before the state is taken so another client's
   * request never takes it.
   */
  AUTH_SESSION_HANDLE: (realmId: string, handleHash: string) =>
    `auth-session-handle:${realmId}:${handleHash}`,
  /**
   * One live `auth_session` transaction (#647): the hash of its current
   * handle and the user it signs in, once known, as JSON. Written at round 0
   * with `SET … NX PXAT` at the absolute expiry, replaced with `SET … XX` by
   * every round that binds a new handle, and deleted when the transaction
   * ends: its code, a replay, a reset, a spent budget. A round whose
   * transaction is gone binds no handle and issues no code. The transaction
   * id is a UUID the server mints, never sent to the client.
   */
  AUTH_SESSION_TRANSACTION: (realmId: string, transactionId: string) =>
    `auth-session-transaction:${realmId}:${transactionId}`,
  /**
   * The live `auth_session` transactions of one user (#647): a sorted set of
   * transaction ids, each scored by its absolute expiry in epoch
   * milliseconds, so a password reset can end them all (ADR-017 Decision 8).
   * An entry leaves it when its transaction ends; one past its expiry is
   * pruned when the set is next written or read. Both components are UUIDs.
   */
  AUTH_SESSION_USER_INDEX: (realmId: string, userId: string) =>
    `auth-session-user:${realmId}:${userId}`,
  /**
   * One RFC 8628 device authorization (#659): its record as JSON, written
   * once with `SET NX PXAT` (`helpers/device-authorization.ts`). Keyed by the
   * realm and the device code's SHA-256 (hex), never by the code, which no
   * key or value holds. Kept until the codes' expiry plus a grace period, so
   * a device that polls late is told `expired_token`.
   */
  DEVICE_AUTHORIZATION: (realmId: string, deviceCodeHash: string) =>
    `device-authorization:${realmId}:${deviceCodeHash}`,
  /**
   * A live user code's index (#659): the hash of the device code it was
   * issued with, keyed by the normalized user code's SHA-256 (hex). Expires
   * with the codes and is deleted by the decision it leads to, so a user code
   * works once.
   */
  DEVICE_USER_CODE: (realmId: string, userCodeHash: string) =>
    `device-user-code:${realmId}:${userCodeHash}`,
  /**
   * The person's decision on a device authorization (#659, #660): approved,
   * with the sign-in its tokens describe, or denied, as JSON. Written once
   * with `SET NX`, so the first decision is the decision.
   */
  DEVICE_DECISION: (realmId: string, deviceCodeHash: string) =>
    `device-decision:${realmId}:${deviceCodeHash}`,
  /**
   * The claim of one answer on a device authorization's decision (#660):
   * taken with `SET NX` before the answer writes its events and grant, so of
   * two answers only one writes them, and the decision itself
   * ({@link REDIS_KEYS.DEVICE_DECISION}) is published once they are
   * committed. Released when those writes fail; kept, like the decision,
   * until the authorization record goes.
   */
  DEVICE_DECISION_CLAIM: (realmId: string, deviceCodeHash: string) =>
    `device-decision-claim:${realmId}:${deviceCodeHash}`,
  /**
   * A count of user code entries at the code-entry page (#660, ADR-020 §3):
   * failed entries from one address (`address`, an IPv6 address by its /64),
   * one browser session (`session`) or one account (`account`), the same
   * for codes a link brought (`link_address` and so on), or every entry of one user code (`code`), in one 15-minute window of the clock
   * (`window`, the count of whole windows since the epoch). Keyed by the
   * SHA-256 (hex) of the address key, the `sid`, the user id or the
   * normalized code, never by the value. `INCR`ed before the code is looked
   * up; a count given back goes to the window that took it, never to the
   * next one.
   */
  DEVICE_ENTRY_COUNT: (
    realmId: string,
    bucket:
      | 'address'
      | 'session'
      | 'account'
      | 'link_address'
      | 'link_session'
      | 'link_account'
      | 'code',
    valueHash: string,
    window: number
  ) => `device-entry:${realmId}:${bucket}:${valueHash}:${window}`,
  /**
   * The polling window of a device authorization (RFC 8628 §3.5, #659): set
   * with `SET NX PX` for the current interval by each token request let
   * through, so one that comes sooner finds it and is a `slow_down`.
   */
  DEVICE_POLL_WINDOW: (realmId: string, deviceCodeHash: string) =>
    `device-poll-window:${realmId}:${deviceCodeHash}`,
  /**
   * The polling interval of a device authorization after its `slow_down`
   * answers, and how many it has had (RFC 8628 §3.5, #659), as JSON. Absent
   * until the first `slow_down`: the interval is then the one answered.
   */
  DEVICE_POLL_STATE: (realmId: string, deviceCodeHash: string) =>
    `device-poll-state:${realmId}:${deviceCodeHash}`,
  /**
   * The redemption of a device code (#659): when, and the refresh family it
   * started, as JSON. Written once with `SET NX`, so one token request issues
   * the tokens and a second is the replay that revokes them.
   */
  DEVICE_REDEMPTION: (realmId: string, deviceCodeHash: string) =>
    `device-redemption:${realmId}:${deviceCodeHash}`,
  /**
   * The mark a device code presented after its redemption leaves (#659), for
   * a redemption still issuing its tokens to read once it has committed.
   */
  DEVICE_REPLAY: (realmId: string, deviceCodeHash: string) =>
    `device-replay:${realmId}:${deviceCodeHash}`,
  /**
   * The access tokens issued by redeeming one device code (#659): a hash of
   * `jti` to `exp`, as {@link REDIS_KEYS.CODE_ACCESS_TOKENS} for a code, so a
   * second redemption can put them on the denylist. The component is the
   * device authorization's UUID.
   */
  DEVICE_ACCESS_TOKENS: (deviceAuthorizationId: string) =>
    `device-access-tokens:${deviceAuthorizationId}`,
  /**
   * The grant an access token was issued from, by its `jti`: the records above
   * the other way round, so that a token exchanged for it is recorded against
   * the same grant. Expires with the token.
   */
  ACCESS_TOKEN_GRANT: (jti: string) => `access-token-grant:${jti}`,
} as const;
