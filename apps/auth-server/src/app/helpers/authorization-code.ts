import { randomBytes } from 'node:crypto';

import { isUniqueConstraintError } from '@qauth-labs/shared-errors';
import {
  type AgentTaskRequest,
  type FirstPartyClientFields,
  resolveFirstPartyProfile,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import {
  AUTHORIZATION_CHALLENGE_CODE_TTL_MS,
  AUTHORIZATION_CODE_TTL_MS,
  MINT_TRANSACTION,
} from '../constants';
import type { ConsentBasis } from './consent';

/**
 * A transaction the code is written in: the caller's, when the mint is one
 * step of a larger unit (the consent re-check at `/oauth/authorize`, the
 * remembered consent on the consent screen). A transaction, never the root
 * client: the session's share lock must last until the code commits.
 */
export type AuthorizationCodeTransaction = Parameters<
  FastifyInstance['repositories']['sessions']['recordClient']
>[3];

/**
 * The browser session a code is issued under (#549): the session's realm and
 * its `sid` (the `sessions` row id).
 */
export interface AuthorizationCodeSession {
  readonly realmId: string;
  readonly sid: string;
}

/** What every logout-only session a mint writes holds ({@link AuthorizationCodeLogoutOnlySession}). */
interface LogoutOnlySessionFields {
  readonly realmId: string;
  /** Its absolute end (epoch ms): the realm's browser session lifetime from now. */
  readonly expiresAt: number;
  /** The client address of the request that finished it, for the account page. */
  readonly ipAddress: string | null;
  /** The `User-Agent` of that request, for the account page. */
  readonly userAgent: string | null;
}

/**
 * The logout-only session a code is issued under (#1144; ADR-017 Decisions 8
 * and 10, amended 2026-11-15 and 2026-12-18), which no browser holds. The mint
 * writes the session's row in its own transaction and stores its `sid` on the
 * code, so the ID token names a session the account's endings reach by
 * back-channel logout, and a refresh family the code starts is bound to it.
 * No cookie names it, and no authorization request is ever decided for it.
 *
 * - `registration`, `reset`: a registration or a password reset finished the
 *   interaction and signed nobody in. The row holds no `amr`.
 * - `app_sign_in`: a sign-in at the authorization challenge endpoint (#665),
 *   where a native app's backend signed the user in. The row holds the
 *   code's `amr`, `auth_time` and upstream provider, and what else the
 *   sign-in recorded, as a browser session's does: a recovery code taken in
 *   place of a lost factor, and the new credentials it bound or proved
 *   (#1064), so removing one of those while it is new ends this session too.
 */
export type AuthorizationCodeLogoutOnlySession =
  | (LogoutOnlySessionFields & {
      /** What finished the interaction. */
      readonly logoutOnly: 'registration' | 'reset';
    })
  | (LogoutOnlySessionFields & {
      readonly logoutOnly: 'app_sign_in';
      /** The sign-in took a recovery code in place of a lost factor (#663). */
      readonly recoveryCodeUsed: boolean;
      /** The account's new credentials the sign-in bound or proved (#1064). */
      readonly newCredentialIds: readonly string[];
    });

/** Whether `session` is one the mint writes ({@link AuthorizationCodeLogoutOnlySession}). */
export function isLogoutOnlyCodeSession(
  session: AuthorizationCodeSession | AuthorizationCodeLogoutOnlySession
): session is AuthorizationCodeLogoutOnlySession {
  return 'logoutOnly' in session;
}

/**
 * What a mint did: the code to send to the client, or `session_ended` when the
 * browser session was revoked or expired under the request and no code was
 * written (#549).
 */
export type AuthorizationCodeMint =
  | {
      readonly code: string;
      /** The session the code names; `null` for a code without one. */
      readonly sid: string | null;
    }
  | 'session_ended';

/**
 * What an authorization code binds, as the mint site knows it, whichever way
 * it was issued ({@link AuthorizationCodeGrant}).
 *
 * Every binding is listed, `null` where the request has none, so a new mint
 * site cannot drop one by leaving a key out: a missing `sessionExpiresAt`
 * would let the refresh family outlive the session (ADR-019 Decision 3), a
 * missing `dpopJkt` would unbind the code from its DPoP key (RFC 9449 §10).
 */
interface AuthorizationCodeBinding {
  readonly oauthClientId: string;
  readonly userId: string;
  readonly scopes: string[];
  /** RFC 8707 resource indicators, the access token's `aud` at the token endpoint. */
  readonly resource: string[];
  /** OIDC Core §3.1.2.1 `nonce`, echoed into the ID token. */
  readonly nonce: string | null;
  /** RFC 6749 §4.1.1 `state`. */
  readonly state: string | null;
  /**
   * When the end user authenticated (epoch ms), for the `auth_time` of the ID
   * token and of every access token the code and its refresh family issue.
   * Null for a registration or a reset, which proved a mailbox and no user
   * (ADR-017 Decision 10).
   */
  readonly authTime: number | null;
  /**
   * The RFC 8176 methods of that authentication (#662), for the same tokens'
   * `amr`. Null when none is known. An empty list, or a list without an
   * `authTime`, is written as `null`: the column's CHECK refuses both.
   */
  readonly amr: readonly string[] | null;
  /**
   * The type of the upstream provider whose proof that authentication took
   * (#1176), for the same tokens' `qauth_upstream`. Null for every other
   * sign-in. Written as `null` without an `authTime`: the column's CHECK
   * refuses it there.
   */
  readonly upstream: string | null;
  /**
   * Whether that provider's answer showed no sign-in of that moment: the same
   * tokens then carry no `auth_time`. Given with an `upstream` alone.
   */
  readonly silentSignIn?: boolean;
  /** The stored assurance level (`toStoredAssuranceLevel`), for the ID token's `acr`. */
  readonly assuranceLevel: string | null;
  /** The browser session's absolute end (epoch ms), which caps the refresh family. */
  readonly sessionExpiresAt: number | null;
  /** RFC 9449 §10 `dpop_jkt`: the key the token request must prove. */
  readonly dpopJkt: string | null;
  /**
   * Whether the approval behind the code stands for later requests (#916):
   * "Remember this decision" ticked, the agent consent screen that said a
   * stored consent already covers the request, or the consent skip. False
   * for an approval given for this code alone, after which `/oauth/token`
   * mints no refresh token for an AI agent client. Required, so no mint site
   * can leave it out.
   */
  readonly remembered: boolean;
  /**
   * Whether the client was an AI agent (`isAgentClient`, fail-closed) when
   * the approval behind the code was given (#916). `/oauth/token` applies
   * the agent rule of {@link remembered} when this holds or the client is an
   * agent at the exchange, so a client whose metadata stops naming it an
   * agent in between (a Client ID Metadata Document can) does not escape
   * the rule. Required, so no mint site can leave it out.
   */
  readonly agentClient: boolean;
  /**
   * What authorized the code (#958): `administrative` when the operator's
   * administrative consent let it through without the consent screen
   * (ADR-017 Decision 9, `administrativeConsentFor`), `user` for the user's
   * own decision. `/oauth/token` reads it to choose the rule a refresh token
   * is minted under. Required, so no mint site can leave it out.
   */
  readonly consentBasis: ConsentBasis;
  /**
   * What the person approved an agent type for (ADR-014 §5, #1695), for the
   * tokens of the grant, with the id the agent gave its own session, for the
   * ledger. Null for every other client, and for a request that asked for
   * nothing. Required, so no mint site can drop what the person was shown.
   */
  readonly agentTask: AgentTaskRequest | null;
  /**
   * The agent the person roots the tree in (ADR-014 §13, #1696): its id, which
   * `/oauth/token` checks again before the tree starts. Null for a request that
   * names none. Required, so no mint site can drop the agent the person saw.
   */
  readonly agentId: string | null;
  /**
   * The agents the consent step showed beside the resources (#1687,
   * `spawnAudienceOf`): the only ones `/oauth/token` may add to the token's
   * `aud`. Null where no step showed any. Required, so no mint site can leave
   * it out.
   */
  readonly spawnAudience: readonly string[] | null;
  /**
   * ADR-019 Decisions 3 and 4 (#549): the browser session the code is issued
   * under. Its `sid` is stored on the code, and the code exchange puts it in
   * the ID token; the client is recorded against the session
   * (`session_clients`, what back-channel logout reads). Null for a code no
   * interactive session backs, as on the legacy Bearer path #524 retired: no
   * `sid`, no client recorded. A logout-only session (#1144) is written by the
   * mint itself, then treated as a browser session's is.
   */
  readonly session:
    | AuthorizationCodeSession
    | AuthorizationCodeLogoutOnlySession
    | null;
}

/**
 * A code of the redirect flow (`/oauth/authorize`, the consent screen, the
 * Interaction API): it travels through a browser to the redirect URI the
 * request named, and is always PKCE-bound.
 */
export interface BrowserAuthorizationCodeGrant extends AuthorizationCodeBinding {
  readonly issuedVia: 'authorize';
  /** The redirect URI as requested; the token request must present it again. */
  readonly redirectUri: string;
  /** RFC 7636 §4.2 `code_challenge`; {@link mintAuthorizationCode} refuses a code without one. */
  readonly codeChallenge: string;
  /** RFC 7636 §4.3 `code_challenge_method`; only `S256` is minted. */
  readonly codeChallengeMethod: string;
}

/**
 * A code of the authorization challenge endpoint (ADR-017 Decision 10, #664):
 * it reaches the authenticated backend in a response body, never through a
 * browser, so it names no redirect URI, and lives
 * `AUTHORIZATION_CHALLENGE_CODE_TTL_MS`.
 */
export interface ChallengeAuthorizationCodeGrant extends AuthorizationCodeBinding {
  readonly issuedVia: 'authorization_challenge';
  /**
   * The client's realm: where {@link mintAuthorizationCode} reads the
   * client's first-party policy for a grant without a challenge.
   */
  readonly realmId: string;
  /**
   * The `redirect_uri` the challenge request carried, for the browser leg a
   * `redirect_to_web` continues on, or `null`. The token request may leave it
   * out or name it again, identically.
   */
  readonly challengeRedirectUri: string | null;
  /**
   * RFC 7636 §4.2 `code_challenge`. Null, with a null method, only for a
   * client whose operator set `pkce_required: false` (ADR-017 Decision 2,
   * question 11), which {@link mintAuthorizationCode} reads from the client
   * itself: such a code is bound to the authenticated client alone.
   */
  readonly codeChallenge: string | null;
  /** RFC 7636 §4.3 `code_challenge_method`: `S256` beside a challenge, null without one. */
  readonly codeChallengeMethod: string | null;
}

/** What an authorization code binds, by the way it was issued. */
export type AuthorizationCodeGrant =
  | BrowserAuthorizationCodeGrant
  | ChallengeAuthorizationCodeGrant;

/**
 * Refused before any code is written: the grant has no S256 PKCE challenge
 * QAuth would mint a code for, and is not a challenge code of a client whose
 * operator switched PKCE off. A mint site validates the request first, so
 * reaching this is a defect in the caller, answered as a server error.
 */
export class PkceChallengeRequiredError extends Error {
  constructor() {
    super(
      'an authorization code is minted only for an S256 PKCE challenge of 43 to 128 characters'
    );
    this.name = 'PkceChallengeRequiredError';
    Object.setPrototypeOf(this, PkceChallengeRequiredError.prototype);
  }
}

/**
 * RFC 7636 §4.2: `code-challenge = 43*128unreserved`, unreserved being
 * `ALPHA / DIGIT / "-" / "." / "_" / "~"` — the bounds the authorize schema
 * applies to the request.
 */
const CODE_CHALLENGE = /^[A-Za-z0-9._~-]{43,128}$/;

/** Collisions of a 256-bit random code are retried this many times in all. */
const MAX_MINT_ATTEMPTS = 3;

/**
 * Whether QAuth mints a code for this challenge: an S256 challenge of 43 to
 * 128 unreserved characters (RFC 7636 §4.2, §4.3), in every environment.
 */
export function isMintableCodeChallenge(
  challenge: unknown,
  method: unknown
): boolean {
  return (
    method === 'S256' &&
    typeof challenge === 'string' &&
    CODE_CHALLENGE.test(challenge)
  );
}

/**
 * Whether the operator switched PKCE off for `client` (ADR-017 Decision 2,
 * question 11): a `native_backend` client whose first-party policy says
 * `pkce_required: false`. The one exception to PKCE QAuth makes, and only for
 * a code of the authorization challenge endpoint; the redirect flow always
 * requires S256. Fails closed through `resolveFirstPartyProfile`: a client
 * that is not first party, or whose policy does not parse, keeps PKCE.
 */
export function waivesPkce(client: FirstPartyClientFields): boolean {
  const resolved = resolveFirstPartyProfile(client);
  return (
    resolved?.profile === 'native_backend' && !resolved.policy.pkce_required
  );
}

/**
 * Whether a challenge grant asks for a code without PKCE: no challenge and
 * no method. A grant with either is held to the S256 rule.
 */
function withoutPkce(
  grant: AuthorizationCodeGrant
): grant is ChallengeAuthorizationCodeGrant & {
  readonly codeChallenge: null;
  readonly codeChallengeMethod: null;
} {
  return (
    grant.issuedVia === 'authorization_challenge' &&
    grant.codeChallenge === null &&
    grant.codeChallengeMethod === null
  );
}

/**
 * Mint an authorization code: the one place every code is created (ADR-017
 * Decision 10). `/oauth/authorize`, the consent screen and the Interaction
 * API mint codes of the redirect flow (`issuedVia: 'authorize'`), and the
 * authorization challenge endpoint mints its own (`'authorization_challenge'`).
 *
 * It refuses to write a code without an S256 PKCE challenge of 43 to 128
 * characters, whatever the environment policy, so every code of the redirect
 * flow is PKCE-bound by construction (OAuth 2.1 §4.1.1; QAuth's profile is
 * stricter than RFC 7636, which leaves PKCE optional). One exception: a
 * challenge code with neither challenge nor method, for a client whose
 * operator set `pkce_required: false` ({@link waivesPkce}), which the mint
 * reads from the client's row in its own transaction rather than from its
 * caller. That code is bound to the authenticated client alone.
 *
 * The code is 32 random bytes in base64url. A code of the redirect flow
 * names its redirect URI and lives `AUTHORIZATION_CODE_TTL_MS`; a challenge
 * code names none, keeps the challenge request's `redirect_uri` apart
 * (`challengeRedirectUri`) and lives `AUTHORIZATION_CHALLENGE_CODE_TTL_MS`.
 *
 * A code issued under a browser session (#549) is written in the same
 * transaction that records the client against that session
 * (`session_clients`), with the session's row locked `FOR SHARE` meanwhile. A
 * sign-out that committed first leaves no live session, and no code is
 * written (`session_ended`): its ID token would name a session no
 * back-channel logout reaches. One that comes later waits for the commit,
 * then deletes the registry row written here.
 *
 * With `tx` the code is written in the caller's transaction, which must be
 * READ COMMITTED (`MINT_TRANSACTION`); without it, the mint opens its own at
 * that level. Each insert runs under a savepoint, so the retry after a code
 * collision leaves the transaction usable.
 *
 * @returns the code to send to the client, or `session_ended`
 * @throws PkceChallengeRequiredError when the grant has no mintable challenge
 *   and is not a PKCE-less challenge code of a client that waives PKCE
 */
export async function mintAuthorizationCode(
  fastify: Pick<FastifyInstance, 'repositories' | 'db'>,
  grant: AuthorizationCodeGrant,
  tx?: AuthorizationCodeTransaction
): Promise<AuthorizationCodeMint> {
  if (
    !withoutPkce(grant) &&
    !isMintableCodeChallenge(grant.codeChallenge, grant.codeChallengeMethod)
  ) {
    throw new PkceChallengeRequiredError();
  }
  if (tx === undefined) {
    return fastify.db.transaction(
      (own) => mintIn(fastify, grant, own),
      MINT_TRANSACTION
    );
  }
  return mintIn(fastify, grant, tx);
}

/**
 * The code's `amr` column: a list of its own, or `null` for a grant with no
 * method or no authentication time. The column's CHECK refuses an empty list
 * and a list without an `auth_time`, so no grant can make the mint fail on it.
 */
function storedAmr(
  grant: Pick<AuthorizationCodeGrant, 'authTime' | 'amr'>
): string[] | null {
  if (grant.authTime === null || grant.amr === null || grant.amr.length === 0)
    return null;
  return [...grant.amr];
}

/**
 * The code's `upstream` column: the grant's provider, or `null` for a grant
 * with none or with no authentication time, which the column's CHECK refuses.
 */
function storedUpstream(
  grant: Pick<AuthorizationCodeGrant, 'authTime' | 'upstream'>
): string | null {
  return grant.authTime === null ? null : grant.upstream;
}

/** The code's `silent_sign_in` column: `null` for a grant that stores no provider. */
function storedSilentSignIn(
  grant: Pick<AuthorizationCodeGrant, 'authTime' | 'upstream' | 'silentSignIn'>
): boolean | null {
  return storedUpstream(grant) === null ? null : (grant.silentSignIn ?? null);
}

/** {@link mintAuthorizationCode}'s writes, in `tx`. */
async function mintIn(
  fastify: Pick<FastifyInstance, 'repositories'>,
  grant: AuthorizationCodeGrant,
  tx: AuthorizationCodeTransaction
): Promise<AuthorizationCodeMint> {
  // A code without PKCE only for a client whose operator switched it off,
  // as its row says now: read before anything is written, in the code's
  // transaction.
  if (withoutPkce(grant)) {
    const client = await fastify.repositories.oauthClients.findById(
      grant.realmId,
      grant.oauthClientId,
      tx
    );
    if (client === undefined || !waivesPkce(client))
      throw new PkceChallengeRequiredError();
  }
  // A registration, a reset (#1144) or an app's sign-in at the authorization
  // challenge endpoint (#665): its logout-only session is written here, in
  // the code's transaction, so a code that is not written leaves no session
  // behind.
  const session =
    grant.session === null || !isLogoutOnlyCodeSession(grant.session)
      ? grant.session
      : await logoutOnlySessionIn(fastify, grant, grant.session, tx);
  // Recorded first, under the session's share lock: a session that ended
  // gets no code at all.
  if (
    session !== null &&
    !(await fastify.repositories.sessions.recordClient(
      session.realmId,
      session.sid,
      grant.oauthClientId,
      tx
    ))
  ) {
    return 'session_ended';
  }

  const codes = fastify.repositories.authorizationCodes;
  const expiresAt =
    Date.now() +
    (grant.issuedVia === 'authorization_challenge'
      ? AUTHORIZATION_CHALLENGE_CODE_TTL_MS
      : AUTHORIZATION_CODE_TTL_MS);
  const issuance =
    grant.issuedVia === 'authorization_challenge'
      ? {
          issuedVia: grant.issuedVia,
          redirectUri: null,
          challengeRedirectUri: grant.challengeRedirectUri,
        }
      : {
          issuedVia: grant.issuedVia,
          redirectUri: grant.redirectUri,
          challengeRedirectUri: null,
        };

  for (let attempt = 1; ; attempt++) {
    const code = randomBytes(32).toString('base64url');
    const row = {
      code,
      oauthClientId: grant.oauthClientId,
      userId: grant.userId,
      ...issuance,
      codeChallenge: grant.codeChallenge,
      // The method of its challenge, and none without one: the row says
      // PKCE-bound only when it is (CHECK
      // `authorization_codes_code_challenge_method_paired`).
      codeChallengeMethod:
        grant.codeChallenge === null ? null : ('S256' as const),
      nonce: grant.nonce,
      authTime: grant.authTime,
      amr: storedAmr(grant),
      upstream: storedUpstream(grant),
      silentSignIn: storedSilentSignIn(grant),
      assuranceLevel: grant.assuranceLevel,
      sessionExpiresAt: grant.sessionExpiresAt,
      sessionId: session?.sid ?? null,
      scopes: grant.scopes,
      resource: grant.resource,
      state: grant.state,
      dpopJkt: grant.dpopJkt,
      remembered: grant.remembered,
      agentClient: grant.agentClient,
      consentBasis: grant.consentBasis,
      authorizationDetails: grant.agentTask?.details ?? null,
      sessionRef: grant.agentTask?.sessionRef ?? null,
      agentId: grant.agentId,
      spawnAudience:
        grant.spawnAudience === null ? null : [...grant.spawnAudience],
      expiresAt,
    };
    try {
      await tx.transaction((savepoint) => codes.create(row, savepoint));
      return { code, sid: session?.sid ?? null };
    } catch (err) {
      if (!isUniqueConstraintError(err) || attempt === MAX_MINT_ATTEMPTS)
        throw err;
    }
  }
}

/**
 * Write a logout-only session in `tx`: the account's, with the end the grant
 * computed and no assurance level (a code of either kind carries none).
 *
 * - A registration's or a reset's (#1144) holds no `amr`, and an
 *   authentication time that is only its creation: the code copies none.
 * - An app sign-in's (#665) holds the sign-in the code carries: its `amr`,
 *   `auth_time` and upstream provider, the columns a browser session's sign-in
 *   fills, so the session's `auth_time` is the one its refresh family
 *   carries, and so are its recovery code and new credentials. A grant
 *   without an authentication time is a defect in the caller: an app sign-in
 *   always has one.
 */
async function logoutOnlySessionIn(
  fastify: Pick<FastifyInstance, 'repositories'>,
  grant: AuthorizationCodeGrant,
  session: AuthorizationCodeLogoutOnlySession,
  tx: AuthorizationCodeTransaction
): Promise<AuthorizationCodeSession> {
  const at = Date.now();
  let signIn: {
    readonly authTime: number;
    readonly amr: string[];
    readonly upstream: string | null;
    readonly silentSignIn: boolean | null;
    readonly recoveryCodeUsed: boolean;
    readonly newCredentialIds: string[];
  };
  if (session.logoutOnly === 'app_sign_in') {
    if (grant.authTime === null) {
      throw new Error(
        'an app sign-in session is written only for a code that records a sign-in'
      );
    }
    signIn = {
      authTime: grant.authTime,
      amr: storedAmr(grant) ?? [],
      upstream: storedUpstream(grant),
      silentSignIn: storedSilentSignIn(grant),
      recoveryCodeUsed: session.recoveryCodeUsed,
      newCredentialIds: [...session.newCredentialIds],
    };
  } else {
    signIn = {
      authTime: at,
      amr: [],
      upstream: null,
      silentSignIn: null,
      recoveryCodeUsed: false,
      newCredentialIds: [],
    };
  }
  const row = await fastify.repositories.sessions.create(
    {
      realmId: session.realmId,
      userId: grant.userId,
      kind: session.logoutOnly,
      ...signIn,
      assuranceLevel: null,
      ipAddress: session.ipAddress,
      userAgent: session.userAgent,
      createdAt: at,
      lastSeenAt: at,
      expiresAt: session.expiresAt,
    },
    tx
  );
  return { realmId: row.realmId, sid: row.id };
}
