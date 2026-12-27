import {
  PASSWORD_PROVIDER_TYPE,
  WEBAUTHN_PROVIDER_TYPE,
} from '@qauth-labs/fastify-plugin-federation';
import type { JWTPayload } from '@qauth-labs/fastify-plugin-jwt';
import { TOTP_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import type { FamilyOperationClass } from '../api-conventions/families';
import {
  DelegatedTokenRefusedError,
  InsufficientUserAuthenticationError,
} from './account-operation-errors';
import { NOT_VALID_BEFORE_MARGIN_MS } from './account-validity';
import { familyOperation } from './family-token';
import { FRESH_AUTHENTICATION_MAX_AGE_SECONDS, isFreshSignIn } from './fresh-sign-in';
import { isNewCredential } from './new-factors';
import { requestRealm } from './request-realm';
import { emitUserEvent, type EventTransaction } from './user-events';

/**
 * THE ACCOUNT API'S OPERATION GUARD (#663): the one place that decides whether
 * a call to an account operation may proceed, from the rules the account
 * contract gives the operation (`libs/shared/account-contract`,
 * `x-qauth-fresh-authentication` and `x-qauth-act-chain`).
 *
 * In order:
 *
 * 1. The family's token guard (`requireFamilyToken`): a token whose only
 *    audience is the account API, of an enabled user of the request's realm,
 *    that carries the account scope of the operation's class (#933,
 *    `familyOperation`): `qauth:account:read` or `qauth:account:write`. A
 *    token without it gets 403 `forbidden` with an `insufficient_scope`
 *    challenge, before the rules below, which no new sign-in would lift
 *    for it.
 * 2. An act-chain token (RFC 8693 `act`) at an operation that takes none gets
 *    403 `delegated_token_refused` (ADR-019 Decision 7), before any
 *    fresh-authentication check, so a delegated caller never gets a challenge
 *    it cannot meet. An act-chain token never counts as the person's fresh
 *    authentication either, so an operation that asks for one refuses it too.
 * 3. An operation that asks for fresh authentication (ADR-017 Decision 8)
 *    needs a sign-in at most {@link FRESH_AUTHENTICATION_MAX_AGE_SECONDS} old
 *    (the token's `auth_time`) whose `amr` holds the account's strongest bound
 *    factor ({@link requiredFactorOf}). A sign-in too old, one the token says
 *    nothing of, or one dated ahead of the server's clock by more than
 *    `AUTH_TIME_CLOCK_SKEW_LEEWAY_SECONDS`, gets the RFC 9470 §3
 *    challenge with `max_age="300"`; a recent one without the factor gets it
 *    with `max_age="0"`.
 *    The browser session the token names in `sid` must be live too, and newer
 *    than the account's last password reset: a sign-in the person ended, by
 *    signing out everywhere or by a reset, is no fresh sign-in, however long
 *    its access token still lives. A token that names no session, such as one
 *    from a refresh, gets the challenge with `max_age="0"`.
 * 4. Where the operation takes `strongest-factor-or-recovery-code`, a recent
 *    sign-in that used a recovery code in place of a lost factor passes too.
 *    A recovery code adds no `amr` value, so the guard reads the browser
 *    session the token names in `sid`, which records it.
 * 5. A removal of a passkey or the authenticator app that is still new
 *    (#1064; ADR-017 Decision 8, amended 2026-11-12) passes on a recent
 *    sign-in that proved the password alone: the route names the credential it
 *    removes
 *    ({@link AccountOperationOptions.removing}).
 *
 * A failed read of the account's factors or of the session refuses the call
 * with 503 and `Retry-After`: the guard never lets a call through on what it
 * could not read. Every refusal is recorded as a
 * `request.account_operation_refused` event, and a failed write of it fails
 * the request.
 *
 * The values below copy the account contract's; the contract is a
 * development-time library the server does not ship, and
 * `account-operation-guard.test.ts` keeps the copies equal to it.
 */

/** What an operation needs of the sign-in behind the token: `x-qauth-fresh-authentication`. */
export const FRESH_AUTHENTICATION_RULES = [
  'none',
  'strongest-factor',
  'strongest-factor-or-recovery-code',
] as const;

export type FreshAuthenticationRule = (typeof FRESH_AUTHENTICATION_RULES)[number];

/** Whether an operation takes an act-chain token: `x-qauth-act-chain`. */
export const ACT_CHAIN_RULES = ['accepted', 'refused'] as const;

export type ActChainRule = (typeof ACT_CHAIN_RULES)[number];

/** An account operation's rules, as the contract states them. */
export interface AccountOperationRules {
  /** The contract's `operationId`, such as `account.password.change`. */
  readonly operationId: string;
  /** The contract's `x-qauth-class`: its scope is the account scope of this class (#933). */
  readonly operationClass: FamilyOperationClass;
  /** The contract's `x-qauth-permission`, such as `password.write`. */
  readonly permission: string;
  readonly freshAuthentication: FreshAuthenticationRule;
  readonly actChain: ActChainRule;
}

/**
 * The RFC 8176 `amr` value of an account's strongest bound factor: `pop` for
 * a passkey, `otp` for an authenticator app (TOTP), `pwd` otherwise.
 */
export type AccountFactor = 'pop' | 'otp' | 'pwd';

/** The `Retry-After` of a call refused because the guard could not read what it decides on. */
export const ACCOUNT_LOOKUP_RETRY_SECONDS = 5;

/** An operation id of the account API: `account.` and dotted camelCase words. */
const OPERATION_ID = /^account(?:\.[a-z][A-Za-z]*)+$/;

/** A session id as a token's `sid` carries it: a UUID. */
const SESSION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The refusals the event records, with the code of each. */
type RefusalReason =
  | 'delegated_token'
  | 'authentication_too_old'
  | 'session_ended'
  | 'strongest_factor_missing'
  | 'lookup_failed';

const REFUSED_EVENT = 'urn:qauth:event:request.account_operation_refused:v1-rc.0';

/** The credential a removal names: one passkey, or the account's authenticator app. */
export type CredentialTarget =
  | { readonly type: 'passkey'; readonly id: string }
  | { readonly type: 'totp' };

/** Whether `row` is the credential `target` names. */
export function isTargetCredential(
  row: { readonly id?: string; readonly providerType: string },
  target: CredentialTarget
): boolean {
  return target.type === 'passkey'
    ? row.id === target.id && row.providerType === WEBAUTHN_PROVIDER_TYPE
    : row.providerType === TOTP_PROVIDER_TYPE;
}

/** A credential row, as far as {@link requiredFactorOf} reads it. */
export interface BoundCredential {
  readonly id?: string;
  readonly providerType: string;
  readonly realmId: string;
  /** When the credential stops being new (#1064); `null` or absent for one that never was. */
  readonly newUntil?: number | null;
}

/**
 * The factor a fresh sign-in must prove for an account holding `credentials`
 * in `realmId` (ADR-017 Decision 8): `pop` when a passkey is bound, else `otp`
 * when an authenticator app is, else `pwd`. A disabled factor still counts as
 * bound: disabling one never lowers what a sign-in must prove (ADR-017, the
 * downgrade rule). A row of another realm is no factor here (#489), nor is a
 * credential that is new at `now` (#1064; ADR-017 Decision 8, amended
 * 2026-11-12): bound after a sign-in that proved only the password, it is not
 * the account's strongest factor until its window ends.
 */
export function requiredFactorOf(
  credentials: readonly BoundCredential[],
  realmId: string,
  now: number = Date.now()
): AccountFactor {
  const held = new Set(
    credentials
      .filter((row) => row.realmId === realmId && !isNewCredential(row, now))
      .map((row) => row.providerType)
  );
  if (held.has(WEBAUTHN_PROVIDER_TYPE)) return 'pop';
  if (held.has(TOTP_PROVIDER_TYPE)) return 'otp';
  return 'pwd';
}

/** The `amr` value a credential of `providerType` proves at a sign-in: `pop` or `otp`, else none. */
function factorOfProvider(providerType: string): AccountFactor | undefined {
  if (providerType === WEBAUTHN_PROVIDER_TYPE) return 'pop';
  if (providerType === TOTP_PROVIDER_TYPE) return 'otp';
  return undefined;
}

/**
 * Whether the account holds a credential in `realmId` that is new at `now`
 * and proves `factor` (#1064): only then may a sign-in's `factor` have come
 * from a new credential alone.
 */
export function holdsNewFactor(
  factor: AccountFactor,
  credentials: readonly BoundCredential[],
  realmId: string,
  now: number
): boolean {
  return credentials.some(
    (row) =>
      row.realmId === realmId &&
      isNewCredential(row, now) &&
      factorOfProvider(row.providerType) === factor
  );
}

/**
 * Whether a sign-in proved `factor` only through a new credential (#1064):
 * its session names (`named`, the session's `new_credential_ids`) a
 * credential of the account that is still new at `now` and proves `factor`.
 * The engine names a credential it proved only while it is new, so such a
 * sign-in proved no other credential of that factor.
 */
export function provedOnlyThroughNew(
  factor: AccountFactor,
  named: readonly string[],
  credentials: readonly BoundCredential[],
  realmId: string,
  now: number
): boolean {
  if (named.length === 0) return false;
  return credentials.some(
    (row) =>
      row.realmId === realmId &&
      row.id !== undefined &&
      named.includes(row.id) &&
      isNewCredential(row, now) &&
      factorOfProvider(row.providerType) === factor
  );
}

/**
 * Whether the browser session `sid` of `userId` proved the account's strongest
 * bound factor ({@link requiredFactorOf}), or used a recovery code in place of
 * a lost one: what the link of a wallet asks for, as the operations of the
 * account API do. A session that cannot be found proves nothing; an account
 * that holds no factor has none to prove.
 */
export async function sessionProvesStrongestFactor(
  fastify: Pick<FastifyInstance, 'repositories'>,
  realmId: string,
  session: { readonly userId: string; readonly sid: string }
): Promise<boolean> {
  const now = Date.now();
  const [row, credentials] = await Promise.all([
    fastify.repositories.sessions.findById(realmId, session.sid),
    fastify.repositories.userCredentials.findAllByUserId(session.userId),
  ]);
  if (row === undefined || row.userId !== session.userId) return false;
  if (row.recoveryCodeUsed === true) return true;
  const factor = requiredFactorOf(credentials, realmId, now);
  if (
    factor === 'pwd' &&
    !credentials.some(
      (held) => held.realmId === realmId && held.providerType === PASSWORD_PROVIDER_TYPE
    )
  ) {
    return true;
  }
  return (
    row.amr.includes(factor) &&
    !provedOnlyThroughNew(factor, row.newCredentialIds ?? [], credentials, realmId, now)
  );
}

/**
 * Whether the account of the request's token holds a new second factor
 * (#1064) and the sign-in proved neither a passkey nor an authenticator app:
 * what such a sign-in leaves behind must not outlast the factor's window. A
 * recovery code proves none either, as {@link bindsNewFactor} says.
 */
export async function provedPasswordOnlyBesideNew(request: FastifyRequest): Promise<boolean> {
  const claims = request.jwtPayload;
  const userId = subjectOf(claims);
  const amr = claims?.amr ?? [];
  if (amr.includes('pop') || amr.includes('otp')) return false;
  const realmId = requestRealm(request).id;
  const now = Date.now();
  const held = await request.server.repositories.userCredentials.findAllByUserId(userId);
  return holdsNewFactor('pop', held, realmId, now) || holdsNewFactor('otp', held, realmId, now);
}

/** What {@link bindsNewFactor} reads of the sign-in behind a token. */
export interface TokenSignIn {
  /** The token's `amr`. */
  readonly amr: readonly string[];
  /**
   * The browser session the token names, when it is the sign-in behind it
   * ({@link tokenSessionOf}): whether it used a recovery code, and the new
   * credentials it bound or proved.
   */
  readonly session?: {
    readonly recoveryCodeUsed?: boolean | null;
    readonly newCredentialIds?: readonly string[] | null;
  };
}

/**
 * Whether a factor bound under the sign-in behind a token is new (#1064;
 * ADR-017 Decision 8, amended 2026-11-12), as the sign-in engine decides it
 * for one bound within a sign-in (`bindsNew`): the account holds a password
 * in `realmId`, and the sign-in proved no factor beyond it that is not new.
 * A passkey (`pop`) or an authenticator app (`otp`) counts when the account
 * holds one of that factor that is not new and the sign-in did not prove the
 * factor only through a new one; a recovery code counts while the account
 * holds no new credential, since the first binding of one may have shown
 * the set. A token whose session cannot be read where it is needed proves
 * nothing beyond the password: the binding is new, which the password alone
 * may then undo.
 */
export function bindsNewFactor(
  signIn: TokenSignIn,
  credentials: readonly BoundCredential[],
  realmId: string,
  now: number
): boolean {
  const held = credentials.filter((row) => row.realmId === realmId);
  if (!held.some((row) => row.providerType === PASSWORD_PROVIDER_TYPE)) return false;
  const named = signIn.session?.newCredentialIds ?? [];
  const provedSettled = (factor: AccountFactor): boolean => {
    if (!signIn.amr.includes(factor)) return false;
    if (
      !held.some(
        (row) => factorOfProvider(row.providerType) === factor && !isNewCredential(row, now)
      )
    ) {
      return false;
    }
    if (!holdsNewFactor(factor, held, realmId, now)) return true;
    return signIn.session !== undefined && !provedOnlyThroughNew(factor, named, held, realmId, now);
  };
  const tookCode =
    signIn.session?.recoveryCodeUsed === true && !held.some((row) => isNewCredential(row, now));
  return !(provedSettled('pop') || provedSettled('otp') || tookCode);
}

/** Whether a token carries an act chain (RFC 8693 `act`). */
function isDelegated(claims: JWTPayload): boolean {
  return claims.act !== undefined && claims.act !== null;
}

/** The token's own subject: the family guard has resolved it to a user of the realm. */
function subjectOf(claims: JWTPayload | undefined): string {
  if (typeof claims?.sub !== 'string' || claims.sub.length === 0) {
    throw new Error('the account operation guard ran before the token guard');
  }
  return claims.sub;
}

/** Record one refusal of `rules.operationId`, then hand back the error that answers it. */
async function refused<E extends Error>(
  request: FastifyRequest,
  claims: JWTPayload,
  rules: AccountOperationRules,
  refusal: { reason: RefusalReason; requiredFactor?: AccountFactor; maxAge?: number },
  error: E
): Promise<E> {
  await emitUserEvent(
    request,
    REFUSED_EVENT,
    {
      operation: rules.operationId,
      reason: refusal.reason,
      ...(refusal.requiredFactor === undefined ? {} : { requiredFactor: refusal.requiredFactor }),
      ...(refusal.maxAge === undefined ? {} : { maxAge: refusal.maxAge }),
    },
    {
      userId: claims.sub,
      clientId: claims.clientId,
      actor: 'user',
      ...(isDelegated(claims) && claims.act ? { act: claims.act } : {}),
    }
  );
  return error;
}

/** The 503 of a read the guard could not make; the cause is logged, never sent. */
function lookupFailed(request: FastifyRequest, read: string, cause: unknown) {
  request.log.error({ err: cause, read }, 'the account operation guard could not read its input');
  return new TemporarilyUnavailableError(ACCOUNT_LOOKUP_RETRY_SECONDS, {
    reason: `account operation guard: ${read} unavailable`,
  });
}

/**
 * The browser session the token names (`sid`), when it is the recent sign-in
 * behind it: a live session of the token's user in the request's realm,
 * signed in at the token's `auth_time` (to the second the claim keeps).
 * `undefined` for a token that names none, or names another. Throws when the
 * session cannot be read.
 */
export async function tokenSessionOf(
  request: FastifyRequest,
  claims: JWTPayload,
  realmId: string,
  now: number
) {
  const sid = claims.sid;
  if (typeof sid !== 'string' || sid.length === 0 || claims.authTime === undefined) {
    return undefined;
  }
  const session = await request.server.repositories.sessions.findById(realmId, sid);
  if (
    session === undefined ||
    // A logout-only session (#1144) is not the sign-in this reads: a
    // registration's or a reset's code carries no `auth_time`, so a token
    // never matches it below either. An app's sign-in at the authorization
    // challenge endpoint (#665) does carry one; its session is still not
    // read, so its tokens prove nothing beyond what they carry, as they did
    // when its code named no session.
    (session.kind !== undefined && session.kind !== 'browser') ||
    session.userId !== claims.sub ||
    (session.revokedAt !== null && session.revokedAt !== undefined) ||
    session.expiresAt <= now ||
    Math.floor(session.authTime / 1000) * 1000 !== claims.authTime
  ) {
    return undefined;
  }
  return session;
}

/**
 * Whether the session behind a token still stands: a live one of the user in
 * the realm, created since the account's last password reset. A logout-only
 * session counts, since it is what an app's own sign-in (#665) has. In `tx`,
 * as the transaction sees both.
 */
export async function tokenSessionStands(
  fastify: Pick<FastifyInstance, 'repositories'>,
  account: { readonly realmId: string; readonly userId: string },
  sid: unknown,
  now: number,
  tx?: EventTransaction
): Promise<boolean> {
  if (typeof sid !== 'string' || !SESSION_ID.test(sid)) return false;
  const { realmId, userId } = account;
  const session = await fastify.repositories.sessions.findById(realmId, sid, tx);
  if (
    session === undefined ||
    session.userId !== userId ||
    (session.revokedAt !== null && session.revokedAt !== undefined) ||
    session.expiresAt <= now
  ) {
    return false;
  }
  const epoch = await fastify.repositories.userSessionEpochs.find(realmId, userId, tx);
  return epoch === undefined || session.createdAt > epoch.advancedAt + NOT_VALID_BEFORE_MARGIN_MS;
}

/**
 * The checks of steps 2 to 5 for a request whose token the family guard has
 * already accepted (`request.jwtPayload`). Throws the error that answers a
 * refusal, after recording it.
 *
 * @param removing - the credential a removal is for (step 5): while it is
 *   new, a recent sign-in that proved the password removes it
 */
export async function checkAccountOperation(
  request: FastifyRequest,
  rules: AccountOperationRules,
  removing?: CredentialTarget
): Promise<void> {
  const claims = request.jwtPayload as JWTPayload;
  const userId = subjectOf(claims);

  // ADR-019 Decision 7: no act-chain token where the operation refuses one,
  // and none counts as the person's fresh authentication.
  if (
    isDelegated(claims) &&
    (rules.actChain === 'refused' || rules.freshAuthentication !== 'none')
  ) {
    throw await refused(
      request,
      claims,
      rules,
      { reason: 'delegated_token' },
      new DelegatedTokenRefusedError()
    );
  }
  if (rules.freshAuthentication === 'none') return;

  const now = Date.now();
  if (!isFreshSignIn(claims.authTime, now)) {
    throw await refused(
      request,
      claims,
      rules,
      { reason: 'authentication_too_old', maxAge: FRESH_AUTHENTICATION_MAX_AGE_SECONDS },
      new InsufficientUserAuthenticationError(FRESH_AUTHENTICATION_MAX_AGE_SECONDS)
    );
  }

  const realmId = requestRealm(request).id;
  let stands: boolean;
  try {
    stands = await tokenSessionStands(request.server, { realmId, userId }, claims.sid, now);
  } catch (cause) {
    throw await refused(
      request,
      claims,
      rules,
      { reason: 'lookup_failed' },
      lookupFailed(request, 'session', cause)
    );
  }
  if (!stands) {
    throw await refused(
      request,
      claims,
      rules,
      { reason: 'session_ended', maxAge: 0 },
      new InsufficientUserAuthenticationError(0)
    );
  }
  let credentials: readonly BoundCredential[];
  try {
    credentials = await request.server.repositories.userCredentials.findAllByUserId(userId);
  } catch (cause) {
    throw await refused(
      request,
      claims,
      rules,
      { reason: 'lookup_failed' },
      lookupFailed(request, 'credentials', cause)
    );
  }
  // Step 5: the password alone, after a fresh sign-in, removes a credential
  // while it is new (#1064; ADR-017 Decision 8, amended 2026-11-12).
  if (
    removing !== undefined &&
    (claims.amr ?? []).includes('pwd') &&
    credentials.some(
      (row) =>
        row.realmId === realmId && isTargetCredential(row, removing) && isNewCredential(row, now)
    )
  ) {
    return;
  }
  const requiredFactor = requiredFactorOf(credentials, realmId, now);
  // The session behind the token, read once and only when a rule needs it.
  let read: Promise<Awaited<ReturnType<typeof tokenSessionOf>>> | undefined;
  const session = async () => {
    read ??= tokenSessionOf(request, claims, realmId, now);
    try {
      return await read;
    } catch (cause) {
      throw await refused(
        request,
        claims,
        rules,
        { reason: 'lookup_failed' },
        lookupFailed(request, 'session', cause)
      );
    }
  };
  if ((claims.amr ?? []).includes(requiredFactor)) {
    // The account holds a new credential of that factor (#1064): the
    // token's sign-in counts only when its session shows it proved another.
    if (!holdsNewFactor(requiredFactor, credentials, realmId, now)) return;
    const own = await session();
    if (
      own !== undefined &&
      !provedOnlyThroughNew(requiredFactor, own.newCredentialIds ?? [], credentials, realmId, now)
    ) {
      return;
    }
  }

  if (rules.freshAuthentication === 'strongest-factor-or-recovery-code') {
    if ((await session())?.recoveryCodeUsed === true) return;
  }

  throw await refused(
    request,
    claims,
    rules,
    { reason: 'strongest_factor_missing', requiredFactor, maxAge: 0 },
    new InsufficientUserAuthenticationError(0)
  );
}

/** A route of the account API, as its guard and its schema see it. */
export interface AccountOperationGuard {
  /** The route's `preValidation`: the family's token guard, then the operation's rules. */
  readonly guard: (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
  /** The members of the route's schema that state the rules, as the contract does. */
  readonly schema: {
    readonly operationId: string;
    readonly 'x-qauth-class': FamilyOperationClass;
    readonly 'x-qauth-permission': string;
    readonly 'x-qauth-fresh-authentication': FreshAuthenticationRule;
    readonly 'x-qauth-act-chain': ActChainRule;
  };
}

/** The fresh-authentication rules a route may require itself: every rule but `none`. */
export type FreshAuthenticationRequirement = Exclude<FreshAuthenticationRule, 'none'>;

/**
 * Require the person's fresh sign-in for the call, from inside a route of the
 * account API (#523): the rule {@link checkAccountOperation} applies to an
 * operation whose contract names `requirement`, for a route that decides it
 * needs one at run time. An act-chain token never counts as the person's
 * fresh sign-in (ADR-019 Decision 7): an agent's or an admin's is refused
 * with 403 `DelegatedTokenRefusedError`, whatever the route takes otherwise.
 * Each refusal is recorded as the operation guard records one.
 *
 * Call it after the route's guard: it reads the verified token
 * (`request.jwtPayload`), and the operation from the route's schema
 * (`operationId`, an account operation id).
 *
 * @throws {DelegatedTokenRefusedError} for a token with an act chain
 * @throws {InsufficientUserAuthenticationError} without a fresh sign-in with
 *   the account's strongest bound factor
 * @throws {Error} outside a route of an account operation, or before its guard
 */
export async function requireFreshAuthentication(
  request: FastifyRequest,
  requirement: FreshAuthenticationRequirement = 'strongest-factor',
  removing?: CredentialTarget
): Promise<void> {
  if (!FRESH_AUTHENTICATION_RULES.includes(requirement) || (requirement as string) === 'none') {
    throw new Error(`requireFreshAuthentication: ${String(requirement)} requires no sign-in`);
  }
  const operationId = (request.routeOptions.schema as { operationId?: unknown } | undefined)
    ?.operationId;
  if (typeof operationId !== 'string' || !OPERATION_ID.test(operationId)) {
    throw new Error('requireFreshAuthentication runs on the route of an account operation');
  }
  const claims = request.jwtPayload as JWTPayload | undefined;
  subjectOf(claims);
  await checkAccountOperation(
    request,
    {
      operationId,
      // Neither is read by the check; the route's guard checked its scope.
      operationClass: 'write',
      permission: 'account.write',
      freshAuthentication: requirement,
      actChain: 'refused',
    },
    removing
  );
}

/** What a route adds to its operation's rules. */
export interface AccountOperationOptions {
  /**
   * The credential the request removes, read from the request before it is
   * validated (step 5): `undefined` when it names none. A value no credential
   * of the account has matches none, so the rule of the strongest factor
   * applies.
   */
  readonly removing?: (request: FastifyRequest) => CredentialTarget | undefined;
}

/**
 * The guard of one account operation, built once per route: its
 * `preValidation` hook, which runs before validation so a caller without a
 * fitting token learns nothing about what the route accepts, and the schema
 * members that publish its rules. A route spreads both, so what the guard
 * checks and what the OpenAPI document says are one value, and
 * `account-contract.test.ts` holds that value to the contract.
 *
 * @throws {Error} at build time for an id that is no account operation id or
 *   a rule the contract does not define
 */
export function accountOperation(
  rules: AccountOperationRules,
  options: AccountOperationOptions = {}
): AccountOperationGuard {
  if (!OPERATION_ID.test(rules.operationId)) {
    throw new Error(`accountOperation: ${rules.operationId} is not an account operation id`);
  }
  if (
    !FRESH_AUTHENTICATION_RULES.includes(rules.freshAuthentication) ||
    !ACT_CHAIN_RULES.includes(rules.actChain)
  ) {
    throw new Error(
      `accountOperation: ${rules.operationId} has a rule the contract does not define`
    );
  }
  const frozen: AccountOperationRules = Object.freeze({ ...rules });
  // The scope of the operation's class (#933); throws for another class.
  // The family guard lets an act-chain token through to the operation's own
  // rule (`checkAccountOperation`), which refuses it where the contract says
  // and records the refusal; an admin's token is held to its record first,
  // and its call audited (`admin-access.ts`, #523).
  const operation = { operationId: frozen.operationId, operationClass: frozen.operationClass };
  const access = familyOperation(
    'account',
    { operationClass: frozen.operationClass, permission: frozen.permission },
    {
      subjects: ['user'],
      allowActChain: true,
      checkActChain: async (request, claims) => {
        // Loaded on the act path alone: the hosted pages' modules read this
        // module's factor rules and never take a token, and the account API's
        // module loads `admin-access` itself, with the repositories it reads.
        const { checkAdminActChain } = await import('./admin-access');
        await checkAdminActChain(request, claims, operation);
      },
    }
  );
  return Object.freeze({
    guard: async function accountOperationGuard(request: FastifyRequest, reply: FastifyReply) {
      await access.guard(request, reply);
      await checkAccountOperation(request, frozen, options.removing?.(request));
    },
    schema: Object.freeze({
      operationId: frozen.operationId,
      ...access.schema,
      'x-qauth-fresh-authentication': frozen.freshAuthentication,
      'x-qauth-act-chain': frozen.actChain,
    }),
  });
}
