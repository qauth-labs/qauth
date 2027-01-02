import { PASSWORD_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-federation';
import {
  EMAIL_CODE_MAX_WRONG_ANSWERS,
  EMAIL_CODE_SALT_PATTERN,
  EMAIL_CODE_TTL_MS,
  type EmailCodeDigest,
  generateEmailCode,
  generateEmailCodeSalt,
  sameEmailCodeHmac,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import { normalizeEmail } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { REDIS_KEYS } from '../constants/redis-keys';
import { tokenSessionStands } from './account-operation-guard';
import { accountPoliciesOf } from './account-policies';
import { endBrowserSessions } from './browser-session';
import { sweepAfterSessionsEnded } from './ended-sessions-sweep';
import type { EngineMailer } from './engine-mail';
import { endSignInsInProgress } from './password-reset';
import type { RealmRow } from './request-realm';
import { emitUserEvent } from './user-events';

/**
 * THE ACCOUNT'S ADDRESSES (`account.addresses.get`, `account.addressChange.*`;
 * #690; ADR-020 §3, ADR-017 Decision 5, ADR-002): what a person reads of the
 * address their account signs in with and of its contact address, and the
 * change of either, proved by a code mailed to the new address.
 *
 * An account with a password signs in with its password's address
 * (`user_credentials.external_sub`), which is also its contact address. An
 * account without one signs in with no address. Its contact address is read
 * by the admin API's rule (`users_own_contact_address`, migration 0119): the
 * address of the set-up or reset link an admin sent it, else the person's
 * own `self_reported` `email` attribute, once a code proved it. It is no
 * identifier: nothing signs in with it, and two accounts may hold the same
 * one. Accounts are never matched or linked by address.
 *
 * A change starts with an 8-digit code mailed to the new address through the
 * capped sender (PRO-14). The start answers alike, in body and in timing,
 * whether or not the new address is another account's sign-in address: the
 * same lookup, code and HMAC are made either way, and the request counts on
 * the same send caps. That account's owner gets the "account already exists"
 * notice, at most once a day, and no code goes out, so the change cannot be confirmed. The caps
 * count per account rather than per end-user IP: an account API request
 * comes from its caller's backend, whose address is no person's.
 *
 * Redis holds a started change for the code's ten minutes, never the code:
 * its salt and keyed HMAC. Each answer takes one of its five tries before it
 * is compared, in one script, so answers sent at once never compare more
 * than five codes; the fifth wrong one ends the change. The same script counts
 * the answer on the account, whichever change it was for: an account compares
 * {@link ADDRESS_CHANGE_ANSWERS_MAX} answers a day, and a new start gives none
 * back.
 *
 * A confirmed sign-in address replaces the old one in one transaction
 * (`users_change_own_password_identifier`, migration 0119), verified, with
 * the old address's verification tokens and the account's set-up or reset
 * link; the account's unredeemed codes and refresh tokens end in it, and
 * `user.identifier_changed` is recorded. Then the sign-ins in progress end at
 * their next round and every other browser session ends, the one the token
 * names staying. A contact address is written verified, and the account's
 * set-up or reset link, which went to the old address, stops in the same
 * transaction (`users_change_own_contact_address`); it ends no session. The
 * old address, if any, is told either way, by a notice no realm switches off
 * (ADR-020 §3, Emails).
 */

/** Which address a change is for (`AddressChangeRequest.use`). */
export type AddressUse = 'sign_in' | 'contact';

/** The account's addresses, as the contract's `Addresses` states them. */
export interface AccountAddresses {
  /** The address the account signs in with; `null` for an account without a password. */
  readonly signInAddress: string | null;
  /** The contact address: the sign-in address, or for an account without one its link's or its proved one; `null` for none. */
  readonly contactAddress: string | null;
  /** Whether the realm lets the person change the sign-in address (`accounts.allowIdentifierChange`). */
  readonly signInAddressChange: 'allowed' | 'blocked';
}

/** Whose addresses, in which realm. */
export interface AddressOwner {
  readonly realm: RealmRow;
  readonly userId: string;
  /** The OAuth client the change came through: the account API's caller. */
  readonly clientId: string | null;
  /** The browser session the token names: it stays signed in after a sign-in address change. */
  readonly sid?: string;
}

/** What an address change needs beyond the server: its mail and its code digest. */
export interface AddressChangeDependencies {
  readonly mailer: EngineMailer;
  readonly digest: EmailCodeDigest;
}

/** How long a store that could not be reached asks the caller to wait, in seconds. */
export const ADDRESS_CHANGE_RETRY_SECONDS = 5;

/**
 * How many answers one account may have compared in
 * {@link ADDRESS_CHANGE_ANSWERS_WINDOW_MS}, right or wrong, over all its
 * address changes: the tries of three changes.
 */
export const ADDRESS_CHANGE_ANSWERS_MAX = 3 * EMAIL_CODE_MAX_WRONG_ANSWERS;

/** The window of {@link ADDRESS_CHANGE_ANSWERS_MAX}, from its first answer: a day. */
export const ADDRESS_CHANGE_ANSWERS_WINDOW_MS = 24 * 60 * 60_000;

/** The digits of the code that proves a new address (ADR-017 Decision 5: the code alone binds it). */
export const ADDRESS_CODE_DIGITS = 8;

/**
 * What the send caps key an address change's requests on in place of the
 * end-user IP: the account. Its per-IP tier then holds one account to ten
 * starts an hour, a quietly dropped one included, and its quiet tier one account and one address to three in
 * fifteen minutes, whoever's backend sends them.
 */
export function addressChangeSendKey(userId: string): string {
  return `user:${userId}`;
}

/** The account's password credential in the realm, if it has one. */
async function passwordOf(
  fastify: FastifyInstance,
  realmId: string,
  userId: string
) {
  const credential =
    await fastify.repositories.userCredentials.findByUserIdAndType(
      userId,
      PASSWORD_PROVIDER_TYPE
    );
  return credential !== undefined && credential.realmId === realmId
    ? credential
    : undefined;
}

/** The account's addresses (`account.addresses.get`). */
export async function readAddresses(
  fastify: FastifyInstance,
  realm: RealmRow,
  userId: string
): Promise<AccountAddresses> {
  const signInAddressChange = accountPoliciesOf(fastify, realm)
    .allowIdentifierChange
    ? 'allowed'
    : 'blocked';
  const password = await passwordOf(fastify, realm.id, userId);
  if (password !== undefined) {
    return {
      signInAddress: password.externalSub,
      contactAddress: password.externalSub,
      signInAddressChange,
    };
  }
  return {
    signInAddress: null,
    contactAddress: await fastify.repositories.users.ownContactAddress(
      realm.id,
      userId
    ),
    signInAddressChange,
  };
}

// ── The started change ──────────────────────────────────────────────────────

/** A started change, as Redis keeps it: the code's salt and HMAC, never the code. */
interface HeldAddressChange {
  readonly use: AddressUse;
  /** The new address, normalised. */
  readonly address: string;
  /** The address it replaces: the sign-in address, or the contact address, if any. */
  readonly from: string | null;
  readonly salt: string;
  readonly hmac: string;
  readonly issuedAt: number;
  /** The new address is another account's sign-in address: no code went out, and none is right. */
  readonly taken: boolean;
}

/** The held change `raw` holds, or `undefined` for anything else. */
function heldChangeOf(raw: string | null): HeldAddressChange | undefined {
  if (raw === null) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return undefined;
  }
  const { use, address, from, salt, hmac, issuedAt, taken } = (parsed ??
    {}) as Partial<Record<keyof HeldAddressChange, unknown>>;
  if (use !== 'sign_in' && use !== 'contact') return undefined;
  if (typeof address !== 'string' || address.length === 0) return undefined;
  if (from !== null && typeof from !== 'string') return undefined;
  if (typeof salt !== 'string' || !EMAIL_CODE_SALT_PATTERN.test(salt))
    return undefined;
  if (typeof hmac !== 'string' || hmac.length === 0) return undefined;
  if (typeof issuedAt !== 'number' || !Number.isSafeInteger(issuedAt))
    return undefined;
  if (typeof taken !== 'boolean') return undefined;
  return { use, address, from, salt, hmac, issuedAt, taken };
}

/** Replace the account's started change with a new one, its tries at none, for the code's lifetime. */
const HOLD_CHANGE = `
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'change', ARGV[1], 'tries', 0)
redis.call('PEXPIRE', KEYS[1], ARGV[2])
return 1
`;

/**
 * Take one try of the started change that still holds `change`, and one of
 * the account's answers with it: `[1, last]`, `last` being 1 for the change's
 * last try, `[0, 0]` when it holds another change or none
 * or its tries are gone, or `[-1, ms]` when the account's answers are used up
 * for that long. Only an answer that is then compared counts.
 */
const TAKE_TRY = `
if redis.call('HGET', KEYS[1], 'change') ~= ARGV[1] then
  return {0, 0}
end
local most = tonumber(ARGV[2])
if tonumber(redis.call('HGET', KEYS[1], 'tries') or '0') >= most then
  return {0, 0}
end
if tonumber(redis.call('GET', KEYS[2]) or '0') >= tonumber(ARGV[3]) then
  return {-1, redis.call('PTTL', KEYS[2])}
end
if redis.call('INCR', KEYS[2]) == 1 then
  redis.call('PEXPIRE', KEYS[2], ARGV[4])
end
if redis.call('HINCRBY', KEYS[1], 'tries', 1) >= most then
  return {1, 1}
end
return {1, 0}
`;

/** Delete the started change only while it still holds `change`: one answer ends it. */
const END_CHANGE = `
if redis.call('HGET', KEYS[1], 'change') == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`;

function storeUnavailable(
  fastify: FastifyInstance,
  cause: unknown
): TemporarilyUnavailableError {
  fastify.log.error(
    { err: cause },
    'the address change store could not be reached'
  );
  return new TemporarilyUnavailableError(ADDRESS_CHANGE_RETRY_SECONDS, {
    reason: 'address change unavailable',
  });
}

/**
 * How long the account's answers stay used up, in milliseconds, or `null`
 * while it has some left ({@link ADDRESS_CHANGE_ANSWERS_MAX}).
 *
 * @throws TemporarilyUnavailableError when the count cannot be read
 */
async function answersUsedUpFor(
  fastify: FastifyInstance,
  realmId: string,
  userId: string
): Promise<number | null> {
  const key = REDIS_KEYS.ACCOUNT_ADDRESS_CHANGE_ANSWERS(realmId, userId);
  try {
    if (
      Number((await fastify.redis.get(key)) ?? 0) < ADDRESS_CHANGE_ANSWERS_MAX
    )
      return null;
    return Math.max(0, await fastify.redis.pttl(key));
  } catch (cause) {
    throw storeUnavailable(fastify, cause);
  }
}

// ── The start ───────────────────────────────────────────────────────────────

/** What starting an address change did. */
export type AddressChangeStart =
  | {
      readonly kind: 'started';
      readonly use: AddressUse;
      readonly expiresAt: number;
    }
  /**
   * The account does not take the change: `use` is the other address
   * (`wrong_use`), or the address is the one it has (`same_address`).
   */
  | { readonly kind: 'conflict'; readonly reason: 'wrong_use' | 'same_address' }
  /** The realm keeps sign-in address changes for an admin. */
  | { readonly kind: 'blocked' }
  /**
   * A send cap refused the request, or the account's answers are used up for
   * now, whatever the address: nothing was started.
   */
  | { readonly kind: 'capped'; readonly retryAfterSeconds: number };

/**
 * Start a change of the account's sign-in address (`use: sign_in`), or of the
 * contact address of an account without one (`use: contact`)
 * (`account.addressChange.create`). The caller has checked a fresh sign-in
 * with the account's strongest factor and refused an act-chain token.
 *
 * @throws TemporarilyUnavailableError when the send caps or the change's
 *   store cannot be reached: nothing was started
 */
export async function startAddressChange(
  fastify: FastifyInstance,
  request: FastifyRequest,
  deps: AddressChangeDependencies,
  owner: AddressOwner,
  input: { readonly use: AddressUse; readonly address: string },
  now: number = Date.now()
): Promise<AddressChangeStart> {
  const { realm, userId } = owner;
  const address = normalizeEmail(input.address);
  const current = await readAddresses(fastify, realm, userId);
  if (input.use === 'sign_in') {
    if (current.signInAddress === null)
      return { kind: 'conflict', reason: 'wrong_use' };
    if (current.signInAddressChange === 'blocked') return { kind: 'blocked' };
    if (address === current.signInAddress)
      return { kind: 'conflict', reason: 'same_address' };
  } else {
    if (current.signInAddress !== null)
      return { kind: 'conflict', reason: 'wrong_use' };
    if (address === current.contactAddress)
      return { kind: 'conflict', reason: 'same_address' };
  }
  const from =
    input.use === 'sign_in' ? current.signInAddress : current.contactAddress;

  // A code no answer could be compared with is not sent.
  const usedUpMs = await answersUsedUpFor(fastify, realm.id, userId);
  if (usedUpMs !== null) {
    return {
      kind: 'capped',
      retryAfterSeconds: Math.max(1, Math.ceil(usedUpMs / 1000)),
    };
  }

  // The same lookup, code and HMAC whether or not the address is taken.
  const holder =
    await fastify.repositories.userCredentials.findByRealmProviderSub(
      realm.id,
      PASSWORD_PROVIDER_TYPE,
      address
    );
  const taken = holder !== undefined && holder.userId !== userId;
  const code = generateEmailCode(ADDRESS_CODE_DIGITS);
  const salt = generateEmailCodeSalt();
  const hmac = await deps.digest({ realmId: realm.id, salt, code });

  let sent: Awaited<ReturnType<EngineMailer['sendCode']>>;
  try {
    sent = await deps.mailer.sendCode(request, {
      realm,
      address,
      // A taken address gets no code: its owner did not ask for one.
      ...(taken
        ? {}
        : {
            mail: {
              template: 'code',
              purpose: 'confirm_address',
              code,
              expiresInSeconds: EMAIL_CODE_TTL_MS / 1000,
            },
          }),
      // A send-ceiling notice to a taken address's owner carries a reset pass.
      flow: 'reset',
      endUserIp: addressChangeSendKey(userId),
      countQuiet: true,
    });
  } catch (cause) {
    throw storeUnavailable(fastify, cause);
  }
  if (sent.kind === 'capped')
    return { kind: 'capped', retryAfterSeconds: sent.retryAfterSeconds };
  if (taken) {
    // A notice with no code, sent after the answer as the code is, and once a
    // day: whoever asks, however often, sends the owner no more.
    deps.mailer.addressChangeTaken(realm, address);
  }

  const held: HeldAddressChange = {
    use: input.use,
    address,
    from,
    salt,
    hmac,
    issuedAt: now,
    taken,
  };
  try {
    await fastify.redis.eval(
      HOLD_CHANGE,
      1,
      REDIS_KEYS.ACCOUNT_ADDRESS_CHANGE(realm.id, userId),
      JSON.stringify(held),
      String(EMAIL_CODE_TTL_MS)
    );
  } catch (cause) {
    throw storeUnavailable(fastify, cause);
  }
  return {
    kind: 'started',
    use: input.use,
    expiresAt: now + EMAIL_CODE_TTL_MS,
  };
}

// ── The confirmation ────────────────────────────────────────────────────────

/** What confirming an address change did. */
export type AddressChangeConfirmation =
  | { readonly kind: 'changed'; readonly addresses: AccountAddresses }
  /** No change was started, or it lapsed or ended, or what it changes moved since. */
  | { readonly kind: 'not_found' }
  /** The code is not the change's: it counted, and the fifth ended the change. */
  | { readonly kind: 'invalid_code' }
  /** The account's answers are used up for now ({@link ADDRESS_CHANGE_ANSWERS_MAX}): nothing was compared. */
  | { readonly kind: 'capped'; readonly retryAfterSeconds: number }
  /** The realm blocked sign-in address changes since the start: nothing was compared. */
  | { readonly kind: 'blocked' }
  /** Another account's password took the address since the start: nothing changed. */
  | { readonly kind: 'conflict' }
  /** The sign-in behind the call ended while it ran: nothing changed. */
  | { readonly kind: 'signed_out' };

/** The session behind the call ended, or a reset overtook it, before the address changed. */
class SignInEndedMeanwhile extends Error {
  constructor() {
    super('the sign-in behind an address change ended before it was written');
    this.name = 'SignInEndedMeanwhile';
  }
}

/** The unique index on a password's address, which another account's address meets. */
class AddressTakenSinceStart extends Error {
  constructor() {
    super(
      'another account’s password took the address since the change started'
    );
    this.name = 'AddressTakenSinceStart';
  }
}

/** Whether a database error is a unique violation (23505), wrapped or not. */
function isUniqueViolation(error: unknown): boolean {
  for (
    let cause = error, depth = 0;
    cause !== undefined && depth < 4;
    depth++
  ) {
    if (typeof cause !== 'object' || cause === null) return false;
    if ((cause as { code?: unknown }).code === '23505') return true;
    cause = (cause as { cause?: unknown }).cause;
  }
  return false;
}

/**
 * Confirm the account's started address change with the code mailed to the
 * new address (`account.addressChange.confirm`). The caller has checked a
 * fresh sign-in with the account's strongest factor and refused an act-chain
 * token.
 *
 * @throws TemporarilyUnavailableError when the change's store cannot be
 *   reached: nothing was compared or changed
 */
export async function confirmAddressChange(
  fastify: FastifyInstance,
  request: FastifyRequest,
  deps: AddressChangeDependencies,
  owner: AddressOwner,
  code: string,
  now: number = Date.now()
): Promise<AddressChangeConfirmation> {
  const { realm, userId } = owner;
  const key = REDIS_KEYS.ACCOUNT_ADDRESS_CHANGE(realm.id, userId);
  let raw: string | null;
  try {
    raw = await fastify.redis.hget(key, 'change');
  } catch (cause) {
    throw storeUnavailable(fastify, cause);
  }
  const held = heldChangeOf(raw);
  if (
    raw === null ||
    held === undefined ||
    now - held.issuedAt >= EMAIL_CODE_TTL_MS
  ) {
    return { kind: 'not_found' };
  }
  if (
    held.use === 'sign_in' &&
    !accountPoliciesOf(fastify, realm).allowIdentifierChange
  ) {
    return { kind: 'blocked' };
  }

  let taken: unknown;
  try {
    taken = await fastify.redis.eval(
      TAKE_TRY,
      2,
      key,
      REDIS_KEYS.ACCOUNT_ADDRESS_CHANGE_ANSWERS(realm.id, userId),
      raw,
      String(EMAIL_CODE_MAX_WRONG_ANSWERS),
      String(ADDRESS_CHANGE_ANSWERS_MAX),
      String(ADDRESS_CHANGE_ANSWERS_WINDOW_MS)
    );
  } catch (cause) {
    throw storeUnavailable(fastify, cause);
  }
  // Another answer ended it, or a new start replaced it; or answers sent at
  // once took its five tries.
  const [outcome, detail] = Array.isArray(taken) ? (taken as unknown[]) : [];
  if (outcome === -1) {
    return {
      kind: 'capped',
      retryAfterSeconds: Math.max(1, Math.ceil(Number(detail) / 1000)),
    };
  }
  if (outcome !== 1) return { kind: 'not_found' };
  const presented = await deps.digest({
    realmId: realm.id,
    salt: held.salt,
    code,
  });
  // A taken address's change holds a code nobody was sent: none is right.
  const right = sameEmailCodeHmac(presented, held.hmac) && !held.taken;
  if (!right) {
    // The fifth wrong answer ends the change; a right one ends it below.
    if (detail === 1) await endChange(fastify, key, raw);
    return { kind: 'invalid_code' };
  }
  let ended: unknown;
  try {
    ended = await fastify.redis.eval(END_CHANGE, 1, key, raw);
  } catch (cause) {
    throw storeUnavailable(fastify, cause);
  }
  // Another confirmation took it first, or a new start replaced it.
  if (ended !== 1) return { kind: 'not_found' };

  return held.use === 'sign_in'
    ? changeSignInAddress(fastify, request, deps, owner, held)
    : changeContactAddress(fastify, request, deps, owner, held);
}

/** End the change `raw` names, logging a store that cannot be reached: it lapses on its own. */
async function endChange(
  fastify: FastifyInstance,
  key: string,
  raw: string
): Promise<void> {
  try {
    await fastify.redis.eval(END_CHANGE, 1, key, raw);
  } catch (error) {
    fastify.log.error(
      { err: error },
      'a burned address change could not be ended'
    );
  }
}

/** Replace the password's address, and end what the old one opened. */
async function changeSignInAddress(
  fastify: FastifyInstance,
  request: FastifyRequest,
  deps: AddressChangeDependencies,
  owner: AddressOwner,
  held: HeldAddressChange
): Promise<AddressChangeConfirmation> {
  const { realm, userId, clientId } = owner;
  const from = held.from;
  // A sign-in address change always replaces one.
  if (from === null) return { kind: 'not_found' };
  let credentialId: string | undefined;
  try {
    credentialId = await fastify.db.transaction(async (tx) => {
      let changed: string | undefined;
      try {
        changed =
          await fastify.repositories.userCredentials.changeOwnPasswordIdentifier(
            realm.id,
            userId,
            { from, to: held.address },
            tx
          );
      } catch (error) {
        // The transaction is aborted: thrown out of it, so it rolls back.
        if (isUniqueViolation(error)) throw new AddressTakenSinceStart();
        throw error;
      }
      // The password no longer signs in with the address the change started
      // on (an admin changed it since), or the account is no longer an
      // enabled person's: nothing was written.
      if (changed === undefined) return undefined;
      // The sign-in behind the call, again: a reset locks the same password,
      // so one that committed since the route's check is seen here.
      const account = { realmId: realm.id, userId };
      if (
        !(await tokenSessionStands(fastify, account, owner.sid, Date.now(), tx))
      ) {
        throw new SignInEndedMeanwhile();
      }
      await fastify.repositories.authorizationCodes.invalidateForUser(
        userId,
        tx
      );
      await fastify.repositories.refreshTokens.revokeAllForUser(
        userId,
        'identifier_changed',
        { trees: 'end' },
        tx
      );
      await emitUserEvent(
        request,
        'urn:qauth:event:user.identifier_changed:v1-rc.0',
        { credentialId: changed },
        { tx, realmId: realm.id, userId, clientId, actor: 'user' }
      );
      await endSignInsInProgress(fastify, realm.id, userId);
      return changed;
    });
  } catch (error) {
    if (error instanceof AddressTakenSinceStart) return { kind: 'conflict' };
    if (error instanceof SignInEndedMeanwhile) return { kind: 'signed_out' };
    throw error;
  }
  if (credentialId === undefined) return { kind: 'not_found' };

  // None of these can undo the change, and none may fail it: each is logged.
  // The cutoff first: a sign-in or a reset under way, a code sent to the old
  // address included, gets no session, and one that finished is ended below.
  try {
    await endSignInsInProgress(fastify, realm.id, userId);
  } catch (error) {
    fastify.log.error(
      { err: error, realmId: realm.id },
      'a sign-in address changed, but the sign-ins in progress could not be ended'
    );
  }
  try {
    await endBrowserSessions(fastify, realm.id, userId, {
      reason: 'reset',
      ...(owner.sid === undefined ? {} : { exceptSid: owner.sid }),
    });
  } catch (error) {
    fastify.log.error(
      { err: error, realmId: realm.id },
      'a sign-in address changed, but the other sessions could not be ended'
    );
  }
  try {
    await sweepAfterSessionsEnded(fastify, userId, 'identifier_changed');
  } catch (error) {
    fastify.log.error(
      { err: error, realmId: realm.id },
      'a sign-in address changed, but what the other sessions opened meanwhile could not be ended'
    );
  }
  deps.mailer.sendUncounted(realm, from, {
    template: 'address_changed',
    use: 'sign_in',
  });
  return {
    kind: 'changed',
    addresses: await readAddresses(fastify, realm, userId),
  };
}

/** Write the account's proved contact address; it ends nothing. */
async function changeContactAddress(
  fastify: FastifyInstance,
  request: FastifyRequest,
  deps: AddressChangeDependencies,
  owner: AddressOwner,
  held: HeldAddressChange
): Promise<AddressChangeConfirmation> {
  const { realm, userId, clientId } = owner;
  const changed = await fastify.db.transaction(async (tx) => {
    // Nothing is written when the account took a password since the start,
    // whose address is its contact address, or when an admin changed the
    // contact address since: the change is gone.
    const written = await fastify.repositories.users.changeOwnContactAddress(
      realm.id,
      userId,
      { from: held.from, to: held.address },
      tx
    );
    if (!written) return false;
    await emitUserEvent(
      request,
      'urn:qauth:event:user.identifier_changed:v1-rc.0',
      {},
      { tx, realmId: realm.id, userId, clientId, actor: 'user' }
    );
    return true;
  });
  if (!changed) return { kind: 'not_found' };
  if (held.from !== null) {
    deps.mailer.sendUncounted(realm, held.from, {
      template: 'address_changed',
      use: 'contact',
    });
  }
  return {
    kind: 'changed',
    addresses: await readAddresses(fastify, realm, userId),
  };
}
