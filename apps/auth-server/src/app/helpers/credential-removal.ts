import {
  isUpstreamCredentialData,
  WALLET_PROVIDER_TYPE,
  WEBAUTHN_PROVIDER_TYPE,
  webauthnCredentialDataSchema,
} from '@qauth-labs/fastify-plugin-federation';
import { TOTP_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { isNewCredential, passkeyAuthenticatorOf } from './new-factors';
import { endSignInsInProgress } from './password-change-cutoff';
import { signInMethodAllowed } from './sign-in-policy';
import { signsInNow, type UpstreamLinkServer } from './upstream-links';
import {
  emitUserEvent,
  type EventTransaction,
  type UserEventOptions,
} from './user-events';

/**
 * THE REMOVAL OF A CREDENTIAL FROM AN ACCOUNT, whoever removes it (#1108,
 * #1109, #670, #1323): the account's owner through the account API, or an admin through the admin API. One rule set,
 * written once; each caller brings where it reads and writes the account's
 * credentials (a {@link CredentialRemovalStore}) and which refusals hold for
 * it.
 *
 * - **One lock per account.** The store locks the account first, so a
 *   removal and its checks never interleave with another change of the
 *   account's credentials, and its event commits with it.
 * - **What it names.** A passkey by its id, the authenticator app, an
 *   upstream identity by its id, a wallet binding by its id (#1507), or a
 *   linked account by its id: an upstream identity or a wallet binding.
 *   Anything else, another account's included, is `not_found`.
 * - **The owner's refusals.** For the owner, a removal that would leave no
 *   credential to sign in with (`signsInNow`) is `last_credential`, and one
 *   that would take the last second factor the realm's policy requires is
 *   `second_factor_required`. An authenticator app is never a way in on its
 *   own, so its removal is never `last_credential`; an upstream identity or
 *   a wallet is no second factor, so its removal is never
 *   `second_factor_required`.
 * - **A new credential takes what it opened** (#1064; ADR-017 Decision 8,
 *   amended 2026-11-12): in the removal's transaction, the unredeemed codes
 *   of every session whose sign-in bound or proved it, live or ended (a
 *   family outlives its browser session), the refresh families those sign-ins
 *   opened, and the account's recovery codes, which may have been shown with
 *   it. After the commit, {@link endWhatTheRemovalOpened} cuts the sign-ins
 *   in progress and sweeps once more.
 * - **Its event.** `user.credential_removed` for a passkey or the app (with
 *   the authenticator, and `whileNew`), `user.upstream_unlinked` for an
 *   upstream identity, `user.wallet_unlinked` for a wallet, written in the
 *   removal's transaction with the actor the caller names.
 */

/** A credential as a removal reads it: nothing secret. */
export interface RemovableCredential {
  readonly id: string;
  readonly providerType: string;
  /** The failure ladder's mark, or a rebind's (#655). */
  readonly disabledAt: number | null;
  /** Until when it is new (#1064); `null` for a credential that never was. */
  readonly newUntil: number | null;
  /** Whether it is an upstream identity. */
  readonly upstream: boolean;
  /**
   * Of a passkey, what its event names the authenticator from (its
   * `transports` and `backup_eligible`); `null` for any other type.
   */
  readonly passkey: unknown;
}

/** What a removal names. */
export type RemovalTarget =
  | { readonly type: 'passkey'; readonly id: string }
  | { readonly type: 'totp' }
  /** An upstream identity, by its credential's id. */
  | { readonly type: 'upstream'; readonly id: string }
  /** A wallet binding, by its credential's id. */
  | { readonly type: 'wallet'; readonly id: string }
  /** An upstream identity or a wallet binding, by its credential's id. */
  | { readonly type: 'linked'; readonly id: string };

/**
 * Where a removal reads and writes the account's credentials, inside the
 * transaction it runs in: the account's own repositories, or the admin
 * role's functions (migration 0100).
 */
export interface CredentialRemovalStore {
  /** Lock the account for the change; `false` when the realm holds no such account. */
  lock(): Promise<boolean>;
  /** The account's credentials in the realm. */
  held(): Promise<readonly RemovableCredential[]>;
  /** Delete one of them; whether it was deleted. */
  remove(credentialId: string): Promise<boolean>;
  /** Delete the account's recovery codes. */
  removeRecoveryCodes(): Promise<unknown>;
}

/** The account a removal acts on. */
export interface RemovalAccount {
  readonly realmId: string;
  readonly userId: string;
}

/** The refusals a removal applies, and who its event names. */
export interface RemovalRules {
  /** Refuse to leave the account no way to sign in (`last_credential`). */
  readonly lastWayIn: boolean;
  /**
   * Whether the realm's policy requires a second factor of the account: a
   * removal of the last one is then `second_factor_required`. `false` for a
   * caller that does not apply the refusal.
   */
  readonly secondFactorRequired: boolean;
  /** Who caused it, and the client it came through, as its event names them. */
  readonly event: Pick<UserEventOptions, 'actor' | 'clientId' | 'act'>;
}

/** A session a new credential's sign-in bound or proved, and whether it is live. */
export interface OpenedSession {
  readonly id: string;
  readonly authTime: number;
  readonly live: boolean;
}

/** What a removal did. */
export type RemovalOutcome =
  | {
      readonly kind: 'removed';
      readonly credential: RemovableCredential;
      /** Whether it was new: what it opened ends after the commit too. */
      readonly whileNew: boolean;
      /** The sessions, live or ended, whose sign-in bound or proved it, when it was new. */
      readonly opened: readonly OpenedSession[];
    }
  /** No such credential of the account: another account's reads the same. */
  | { readonly kind: 'not_found' }
  /** It is the account's last way to sign in. */
  | { readonly kind: 'last_credential' }
  /** It is the last second factor the realm's policy requires of the account. */
  | { readonly kind: 'second_factor_required' };

/** Whether a credential is a second factor: a passkey or an authenticator app. */
export function isSecondFactor(credential: {
  readonly providerType: string;
}): boolean {
  return (
    credential.providerType === WEBAUTHN_PROVIDER_TYPE ||
    credential.providerType === TOTP_PROVIDER_TYPE
  );
}

/** Whether a credential is a linked account: an upstream identity or a wallet binding. */
export function isLinkedAccount(credential: {
  readonly providerType: string;
  readonly upstream: boolean;
}): boolean {
  return (
    credential.upstream || credential.providerType === WALLET_PROVIDER_TYPE
  );
}

/** Whether `credential` is the one `target` names. */
export function isRemovalTarget(
  credential: RemovableCredential,
  target: RemovalTarget
): boolean {
  switch (target.type) {
    case 'passkey':
      return (
        credential.id === target.id &&
        credential.providerType === WEBAUTHN_PROVIDER_TYPE
      );
    case 'totp':
      return credential.providerType === TOTP_PROVIDER_TYPE;
    case 'upstream':
      return credential.id === target.id && credential.upstream;
    case 'wallet':
      return (
        credential.id === target.id &&
        !credential.upstream &&
        credential.providerType === WALLET_PROVIDER_TYPE
      );
    case 'linked':
      return credential.id === target.id && isLinkedAccount(credential);
  }
}

/** A transaction of `fastify.db`. */
type Transaction = Parameters<
  Parameters<FastifyInstance['db']['transaction']>[0]
>[0];

/**
 * The owner's own store of the account's credentials (`credential-removal`):
 * the account's row lock, its credentials read whole, a delete by id and the
 * recovery set's delete, in `tx`.
 */
export function ownerCredentialStore(
  fastify: Pick<FastifyInstance, 'repositories'>,
  account: { readonly realmId: string; readonly userId: string },
  tx: Transaction
): CredentialRemovalStore {
  const { realmId, userId } = account;
  return {
    lock: () =>
      fastify.repositories.userCredentials.lockUser(realmId, userId, tx),
    async held() {
      const rows = (
        await fastify.repositories.userCredentials.findAllByUserId(userId, tx)
      ).filter((row) => row.realmId === realmId);
      return rows.map((row): RemovableCredential => ({
        id: row.id,
        providerType: row.providerType,
        disabledAt: row.disabledAt ?? null,
        newUntil: row.newUntil ?? null,
        upstream: isUpstreamCredentialData(row.credentialData),
        passkey:
          row.providerType === WEBAUTHN_PROVIDER_TYPE
            ? row.credentialData
            : null,
      }));
    },
    async remove(credentialId) {
      const deleted = await fastify.repositories.userCredentials.deleteById(
        realmId,
        credentialId,
        tx
      );
      return deleted !== undefined && deleted.userId === userId;
    },
    removeRecoveryCodes: () =>
      fastify.repositories.userRecoveryCodes.deleteSet(realmId, userId, tx),
  };
}

/** Whether a credential still signs in: one the failure ladder or a rebind marked does not. */
function isLive(credential: RemovableCredential): boolean {
  return credential.disabledAt === null;
}

/** What a passkey's event names it by: `platform` or `roaming`, when its data says. */
const PASSKEY_AUTHENTICATOR_DATA = webauthnCredentialDataSchema.pick({
  transports: true,
  backup_eligible: true,
});

/**
 * Remove the credential `target` names from the account, in `tx`, under the
 * store's lock: the refusals `rules` holds, the delete, what a new
 * credential opened, and its event. The caller's after-commit work is
 * {@link endWhatTheRemovalOpened}, and its notice.
 */
export async function removeAccountCredential(
  fastify: Pick<FastifyInstance, 'repositories'> & UpstreamLinkServer,
  request: FastifyRequest,
  tx: EventTransaction,
  account: RemovalAccount,
  store: CredentialRemovalStore,
  target: RemovalTarget,
  rules: RemovalRules,
  now: number = Date.now()
): Promise<RemovalOutcome> {
  const { realmId, userId } = account;
  if (!(await store.lock())) return { kind: 'not_found' };
  const held = await store.held();
  const credential = held.find((candidate) =>
    isRemovalTarget(candidate, target)
  );
  if (credential === undefined) return { kind: 'not_found' };
  // What the account keeps that still signs in: a marked credential is
  // none, nor one of a method the realm turned off (#1504), nor the identity
  // of a provider switched off.
  const others = held.filter(
    (candidate) => candidate.id !== credential.id && isLive(candidate)
  );
  // An authenticator app is no way in on its own: removing one never leaves
  // the account fewer ways to sign in than it has.
  if (
    rules.lastWayIn &&
    credential.providerType !== TOTP_PROVIDER_TYPE &&
    !(await signsInNow(fastify, realmId, others, tx))
  ) {
    return { kind: 'last_credential' };
  }
  if (rules.secondFactorRequired && isSecondFactor(credential)) {
    // A passkey is a second factor while the realm allows passkeys (#1504):
    // one it turned off keeps no authenticator app from being the last, and
    // may go itself, as no sign-in can use it.
    const passkeys = await signInMethodAllowed(fastify, realmId, 'passkey', tx);
    const usable = (candidate: RemovableCredential) =>
      isSecondFactor(candidate) &&
      (passkeys || candidate.providerType !== WEBAUTHN_PROVIDER_TYPE);
    if (usable(credential) && !others.some(usable))
      return { kind: 'second_factor_required' };
  }
  const whileNew = isNewCredential(credential, now);
  if (!(await store.remove(credential.id))) {
    throw new Error('a locked credential could not be removed');
  }
  let opened: OpenedSession[] = [];
  if (whileNew) {
    opened = await sessionsNaming(fastify, account, credential.id, now, tx);
    await revokeWhatOpened(fastify, userId, opened, tx);
    await store.removeRecoveryCodes();
  }
  const events: UserEventOptions = { ...rules.event, tx, realmId, userId };
  if (isLinkedAccount(credential)) {
    if (credential.upstream) {
      await emitUserEvent(
        request,
        'urn:qauth:event:user.upstream_unlinked:v1-rc.0',
        { provider: credential.providerType, credentialId: credential.id },
        events
      );
    } else {
      await emitUserEvent(
        request,
        'urn:qauth:event:user.wallet_unlinked:v1-rc.0',
        { credentialId: credential.id },
        events
      );
    }
  } else {
    const passkey = PASSKEY_AUTHENTICATOR_DATA.safeParse(credential.passkey);
    await emitUserEvent(
      request,
      'urn:qauth:event:user.credential_removed:v1-rc.0',
      {
        type:
          credential.providerType === TOTP_PROVIDER_TYPE ? 'totp' : 'passkey',
        credentialId: credential.id,
        ...(credential.providerType === TOTP_PROVIDER_TYPE
          ? { authenticator: 'app' as const }
          : passkey.success
            ? { authenticator: passkeyAuthenticatorOf(passkey.data) }
            : {}),
        ...(whileNew ? { whileNew: true as const } : {}),
      },
      events
    );
  }
  return { kind: 'removed', credential, whileNew, opened };
}

/**
 * After a new credential's removal committed (#1064): every sign-in in
 * progress of the account ends at its next round (the password change's
 * cutoff, `endSignInsInProgress`), so none that proved the credential or took
 * a code of the deleted recovery set binds a factor after it; then the
 * sessions that name the credential are read again, for one a sign-in stored
 * since the removal read them, `endLiveSession` ends each live one, and the
 * codes and families of them all are swept once more. None of these can undo the
 * removal and none may fail it: each failure is logged.
 */
export async function endWhatTheRemovalOpened(
  fastify: Pick<FastifyInstance, 'repositories' | 'redis' | 'log'>,
  account: RemovalAccount,
  credentialId: string,
  opened: readonly OpenedSession[],
  endLiveSession: (sessionId: string) => Promise<unknown>
): Promise<void> {
  const { realmId, userId } = account;
  const sessions = new Map(opened.map((session) => [session.id, session]));
  try {
    await endSignInsInProgress(fastify, realmId, userId);
  } catch (error) {
    fastify.log.error(
      { err: error, realmId },
      'a new credential was removed, but the sign-ins in progress could not be ended'
    );
  }
  try {
    for (const session of await sessionsNaming(
      fastify,
      account,
      credentialId,
      Date.now()
    )) {
      if (!sessions.has(session.id)) sessions.set(session.id, session);
    }
  } catch (error) {
    fastify.log.error(
      { err: error, realmId },
      'a new credential was removed, but the sessions it opened could not be read again'
    );
  }
  for (const { id } of [...sessions.values()].filter(
    (session) => session.live
  )) {
    try {
      await endLiveSession(id);
    } catch (error) {
      fastify.log.error(
        { err: error, realmId },
        'a new credential was removed, but a session it opened could not be ended'
      );
    }
  }
  try {
    await revokeWhatOpened(fastify, userId, [...sessions.values()]);
  } catch (error) {
    fastify.log.error(
      { err: error, realmId },
      'a new credential was removed, but the second sweep of what it opened failed'
    );
  }
}

/** The sessions whose sign-in bound or proved the credential, ended ones too. */
async function sessionsNaming(
  fastify: Pick<FastifyInstance, 'repositories'>,
  { realmId, userId }: RemovalAccount,
  credentialId: string,
  now: number,
  tx?: EventTransaction
): Promise<OpenedSession[]> {
  const rows = await fastify.repositories.sessions.listNamingCredential(
    realmId,
    userId,
    credentialId,
    tx
  );
  return rows.map((session) => ({
    id: session.id,
    authTime: session.authTime,
    live: session.revokedAt === null && session.expiresAt > now,
  }));
}

/**
 * End the unredeemed codes the `sessions` minted and the refresh families
 * their sign-ins opened (#1064): codes first, so one redeemed meanwhile
 * opens no family after the sweep.
 */
async function revokeWhatOpened(
  fastify: Pick<FastifyInstance, 'repositories'>,
  userId: string,
  sessions: readonly OpenedSession[],
  tx?: EventTransaction
): Promise<void> {
  if (sessions.length === 0) return;
  await fastify.repositories.authorizationCodes.invalidateForSessions(
    userId,
    sessions.map(({ id }) => id),
    tx
  );
  await fastify.repositories.refreshTokens.revokeFamiliesOfSignIns(
    userId,
    sessions.map(({ authTime }) => authTime),
    'new_credential_removed',
    { trees: 'end' },
    tx
  );
}
