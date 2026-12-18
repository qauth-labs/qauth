import {
  normalisePasskeyNickname,
  WEBAUTHN_PROVIDER_TYPE,
} from '@qauth-labs/fastify-plugin-federation';
import { NO_SECOND_FACTOR_POLICY } from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import type { CredentialTarget } from './account-operation-guard';
import { type AccountPasskey, passkeyOf } from './account-sign-in-methods';
import { endBrowserSession } from './browser-session';
import {
  endWhatTheRemovalOpened,
  ownerCredentialStore,
  removeAccountCredential,
} from './credential-removal';
import type { EngineMailer } from './engine-mail';
import { ACCOUNT_PAGES_ENGINE_CLIENT_ID } from './interaction-record';
import { requestRealm } from './request-realm';
import { emitUserEvent } from './user-events';

export type { CredentialTarget } from './account-operation-guard';

/**
 * THE PASSKEY AND AUTHENTICATOR APP CHANGES (#844, #1108; ADR-017 Decision 8,
 * ADR-020 §3): renaming a passkey (`account.passkeys.update`) and removing a
 * passkey (`account.passkeys.delete`) or the authenticator app
 * (`account.totp.delete`), which the hosted account page makes behind its
 * browser session and the account API behind an account-audience token. Each
 * caller checks its own admission first (the page its CSRF value, both the
 * fresh sign-in each operation asks for); what the change does is here alone.
 *
 * - **One lock per account.** A change to the account's credentials locks the
 *   user's row (`lockUser`), so a removal and its last-credential check never
 *   interleave with another change, and its event commits with it.
 * - **One removal.** A removal follows `credential-removal`, the rules the
 *   admin API's removals follow too (#1323), with the owner's refusals on: a
 *   removal that would leave no credential to sign in with (a marked
 *   credential, or the identity of a provider switched off, signs in with
 *   none: `signsInNow`) is refused with `last_credential`; one that would
 *   leave no second factor where the realm's policy requires one, with
 *   `second_factor_required`. An authenticator app is a second factor, never
 *   a way in on its own, so its removal is never `last_credential` (#1109).
 */

/** The account a change is made to, and the client it came through. */
export interface AccountOwner {
  readonly realmId: string;
  readonly userId: string;
  /**
   * The OAuth client the change came through: the account API's caller. The
   * hosted page is no client, so its events name none.
   */
  readonly clientId?: string | null;
}

/** Whether a credential is a second factor: a passkey or an authenticator app. */
export { isSecondFactor } from './credential-removal';

/**
 * Whether the realm's MFA policy requires a second factor of the account,
 * as the engine reads it (`secondFactorRequired`): `required`, or
 * `required_for_admins` for an account holding an admin grant.
 */
async function secondFactorRequired(
  fastify: FastifyInstance,
  realmId: string,
  userId: string
): Promise<boolean> {
  // As the engines read it: the realm's `signIn.mfa` (#696), or a suite's reader.
  const policy = await (fastify.signInMfaPolicy ?? NO_SECOND_FACTOR_POLICY).read({
    realmId,
    clientId: ACCOUNT_PAGES_ENGINE_CLIENT_ID,
  });
  const modes = [policy.realm, policy.client];
  if (modes.includes('required')) return true;
  if (!modes.includes('required_for_admins')) return false;
  return (await fastify.repositories.adminGrants.listLive(realmId, userId)).length > 0;
}

// ── Removal ──────────────────────────────────────────────────────────────────

/** What a removal did. */
export type CredentialRemovalResult =
  | { readonly kind: 'removed' }
  /** No such credential of the account: another account's reads the same. */
  | { readonly kind: 'not_found' }
  /** It is the account's last way to sign in. */
  | { readonly kind: 'last_credential' }
  /** It is the last second factor the realm's policy requires of the account. */
  | { readonly kind: 'second_factor_required' };

/**
 * Remove one of the account's passkeys (`account.passkeys.delete`) or its
 * authenticator app (`account.totp.delete`), by the rules of
 * `credential-removal` (the owner's refusals on), under the user's row lock.
 * The caller has checked a fresh sign-in (and, on the page, the CSRF token).
 * The delete and its `user.credential_removed` event commit together; then
 * the owner is told at the address of the account's password (ADR-020 §3
 * "Emails": a notice no realm switches off). An account with no password has
 * no address to tell.
 *
 * A credential removed while it is new (#1064; ADR-017 Decision 8, amended
 * 2026-11-12) takes with it what it opened (`removeAccountCredential`), and
 * after the commit every sign-in in progress of the account ends at its next
 * round, the live sessions it opened end, and what they opened is swept once
 * more (`endWhatTheRemovalOpened`). The event says so (`whileNew`).
 */
export async function removeCredential(
  fastify: FastifyInstance,
  request: FastifyRequest,
  owner: AccountOwner,
  target: CredentialTarget,
  mailer: EngineMailer,
  now: number = Date.now()
): Promise<CredentialRemovalResult> {
  const { realmId, userId } = owner;
  const mfaRequired = await secondFactorRequired(fastify, realmId, userId);
  let address: string | undefined;
  const outcome = await fastify.db.transaction(async (tx) => {
    const store = ownerCredentialStore(fastify, owner, tx);
    const removal = await removeAccountCredential(
      fastify,
      request,
      tx,
      owner,
      store,
      target,
      {
        lastWayIn: true,
        secondFactorRequired: mfaRequired,
        event: { clientId: owner.clientId ?? null, actor: 'user' },
      },
      now
    );
    address = store.passwordAddress();
    return removal;
  });
  if (outcome.kind !== 'removed') return outcome;
  if (outcome.whileNew) {
    // Each live session's clients are queued a back-channel logout by its
    // revocation (#624). A `reset`: a credential's removal ended it.
    await endWhatTheRemovalOpened(fastify, owner, outcome.opened, (sessionId) =>
      endBrowserSession(fastify, realmId, sessionId, 'reset', { type: 'user', id: userId }, userId)
    );
  }
  if (address !== undefined) {
    // Queued, never awaited: a notice that cannot go out is logged by the mailer.
    mailer.sendUncounted(requestRealm(request), address, {
      template: target.type === 'passkey' ? 'passkey_removed' : 'totp_removed',
    });
  }
  return { kind: 'removed' };
}

// ── Rename ───────────────────────────────────────────────────────────────────

/** What a rename did. */
export type PasskeyRenameResult =
  /** The passkey as it is now, renamed. */
  | { readonly kind: 'renamed'; readonly passkey: AccountPasskey }
  /** No such passkey of the account: another account's reads the same. */
  | { readonly kind: 'not_found' }
  /** The caller's precondition refused the passkey as it was: nothing was written. */
  | { readonly kind: 'precondition_failed' };

/**
 * Rename one of the account's passkeys (`account.passkeys.update`): a name is
 * no credential, so it needs no fresh sign-in (ADR-020 §3). The name is tidied
 * as an enrolment tidies it; an empty one removes it. Under the user's row
 * lock, `precondition` reads the passkey as it is before the write (the
 * account API's `If-Match`); the write and its `user.passkey_renamed` event
 * commit together.
 */
export async function renamePasskey(
  fastify: FastifyInstance,
  request: FastifyRequest,
  owner: AccountOwner,
  input: {
    readonly id: string;
    readonly nickname: string;
    readonly precondition?: (current: AccountPasskey) => boolean;
  },
  now: number = Date.now()
): Promise<PasskeyRenameResult> {
  const { realmId, userId } = owner;
  return fastify.db.transaction(async (tx): Promise<PasskeyRenameResult> => {
    if (!(await fastify.repositories.userCredentials.lockUser(realmId, userId, tx))) {
      return { kind: 'not_found' };
    }
    const row = (await fastify.repositories.userCredentials.findAllByUserId(userId, tx)).find(
      (candidate) =>
        candidate.id === input.id &&
        candidate.realmId === realmId &&
        candidate.providerType === WEBAUTHN_PROVIDER_TYPE
    );
    if (row === undefined) return { kind: 'not_found' };
    const current = passkeyOf(row, now);
    if (current === undefined) throw new Error('a passkey whose credential_data is not one');
    if (input.precondition !== undefined && !input.precondition(current)) {
      return { kind: 'precondition_failed' };
    }
    const credentialData = {
      ...row.credentialData,
      nickname: normalisePasskeyNickname(input.nickname),
    };
    await fastify.repositories.userCredentials.updateCredentialData(row.id, credentialData, tx);
    await emitUserEvent(
      request,
      'urn:qauth:event:user.passkey_renamed:v1-rc.0',
      { credentialId: row.id },
      { tx, realmId, userId, clientId: owner.clientId ?? null, actor: 'user' }
    );
    const renamed = passkeyOf({ ...row, credentialData }, now);
    if (renamed === undefined) throw new Error('a renamed passkey is no passkey');
    return { kind: 'renamed', passkey: renamed };
  });
}
