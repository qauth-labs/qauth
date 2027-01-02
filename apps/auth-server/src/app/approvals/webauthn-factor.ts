import { createHash } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';
import {
  createPasskeyProvider,
  WEBAUTHN_PROVIDER_TYPE,
  type WebAuthnChallengeStore,
  webauthnCredentialDataAfterAssertion,
  webauthnCredentialDataSchema,
  type WebAuthnProvider,
  type WebAuthnRawClaims,
  WebAuthnRejection,
} from '@qauth-labs/fastify-plugin-federation';
import { resolveRpId } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { isNewCredential } from '../helpers/new-factors';
import { passkeyCeremonyOrigins } from '../helpers/webauthn-relying-party';
import {
  approvalChallengeOf,
  type ApprovalFactor,
  ApprovalFactorError,
  type ApprovalFactorReadOptions,
  type ApprovalForFactor,
  type ApprovalPurpose,
  type Approver,
} from './factor';

/**
 * THE PASSKEY FACTOR OF AN APPROVAL (ADR-019 Decision 7, ADR-014 §14, issue
 * #623).
 *
 * The factor of an approval in a deployment: the approver answers with a
 * passkey of its own account, registered in its own realm.
 *
 * - The challenge ({@link ApprovalFactor.createChallenge}) is QAuth's own
 *   binding: SHA-256 over the factor's purpose, the approval's `op_hash`, its
 *   id and realm, the approver and a fresh server nonce
 *   (`approvalChallengeOf`), so an assertion approves that operation, for that
 *   approver, alone. The ceremony is the WebAuthn provider's `approval`
 *   purpose: user verification required, the approver's own passkeys the only
 *   ones it takes, and no answer after the approval expires (or after the
 *   ceremony timeout, if that comes first).
 * - The ceremony is kept under a transaction of the approval and the
 *   approver, digested with the purpose and the `op_hash`: an approval of
 *   another kind, or one whose `op_hash` is not the one the challenge was made
 *   from, finds no ceremony. The provider compares an answer with the
 *   challenge that waits there and does not derive it again, so without the
 *   purpose here an answer could serve another kind. A new challenge for the
 *   same approval and approver replaces the waiting one.
 * - An answer ({@link ApprovalFactor.verify}) is taken once: the ceremony is
 *   spent before anything is checked, by the provider or, for an answer
 *   naming a passkey that is not the approver's, here. The passkey must be a
 *   live `webauthn` credential of the approver's account in the approver's
 *   realm, created under that realm's RP ID, and the assertion must carry
 *   the user-verification flag; the provider checks the challenge, the
 *   origin (the realm's own), the RP ID hash and the signature. A synced
 *   passkey is accepted.
 * - The credential id it names, and the approval and its audit row store, is
 *   the WebAuthn credential id (the row's `external_sub`), as
 *   `isRegisteredTo` and `credentialsOf` name it too.
 *
 * Every refusal is an {@link ApprovalFactorError}: the engine logs it and
 * the page asks again with a new challenge.
 */

/** The factor's name, stored with each approval it verified. */
export const WEBAUTHN_APPROVAL_FACTOR = 'webauthn';

/** Longest credential id a response may name: 1023 bytes, base64url. */
const MAX_CREDENTIAL_ID_LENGTH = 1366;

/** What {@link createWebAuthnApprovalFactor} needs. */
export interface WebAuthnApprovalFactorOptions {
  /** The kind of approval it is the factor of: an answer to another kind's challenge does not verify. */
  readonly purpose: ApprovalPurpose;
  /** Where the ceremonies wait: Redis in a deployment. */
  readonly challenges: WebAuthnChallengeStore;
  /** The WebAuthn provider over {@link challenges}; QAuth's own by default. */
  readonly provider?: Pick<WebAuthnProvider, 'startAuthentication' | 'verify'>;
  /**
   * Take no passkey that is still new (#1665): one bound after a sign-in with
   * the password alone (#1064; ADR-017 Decision 8), until its window ends.
   * Whoever holds only the password could bind one and approve with it. The
   * admin API's factor leaves it out: its two-admin rule holds a changed account
   * back itself.
   */
  readonly settledOnly?: boolean;
  readonly now?: () => number;
}

/**
 * The provider's transaction of the ceremony `approver` answers for
 * `approval`: the approver's realm, then a digest of the purpose, the
 * approval, its `op_hash` and the approver.
 */
export function approvalTransactionOf(
  purpose: ApprovalPurpose,
  approval: ApprovalForFactor,
  approver: Approver
): string {
  const digest = createHash('sha256')
    .update(
      canonicalizeJson({
        purpose: `${purpose}-ceremony/1-rc.0`,
        approvalId: approval.id,
        realmId: approval.realmId,
        opHash: approval.opHash.toString('base64url'),
        approver: { realmId: approver.realmId, accountId: approver.accountId },
      }),
      'utf8'
    )
    .digest('base64url');
  return `${approver.realmId}:approval:${digest}`;
}

/** The credential id an answer names, or `undefined` when it names none. */
function responseCredentialId(response: unknown): string | undefined {
  if (
    typeof response !== 'object' ||
    response === null ||
    Array.isArray(response)
  ) {
    return undefined;
  }
  const id = (response as { id?: unknown }).id;
  return typeof id === 'string' &&
    id.length > 0 &&
    id.length <= MAX_CREDENTIAL_ID_LENGTH
    ? id
    : undefined;
}

/** Build the passkey factor over `fastify`'s repositories. */
export function createWebAuthnApprovalFactor(
  fastify: Pick<FastifyInstance, 'repositories' | 'log'>,
  options: WebAuthnApprovalFactorOptions
): ApprovalFactor {
  const { challenges, purpose, settledOnly = false } = options;
  const provider = options.provider ?? createPasskeyProvider(challenges);
  const now = options.now ?? Date.now;

  /** The account's realm, which must exist: an approver lives in one. */
  const realmOf = async (
    account: Approver,
    read: ApprovalFactorReadOptions
  ) => {
    const realm = await fastify.repositories.realms.findById(
      account.realmId,
      read.tx
    );
    if (realm === undefined)
      throw new Error("an approver's realm that does not exist");
    return realm;
  };

  /**
   * The passkeys `account` may approve with: its live `webauthn` credentials
   * in its own realm, created under the realm's RP ID `rpId`, and with
   * `settledOnly` none that is still new.
   */
  const passkeysOf = async (
    account: Approver,
    rpId: string,
    read: ApprovalFactorReadOptions
  ) => {
    const rows =
      await fastify.repositories.userCredentials.findAllByUserIdAndType(
        account.accountId,
        WEBAUTHN_PROVIDER_TYPE,
        read.tx
      );
    return rows.filter((row) => {
      if (row.realmId !== account.realmId) return false;
      if (row.disabledAt !== null && row.disabledAt !== undefined) return false;
      if (settledOnly && isNewCredential(row, now())) return false;
      const data = webauthnCredentialDataSchema.safeParse(row.credentialData);
      return data.success && data.data.rp_id === rpId;
    });
  };

  return {
    name: WEBAUTHN_APPROVAL_FACTOR,

    async createChallenge(approval, approver) {
      const realm = await realmOf(approver, {});
      const rpId = resolveRpId(realm);
      const passkeys = await passkeysOf(approver, rpId, {});
      if (passkeys.length === 0) {
        throw new ApprovalFactorError(
          'the approver holds no passkey of its realm to approve with'
        );
      }
      const started = await provider.startAuthentication({
        transactionId: approvalTransactionOf(purpose, approval, approver),
        purpose: 'approval',
        rpId,
        // The realm's own pages: an approval has no client.
        origins: passkeyCeremonyOrigins(realm, []),
        allowCredentials: passkeys.map((row) => ({ id: row.externalSub })),
        deriveChallenge: (nonce) =>
          approvalChallengeOf(purpose, approval, approver, nonce),
        notAfter: approval.expiresAt,
      });
      return { challenge: started.challenge };
    },

    async verify({ approval, approver, response }) {
      const transactionId = approvalTransactionOf(purpose, approval, approver);
      /** Spend the ceremony an answer cannot be checked against, and refuse it. */
      const refuse = async (reason: string): Promise<never> => {
        await challenges.take(transactionId);
        throw new ApprovalFactorError(
          `the passkey answer was refused: ${reason}`
        );
      };
      const credentialId = responseCredentialId(response);
      if (credentialId === undefined) return refuse('malformed-response');
      const row =
        await fastify.repositories.userCredentials.findByRealmProviderSub(
          approver.realmId,
          WEBAUTHN_PROVIDER_TYPE,
          credentialId
        );
      // A passkey of another realm, of another account of this one, or one
      // that was disabled, approves nothing.
      if (row === undefined) return refuse('unknown-credential');
      if (row.userId !== approver.accountId) return refuse('another-account');
      if (row.disabledAt !== null && row.disabledAt !== undefined) {
        return refuse('disabled-credential');
      }
      if (settledOnly && isNewCredential(row, now()))
        return refuse('new-credential');

      let claims: WebAuthnRawClaims;
      try {
        const verified = await provider.verify({
          transactionId,
          response,
          credential: {
            externalSub: row.externalSub,
            credentialData: row.credentialData,
          },
        });
        claims = verified.rawClaims as WebAuthnRawClaims;
      } catch (error) {
        if (!(error instanceof WebAuthnRejection)) throw error;
        throw new ApprovalFactorError(
          `the passkey answer was refused: ${error.reason}`,
          {
            cause: error,
          }
        );
      }
      // The provider required both for this ceremony; a ceremony of another
      // purpose under this transaction would be a server fault.
      if (claims.purpose !== 'approval' || !claims.user_verified) {
        throw new Error('an approval ceremony answered as another ceremony');
      }

      if (claims.sign_counter_regressed) {
        fastify.log.warn(
          { realmId: approver.realmId, credentialId: row.id },
          'a passkey signature counter did not grow: the authenticator may have been cloned'
        );
      }
      await fastify.repositories.userCredentials.updateCredentialData(
        row.id,
        webauthnCredentialDataAfterAssertion(
          webauthnCredentialDataSchema.parse(row.credentialData),
          claims,
          now()
        )
      );
      return row.externalSub;
    },

    // The two reads below also run in the admin API's approval list, on the
    // admin role, which may read a credential's identifier and disabled time
    // but never its `credential_data`, where the RP ID is: they judge by the
    // credential's account and realm, and the RP ID is checked where a
    // challenge is made (`passkeysOf`) and an answer verified (the provider).
    async isRegisteredTo(credentialId, account, read = {}) {
      const rows =
        await fastify.repositories.userCredentials.listIdentifiersByUserIdAndType(
          account.realmId,
          account.accountId,
          WEBAUTHN_PROVIDER_TYPE,
          read.tx
        );
      return rows.some((row) => row.externalSub === credentialId);
    },

    async credentialsOf(account, read = {}) {
      // The roles that serve an account approval read whole credentials, so this
      // answers what a challenge takes (#1665).
      if (settledOnly) {
        const rpId = resolveRpId(await realmOf(account, read));
        return (await passkeysOf(account, rpId, read)).map(
          (row) => row.externalSub
        );
      }
      const rows =
        await fastify.repositories.userCredentials.listIdentifiersByUserIdAndType(
          account.realmId,
          account.accountId,
          WEBAUTHN_PROVIDER_TYPE,
          read.tx
        );
      return rows
        .filter((row) => row.disabledAt === null)
        .map((row) => row.externalSub);
    },
  };
}
