import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import { WEBAUTHN_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-federation';
import {
  createRepositoryTotp,
  otpauthUri,
  type RecoveryCodes,
  type RedisFailureLadder,
  TOTP_SECRET_BYTES,
  type TotpCipher,
  type TotpCredentials,
  type TotpDisplay,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import { TOTP_SECRET_CONTEXT_PREFIX } from '@qauth-labs/fastify-plugin-signer';
import { base32Encode } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { recordedDisable } from './disabled-credential';
import type { EngineMailer, MailRealm } from './engine-mail';
import { newFactorWindowIn } from './new-factor-window';
import { realmIssuer, type RealmUrlSource } from './realm-url';
import { tellAccount } from './security-notice';
import { roundOvertaken } from './sign-in-round-start';
import { emitUserEvent, type EventTransaction } from './user-events';

/**
 * TOTP AT SIGN-IN ON THE AUTH SERVER (#653; ADR-017 Decisions 7 and 8,
 * ADR-020 §3).
 *
 * The engine's `TotpCredentials` port over `user_credentials`
 * (`createRepositoryTotp`), with what only the server knows:
 *
 * - **The cipher**: the signer's `data_at_rest` key of the realm, under the
 *   context `totp-secret:<realm id>:<user id>` ({@link totpSecretContext}),
 *   so a ciphertext opens only for the account it was made for. The engine
 *   calls as `api`; where the signer runs apart, the signer service holds the
 *   call to the role of the process's certificate, `web` for the Interaction
 *   API and the hosted pages, and both roles that serve sign-in may seal and
 *   open this prefix (`SIGNER_POLICY`, #497). A secret opened is
 *   copied out of the signer's buffer, which is overwritten at once.
 * - **The issuer** an authenticator app shows: the host of the realm's
 *   issuer.
 * - **The hard action's arming** (ADR-017 Decision 7): the account keeps an
 *   unused recovery code or another usable second factor (a passkey that is
 *   not disabled, while passkey sign-in is on). Otherwise the 100th wrong
 *   code disables nothing, and the ladder alone holds the guesses back.
 * - **The hard action's record** (#693): the mark and its
 *   `user.credential_disabled` event commit together (`disabled-credential.ts`).
 * - **The notices**, to the account's contact address (`security-notice.ts`):
 *   "an authenticator app was added" after a binding, which also ends
 *   the TOTP counter's run; "your authenticator app was turned off" after the
 *   hard action; and "a wrong code was entered after your password", claimed
 *   once a day per account. None can be switched off by a realm.
 */

/** The `data_at_rest` context of an account's TOTP secret. */
export function totpSecretContext(realmId: string, userId: string): string {
  return `${TOTP_SECRET_CONTEXT_PREFIX}${realmId}:${userId}`;
}

/** The signer caller every TOTP secret is sealed and opened as. */
const TOTP_SIGNER_CALLER = 'api' as const;

/** The TOTP cipher over the process's signer. */
export function totpCipher(
  fastify: Pick<FastifyInstance, 'signer'>
): TotpCipher {
  const cipher: TotpCipher = {
    seal: ({ realmId, userId, secret }) =>
      fastify.signer.encrypt(TOTP_SIGNER_CALLER, {
        realmId,
        plaintext: secret,
        context: totpSecretContext(realmId, userId),
      }),
    async open({ realmId, userId, sealed }) {
      const plaintext = await fastify.signer.decrypt(TOTP_SIGNER_CALLER, {
        realmId,
        ciphertext: sealed,
        context: totpSecretContext(realmId, userId),
      });
      try {
        return Uint8Array.from(plaintext);
      } finally {
        plaintext.fill(0);
      }
    },
  };
  return Object.freeze(cipher);
}

/** The issuer name an authenticator app shows beside the account: the host of the realm's issuer. */
export function totpIssuerOf(realm: RealmUrlSource): string {
  return new URL(realmIssuer(realm)).host;
}

/**
 * The set-up step's secret as it is shown (#653): base32 and an
 * `otpauth://` URI, opened from the ciphertext the sign-in transaction
 * holds, for one read, and overwritten after. The interaction record never
 * keeps them (the issue's "the secret is never stored in clear"): the set-up
 * page and the Interaction API's personal-data read build them here, as
 * each round of the engine does through the port.
 */
export async function totpSetupDisplay(
  fastify: Pick<FastifyInstance, 'signer'>,
  input: {
    readonly realm: RealmUrlSource & { readonly id: string };
    readonly userId: string;
    readonly identifier: string;
    readonly sealed: string;
  }
): Promise<TotpDisplay> {
  const secret = await totpCipher(fastify).open({
    realmId: input.realm.id,
    userId: input.userId,
    sealed: input.sealed,
  });
  try {
    if (secret.length !== TOTP_SECRET_BYTES)
      throw new Error('totp: the ciphertext holds no secret');
    const text = base32Encode(secret);
    return Object.freeze({
      secret: text,
      otpauthUri: otpauthUri({
        secret: text,
        issuer: totpIssuerOf(input.realm),
        account: input.identifier,
      }),
    });
  } finally {
    secret.fill(0);
  }
}

/** What {@link createServerTotp} works with. */
export interface ServerTotpDependencies {
  readonly mailer: EngineMailer;
  readonly realmOf: (realmId: string) => Promise<MailRealm>;
  /** The accounts' recovery codes: an unused one arms the hard action. */
  readonly recoveryCodes: Pick<RecoveryCodes, 'status'>;
  /** The failure ladder: a binding ends the TOTP counter's run. */
  readonly ladder: Pick<RedisFailureLadder, 'resetAccount'>;
  /**
   * The request the engine's round runs for, which a binding's
   * `user.credential_added` event carries (#844). A binding outside one
   * fails, closed: its transaction rolls back.
   */
  readonly requestOf: () => FastifyRequest | undefined;
  /**
   * The OAuth client a binding's request came through, which its event
   * names: the account API's caller (#1109). Absent, the event names none,
   * as a sign-in's binding, whose engine client is no client a person sees.
   */
  readonly clientIdOf?: (request: FastifyRequest) => string | null;
  /**
   * Name a new binding on the browser session of the sign-in its request
   * came from (#1064, #1109): the account API's, in the binding's own
   * transaction, so the password's undo ends what that sign-in opened.
   * `false` (no session named it) rolls the binding back. Absent, as at a
   * sign-in, whose session is written with its new credentials once it
   * completes, nothing is named.
   */
  readonly nameNewBinding?: (
    request: FastifyRequest,
    binding: {
      readonly realmId: string;
      readonly userId: string;
      readonly credentialId: string;
    },
    tx: EventTransaction
  ) => Promise<boolean>;
  /** Whether passkey sign-in is on, so a passkey is a usable second factor. */
  readonly passkeys: boolean;
}

/** The accounts' TOTPs of this process. */
export function createServerTotp(
  fastify: FastifyInstance,
  deps: ServerTotpDependencies
): TotpCredentials {
  const credentials = fastify.repositories.userCredentials;
  const disable = recordedDisable(fastify, 'totp');
  const mail = async (
    realmId: string,
    userId: string,
    notice: EngineMail
  ): Promise<void> =>
    tellAccount(
      fastify,
      deps.mailer,
      await deps.realmOf(realmId),
      userId,
      notice
    );
  const report = (error: unknown, what: string) =>
    fastify.log.error(
      { err: error, step: what },
      'a TOTP write committed, but a step after it failed'
    );

  return createRepositoryTotp<EventTransaction>(
    {
      userCredentials: {
        ...credentials,
        setDisabledAt: (realmId, providerType, externalSub, disabledAt) =>
          disable(realmId, providerType, externalSub, disabledAt),
      },
      users: fastify.repositories.users,
    },
    (work) => fastify.db.transaction(work),
    {
      cipher: totpCipher(fastify),
      issuerOf: async (realmId) => totpIssuerOf(await deps.realmOf(realmId)),
      // The realm's window for a TOTP bound after a password-only sign-in
      // (#1064), from its row.
      newFactorWindowMs: (realmId) => newFactorWindowIn(fastify, realmId),
      async hardActionArmed({ realmId, userId }) {
        // Only a set the person confirmed counts as a way back: one nobody
        // confirmed (a closed tab, a lost answer) was never seen for sure.
        const status = await deps.recoveryCodes.status({ realmId, userId });
        if (status.confirmed && status.unused > 0) return true;
        if (!deps.passkeys) return false;
        const passkeys = await credentials.findAllByUserIdAndType(
          userId,
          WEBAUTHN_PROVIDER_TYPE
        );
        return passkeys.some(
          (row) =>
            row.realmId === realmId &&
            (row.disabledAt === undefined || row.disabledAt === null)
        );
      },
      // A removal of the account's credentials holds the same lock.
      signInStands: async ({ realmId, userId }, tx) => {
        const request = deps.requestOf();
        if (
          !(await fastify.repositories.userCredentials.lockUser(
            realmId,
            userId,
            tx
          ))
        ) {
          return false;
        }
        return (
          request === undefined ||
          !(await roundOvertaken(request, realmId, userId))
        );
      },
      // The binding's record commits with it (ADR-019 Decision 8).
      async recorded({ realmId, userId, credentialId, newUntil }, tx) {
        const request = deps.requestOf();
        if (request === undefined) {
          throw new Error('a TOTP bound outside the request that asked for it');
        }
        if (
          newUntil !== undefined &&
          deps.nameNewBinding !== undefined &&
          !(await deps.nameNewBinding(
            request,
            { realmId, userId, credentialId },
            tx
          ))
        ) {
          throw new Error('a new TOTP whose sign-in session could not name it');
        }
        await emitUserEvent(
          request,
          'urn:qauth:event:user.credential_added:v1-rc.0',
          // An authenticator app (#1064): CAEP's `app`.
          { type: 'totp', credentialId, authenticator: 'app' },
          {
            tx,
            realmId,
            userId,
            ...(deps.clientIdOf === undefined
              ? {}
              : { clientId: deps.clientIdOf(request) }),
            actor: 'user',
          }
        );
      },
      async bound({ realmId, userId }) {
        // The run counted the old secret's codes: the new one starts afresh.
        try {
          await deps.ladder.resetAccount({ realmId, userId, factor: 'totp' });
        } catch (error) {
          report(error, 'the TOTP counter reset');
        }
        await mail(realmId, userId, { template: 'totp_added' });
      },
      disabled: ({ realmId, userId }) =>
        mail(realmId, userId, { template: 'second_factor_disabled' }),
      async failedAfterPassword({ realmId, userId }) {
        const realm = await deps.realmOf(realmId);
        await deps.mailer.secondFactorFailed({ realm, userId });
      },
      report,
    }
  );
}
