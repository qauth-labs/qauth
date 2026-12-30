import {
  type PasswordHashFormat,
  passwordHashFormat,
} from '@qauth-labs/fastify-plugin-password';
import {
  createRepositoryPasswordRehash,
  createRepositoryPasswordUpdates,
  type PasswordRehash,
  type PasswordUpdatePolicy,
  type PasswordUpdates,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { accountPoliciesOf } from './account-policies';
import type { AccountSetupPasswords } from './account-setup';
import { NOT_VALID_BEFORE_MARGIN_MS } from './account-validity';
import type { EngineMailer } from './engine-mail';
import { eventClientIdOfEngineClient } from './interaction-record';
import { endSignInsInProgress } from './password-change-cutoff';
import {
  endAfterPasswordChange,
  endCodesAndFamiliesOf,
} from './password-change-endings';
import { tellAccount } from './security-notice';
import { noteOwnChange, roundOvertaken } from './sign-in-round-start';
import { emitUserEvent, type EventTransaction } from './user-events';

/**
 * The server's one password policy, as every new password is checked and
 * hashed (#634): NFC, the minimum length, the blocklist with the address and
 * the service and realm names as context words, and the score floor, under
 * the realm's account policies.
 */
function serverPasswordPolicy(fastify: FastifyInstance): PasswordUpdatePolicy {
  return {
    minLength: async (realmId) =>
      accountPoliciesOf(fastify, await realmOf(fastify, realmId))
        .passwordMinLength,
    check: async ({ realmId, identifier, password }) => {
      const realm = await realmOf(fastify, realmId);
      const policies = accountPoliciesOf(fastify, realm);
      const checked = fastify.passwordValidators
        .forPolicy({
          minLength: policies.passwordMinLength,
          minScore: policies.passwordMinScore,
        })
        .check(password, {
          email: identifier,
          serviceName: policies.serviceName,
          realmName: realm.name,
        });
      return checked.valid
        ? {
            kind: 'accepted',
            password: checked.password,
            normalization: checked.normalization,
          }
        : { kind: 'rejected', reasons: checked.reasons };
    },
    hash: (password) => fastify.passwordHasher.hashPassword(password),
    verify: (hash, password) =>
      fastify.passwordHasher.verifyPassword(hash, password),
  };
}

/** The realm a password is checked or replaced in. */
async function realmOf(fastify: FastifyInstance, realmId: string) {
  const realm = await fastify.repositories.realms.findById(realmId);
  if (realm === undefined)
    throw new Error('a password update for a realm that does not exist');
  return realm;
}

/**
 * The forced password update of a sign-in (#635) under that policy. Its
 * `user.password_changed` event commits with the new password (ADR-019
 * Decision 8), and the account's owner is told after it, as after any other
 * change of the password (#693): whoever answered the step may not be them.
 * What the old password opened ends as with that change
 * (`password-change-endings.ts`), every browser session included: the sign-in
 * that made the update gets its own once it completes.
 *
 * @param options.requestOf - The request of the round that runs.
 */
export function createServerPasswordUpdates(
  fastify: FastifyInstance,
  options: {
    readonly mailer: Pick<EngineMailer, 'sendUncounted'>;
    readonly requestOf: () => FastifyRequest | undefined;
  }
): PasswordUpdates {
  /** The cutoff each update wrote in its transaction, by the round that made it. */
  const written = new WeakMap<
    FastifyRequest,
    { readonly at: number; readonly previous: number | null }
  >();
  return createRepositoryPasswordUpdates<EventTransaction>(
    {
      userCredentials: fastify.repositories.userCredentials,
      users: fastify.repositories.users,
      userRequiredActions: fastify.repositories.userRequiredActions,
    },
    (work) => fastify.db.transaction(work),
    serverPasswordPolicy(fastify),
    {
      signInStands: async ({ realmId, userId }) => {
        const request = options.requestOf();
        return (
          request === undefined ||
          !(await roundOvertaken(request, realmId, userId))
        );
      },
      recorded: async ({ realmId, clientId, userId }, tx) => {
        const request = options.requestOf();
        if (request === undefined) {
          throw new Error(
            'a password updated outside the request that signed in with it'
          );
        }
        await endCodesAndFamiliesOf(fastify, userId, tx);
        await emitUserEvent(
          request,
          'urn:qauth:event:user.password_changed:v1-rc.0',
          {},
          {
            tx,
            realmId,
            userId,
            clientId: eventClientIdOfEngineClient(clientId),
            actor: 'user',
          }
        );
        // Before the commit too: another round that finds this password
        // written finds the cutoff that ends it.
        written.set(
          request,
          await endSignInsInProgress(fastify, realmId, userId)
        );
      },
      committed: async ({ realmId, userId, startedAt }) => {
        const cutoff = await endAfterPasswordChange(fastify, {
          realmId,
          userId,
        });
        try {
          await tellAccount(
            fastify,
            options.mailer,
            await realmOf(fastify, realmId),
            userId,
            {
              template: 'password_changed',
            }
          );
        } catch (error) {
          fastify.log.error(
            { err: error, realmId },
            'a password was updated at a sign-in, but its security notice failed'
          );
        }
        // A change that ended this sign-in too while the round ran still ends
        // it: only a cutoff from before it began may give way to its own.
        const request = options.requestOf();
        const first = request === undefined ? undefined : written.get(request);
        if (
          cutoff === undefined ||
          first === undefined ||
          cutoff.previous !== first.at
        )
          return {};
        const own =
          first.previous === null ||
          first.previous + NOT_VALID_BEFORE_MARGIN_MS < startedAt;
        if (!own) return {};
        // The round goes on, and may still give the account recovery codes.
        if (request !== undefined) noteOwnChange(request, cutoff.at);
        return { endedBefore: cutoff.at };
      },
    }
  );
}

/**
 * The replacement of a stored password hash weaker than the server's own, at
 * the sign-in that verified it (#1342; ADR-017 F1d and question 5): a PBKDF2
 * hash an import took over, or an Argon2id one below `PASSWORD_MEMORY_COST`,
 * `PASSWORD_TIME_COST` or `PASSWORD_PARALLELISM`. Its
 * `user.password_rehashed` event commits with the new hash (ADR-019 Decision
 * 8) and names the old one's format alone.
 *
 * @param options.requestOf - The request of the round that runs.
 */
export function createServerPasswordRehash(
  fastify: FastifyInstance,
  options: { readonly requestOf: () => FastifyRequest | undefined }
): PasswordRehash {
  return createRepositoryPasswordRehash<EventTransaction, PasswordHashFormat>({
    hasher: fastify.passwordHasher,
    formatOf: passwordHashFormat,
    userCredentials: fastify.repositories.userCredentials,
    transaction: (work) => fastify.db.transaction(work),
    recorded: async ({ realmId, userId, clientId, previousFormat }, tx) => {
      const request = options.requestOf();
      if (request === undefined) {
        throw new Error(
          'a password rehashed outside the request that signed in with it'
        );
      }
      await emitUserEvent(
        request,
        'urn:qauth:event:user.password_rehashed:v1-rc.0',
        { previousFormat },
        {
          tx,
          realmId,
          userId,
          clientId: eventClientIdOfEngineClient(clientId),
          actor: 'user',
        }
      );
    },
  });
}

/**
 * The password ports of a check outside a sign-in round (#1388): the
 * server's one policy ({@link serverPasswordPolicy}) and its breach
 * list, as the engine checks every new password with them.
 */
export function serverPasswordPorts(
  fastify: FastifyInstance
): AccountSetupPasswords {
  return {
    updates: serverPasswordPolicy(fastify),
    breachCheck: fastify.breachedPasswords.engine,
  };
}
