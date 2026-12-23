import { type PasswordHashFormat, passwordHashFormat } from '@qauth-labs/fastify-plugin-password';
import {
  createRepositoryPasswordRehash,
  createRepositoryPasswordUpdates,
  type PasswordRehash,
  type PasswordUpdates,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { accountPoliciesOf } from './account-policies';
import type { AccountSetupPasswords } from './account-setup';
import { eventClientIdOfEngineClient } from './interaction-record';
import { emitUserEvent, type EventTransaction } from './user-events';

/**
 * The server's one password policy, as every new password is checked and
 * hashed (#634): NFC, the minimum length, the blocklist with the address and
 * the service and realm names as context words, and the score floor, under
 * the realm's account policies.
 */
export function createServerPasswordUpdates(fastify: FastifyInstance): PasswordUpdates {
  const realmOf = async (realmId: string) => {
    const realm = await fastify.repositories.realms.findById(realmId);
    if (realm === undefined) throw new Error('a password update for a realm that does not exist');
    return realm;
  };
  return createRepositoryPasswordUpdates(
    {
      userCredentials: fastify.repositories.userCredentials,
      users: fastify.repositories.users,
      userRequiredActions: fastify.repositories.userRequiredActions,
    },
    (work) => fastify.db.transaction(work),
    {
      minLength: async (realmId) =>
        accountPoliciesOf(fastify, await realmOf(realmId)).passwordMinLength,
      check: async ({ realmId, identifier, password }) => {
        const realm = await realmOf(realmId);
        const policies = accountPoliciesOf(fastify, realm);
        const checked = fastify.passwordValidators
          .forPolicy({ minLength: policies.passwordMinLength, minScore: policies.passwordMinScore })
          .check(password, {
            email: identifier,
            serviceName: policies.serviceName,
            realmName: realm.name,
          });
        return checked.valid
          ? { kind: 'accepted', password: checked.password, normalization: checked.normalization }
          : { kind: 'rejected', reasons: checked.reasons };
      },
      hash: (password) => fastify.passwordHasher.hashPassword(password),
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
        throw new Error('a password rehashed outside the request that signed in with it');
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
 * server's one policy ({@link createServerPasswordUpdates}) and its breach
 * list, as the engine checks every new password with them.
 */
export function serverPasswordPorts(fastify: FastifyInstance): AccountSetupPasswords {
  return {
    updates: createServerPasswordUpdates(fastify),
    breachCheck: fastify.breachedPasswords.engine,
  };
}
