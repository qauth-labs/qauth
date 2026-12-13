import {
  createRepositoryPasswordUpdates,
  type PasswordUpdates,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

import { accountPoliciesOf } from './account-policies';
import type { AccountSetupPasswords } from './account-setup';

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
