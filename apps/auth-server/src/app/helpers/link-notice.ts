import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import { PASSWORD_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance } from 'fastify';

import type { EngineMailer, MailRealm } from './engine-mail';

/** A notice of a link of the account: an upstream account's (#670) or a wallet's (#1507). */
export type LinkNotice = Extract<
  EngineMail,
  {
    readonly template:
      | 'upstream_linked'
      | 'upstream_unlinked'
      | 'wallet_linked'
      | 'wallet_unlinked';
  }
>;

/**
 * Tell the owner of `userId` by email, at the address of its password, that
 * something was linked to the account or removed from it, after the change
 * committed. A notice that cannot go out is logged: the change stands, and
 * the security log has it. An account with no password has that log alone.
 */
export async function sendLinkNotice(
  fastify: Pick<FastifyInstance, 'repositories' | 'log'>,
  mailer: EngineMailer,
  realm: MailRealm,
  userId: string,
  mail: LinkNotice
): Promise<void> {
  try {
    const password = await fastify.repositories.userCredentials.findByUserIdAndType(
      userId,
      PASSWORD_PROVIDER_TYPE
    );
    if (password === undefined || password.realmId !== realm.id) return;
    mailer.sendUncounted(realm, password.externalSub, mail);
  } catch (error) {
    fastify.log.error(
      { err: error, realmId: realm.id },
      'a link of an account changed, but its notice failed'
    );
  }
}
