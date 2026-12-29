import { type EngineMail, noticeOf } from '@qauth-labs/fastify-plugin-email';
import type { FastifyInstance } from 'fastify';

import type { EngineMailer, MailRealm } from './engine-mail';

/**
 * WHERE A SECURITY NOTICE GOES (#693; ADR-020 §3 "Emails").
 *
 * One rule for every notice about an account: its contact address, as the
 * account API shows it (`users_own_contact_address`): the password's address,
 * else the one an admin's set-up link went to, else the contact address the
 * person proved. It is read from the account's rows, never from the request.
 *
 * An account with no contact address gets no mail. The event behind the
 * notice is recorded either way, so its security log has the entry.
 *
 * Two kinds of notice name their address themselves: the ones that carry a
 * reset pass, which is bound to the address the codes were asked for, and
 * the one of a changed address, which goes to the old one.
 */

/** The process a notice is sent from. */
type NoticeServer = Pick<FastifyInstance, 'repositories' | 'metrics' | 'log'>;

/** The notice of an engine mail, by its name in the account API's contract. */
type Notice = NonNullable<ReturnType<typeof noticeOf>>;

/** The address the account's notices go to, or `undefined` when it has none. */
export async function noticeAddressOf(
  fastify: Pick<FastifyInstance, 'repositories'>,
  realmId: string,
  userId: string
): Promise<string | undefined> {
  return (
    (await fastify.repositories.users.ownContactAddress(realmId, userId)) ??
    undefined
  );
}

/**
 * Count a notice that never reached the realm's mail service, which counts
 * every other: the account had no address, or nothing here can send the
 * realm's mail. A mail that is no notice (`null`) is not counted.
 */
export function countUnsentNotice(
  fastify: Pick<FastifyInstance, 'metrics'>,
  notice: Notice | null,
  result: 'no_address' | 'failed'
): void {
  if (notice !== null) fastify.metrics.securityNotices.inc({ notice, result });
}

/**
 * Tell the owner of `userId` what `mail` says, after the change it tells of
 * committed: at the account's contact address, or not at all when it has
 * none. The mail is queued, never awaited. Never rejects: the change stands
 * and the security log has it, so an address that cannot be read is logged
 * and counted as a notice that failed.
 */
export async function tellAccount(
  fastify: NoticeServer,
  mailer: Pick<EngineMailer, 'sendUncounted'>,
  realm: MailRealm,
  userId: string,
  mail: EngineMail
): Promise<void> {
  try {
    const address = await noticeAddressOf(fastify, realm.id, userId);
    if (address !== undefined) {
      mailer.sendUncounted(realm, address, mail);
      return;
    }
    countUnsentNotice(fastify, noticeOf(mail), 'no_address');
  } catch (error) {
    fastify.log.error(
      { err: error, realmId: realm.id, template: mail.template },
      'an account changed, but its security notice failed'
    );
    countUnsentNotice(fastify, noticeOf(mail), 'failed');
  }
}
