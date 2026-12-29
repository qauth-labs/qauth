import { type EngineMail, noticeOf } from '@qauth-labs/fastify-plugin-email';
import type { FastifyRequest } from 'fastify';

import type { BackgroundTasks } from '../../helpers/background-tasks';
import { realmMailLink } from '../../helpers/realm-url';
import type { RealmRow } from '../../helpers/request-realm';
import { countUnsentNotice } from '../../helpers/security-notice';
import { afterAdminCommit } from '../pipeline';

/**
 * The mail an operation of the admin API sends the person of an account:
 * whether this process can send it, and the notice of a change once it
 * committed.
 */

/**
 * Whether a realm on the mock mail transport counts as able to send: outside
 * production only, where a mock is how a test or a development stack sends,
 * as the engine's mail counts it (`helpers/engine-mail.ts`). The settings
 * are read when an invitation is made, not when the module loads, so a test
 * of the routes needs no server environment.
 */
async function mockTransportSends(): Promise<boolean> {
  const { env } = await import('../../../config/env');
  return env.NODE_ENV !== 'production';
}

/**
 * Whether this process can mail the realm's invitation now. A transport it
 * cannot open counts as none: a read of the realm's policies that failed, or
 * a mail secret the signer does not open for this process's role. The
 * `admin` role decrypts no stored secret (#984), so an `admin` node whose
 * roles are split from `api` cannot open a realm's SMTP password or Resend
 * key, and refuses an invitation with an address rather than create an
 * account whose one mail cannot go (#1322). Logged without a value.
 */
export async function realmCanMail(
  request: FastifyRequest,
  realmId: string
): Promise<boolean> {
  if (!request.server.hasDecorator('emailService')) return false;
  try {
    return await request.server.emailService.canSend(realmId, {
      mockSends: await mockTransportSends(),
    });
  } catch (error) {
    request.log.warn(
      { realmId, error: error instanceof Error ? error.name : typeof error },
      'The realm mail transport could not be opened for an invitation; it is refused'
    );
    return false;
  }
}

/**
 * Send `mail` to `address` once the change committed, as a notice no realm
 * switches off: a realm that cannot mail from this server sends nothing, and
 * a transport that refuses it is logged, never with the mail's link. An
 * account with no address (`null`) has the entry in its security log alone.
 */
export function mailAfterCommit(
  request: FastifyRequest,
  tasks: BackgroundTasks,
  realm: Pick<RealmRow, 'id' | 'issuer'>,
  address: string | null,
  mail: () => Promise<EngineMail> | EngineMail,
  failure: string
): void {
  const server = request.server;
  afterAdminCommit(request, () => {
    tasks.run(async () => {
      const told = await mail();
      if (address === null) {
        countUnsentNotice(server, noticeOf(told), 'no_address');
        return;
      }
      if (!(await realmCanMail(request, realm.id))) {
        // The change stands; the operator sees that the person was not told.
        request.log.warn(
          { realmId: realm.id },
          `${failure}: the realm cannot send mail from this server`
        );
        countUnsentNotice(server, noticeOf(told), 'failed');
        return;
      }
      const result = await server.emailService.sendEngineMail(
        realm.id,
        address,
        told,
        realmMailLink(realm)
      );
      if (!result.success) throw new Error('the mail transport refused it');
    }, failure);
  });
}
