import type { FastifyInstance } from 'fastify';

/**
 * THE MARK OF A CREDENTIAL DISABLED AFTER TOO MANY ATTEMPTS, WITH ITS EVENT
 * (#693; ADR-017 Decision 7, ADR-020 §3).
 *
 * The failure ladder's hard actions set `user_credentials.disabled_at` on a
 * password or an authenticator app. Here the mark and
 * `user.credential_disabled` commit together, so the account's security log
 * has the entry whenever a credential is off, even when no mail can say so.
 *
 * The event names no actor and no request: the server disabled the
 * credential, after a run of attempts that may have come from anywhere.
 */

/** Sets the mark on a credential that holds none; the row when this call set it. */
export type DisableCredential =
  FastifyInstance['repositories']['userCredentials']['setDisabledAt'];

/** The repository's `setDisabledAt`, recording the event of a credential of `type` it marks. */
export function recordedDisable(
  fastify: Pick<FastifyInstance, 'db' | 'repositories'>,
  type: 'password' | 'totp'
): (
  realmId: string,
  providerType: string,
  externalSub: string,
  disabledAt: number,
  expectedPasswordHash?: string
) => ReturnType<DisableCredential> {
  return (
    realmId,
    providerType,
    externalSub,
    disabledAt,
    expectedPasswordHash
  ) =>
    fastify.db.transaction(async (tx) => {
      const marked = await fastify.repositories.userCredentials.setDisabledAt(
        realmId,
        providerType,
        externalSub,
        disabledAt,
        tx,
        expectedPasswordHash === undefined
          ? undefined
          : { expectedPasswordHash }
      );
      // Marked already, another password by now, or no such credential:
      // nothing happened now.
      if (marked === undefined) return undefined;
      await fastify.repositories.events.emit(tx, {
        type: 'urn:qauth:event:user.credential_disabled:v1-rc.0',
        realm: marked.realmId,
        subject: { type: 'user', id: marked.userId },
        data: { type, credentialId: marked.id },
      });
      return marked;
    });
}
