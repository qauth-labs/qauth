import type { FastifyInstance, FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import { clientDisplay, type ClientDisplaySource } from './client-display';
import { deviceLabelOf, UNKNOWN_DEVICE_LABEL } from './device-label';
import { approximateLocationOf, deviceLocator } from './device-location';
import type { EngineMailer } from './engine-mail';
import { requestRealm } from './request-realm';
import { countUnsentNotice, tellAccount } from './security-notice';

/**
 * Tell the account's owner that an AI agent was given access to it (#1688;
 * ADR-020 §3, Emails; ADR-014 §1), after the approval that starts its
 * Authority Tree committed.
 *
 * The mail names the agent by the host the server verified, then by the name
 * the client declares of itself. A root names no agent
 * of its own yet (ADR-014 §13), only that registration. The device and the
 * place are those of `request`, the browser of whoever approved it: a label
 * from fixed lists, and the location the offline database gives. Never the
 * address, a scope, or the tree's id.
 *
 * Never rejects: the approval stands, and its `consent.granted` has the entry
 * in the account's security log.
 */
export async function tellOfAgentGrant(
  fastify: FastifyInstance,
  request: FastifyRequest,
  mailer: Pick<EngineMailer, 'sendUncounted'>,
  grant: {
    readonly userId: string;
    readonly client: ClientDisplaySource;
    /** Whether the person asked to remember the approval. */
    readonly remembered: boolean;
  }
): Promise<void> {
  const realm = requestRealm(request);
  try {
    const { verifiedDomain, declaredName } = clientDisplay(grant.client);
    const device = deviceLabelOf(request.headers['user-agent']);
    // By the same two paths as the other readers, so the process opens the
    // files once.
    const locator = await deviceLocator(
      {
        ...(env.DEVICE_LOCATION_DB_PATH === undefined
          ? {}
          : { location: env.DEVICE_LOCATION_DB_PATH }),
        ...(env.DEVICE_NETWORK_DB_PATH === undefined
          ? {}
          : { network: env.DEVICE_NETWORK_DB_PATH }),
      },
      request.log
    );
    const location = approximateLocationOf(locator, request.ip);
    await tellAccount(fastify, mailer, realm, grant.userId, {
      template: 'new_agent_grant',
      agent: {
        ...(verifiedDomain === undefined ? {} : { host: verifiedDomain.host }),
        ...(declaredName === undefined ? {} : { name: declaredName }),
      },
      approvedAt: new Date().toISOString(),
      remembered: grant.remembered,
      ...(device === UNKNOWN_DEVICE_LABEL ? {} : { device }),
      ...(location === undefined ? {} : { location }),
    });
  } catch (err) {
    request.log.error(
      { err, realmId: realm.id },
      'an agent was given access to an account, but its security notice failed'
    );
    countUnsentNotice(fastify, 'new_agent_grant', 'failed');
  }
}
