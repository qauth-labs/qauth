import { eq, sql } from 'drizzle-orm';

import type {
  BackchannelLogoutClientForDelivery,
  BackchannelLogoutClientsRepository,
  Database,
} from '../../types';
import { oauthClients, realms } from '../schema/core';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Whether a client receives back-channel logout: the predicate of
 * `idx_oauth_clients_backchannel_logout_realm`, in the index's own words, so
 * the planner can use it.
 */
export const receivesBackchannelLogout = sql`${oauthClients.backchannelLogoutUri} is not null and ${oauthClients.enabled} and not ${oauthClients.suspended}`;

/**
 * Factory for the back-channel logout route's reads of `oauth_clients`
 * (OpenID Connect Back-Channel Logout 1.0, issue #624). Both run as the
 * delivery role's database user, so they read only the columns
 * `EVENT_DELIVERY_COLUMNS` grants it: the client's identity, state and
 * back-channel logout metadata, and its realm's name.
 *
 * @param db - The delivery role's database
 */
export function createBackchannelLogoutClientsRepository(
  db: Database
): BackchannelLogoutClientsRepository {
  return {
    async listRealms() {
      // A loose index scan of idx_oauth_clients_backchannel_logout_realm: one
      // descent per realm, every delivery cycle, whatever the number of its
      // clients. DISTINCT or EXISTS may read every such client instead.
      const { rows } = await db.execute<{ id: string }>(sql`
        with recursive "receivers" as (
          (select ${oauthClients.realmId} as "id" from ${oauthClients}
           where ${receivesBackchannelLogout}
           order by ${oauthClients.realmId} limit 1)
          union all
          select "next"."id" from "receivers" cross join lateral (
            select ${oauthClients.realmId} as "id" from ${oauthClients}
            where ${receivesBackchannelLogout} and ${oauthClients.realmId} > "receivers"."id"
            order by ${oauthClients.realmId} limit 1
          ) as "next"
        )
        select "id"::text as "id" from "receivers"
      `);
      return rows.map((row) => row.id);
    },

    async findForDelivery(
      id
    ): Promise<BackchannelLogoutClientForDelivery | undefined> {
      // Refuse an id that is not a UUID before it reaches Postgres (22P02).
      if (typeof id !== 'string' || !UUID_PATTERN.test(id)) return undefined;
      const [row] = await db
        .select({
          id: oauthClients.id,
          realmId: oauthClients.realmId,
          clientId: oauthClients.clientId,
          uri: oauthClients.backchannelLogoutUri,
          uriSource: oauthClients.backchannelLogoutUriSource,
          sessionRequired: oauthClients.backchannelLogoutSessionRequired,
          idTokenSignedResponseAlg: oauthClients.idTokenSignedResponseAlg,
          enabled: oauthClients.enabled,
          suspended: oauthClients.suspended,
          realmName: realms.name,
        })
        .from(oauthClients)
        .innerJoin(realms, eq(realms.id, oauthClients.realmId))
        .where(eq(oauthClients.id, id));
      if (row === undefined) return undefined;
      const { enabled, suspended, ...client } = row;
      return { ...client, active: enabled && !suspended };
    },
  };
}
