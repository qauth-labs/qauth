import type { FastifyInstance } from 'fastify';

import { consoleLinkRoute } from '../../helpers/console-link';

/**
 * Where the link of the new-agent-grant notice leads: `GET /auth/agents`
 * (#1688; ADR-020 §3 "Emails"), the account console's page that lists the
 * agents with access to the account and removes it.
 *
 * That page is "Connected apps" until the console has one for agents alone.
 * Then the target below changes, and the links already mailed lead there too.
 */
export default async function (fastify: FastifyInstance) {
  fastify.get(
    '/agents',
    consoleLinkRoute(fastify, {
      description:
        "Where the link of the notice of a new agent grant leads: redirects (303) to the page of the realm's account console that lists the agents with access to the account, at the address the realm's `accounts.consoleUrl` names. A realm that names none gets an HTML page.",
      consolePath: '/connected-apps',
      shows: 'the agents with access to your account',
    })
  );
}
