import type { FastifyInstance } from 'fastify';

import { consoleLinkRoute } from '../../helpers/console-link';

/**
 * Where a security notice's "review your security log" link leads:
 * `GET /auth/security-log` (#693; ADR-020 §3 "Emails"), the account console's
 * security log page.
 */
export default async function (fastify: FastifyInstance) {
  fastify.get(
    '/security-log',
    consoleLinkRoute(fastify, {
      description:
        "Where the link of a security notice leads: redirects (303) to the security log of the realm's account console, at the address the realm's `accounts.consoleUrl` names. A realm that names none gets an HTML page.",
      consolePath: '/security-log',
      shows: 'your security log',
    })
  );
}
