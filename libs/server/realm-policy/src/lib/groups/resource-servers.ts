import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { policyField } from '../field';

/**
 * Resource servers a developer registers (`resourceServers`, #605; ADR-020
 * §3, ADR-012): whether the realm's admin approves each one first.
 *
 * A developer registers an MCP server as a protected resource through the
 * developer API. While `approvalRequired` is on, the default, a new
 * registration waits for an admin (`pending`), and until one approves it,
 * it binds no scope and is the audience of no token (`invalid_target`). Off,
 * a registration is in force at once. An operator's own registrations (the
 * admin API, the realm file) are in force whatever this says.
 *
 * On is the stricter value. Turning it off lets a developer bind scopes to a
 * resource, with the consent texts the user is shown for them, and have
 * tokens issued for it, with no admin looking first: a loosening with the
 * effect `token-content` (ADR-019 Decision 7, "resource-server and audience
 * registration"). Turning it on approves or withholds nothing already
 * registered; it holds the next registration.
 */
export const RESOURCE_SERVERS_POLICY_GROUP = {
  approvalRequired: policyField(z.boolean(), {
    seedEnv: null,
    default: true,
    direction: 'true-is-stricter',
    securityWhen: 'loosening',
    effects: ['token-content'],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'Whether a resource server a developer registers through the developer API waits for an admin to approve it before any token names it; off, it is in force as it is registered.',
      link: groupDocsLink('resourceServers'),
    },
  }),
} as const;
