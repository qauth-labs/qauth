import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

import { waivesPkce } from './authorization-code';
import { logNativeBackendClients } from './native-backend-boot-warning';

/**
 * The boot's warning about clients whose operator switched PKCE off (ADR-017
 * Decision 2, question 11; #664).
 *
 * PKCE S256 is mandatory on the redirect flow, always, and at the
 * authorization challenge endpoint by default. An operator may set
 * `pkce_required: false` for one `native_backend` client; the endpoint's
 * codes for it are then bound to the authenticated client alone, a knowing
 * deviation from QAuth's own rule. Each boot of a process that serves the
 * token endpoint names every such client, so the deviation never goes
 * unsaid. A client whose profile does not resolve keeps PKCE, and is not
 * named. The read and its bounds are `native-backend-boot-warning.ts`'s.
 */

/** What {@link logPkceWaivingClients} reads through. */
export interface PkceWaiverWarningDependencies {
  readonly clients: Pick<
    FastifyInstance['repositories']['oauthClients'],
    'findPkceWaivingClients'
  >;
  readonly log: Pick<FastifyBaseLogger, 'warn'>;
}

/**
 * Logged for each client the boot names. The client id and realm name are
 * quoted as JSON strings: a row written by hand may carry C0 control
 * characters (ESC included), which a log read in a terminal must not receive
 * raw.
 */
export function pkceWaiverWarning(realmName: string, clientId: string): string {
  return (
    `the client ${JSON.stringify(clientId)} of the realm ${JSON.stringify(realmName)} has pkce_required false: ` +
    `its codes from the authorization challenge endpoint are bound to the client alone, without PKCE ` +
    `(ADR-017 Decision 2, a knowing deviation); the operator sets pkce_required true to end it`
  );
}

/** Name every client whose operator switched PKCE off, as warnings. */
export async function logPkceWaivingClients(
  deps: PkceWaiverWarningDependencies
): Promise<void> {
  await logNativeBackendClients(
    {
      read: (limit) => deps.clients.findPkceWaivingClients(limit),
      applies: waivesPkce,
      warning: pkceWaiverWarning,
      which: 'have pkce_required false',
    },
    deps.log
  );
}
