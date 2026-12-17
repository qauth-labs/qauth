import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

import { waivesPkce } from './authorization-code';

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
 * named.
 *
 * The read is one query, not waited for past {@link PKCE_WAIVER_WAIT_MS}
 * (Fastify bounds an `onReady` hook at 10 s; a migration's lock of
 * `oauth_clients` must not hold the boot). It never refuses the boot: a read
 * that fails or is not waited for is logged and the server serves on.
 */

/** How long the boot waits for the read at most. */
export const PKCE_WAIVER_WAIT_MS = 3_000;

/** How many clients the boot names one by one; more are said to exist. */
export const PKCE_WAIVER_CLIENTS_NAMED = 50;

/** What {@link logPkceWaivingClients} reads through. */
export interface PkceWaiverWarningDependencies {
  readonly clients: Pick<FastifyInstance['repositories']['oauthClients'], 'findPkceWaivingClients'>;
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

const NOT_WAITED_FOR = Symbol('not waited for');

/** Name every client whose operator switched PKCE off, as warnings. */
export async function logPkceWaivingClients(deps: PkceWaiverWarningDependencies): Promise<void> {
  // One more than is named, to know whether there are more.
  const reading = Promise.resolve().then(() =>
    deps.clients.findPkceWaivingClients(PKCE_WAIVER_CLIENTS_NAMED + 1)
  );
  // A read the boot stopped waiting for may still fail later, unheard.
  reading.catch(() => undefined);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const waited = new Promise<typeof NOT_WAITED_FOR>((resolve) => {
    timer = setTimeout(() => resolve(NOT_WAITED_FOR), PKCE_WAIVER_WAIT_MS);
  });
  let found;
  try {
    found = await Promise.race([reading, waited]);
  } catch (error) {
    deps.log.warn(
      { error: error instanceof Error ? error.name : 'unknown' },
      'could not check at boot which clients have pkce_required false'
    );
    return;
  } finally {
    clearTimeout(timer);
  }
  if (found === NOT_WAITED_FOR) {
    deps.log.warn(
      { waitedMs: PKCE_WAIVER_WAIT_MS },
      `the boot's check of which clients have pkce_required false did not finish within ${PKCE_WAIVER_WAIT_MS} ms`
    );
    return;
  }
  // Only a list is read: anything else is no answer, and the boot goes on.
  if (!Array.isArray(found)) return;
  const waiving = found.filter((client) => waivesPkce(client));
  for (const client of waiving.slice(0, PKCE_WAIVER_CLIENTS_NAMED)) {
    deps.log.warn(
      { realm: client.realmName, clientId: client.clientId },
      pkceWaiverWarning(client.realmName, client.clientId)
    );
  }
  if (found.length > PKCE_WAIVER_CLIENTS_NAMED) {
    deps.log.warn(
      { named: PKCE_WAIVER_CLIENTS_NAMED },
      `more clients have pkce_required false than the ${PKCE_WAIVER_CLIENTS_NAMED} the boot read and named`
    );
  }
}
