import { resolveFirstPartyProfile } from '@qauth-labs/shared-validation';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

import { logNativeBackendClients } from './native-backend-boot-warning';

/**
 * The boot's warning about `native_backend` clients that are not DPoP-bound
 * (ADR-017 Decision 10, question 24; #716).
 *
 * FiPA §9.5 says the tokens of a first-party app SHOULD be sender-constrained.
 * DPoP is on by default for a `native_backend` client, and an operator may
 * switch it off for one (`dpop_bound_access_tokens: false`); its access tokens
 * are then Bearer tokens, a knowing deviation. While `DPOP_ENABLED` is off, no
 * client is DPoP-bound, so every `native_backend` client deviates. Each boot of
 * a process that serves the token endpoint names every such client. A client
 * whose profile does not resolve cannot use the endpoint, and is not named. The
 * read and its bounds are `native-backend-boot-warning.ts`'s.
 */

/** What {@link logBearerNativeBackendClients} reads through. */
export interface DpopBindingWarningDependencies {
  readonly clients: Pick<
    FastifyInstance['repositories']['oauthClients'],
    'findBearerNativeBackendClients'
  >;
  /** `DPOP_ENABLED`. */
  readonly dpopEnabled: boolean;
  readonly log: Pick<FastifyBaseLogger, 'warn'>;
}

/**
 * Logged for each client the boot names, with its client id and realm name
 * quoted as JSON strings, as `pkceWaiverWarning` quotes them.
 */
export function dpopBindingWarning(
  realmName: string,
  clientId: string,
  dpopEnabled: boolean
): string {
  return (
    `the native_backend client ${JSON.stringify(clientId)} of the realm ${JSON.stringify(realmName)} is not DPoP-bound: ` +
    `its access tokens are Bearer tokens, which whoever steals one can use ` +
    `(FiPA §9.5, ADR-017 Decision 10, a knowing deviation); ` +
    (dpopEnabled
      ? 'the operator sets dpop_bound_access_tokens true to end it'
      : 'DPOP_ENABLED is off, so no client is: the operator turns it on to end it')
  );
}

/** Name every `native_backend` client whose tokens are not DPoP-bound, as warnings. */
export async function logBearerNativeBackendClients(
  deps: DpopBindingWarningDependencies
): Promise<void> {
  const { clients, dpopEnabled, log } = deps;
  await logNativeBackendClients(
    {
      read: (limit) =>
        clients.findBearerNativeBackendClients({ dpopEnabled, limit }),
      applies: (client) =>
        resolveFirstPartyProfile(client)?.profile === 'native_backend',
      warning: (realmName, clientId) =>
        dpopBindingWarning(realmName, clientId, dpopEnabled),
      which: 'of the native_backend profile are not DPoP-bound',
    },
    log
  );
}
