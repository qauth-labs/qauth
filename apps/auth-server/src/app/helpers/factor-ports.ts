import type {
  RedisFailureLadder,
  RepositoryRecoveryCodes,
  TotpCredentials,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import type { EngineMailer, MailRealm } from './engine-mail';
import { createServerRecoveryCodes } from './recovery-codes';
import { createServerTotp, type ServerTotpDependencies } from './totp-sign-in';
import type { EventTransaction } from './user-events';

/**
 * THE AUTHENTICATOR APP AND THE RECOVERY CODES OF A PROCESS (#649, #653,
 * #1109): the sign-in engine's `TotpCredentials` and `RecoveryCodes` ports
 * over the auth server's repositories, built in one place for the two
 * callers that change them.
 *
 * - The sign-in engines (`interaction-engines.ts`) ask for a code at
 *   sign-in, bind an authenticator app at a set-up step and show a set of
 *   recovery codes once.
 * - The account API (`account-factors.ts`) starts and confirms an
 *   authenticator-app enrolment and regenerates the set, with the same
 *   secret, the same binding and the same set.
 *
 * Each caller hands the request its writes run for (`requestOf`), whose
 * trace id and address the events carry.
 */

/** The two ports. */
export interface ServerFactorPorts {
  readonly recoveryCodes: RepositoryRecoveryCodes<EventTransaction>;
  readonly totp: TotpCredentials;
}

/** What {@link createServerFactorPorts} works with. */
export interface ServerFactorPortsDependencies {
  readonly mailer: EngineMailer;
  /** The realm row a notice is sent for. */
  readonly realmOf: (realmId: string) => Promise<MailRealm>;
  /** The failure ladder: a binding ends the TOTP counter's run. */
  readonly ladder: Pick<RedisFailureLadder, 'resetAccount'>;
  /** The request a write runs for, which its event carries. */
  readonly requestOf: () => FastifyRequest | undefined;
  /** The OAuth client a binding's request came through, which its event names. */
  readonly clientIdOf?: (request: FastifyRequest) => string | null;
  /** Name a new binding on its sign-in's session, in its transaction (#1064). */
  readonly nameNewBinding?: ServerTotpDependencies['nameNewBinding'];
  /** Whether passkey sign-in is on, so a passkey is a usable second factor. */
  readonly passkeys: boolean;
}

/** The authenticator app and recovery codes of this process. */
export function createServerFactorPorts(
  fastify: FastifyInstance,
  deps: ServerFactorPortsDependencies
): ServerFactorPorts {
  const { mailer, realmOf, requestOf } = deps;
  // The recovery codes (#649): taken with their event, and told to the user.
  const recoveryCodes = createServerRecoveryCodes(fastify, {
    mailer,
    realmOf,
    requestOf,
  });
  // The authenticator app (#653).
  const totp = createServerTotp(fastify, {
    mailer,
    realmOf,
    recoveryCodes,
    ladder: deps.ladder,
    passkeys: deps.passkeys,
    requestOf,
    ...(deps.clientIdOf === undefined ? {} : { clientIdOf: deps.clientIdOf }),
    ...(deps.nameNewBinding === undefined
      ? {}
      : { nameNewBinding: deps.nameNewBinding }),
  });
  return Object.freeze({ recoveryCodes, totp });
}
