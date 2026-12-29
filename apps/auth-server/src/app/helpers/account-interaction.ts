import {
  type RoundContext,
  signInAuditEvent,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  ceremonyPagePath,
  WALLET_LINK_START_PATH,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { accountPoliciesOf } from './account-policies';
import { accountEndUrl } from './account-status';
import { identifierPrefill, identifierStep } from './authorization-interaction';
import type { BackgroundTasks } from './background-tasks';
import { continueDeviceEntryAfterSignIn, deviceEndUrl } from './device-entry';
import type { EngineMailer } from './engine-mail';
import {
  continueAtStep,
  type InteractionCancelResult,
  type InteractionFinished,
  type InteractionState,
  startAccountInteraction,
  type StartAccountInteractionInput,
} from './interaction';
import {
  createInteractionEngines,
  decisionOf,
  type InteractionEngines,
} from './interaction-engines';
import {
  ACCOUNT_PAGES_ENGINE_CLIENT_ID,
  type AccountContinuePath,
  type AccountRequest,
  type InteractionPersonalData,
  type InteractionStep,
  MAILED_PASS_ENGINE_CLIENT_ID,
} from './interaction-record';
import { ladderEndUserIp } from './password-attempts';
import { buildRealmUrl } from './realm-url';
import { type RealmRow, requestRealm } from './request-realm';
import { roundEnvironment } from './round-limits';
import { signInMethodAllowed } from './sign-in-policy';
import { recordSignIn, type SignInMethod } from './sign-in-record';
import { finishHeldUpstreamLink } from './upstream-links';
import { offeredUpstreamProviders } from './upstream-providers';
import { emitUserEvent } from './user-events';

/**
 * THE ACCOUNT'S OWN INTERACTIONS (#844; ADR-017 Decisions 4 and 8, ADR-020
 * §1): the ceremonies of an account that no app's authorization request
 * started run as interactions of the Interaction API, of purpose `account`,
 * on the realm origin, on the one sign-in engine:
 *
 * - `sign_in`: the sign-in on the way to a wallet link (#620) or to a device
 *   code entry (#660), and the one after an account set-up or the start a
 *   mailed pass carried (#1388, #637).
 * - `wallet`: the link of a wallet credential (#620). It asks for no sign-in:
 *   it runs for the browser session, and starts at
 *   `routes/interaction-wallet.ts`.
 *
 * What the account console asks a person to do on the realm origin (a passkey
 * set-up, `qauth_action`; an upstream link, `qauth_link`) is an authorization
 * request of the console's, not one of these.
 *
 * The engine binds an account interaction's transaction to
 * {@link ACCOUNT_PAGES_ENGINE_CLIENT_ID}, which no client can hold, or to the
 * client of the device code entry it carries (#1511), and every
 * round asks for a fresh sign-in: no password reset stands in for one, and
 * nobody registers. Each finishes at the fixed path its record names, the
 * start of the wallet link, or else at the page that says how it ended
 * ({@link accountEndUrl}): no app is waiting for the person, and the auth
 * server serves no account page (ADR-019 Decision 5).
 */

/**
 * The engine client id of an interaction's rounds: the request's client, or
 * none for an account interaction and for the start a mailed pass carries
 * (#637). A sign-in a device code entry asks for because the device's client
 * has a sign-in policy of its own (#1511) runs under that client's id, which
 * is how the engine reads that policy.
 */
export function engineClientIdOf(
  state: Extract<
    InteractionState,
    { readonly purpose: 'authorization' | 'account' | 'mailed_pass' }
  >
): string {
  if (state.purpose === 'account') {
    return state.request.device?.clientId ?? ACCOUNT_PAGES_ENGINE_CLIENT_ID;
  }
  if (state.purpose === 'mailed_pass') return MAILED_PASS_ENGINE_CLIENT_ID;
  return state.request.client_id;
}

/**
 * What an account interaction's every round adds to the context: a fresh
 * sign-in, and on the way to a wallet link one with the account's strongest
 * factor.
 */
export function accountRoundOf(
  request: Pick<AccountRequest, 'returnTo'>
): Pick<RoundContext, 'freshSignIn' | 'strongestFactor'> {
  return {
    freshSignIn: true,
    ...(request.returnTo === WALLET_LINK_START_PATH
      ? { strongestFactor: true }
      : {}),
  };
}

/** The sign-in {@link AccountCeremonies.start} starts. */
export interface AccountCeremony {
  /** Where the browser goes once it is signed in; absent, the page that says so. */
  readonly returnTo?: AccountContinuePath;
  /**
   * After an account set-up's password (#1388): the address it
   * signs in with. The sign-in starts at the identifier step with it as the
   * prefill, before passkey-first, which would ask for a passkey first.
   */
  readonly loginHint?: string;
  /**
   * The flow secrets a finished interaction left, when this one follows it
   * (#1388): the finished one's secret leaves the flow cookie.
   */
  readonly secrets?: readonly string[];
  /**
   * From the device code-entry page (#660): the code entry
   * the sign-in carries, with the user code `verification_uri_complete`
   * brought, if any. It starts once the sign-in finishes, and a cancel ends it.
   */
  readonly device?: AccountRequest['device'];
}

/** Starts the account's sign-ins; built once, while the routes register. */
export interface AccountCeremonies {
  /**
   * Start one and answer where the browser goes: its ceremony page.
   *
   * @throws {InvalidRequestError} when the interaction cannot be held
   */
  readonly start: (
    request: FastifyRequest,
    reply: FastifyReply,
    ceremony: AccountCeremony
  ) => Promise<string>;
}

/**
 * The account's sign-ins. `tasks` must be created while the routes
 * register: the engines' mail registers a hook.
 */
export function accountCeremonies(
  fastify: FastifyInstance,
  tasks: BackgroundTasks
): AccountCeremonies {
  let built: InteractionEngines | undefined;
  const engines = (): InteractionEngines => {
    built ??= createInteractionEngines(fastify, { tasks });
    return built;
  };

  /**
   * The first step: passkey-first while passkey sign-in is on (#651), the
   * engine's round 0, which asks for a discoverable passkey before anything
   * else and offers the password, the identifier and the realm's providers
   * beside it, as the realm's sign-in policy allows (#1504); otherwise, or
   * with a `loginHint` (#1388) in a realm that allows passwords, the
   * identifier step, the hint as its prefill, with the providers beside it.
   * `clientId` is the client whose own policy the sign-in must meet too
   * (#1511): the device's, on the way back to its code entry.
   */
  const firstStep = async (
    request: FastifyRequest,
    reply: FastifyReply,
    realm: RealmRow,
    loginHint?: string,
    clientId?: string
  ): Promise<{
    readonly step: InteractionStep;
    readonly personal: InteractionPersonalData;
    readonly signInTransaction?: StartAccountInteractionInput['signInTransaction'];
  }> => {
    const scope = { realmId: realm.id, clientId };
    if (
      fastify.passkeySignIn === true &&
      (loginHint === undefined ||
        !(await signInMethodAllowed(fastify, scope, 'password')))
    ) {
      const engine = engines();
      // The round limits' environment is the realm's, unless the sign-in is
      // under a client's policy: the page itself is no client.
      const engineClientId = clientId ?? ACCOUNT_PAGES_ENGINE_CLIENT_ID;
      const environment = await roundEnvironment(
        fastify,
        realm,
        engineClientId
      );
      const result = await engine.forRequest(request, () =>
        engine
          .of(accountPoliciesOf(fastify, realm).requireVerifiedAccount)
          .advance(null, null, {
            realm: { id: realm.id },
            client: { id: engineClientId },
            ...accountRoundOf({}),
            receivedAt: Date.now(),
            ...ladderEndUserIp(request),
            environment,
            // As at the authorization endpoint's first round: the providers are
            // offered beside the passkey; the answer round starts the one picked.
            startUpstream: async () => {
              throw new Error(
                'the first sign-in round starts no upstream provider'
              );
            },
            audit: async (record) => {
              const event = signInAuditEvent(record);
              await emitUserEvent(request, event.type, event.data, {
                realmId: realm.id,
                clientId: null,
                userId: event.userId,
                actor: 'user',
              });
            },
          })
      );
      if (result.kind === 'step') {
        const decided = decisionOf(reply, result, Date.now());
        if (decided.kind === 'step' && decided.signInTransaction != null) {
          return {
            step: decided.step,
            personal: decided.personal ?? {},
            signInTransaction: decided.signInTransaction,
          };
        }
      }
      fastify.log.warn(
        { realmId: realm.id, result: result.kind },
        'the first account sign-in round offered no step: the interaction starts at the identifier'
      );
    }
    const providers = await offeredUpstreamProviders(fastify, scope);
    return {
      step: identifierStep(providers),
      personal: identifierPrefill(loginHint),
    };
  };

  return Object.freeze({
    async start(
      request: FastifyRequest,
      reply: FastifyReply,
      ceremony: AccountCeremony
    ) {
      const realm = requestRealm(request);
      const account: AccountRequest = {
        intent: 'sign_in',
        ...(ceremony.returnTo === undefined
          ? {}
          : { returnTo: ceremony.returnTo }),
        ...(ceremony.device === undefined ? {} : { device: ceremony.device }),
      };
      const started = await startAccountInteraction(request, reply, {
        request: account,
        ...(await firstStep(
          request,
          reply,
          realm,
          ceremony.loginHint,
          ceremony.device?.clientId
        )),
        ...(ceremony.secrets === undefined
          ? {}
          : { secrets: ceremony.secrets }),
      });
      return buildRealmUrl(realm, ceremonyPagePath(started.id));
    },
  });
}

/**
 * Finish an account interaction (#844): the sign-in it ended with is
 * recorded (`user.signed_in`, for no client), an upstream identity the
 * interaction holds is linked to the account it signed in to (#670), and the
 * browser goes on: to the code entry the interaction carries (#660), to the
 * path its record names, or to the page that says how it ended
 * ({@link accountEndUrl}). The sign-in a wallet's return leg completed is
 * recorded already, and a wallet link holds none (#620). A refused upstream
 * link goes instead to the `upstream_link` step with its reason (#1081), the
 * first step of a next account interaction on `reply`.
 */
export async function finishAccountInteraction(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  result: Extract<InteractionFinished, { readonly purpose: 'account' }>,
  options: {
    /** How the person signed in; `null` when nothing is left to record (#620). */
    readonly how: SignInMethod | null;
    readonly mailer: EngineMailer;
  }
): Promise<string> {
  const realm = requestRealm(request);
  const { userId, registered } = result.transaction;
  // An account interaction always asks for a sign-in, and never registers.
  if (userId === undefined || registered === true) {
    throw new Error('an account interaction finished without a sign-in');
  }
  if (options.how !== null) {
    await recordSignIn(fastify, request, reply, {
      realmId: realm.id,
      transaction: { ...result.transaction, userId },
      clientId: null,
      how: options.how,
      mailer: options.mailer,
    });
  }
  // A link whose provider proved nobody yet holds no identity: the person
  // came back from the provider, and signed in another way. Nothing is
  // attached.
  const held = await finishHeldUpstreamLink(fastify, request, {
    realm,
    link: result.upstreamLink,
    transaction: result.transaction,
    clientId: null,
    mailer: options.mailer,
  });
  if (held.kind === 'refused')
    return continueAtStep(request, reply, result, held.step);
  // A sign-in the device code-entry page sent the browser through (#660):
  // the code entry it carries starts now, for the account it signed in.
  if (result.request.device !== undefined) {
    return continueDeviceEntryAfterSignIn(fastify, request, reply, result);
  }
  const { returnTo, intent } = result.request;
  if (returnTo !== undefined) return buildRealmUrl(realm, returnTo);
  return accountEndUrl(
    fastify,
    request,
    intent === 'wallet' ? 'closed' : 'signed_in'
  );
}

/**
 * Where a cancelled account interaction goes: the page that says nothing was
 * changed, or, for a sign-in the device code-entry page sent the browser
 * through (#660), the page that says nothing was decided. A sign-in on the way
 * to a wallet link (#620) that is given up ends there too: the link's start
 * would only ask for the sign-in again.
 */
export function cancelAccountInteraction(
  request: FastifyRequest,
  result: Extract<InteractionCancelResult, { readonly purpose: 'account' }>
): string {
  return result.request.device === undefined
    ? accountEndUrl(request.server, request, 'cancelled')
    : deviceEndUrl(request.server, request, 'cancelled');
}
