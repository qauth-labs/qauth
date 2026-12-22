import { type RoundContext, signInAuditEvent } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { ACCOUNT_STATUS_PATH, ceremonyPagePath } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { accountPoliciesOf } from './account-policies';
import { identifierPrefill, identifierStep } from './authorization-interaction';
import type { BackgroundTasks } from './background-tasks';
import { ceremonyErrorPageOf, ceremonyErrorPageUrl } from './ceremony-error-page';
import { continueDeviceEntryAfterSignIn, deviceEndUrl } from './device-entry';
import type { EngineMailer } from './engine-mail';
import { html, render } from './html';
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
import { recordSignIn, type SignInMethod } from './sign-in-record';
import { uiStylesheetLink } from './ui-assets';
import { finishHeldUpstreamLink } from './upstream-links';
import { upstreamProviderCatalog } from './upstream-providers';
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
 * {@link ACCOUNT_PAGES_ENGINE_CLIENT_ID}, which no client can hold, and every
 * round asks for a fresh sign-in: no password reset stands in for one, and
 * nobody registers. Each finishes at the fixed path its record names, the
 * start of the wallet link, or else at the page that says how it ended
 * ({@link accountEndUrl}): no app is waiting for the person, and the auth
 * server serves no account page (ADR-019 Decision 5).
 */

/**
 * The engine client id of an interaction's rounds: the request's client, or
 * none for an account interaction and for the start a mailed pass carries (#637).
 */
export function engineClientIdOf(
  state: Extract<
    InteractionState,
    { readonly purpose: 'authorization' | 'account' | 'mailed_pass' }
  >
): string {
  if (state.purpose === 'account') return ACCOUNT_PAGES_ENGINE_CLIENT_ID;
  if (state.purpose === 'mailed_pass') return MAILED_PASS_ENGINE_CLIENT_ID;
  return state.request.client_id;
}

/** What an account interaction's every round adds to the context: a fresh sign-in. */
export function accountRoundOf(): Pick<RoundContext, 'freshSignIn'> {
  return { freshSignIn: true };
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
   * beside it; otherwise, or with a `loginHint` (#1388), the identifier step,
   * the hint as its prefill, with the providers beside it.
   */
  const firstStep = async (
    request: FastifyRequest,
    reply: FastifyReply,
    realm: RealmRow,
    loginHint?: string
  ): Promise<{
    readonly step: InteractionStep;
    readonly personal: InteractionPersonalData;
    readonly signInTransaction?: StartAccountInteractionInput['signInTransaction'];
  }> => {
    if (fastify.passkeySignIn === true && loginHint === undefined) {
      const engine = engines();
      // The round limits' environment is the realm's: the page is no client.
      const environment = await roundEnvironment(fastify, realm, ACCOUNT_PAGES_ENGINE_CLIENT_ID);
      const result = await engine.forRequest(request, () =>
        engine.of(accountPoliciesOf(fastify, realm).requireVerifiedAccount).advance(null, null, {
          realm: { id: realm.id },
          client: { id: ACCOUNT_PAGES_ENGINE_CLIENT_ID },
          ...accountRoundOf(),
          receivedAt: Date.now(),
          ...ladderEndUserIp(request),
          environment,
          // As at the authorization endpoint's first round: the providers are
          // offered beside the passkey; the answer round starts the one picked.
          startUpstream: async () => {
            throw new Error('the first sign-in round starts no upstream provider');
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
    const providers = await upstreamProviderCatalog(fastify).offered(realm.id);
    return {
      step: identifierStep(providers),
      personal: identifierPrefill(loginHint),
    };
  };

  return Object.freeze({
    async start(request: FastifyRequest, reply: FastifyReply, ceremony: AccountCeremony) {
      const realm = requestRealm(request);
      const account: AccountRequest = {
        intent: 'sign_in',
        ...(ceremony.returnTo === undefined ? {} : { returnTo: ceremony.returnTo }),
        ...(ceremony.device === undefined ? {} : { device: ceremony.device }),
      };
      const started = await startAccountInteraction(request, reply, {
        request: account,
        ...(await firstStep(request, reply, realm, ceremony.loginHint)),
        ...(ceremony.secrets === undefined ? {} : { secrets: ceremony.secrets }),
      });
      return buildRealmUrl(realm, ceremonyPagePath(started.id));
    },
  });
}

/**
 * How an account ceremony with no app to go back to ended (#709), for the
 * page it ends on: `signed_in`, the browser is signed in; `closed`, the last
 * step said how it ended; `cancelled`, the person gave it up; `refused`, the
 * link that started it could no longer be used.
 */
export const ACCOUNT_RESULTS = ['signed_in', 'closed', 'cancelled', 'refused'] as const;

export type AccountResult = (typeof ACCOUNT_RESULTS)[number];

/**
 * The page an account ceremony ends on: the realm's ceremony error page with
 * `account_finished` and `result` when it names one, else the auth server's
 * own page ({@link answerAccountStatus}).
 */
export function accountEndUrl(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  request: FastifyRequest,
  result: AccountResult
): string {
  const realm = requestRealm(request);
  const errorPage = ceremonyErrorPageOf(fastify, realm);
  if (errorPage !== null) {
    return ceremonyErrorPageUrl(request, errorPage, 'account_finished', { result });
  }
  return buildRealmUrl(realm, `${ACCOUNT_STATUS_PATH}?result=${result}`);
}

/** What the auth server's own page says, by how the ceremony ended. */
const PAGES: Readonly<Record<AccountResult, { readonly title: string; readonly text: string }>> = {
  signed_in: {
    title: 'You are signed in',
    text: 'This browser is signed in. Go back to the app you want to use, or close this page.',
  },
  closed: {
    title: 'You are done here',
    text: 'You can close this page and go back to the app you came from.',
  },
  cancelled: {
    title: 'Nothing was changed',
    text: 'You stopped before the end. You can close this page, or open the link again to start over.',
  },
  refused: {
    title: 'This link can no longer be used',
    text: 'It expired, or it was used already. Nothing was changed. Ask for a new link if you still need one.',
  },
};

/**
 * The page an account ceremony ends on (`GET {@link ACCOUNT_STATUS_PATH}`):
 * what its `result` says, one of {@link ACCOUNT_RESULTS}; any other value, or
 * none, reads as `closed`, the page that claims nothing. The query is anyone's
 * to write, so the page changes nothing and shows nothing of it. A realm that
 * names its ceremony error page gets `303` to it with the same result.
 * Nothing is cached, and no `Referer` leaves it.
 */
export function answerAccountStatus(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  request: FastifyRequest,
  reply: FastifyReply,
  result: unknown
): FastifyReply {
  const ending: AccountResult =
    typeof result === 'string' && (ACCOUNT_RESULTS as readonly string[]).includes(result)
      ? (result as AccountResult)
      : 'closed';
  reply.header('Cache-Control', 'no-store');
  reply.header('Referrer-Policy', 'no-referrer');
  if (ceremonyErrorPageOf(fastify, requestRealm(request)) !== null) {
    return reply.redirect(accountEndUrl(fastify, request, ending), 303);
  }
  const { title, text } = PAGES[ending];
  const body = render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${title} — QAuth</title>
          ${uiStylesheetLink()}
        </head>
        <body>
          <main class="card">
            <h1>${title}</h1>
            <p>${text}</p>
          </main>
        </body>
      </html>`
  );
  reply.header('Content-Type', 'text/html; charset=utf-8');
  return reply.code(200).send(body);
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
  if (held.kind === 'refused') return continueAtStep(request, reply, result, held.step);
  // A sign-in the device code-entry page sent the browser through (#660):
  // the code entry it carries starts now, for the account it signed in.
  if (result.request.device !== undefined) {
    return continueDeviceEntryAfterSignIn(fastify, request, reply, result);
  }
  const { returnTo, intent } = result.request;
  if (returnTo !== undefined) return buildRealmUrl(realm, returnTo);
  return accountEndUrl(fastify, request, intent === 'wallet' ? 'closed' : 'signed_in');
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
