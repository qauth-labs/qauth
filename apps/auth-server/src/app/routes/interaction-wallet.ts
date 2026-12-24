import {
  hashOid4vpResponseCode,
  isOid4vpResponseCode,
  MAX_OID4VP_RESPONSE_CODE_LENGTH,
} from '@qauth-labs/fastify-plugin-federation';
import {
  ceremonyPagePath,
  WALLET_LINK_START_PATH,
  WALLET_RETURN_PATH,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../config/env';
import { WALLET_LOGIN_STATUS_RATE_LIMIT, WALLET_LOGIN_STATUS_RATE_WINDOW_S } from '../constants';
import { accountCeremonies } from '../helpers/account-interaction';
import { createBackgroundTasks } from '../helpers/background-tasks';
import { resolveBrowserSession } from '../helpers/browser-session';
import { createEngineMailer, type EngineMailer } from '../helpers/engine-mail';
import { isFreshSignIn } from '../helpers/fresh-sign-in';
import { startAccountInteraction } from '../helpers/interaction';
import { realmRateLimitKey, resolveRealmRateLimitMax } from '../helpers/realm-rate-limit';
import { buildRealmUrl } from '../helpers/realm-url';
import { requestRealm } from '../helpers/request-realm';
import {
  csrfTokensEqual,
  readCookie,
  readWalletFlowBindings,
  WALLET_FLOW_COOKIE_NAME,
} from '../helpers/session-cookie';
import { recordSignIn } from '../helpers/sign-in-record';
import { linkReturnUser, settleWalletReturn } from '../helpers/wallet-interaction';
import {
  advanceWalletLinkFlow,
  WALLET_LINK_CONFLICT,
  WALLET_LINK_REFUSAL,
} from '../helpers/wallet-link-flow';
import {
  discardWalletPresentation,
  readWalletLoginFlow,
  type WalletLoginFlow,
} from '../helpers/wallet-login-flow';
import { resolveWalletLoginCapabilityIn } from '../helpers/wallet-login-request';
import { walletLinkStep, walletResultStep } from '../helpers/wallet-steps';
import {
  WALLET_LINK_CONFLICT_TITLE,
  WALLET_LINK_REJECTED_TITLE,
  walletLinkedPage,
  walletLinkTerminalPage,
  walletReturnRefusalPage,
  walletSignedInPage,
} from '../helpers/wallet-ui';

/**
 * THE AUTH SERVER'S OWN SIDE OF THE WALLET CEREMONIES (#620; ADR-013, ADR-019
 * Decisions 5 and 6): two navigations under `/interaction/v1-rc.0/wallet/` that
 * need a cookie the ceremony app never sees.
 *
 * - `GET …/wallet/return`: where a wallet on this device brings the browser
 *   back.
 * - `GET …/wallet/link`: where a person starts adding a wallet credential to
 *   their account.
 *
 * Neither is an operation of the Interaction API: no page calls them, and
 * their answers are pages and redirects. They stand under its prefix because
 * the reference proxy sends that prefix to the auth server with its cookies,
 * while everything under `/ui/` goes to the ceremony app without them.
 *
 * No route is registered unless `WALLET_FEDERATION_ENABLED` is on: a default
 * deployment answers `404`.
 */
export default async function (fastify: FastifyInstance) {
  if (!env.WALLET_FEDERATION_ENABLED) return;

  const app = fastify.withTypeProvider<ZodTypeProvider>();
  // The engines' mail registers a hook, so its tasks are made here.
  const tasks = createBackgroundTasks(fastify);
  const mailer = createEngineMailer(fastify, tasks);

  /**
   * The same-device RETURN LEG (#405, ADR-013 D5): where a wallet on this
   * device brings the browser back, carrying the Response Code the Response
   * Endpoint handed it (OID4VP 1.0 §8.2, §13.3 step 7; HAIP 1.0 §5.1 "Wallets
   * MUST follow the redirect to redirect_uri").
   *
   * Every response is `Cache-Control: no-store` and `Referrer-Policy:
   * no-referrer`, set before any branch: the request URL carries a bearer
   * secret, and neither a cache nor a `Referer` on an outbound link may keep
   * it.
   *
   * ## Order: shape, BURN, then bind
   *
   * 1. Shape-check the code (`isOid4vpResponseCode`, exactly 43 base64url
   *    characters). Anything else is the refusal page, nothing touched. The
   *    querystring schema has no `.max()` deliberately: a `400` for an
   *    over-long or missing value would be a SECOND refusal shape, and this
   *    route has exactly one. The regex is anchored and linear, so an
   *    over-long value costs one pass and no database round trip.
   * 2. `redeemResponseCode(sha256(code))`: ONE guarded `UPDATE` that SPENDS
   *    the code whatever happens next. `undefined` (unknown, expired,
   *    replayed, cross-device) is the refusal page. This runs BEFORE the
   *    browser is asked anything, and that order is the security property: a
   *    code that lands anywhere is dead everywhere.
   * 3. Among the flows this browser's binder cookie names (at most three),
   *    select the one whose `stateHash` is the one the code named AND whose
   *    stored binder matches the cookie's, timing-safely. None is a FOREIGN
   *    LANDING: the wallet opened a different browser than the flow started
   *    in, an in-app browser with its own cookie jar, a private window, or an
   *    attacker replaying a code from a log. OID4VP §14.2 concedes the
   *    technique cannot serve that case, and HAIP §5.1 says what to do:
   *    "reject presentations if […] the redirect back arrives in a different
   *    user session". So the parked bytes go, the signal becomes
   *    `return_rejected`, and the page is the refusal.
   * 4. Complete the flow in the interaction it is a step of
   *    (`settleWalletReturn`, #620): a sign-in or a link, through the ONE
   *    state machine of each. A link `/auth/link/wallet` started has no
   *    interaction and is completed by {@link completeApiLinkReturn}.
   *
   * ## Outcomes
   *
   * - Signed in: `200`, {@link walletSignedInPage}: go back to the tab where
   *   you started, with the interaction's page only as a secondary link. NOT a
   *   redirect: the wallet opened this leg in a new tab, and the original tab
   *   holds the OAuth client's `state` and PKCE verifier. It finds the
   *   interaction at `wallet_result` and goes on by itself.
   * - Linked: `200`, {@link walletLinkedPage}. The original tab shows the same.
   * - Ended without either, such as a wallet that declined: `303` to the
   *   interaction's page, which says how. The browser holds the interaction,
   *   so nothing is told to anyone else.
   * - Everything else: the one refusal page.
   *
   * ## One refusal page
   *
   * Steps 1 to 3 and a flow this browser may not finish render ONE
   * byte-identical page ({@link walletReturnRefusalPage}): HTTP 200 (in-app
   * browsers decorate non-2xx navigations) and no "Try again" (a new flow in
   * the wrong cookie jar is a trap). The reason is logged server-side only; NO
   * event is recorded for it, since an event per junk landing would be a write
   * primitive for anyone with a URL; and nothing of the request is echoed. The
   * pages carry a nonced `history.replaceState` that scrubs the already spent
   * code from the address bar.
   */
  app.get(
    '/interaction/v1-rc.0/wallet/return',
    {
      schema: {
        description: `Same-device return leg of a wallet presentation (OID4VP 1.0 §8.2 / §14.2, HAIP 1.0 §5.1). The wallet redirects the browser here with the single-use Response Code (${MAX_OID4VP_RESPONSE_CODE_LENGTH} base64url characters) it received from the direct_post Response Endpoint; the code is spent first, then matched against the flows this browser holds, and the sign-in or the link completes only in the browser and the interaction that started it. Every refusal renders one identical page. Issues #405, #620.`,
        tags: ['UI'],
        'x-qauth-stability': 'experimental',
        querystring: z.object({
          response_code: z.string().optional(),
        }),
      },
      config: {
        surface: 'browser',
        rateLimit: {
          max: WALLET_LOGIN_STATUS_RATE_LIMIT,
          timeWindow: WALLET_LOGIN_STATUS_RATE_WINDOW_S * 1000,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      reply.header('Cache-Control', 'no-store');
      reply.header('Referrer-Policy', 'no-referrer');

      const refused = () =>
        sendHtml(
          reply,
          walletReturnRefusalPage({
            cspNonce: reply.cspNonce.style,
            scriptNonce: reply.cspNonce.script,
            returnPath: WALLET_RETURN_PATH,
          })
        );
      const { response_code: code } = request.query;

      // (1) Shape. Nothing has been looked up yet, and for a value that was not
      // minted here nothing will be.
      if (!isOid4vpResponseCode(code)) {
        fastify.log.warn({ ip: request.ip }, 'same-device return carried no well-formed code');
        return refused();
      }

      // (2) Burn. The code is spent by this statement whatever follows; a code
      // of another realm's request is not matched, and so not spent (#489).
      const realm = requestRealm(request);
      const redeemed = await fastify.repositories.oid4vpRequestStates.redeemResponseCode(
        realm.id,
        hashOid4vpResponseCode(code)
      );
      if (redeemed === undefined) {
        fastify.log.warn({ ip: request.ip }, 'same-device return code was not redeemable');
        return refused();
      }

      // (3) Bind. Among the flows THIS browser can prove it holds, the one the
      // code named, or nobody's.
      const candidate = await findReturningFlow(fastify, request, redeemed.stateHash);
      if (candidate === null) {
        await discardWalletPresentation(fastify, redeemed.stateHash);
        fastify.log.warn({ ip: request.ip }, 'same-device return arrived in a foreign session');
        return refused();
      }

      // (4) Complete it where it belongs.
      const { flow } = candidate;
      if (flow.mode === 'link' && flow.interactionId === undefined) {
        return completeApiLinkReturn(fastify, request, reply, candidate, mailer, refused);
      }
      const settled = await settleWalletReturn(fastify, request, reply, candidate, mailer);
      const ceremonyPage = () =>
        buildRealmUrl(realm, ceremonyPagePath(flow.interactionId as string));
      switch (settled.kind) {
        case 'signed_in':
          await recordSignIn(fastify, request, reply, {
            realmId: realm.id,
            transaction: settled.transaction,
            clientId: settled.clientId,
            how: { method: 'wallet', verifierProfile: settled.verifierProfile },
            mailer,
          });
          return sendHtml(
            reply,
            walletSignedInPage({
              cspNonce: reply.cspNonce.style,
              scriptNonce: reply.cspNonce.script,
              continueTo: ceremonyPage(),
              returnPath: WALLET_RETURN_PATH,
            })
          );
        case 'linked':
          return sendLinkedPage(reply, settled.rebound);
        case 'ended':
          return reply.redirect(ceremonyPage(), 303);
        default:
          return refused();
      }
    }
  );

  const ceremonies = accountCeremonies(fastify, tasks);

  /**
   * Start linking a wallet credential to the signed-in person's account (#238,
   * #620; ADR-009 §5). A signed-in browser gets `303` to the ceremony page of
   * a new account interaction at the `wallet_link` step, for its browser
   * session; a signed-out one, and one whose sign-in is over five minutes old
   * (ADR-017 Decision 8, #1507), signs in first and comes back here. Opening this
   * URL starts nothing at a wallet: the person confirms the link on the page.
   */
  app.get(
    '/interaction/v1-rc.0/wallet/link',
    {
      schema: {
        description:
          'Start adding a wallet credential to the signed-in account (#238, #620). A browser that signed in at most five minutes ago gets 303 to the ceremony page of a new interaction, which asks the person to confirm; a signed-out browser, or one whose sign-in is older, gets 303 to a sign-in that comes back here. The redirect carries the interaction id alone and sets the flow cookie.',
        tags: ['UI'],
        'x-qauth-stability': 'experimental',
        'x-qauth-errors': [429],
      },
      config: {
        surface: 'browser',
        rateLimit: {
          max: (request: FastifyRequest) =>
            resolveRealmRateLimitMax(request.realm, {
              lenientMax: env.AUTHORIZE_RATE_LIMIT_LENIENT,
              strictMax: env.AUTHORIZE_RATE_LIMIT,
            }),
          timeWindow: env.AUTHORIZE_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      reply.header('Cache-Control', 'no-store');
      reply.header('Referrer-Policy', 'no-referrer');
      const session = await resolveBrowserSession(fastify, request, reply);
      if (session === null || !isFreshSignIn(session.authTime, Date.now())) {
        return reply.redirect(
          await ceremonies.start(request, reply, { returnTo: WALLET_LINK_START_PATH }),
          303
        );
      }
      const realm = requestRealm(request);
      const offered = (await resolveWalletLoginCapabilityIn(fastify, realm)) !== undefined;
      const started = await startAccountInteraction(request, reply, {
        request: { intent: 'wallet' },
        // A realm that takes no wallet credential now says so on the same page.
        step: offered ? walletLinkStep() : walletResultStep('link', 'unavailable'),
        // The link is for this session: nobody signs in, and no answer after
        // it ended goes on (#963).
        transaction: {
          userId: session.userId,
          sid: session.sid,
          authTime: session.authTime,
          amr: [],
        },
        carriedSession: { userId: session.userId, sid: session.sid },
      });
      return reply.redirect(buildRealmUrl(realm, ceremonyPagePath(started.id)), 303);
    }
  );
}

function sendHtml(reply: FastifyReply, body: string, statusCode = 200): FastifyReply {
  return reply.code(statusCode).header('Content-Type', 'text/html; charset=utf-8').send(body);
}

/** The page a completed link renders, on the return leg's URL. */
function sendLinkedPage(reply: FastifyReply, rebound: boolean): FastifyReply {
  return sendHtml(
    reply,
    walletLinkedPage({
      cspNonce: reply.cspNonce.style,
      rebound,
      scrub: { scriptNonce: reply.cspNonce.script, returnPath: WALLET_RETURN_PATH },
    })
  );
}

/**
 * Among the flows this browser holds a binding for, the one a spent Response
 * Code named, or null (#405, step 3 of the return route).
 *
 * The join runs from the browser's side: the binder cookie names at most three
 * handles, each flow is read, and a flow is the candidate only if its
 * `stateHash` is the one the code resolved to AND its stored binder matches the
 * cookie's copy. Both comparisons are timing-safe. The state hash is a public
 * digest and the row already proved it, but the two checks sit side by side and
 * a reader should not have to work out which of them is the secret; the binder
 * IS the secret, and it is compared the way the state machines compare it.
 *
 * Nothing here is written, and nothing here trusts the code beyond the one
 * value the repository returned for it. A browser holding several bindings can
 * only ever advance the flow that owns the code.
 */
async function findReturningFlow(
  fastify: FastifyInstance,
  request: FastifyRequest,
  stateHash: string
): Promise<{ handle: string; flow: WalletLoginFlow } | null> {
  const bindings = await readWalletFlowBindings(
    fastify,
    requestRealm(request).id,
    readCookie(request, WALLET_FLOW_COOKIE_NAME)
  );

  for (const binding of bindings) {
    const flow = await readWalletLoginFlow(fastify, binding.handle);
    if (flow === null) continue;
    if (!csrfTokensEqual(flow.stateHash, stateHash)) continue;
    if (!csrfTokensEqual(flow.binder, binding.binder)) continue;
    return { handle: binding.handle, flow };
  }

  return null;
}

/**
 * The return leg of a link `/auth/link/wallet` started (#405, ADR-013 D5 step
 * 4): the application's own page waits for it, and there is no interaction.
 *
 * The code is spent, and the flow is one THIS browser holds the binder for.
 * What is left is what the API's poll checks on every tick, a live session of
 * the user the flow was started by; a return without it is a foreign landing
 * (`linkReturnUser`), so the parked bytes go and the page is the refusal. The
 * link machine then applies its own gates, links the credential and leaves the
 * done-marker the application's next poll reads.
 *
 * `linked` is {@link walletLinkedPage}; `conflict` is a `409` and `rejected` a
 * `401`, each with the linking surface's own terminal page.
 */
async function completeApiLinkReturn(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  candidate: { handle: string; flow: WalletLoginFlow },
  mailer: EngineMailer,
  refused: () => FastifyReply
): Promise<FastifyReply> {
  const userId = await linkReturnUser(fastify, request, reply, candidate.flow);
  if (userId === undefined) {
    await discardWalletPresentation(fastify, candidate.flow.stateHash);
    fastify.log.warn(
      { ip: request.ip },
      'same-device return for a wallet LINK flow arrived without the session that started it'
    );
    return refused();
  }

  const outcome = await advanceWalletLinkFlow(fastify, request, reply, candidate.handle, userId, {
    via: 'return',
    mailer,
  });
  switch (outcome.status) {
    case 'linked':
      return sendLinkedPage(reply, outcome.rebound);
    case 'conflict':
      return sendHtml(
        reply,
        walletLinkTerminalPage({
          cspNonce: reply.cspNonce.style,
          title: WALLET_LINK_CONFLICT_TITLE,
          message: WALLET_LINK_CONFLICT,
        }),
        409
      );
    case 'rejected':
      return sendHtml(
        reply,
        walletLinkTerminalPage({
          cspNonce: reply.cspNonce.style,
          title: WALLET_LINK_REJECTED_TITLE,
          message: WALLET_LINK_REFUSAL,
        }),
        401
      );
    default:
      return refused();
  }
}
