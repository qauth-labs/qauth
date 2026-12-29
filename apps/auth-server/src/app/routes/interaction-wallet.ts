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
import {
  WALLET_LOGIN_STATUS_RATE_LIMIT,
  WALLET_LOGIN_STATUS_RATE_WINDOW_S,
} from '../constants';
import {
  accountCeremonies,
  engineClientIdOf,
} from '../helpers/account-interaction';
import { accountPoliciesOf } from '../helpers/account-policies';
import { sessionSignInTimeMs } from '../helpers/authorization-subject';
import { createBackgroundTasks } from '../helpers/background-tasks';
import { resolveBrowserSession } from '../helpers/browser-session';
import { isFreshSignIn } from '../helpers/fresh-sign-in';
import { startAccountInteraction } from '../helpers/interaction';
import {
  createInteractionEngines,
  requestRoundFlagsOf,
} from '../helpers/interaction-engines';
import { comesFromRealmOrigin } from '../helpers/realm-origin';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../helpers/realm-rate-limit';
import { buildRealmUrl } from '../helpers/realm-url';
import { requestRealm } from '../helpers/request-realm';
import { roundEnvironment } from '../helpers/round-limits';
import {
  csrfTokensEqual,
  readCookie,
  readWalletFlowBindings,
  WALLET_FLOW_COOKIE_NAME,
} from '../helpers/session-cookie';
import { recordSignIn } from '../helpers/sign-in-record';
import { sessionProvesStrongestFactor } from '../helpers/strongest-factor';
import { upstreamRoundContext } from '../helpers/upstream-sign-in';
import { settleWalletReturn } from '../helpers/wallet-interaction';
import {
  discardWalletPresentation,
  readWalletLoginFlow,
  type WalletLoginFlow,
} from '../helpers/wallet-login-flow';
import { resolveWalletLoginCapabilityIn } from '../helpers/wallet-login-request';
import { walletLinkStep, walletResultStep } from '../helpers/wallet-steps';
import {
  walletLinkConfirmPage,
  walletLinkedPage,
  walletReturnRefusalPage,
  walletSignedInPage,
} from '../helpers/wallet-ui';

/** The largest confirmation form: a 43-character token and a word. */
const LINK_CONFIRM_BODY_LIMIT = 1024;

/**
 * THE AUTH SERVER'S OWN SIDE OF THE WALLET CEREMONIES (#620; ADR-013, ADR-019
 * Decisions 5 and 6): two navigations and a form post under
 * `/interaction/v1-rc.0/wallet/` that need a cookie the ceremony app never sees.
 *
 * - `GET …/wallet/return`: where a wallet on this device brings the browser
 *   back.
 * - `POST …/wallet/link/confirm`: where the page that return shows for a link
 *   posts the person's answer.
 * - `GET …/wallet/link`: where a person starts adding a wallet credential to
 *   their account.
 *
 * None is an operation of the Interaction API: no ceremony page calls them, and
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
  const engines = createInteractionEngines(fastify, { tasks });
  const { mailer } = engines;

  /** Settle `held` in its interaction, a sign-in's proof through the realm's engine. */
  const settle = (
    request: FastifyRequest,
    reply: FastifyReply,
    held: Parameters<typeof settleWalletReturn>[3],
    confirmation?: Parameters<typeof settleWalletReturn>[6]
  ) => {
    const realm = requestRealm(request);
    const engine = engines.of(
      accountPoliciesOf(fastify, realm).requireVerifiedAccount
    );
    return engines.forRequest(request, () =>
      settleWalletReturn(
        fastify,
        request,
        reply,
        held,
        mailer,
        async (state, proof) =>
          engine.completeWallet(
            proof,
            upstreamRoundContext(request, state, {
              receivedAt: Date.now(),
              environment: await roundEnvironment(
                fastify,
                realm,
                engineClientIdOf(state)
              ),
              sendCode: engines.sendCode(request),
              ...requestRoundFlagsOf(
                state,
                state.upstreamLink?.state === 'signing_in'
              ),
            })
          ),
        confirmation
      )
    );
  };

  /** The one refusal page of the return leg and of the confirmation it shows. */
  const sendRefusal = (reply: FastifyReply) =>
    sendHtml(
      reply,
      walletReturnRefusalPage({
        cspNonce: reply.cspNonce.style,
        scriptNonce: reply.cspNonce.script,
        returnPath: WALLET_RETURN_PATH,
      })
    );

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
   * 4. Settle the flow in the interaction it is a step of
   *    (`settleWalletReturn`, #620): complete a sign-in, or ask about a link,
   *    through the ONE state machine of each. A flow with no interaction, which an earlier
   *    release's linking API started, is refused.
   *
   * ## Outcomes
   *
   * - Signed in: `200`, {@link walletSignedInPage}: go back to the tab where
   *   you started, with the interaction's page only as a secondary link. NOT a
   *   redirect: the wallet opened this leg in a new tab, and the original tab
   *   holds the OAuth client's `state` and PKCE verifier. It finds the
   *   interaction at `wallet_result` and goes on by itself.
   * - A credential to link: `200`, {@link walletLinkConfirmPage}, which shows it.
   *   This leg is a navigation and links nothing (ADR-013 as amended
   *   2026-12-26); the page's post does, below.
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
        description: `Same-device return leg of a wallet presentation (OID4VP 1.0 §8.2 / §14.2, HAIP 1.0 §5.1). The wallet redirects the browser here with the single-use Response Code (${MAX_OID4VP_RESPONSE_CODE_LENGTH} base64url characters) it received from the direct_post Response Endpoint; the code is spent first, then matched against the flows this browser holds, and the sign-in completes only in the browser and the interaction that started it. For a link, the page shows the presented credential and asks the person to confirm it; nothing is linked until its form is posted. Every refusal renders one identical page. Issues #405, #620.`,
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

      const refused = () => sendRefusal(reply);
      const { response_code: code } = request.query;

      // (1) Shape. Nothing has been looked up yet, and for a value that was not
      // minted here nothing will be.
      if (!isOid4vpResponseCode(code)) {
        fastify.log.warn(
          { ip: request.ip },
          'same-device return carried no well-formed code'
        );
        return refused();
      }

      // (2) Burn. The code is spent by this statement whatever follows; a code
      // of another realm's request is not matched, and so not spent (#489).
      const realm = requestRealm(request);
      const redeemed =
        await fastify.repositories.oid4vpRequestStates.redeemResponseCode(
          realm.id,
          hashOid4vpResponseCode(code)
        );
      if (redeemed === undefined) {
        fastify.log.warn(
          { ip: request.ip },
          'same-device return code was not redeemable'
        );
        return refused();
      }

      // (3) Bind. Among the flows THIS browser can prove it holds, the one the
      // code named, or nobody's.
      const candidate = await findHeldFlow(fastify, request, (held) =>
        csrfTokensEqual(held.stateHash, redeemed.stateHash)
      );
      if (candidate === null) {
        await discardWalletPresentation(fastify, redeemed.stateHash);
        fastify.log.warn(
          { ip: request.ip },
          'same-device return arrived in a foreign session'
        );
        return refused();
      }

      // (4) Complete it where it belongs.
      const { flow } = candidate;
      const settled = await settle(request, reply, candidate);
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
        case 'continues':
          return sendHtml(
            reply,
            walletSignedInPage({
              cspNonce: reply.cspNonce.style,
              scriptNonce: reply.cspNonce.script,
              continueTo: ceremonyPage(),
              returnPath: WALLET_RETURN_PATH,
              furtherStep: true,
            })
          );
        case 'linked':
          return sendLinkedPage(reply, settled.rebound);
        case 'confirm':
          return sendHtml(
            reply,
            walletLinkConfirmPage({
              cspNonce: reply.cspNonce.style,
              presented: settled.presented,
              token: settled.token,
              scrub: {
                scriptNonce: reply.cspNonce.script,
                returnPath: WALLET_RETURN_PATH,
              },
            })
          );
        case 'ended':
          return reply.redirect(ceremonyPage(), 303);
        default:
          return refused();
      }
    }
  );

  /**
   * The answer to the page a link's return leg shows ({@link
   * walletLinkConfirmPage}): the one request that links a presented credential.
   *
   * It must come from the realm origin and carry the token the page was given,
   * for a flow this browser holds the binder of. Then the flow is settled as on
   * the return leg, with the same checks of the interaction, the session and
   * its user, and the presentation is validated again.
   *
   * - Linked: `200`, {@link walletLinkedPage}. The original tab shows the same.
   * - Not linked, because the person cancelled or the link was refused: `303` to
   *   the interaction's page, which says how it ended.
   * - Everything else: the one refusal page, a malformed form included.
   */
  app.post(
    '/interaction/v1-rc.0/wallet/link/confirm',
    {
      schema: {
        description:
          'The answer to the page that shows the credential a wallet link would add: decision=link adds it to the signed-in account, decision=cancel drops it. Posted as a form from the realm origin, with the token the page carried, by the browser that started the link. A completed link renders a page that says so; one that was cancelled or refused gets 303 to the interaction’s ceremony page. Every other request gets the refusal page of the return leg.',
        tags: ['UI'],
        'x-qauth-stability': 'experimental',
        'x-qauth-errors': [413, 415, 429],
        consumes: ['application/x-www-form-urlencoded'],
        // Read in the handler, not refused here: a damaged form gets the one
        // refusal page, not a problem document.
        body: z
          .object({
            token: z.string().optional(),
            decision: z.string().optional().describe('`link` or `cancel`.'),
          })
          .nullish(),
      },
      attachValidation: true,
      bodyLimit: LINK_CONFIRM_BODY_LIMIT,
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

      const realm = requestRealm(request);
      const { token, decision } =
        request.validationError === undefined ? (request.body ?? {}) : {};
      if (
        !comesFromRealmOrigin(request.headers, realm, 'required') ||
        token === undefined ||
        (decision !== 'link' && decision !== 'cancel')
      ) {
        fastify.log.warn(
          { ip: request.ip },
          'wallet link confirmation was not its page’s form'
        );
        return sendRefusal(reply);
      }
      const candidate = await findHeldFlow(
        fastify,
        request,
        ({ linkConfirmToken }) =>
          linkConfirmToken !== undefined &&
          csrfTokensEqual(linkConfirmToken, token)
      );
      if (candidate === null) {
        fastify.log.warn(
          { ip: request.ip },
          'wallet link confirmation named no link in progress'
        );
        return sendRefusal(reply);
      }
      const settled = await settle(request, reply, candidate, {
        token,
        decision,
      });
      switch (settled.kind) {
        case 'linked':
          return sendLinkedPage(reply, settled.rebound);
        case 'ended':
          return reply.redirect(
            buildRealmUrl(
              realm,
              ceremonyPagePath(candidate.flow.interactionId as string)
            ),
            303
          );
        default:
          return sendRefusal(reply);
      }
    }
  );

  const ceremonies = accountCeremonies(fastify, tasks);

  /**
   * Start linking a wallet credential to the signed-in person's account (#238,
   * #620; ADR-009 §5). A signed-in browser gets `303` to the ceremony page of
   * a new account interaction at the `wallet_link` step, for its browser
   * session; a signed-out one, and one whose sign-in is over five minutes old
   * or did not prove the account's strongest factor (ADR-017 Decision 8,
   * #1507), signs in with that factor first and comes back here. Opening this
   * URL starts nothing at a wallet: the person confirms the link on the page.
   */
  app.get(
    '/interaction/v1-rc.0/wallet/link',
    {
      schema: {
        description:
          'Start adding a wallet credential to the signed-in account (#238, #620). A browser that signed in at most five minutes ago gets 303 to the ceremony page of a new interaction, which asks the person to confirm; a signed-out browser, or one whose sign-in is older or did not prove the account’s strongest factor, gets 303 to a sign-in that comes back here. The redirect carries the interaction id alone and sets the flow cookie.',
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
      if (
        session === null ||
        !isFreshSignIn(sessionSignInTimeMs(session), Date.now()) ||
        !(await sessionProvesStrongestFactor(
          fastify,
          requestRealm(request).id,
          session
        ))
      ) {
        return reply.redirect(
          await ceremonies.start(request, reply, {
            returnTo: WALLET_LINK_START_PATH,
          }),
          303
        );
      }
      const realm = requestRealm(request);
      const offered =
        (await resolveWalletLoginCapabilityIn(fastify, realm)) !== undefined;
      const started = await startAccountInteraction(request, reply, {
        request: { intent: 'wallet' },
        // A realm that takes no wallet credential now says so on the same page.
        step: offered
          ? walletLinkStep()
          : walletResultStep('link', 'unavailable'),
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
      return reply.redirect(
        buildRealmUrl(realm, ceremonyPagePath(started.id)),
        303
      );
    }
  );
}

function sendHtml(
  reply: FastifyReply,
  body: string,
  statusCode = 200
): FastifyReply {
  return reply
    .code(statusCode)
    .header('Content-Type', 'text/html; charset=utf-8')
    .send(body);
}

/** The page a completed link renders. */
function sendLinkedPage(reply: FastifyReply, rebound: boolean): FastifyReply {
  return sendHtml(
    reply,
    walletLinkedPage({
      cspNonce: reply.cspNonce.style,
      rebound,
      scrub: {
        scriptNonce: reply.cspNonce.script,
        returnPath: WALLET_RETURN_PATH,
      },
    })
  );
}

/**
 * Among the flows this browser holds a binding for, the one `named` picks, or
 * null (#405): the flow a spent Response Code named, by its `stateHash` (step 3
 * of the return route), or the link a confirmation is for, by its token.
 *
 * The join runs from the browser's side: the binder cookie names at most three
 * handles, each flow is read, and a flow is the candidate only if `named` says
 * so AND its stored binder matches the cookie's copy. Both comparisons are
 * timing-safe. The state hash is a public digest and the row already proved it,
 * but the two checks sit side by side and a reader should not have to work out
 * which of them is the secret; the binder IS the secret, and it is compared the
 * way the state machines compare it.
 *
 * Nothing here is written, and nothing here trusts the code beyond the one
 * value the repository returned for it. A browser holding several bindings can
 * only ever advance the flow that owns the code.
 */
async function findHeldFlow(
  fastify: FastifyInstance,
  request: FastifyRequest,
  named: (flow: WalletLoginFlow) => boolean
): Promise<{ handle: string; flow: WalletLoginFlow } | null> {
  const bindings = await readWalletFlowBindings(
    fastify,
    requestRealm(request).id,
    readCookie(request, WALLET_FLOW_COOKIE_NAME)
  );

  for (const binding of bindings) {
    const flow = await readWalletLoginFlow(fastify, binding.handle);
    if (flow === null) continue;
    if (!named(flow)) continue;
    if (!csrfTokensEqual(flow.binder, binding.binder)) continue;
    return { handle: binding.handle, flow };
  }

  return null;
}
