import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../config/env';
import { engineClientIdOf } from '../helpers/account-interaction';
import { accountPoliciesOf } from '../helpers/account-policies';
import { createBackgroundTasks } from '../helpers/background-tasks';
import {
  answerInteraction,
  type InteractionAnswerResult,
} from '../helpers/interaction';
import {
  createInteractionEngines,
  decisionOf,
} from '../helpers/interaction-engines';
import { InteractionExpiredError } from '../helpers/interaction-expired';
import { newSignInRoundOf } from '../helpers/new-sign-in';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../helpers/realm-rate-limit';
import { requestRealm } from '../helpers/request-realm';
import { roundEnvironment } from '../helpers/round-limits';
import { sendUpstreamErrorPage } from '../helpers/upstream-pages';
import {
  allowedUpstreamProvider,
  upstreamProviderCatalog,
} from '../helpers/upstream-providers';
import {
  auditUpstreamRefusal,
  ceremonyPageUrlOf,
  sendUpstreamWaitingPage,
  upstreamRoundContext,
  UpstreamSignInRefusal,
  type UpstreamStarted,
  upstreamStarter,
} from '../helpers/upstream-sign-in';

/**
 * THE START OF AN UPSTREAM PROVIDER AN AUTHORIZATION REQUEST ROUTES TO (#639):
 * `GET /interaction/v1-rc.0/upstream/<type>/start?interaction=<id>`
 * (`upstreamStartPath`), where the authorization endpoint sends a request that
 * names a provider (`qauth_upstream`, `qauth_link`) once it started the
 * interaction. The interaction's first round starts the provider (the engine
 * records it, the flow keeps its transaction bound to the flow cookie) and the
 * waiting page sends the browser on.
 *
 * Under the Interaction API's prefix, not `/ui/` (#709): the auth server
 * answers no `/ui/` path (ADR-019 Decision 5), and the proxy strips the flow
 * cookie this route needs there, as for the wallet routes
 * (`routes/interaction-wallet.ts`). A provider a person picks on the ceremony
 * page is started by the answer to its step, not here.
 *
 * The path is written out, not built from `UPSTREAM_START_PREFIX`, so the
 * docs site's endpoint-coverage guard sees it; `interaction-upstream.test.ts`
 * asks for it at `upstreamStartPath`.
 *
 * It changes nothing unless the request's realm has the provider on (hidden
 * or not), and is rate-limited as the authorization endpoint is.
 */
export default async function (fastify: FastifyInstance) {
  const catalog = upstreamProviderCatalog(fastify);
  // The engines are built on the first routed start, and their mail's
  // background tasks now: those register a hook, which Fastify refuses once
  // the server started.
  const tasks = createBackgroundTasks(fastify);
  let engines: ReturnType<typeof createInteractionEngines> | undefined;
  const enginesOf = () =>
    (engines ??= createInteractionEngines(fastify, { tasks }));
  const config = {
    surface: 'browser' as const,
    rateLimit: {
      max: (request: FastifyRequest) =>
        resolveRealmRateLimitMax(request.realm, {
          lenientMax: env.AUTHORIZE_RATE_LIMIT_LENIENT,
          strictMax: env.AUTHORIZE_RATE_LIMIT,
        }),
      timeWindow: env.AUTHORIZE_RATE_WINDOW * 1000,
      keyGenerator: realmRateLimitKey,
    },
  };
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.get(
    '/interaction/v1-rc.0/upstream/:type/start',
    {
      schema: {
        description:
          'Start the upstream provider `type` an authorization request routes to (#639), in the interaction the authorization endpoint started: the waiting page sends the browser to the provider.',
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400],
        params: z.object({ type: z.string().max(64) }),
        querystring: z.object({ interaction: z.string().max(64) }),
      },
      config,
    },
    async (request, reply) => {
      const receivedAt = Date.now();
      const realm = requestRealm(request);
      const interactionId = request.query.interaction;
      // As the realm allows it. The round below holds it to the client's own
      // policy too (#1511), once the interaction says which client it is for.
      const provider = await allowedUpstreamProvider(
        fastify,
        catalog,
        { realmId: realm.id },
        request.params.type
      );
      if (provider === undefined) {
        await auditUpstreamRefusal(request, 'upstream_unavailable');
        return sendUpstreamErrorPage(request, reply);
      }
      const engine = enginesOf().of(
        accountPoliciesOf(fastify, realm).requireVerifiedAccount
      );
      let started: UpstreamStarted | undefined;
      let wayBack: string | undefined;
      let result: InteractionAnswerResult;
      try {
        // The interaction's first round, which nobody has answered yet: the
        // engine starts the routed provider at once.
        result = await answerInteraction(
          request,
          reply,
          { id: interactionId, revision: 0 },
          async (state) => {
            if (
              state.purpose !== 'authorization' &&
              state.purpose !== 'account'
            ) {
              throw new UpstreamSignInRefusal('transaction_mismatch');
            }
            // A link the request asked for (#670) starts only the provider it
            // named, before the provider proved anyone.
            const link = state.upstreamLink;
            if (
              link !== undefined &&
              (link.state !== 'requested' ||
                link.provider !== provider.method.type)
            ) {
              throw new UpstreamSignInRefusal('transaction_mismatch');
            }
            wayBack = ceremonyPageUrlOf(realm, interactionId);
            const newSignIn = await newSignInRoundOf(fastify, realm, state);
            const round = await engine.advance(
              state.signInTransaction,
              null,
              upstreamRoundContext(request, state, {
                receivedAt,
                environment: await roundEnvironment(
                  fastify,
                  realm,
                  engineClientIdOf(state)
                ),
                ...newSignIn,
                upstreamRoute: provider.entry,
                startUpstream: upstreamStarter(
                  fastify,
                  request,
                  catalog,
                  {
                    interactionId,
                    revision: state.revision + 1,
                    newSignIn: newSignIn.newSignIn === true,
                  },
                  (start) => {
                    started = start;
                  }
                ),
              })
            );
            // The provider could not start: the engine audited it.
            if (round.kind !== 'upstream') {
              throw new UpstreamSignInRefusal(
                'upstream_unavailable',
                round.kind === 'step'
              );
            }
            return decisionOf(reply, round, receivedAt);
          }
        );
      } catch (error) {
        if (error instanceof UpstreamSignInRefusal) {
          if (!error.audited) await auditUpstreamRefusal(request, error.reason);
          return sendUpstreamErrorPage(request, reply, wayBack);
        }
        if (error instanceof InteractionExpiredError) {
          await auditUpstreamRefusal(request, 'interaction_expired');
          return sendUpstreamErrorPage(request, reply);
        }
        throw error;
      }
      if (
        result.kind !== 'step' ||
        started === undefined ||
        wayBack === undefined
      ) {
        // Started already (a reload of the waiting page), or the interaction
        // moved on: the person starts again.
        await auditUpstreamRefusal(request, 'interaction_expired');
        return sendUpstreamErrorPage(request, reply, wayBack);
      }
      return sendUpstreamWaitingPage(reply, started, wayBack);
    }
  );
}
