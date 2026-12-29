import type { RoundContext } from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

import { asksForSetUp } from './authorization-actions';
import { forcesLoginPrompt } from './consent';
import { resolveEnvironmentPolicy } from './environment-policy';
import type { InteractionState } from './interaction';
import type { RealmRow } from './request-realm';
import { isDangerousScope } from './step-up';

/**
 * WHEN A SIGN-IN MUST BE A NEW ONE (ADR-007 §2; ADR-017 Decision 8): what an
 * upstream provider is asked for, and what its answer must show. A session
 * the person has at the provider says who they are, not that they are here.
 *
 * These interactions need a sign-in that happens now:
 *
 * - an authorization request with `prompt=login` or `max_age`, or of a client
 *   whose every request asks for a login;
 * - one that asks for a scope the step-up holds to a recent sign-in, where
 *   the client's environment enforces it;
 * - one that asks for a set-up (`qauth_action`), or the sign-in to the account
 *   an upstream identity joins (#670);
 * - an account interaction on the way to the wallet link;
 * - a device's code entry that sent the browser back for a recent sign-in.
 */

/** How far a provider's clock may be from this server's, in milliseconds. */
export const PROVIDER_CLOCK_SKEW_MS = 60_000;

type SignInState = Extract<
  InteractionState,
  { readonly purpose: 'authorization' | 'account' }
>;

/** Whether the interaction's sign-in must be a new one. */
export async function needsNewSignIn(
  fastify: Pick<FastifyInstance, 'repositories'>,
  realm: RealmRow,
  state: SignInState
): Promise<boolean> {
  // The sign-in to the account to join; the provider's own proof before it
  // signs nobody in to that account.
  if (state.upstreamLink?.state === 'signing_in') return true;
  if (state.purpose === 'account') {
    return (
      state.request.returnTo !== undefined ||
      state.request.device?.newSignIn === true
    );
  }
  const { request } = state;
  if (
    request.prompt === 'login' ||
    request.max_age !== undefined ||
    asksForSetUp(request)
  ) {
    return true;
  }
  return clientNeedsNewSignIn(
    fastify,
    realm,
    request.client_id,
    request.scope ?? ''
  );
}

/** The client's part: its profile, and the scopes asked for. */
async function clientNeedsNewSignIn(
  fastify: Pick<FastifyInstance, 'repositories'>,
  realm: RealmRow,
  clientId: string,
  scope: string
): Promise<boolean> {
  const client = await fastify.repositories.oauthClients.findByClientId(
    realm.id,
    clientId
  );
  // Gone since the interaction started: the request is refused later on.
  if (client === undefined || client === null) return true;
  if (forcesLoginPrompt(client)) return true;
  if (!resolveEnvironmentPolicy(client, realm).agentStepUpEnforced)
    return false;
  return scope.split(' ').some(isDangerousScope);
}

/** The engine's flag for {@link needsNewSignIn}. */
export async function newSignInRoundOf(
  fastify: Pick<FastifyInstance, 'repositories'>,
  realm: RealmRow,
  state: SignInState
): Promise<Pick<RoundContext, 'newSignIn'>> {
  return (await needsNewSignIn(fastify, realm, state))
    ? { newSignIn: true }
    : {};
}

/**
 * Whether the provider showed that it signed the person in for this start:
 * the time it vouches for is not before the start nor after now, within the
 * clocks' tolerance.
 */
export function signedInSince(
  authenticatedAt: number | undefined,
  startedAt: number | undefined,
  now: number
): boolean {
  return (
    authenticatedAt !== undefined &&
    startedAt !== undefined &&
    authenticatedAt >= startedAt - PROVIDER_CLOCK_SKEW_MS &&
    authenticatedAt <= now + PROVIDER_CLOCK_SKEW_MS
  );
}
