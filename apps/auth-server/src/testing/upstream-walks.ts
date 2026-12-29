import { randomUUID } from 'node:crypto';

import type { FakeProvider } from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import {
  createFakeProvider,
  type FakeSignIn,
  sealUpstreamOidcConfig,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { expect } from 'vitest';

import { type CookieJar, decodeHtmlEntities, pkcePair } from './e2e-harness';
import { fakeProviderEgress } from './fake-provider-egress';
import type { AtPage, FlowBrowser } from './flow-browser';
import { leavePageTarget } from './leave-page';

/**
 * TEST SUPPORT — the upstream providers of a flow test: a fake OpenID Provider the server reaches through
 * its egress client, the realm's rows that name it, and a person who goes there and comes back.
 */

const ISSUER = 'https://idp.example.org';
/** An issuer nothing answers at. */
export const GONE = 'https://gone.example.org';
const SECRET = 'an-upstream-client-secret-of-some-length-0042';

export const REDIRECT_URI = 'https://client.example.com/callback';
export const STATE = 'upstream-walk';

/** A person at the provider whom no walk had before. */
export const newPerson = (
  claims: Readonly<Record<string, unknown>> = {}
): FakeSignIn => {
  const sub = `walk-${randomUUID()}`;
  return {
    sub,
    claims: {
      email: `${sub}@example.test`,
      email_verified: true,
      name: 'Ada',
      ...claims,
    },
  };
};

/** A sign-in started at a provider. */
export interface AtProvider {
  readonly jar: CookieJar;
  readonly type: string;
  /** The interaction it comes back to. */
  readonly id: string;
  /** The provider's authorization request. */
  readonly request: URL;
}

export interface ProviderSettings {
  readonly listed?: boolean;
  readonly marksVerified?: boolean;
  readonly issuer?: string;
}

/** The fake provider, made before the server whose egress reaches it. */
export async function fakeUpstream() {
  const provider = await createFakeProvider({ issuer: ISSUER });
  return { provider, egressClientFactory: fakeProviderEgress([provider]) };
}

export function upstreamWalks(
  app: FastifyInstance,
  browser: FlowBrowser,
  provider: FakeProvider,
  { origin, realmId }: { readonly origin: string; readonly realmId: string }
) {
  /** One more provider of the realm, and its type. */
  async function newProvider({
    listed = false,
    marksVerified = true,
    issuer = provider.issuer,
  }: ProviderSettings = {}): Promise<string> {
    const type = `oidc_w${randomUUID().slice(0, 8)}`;
    provider.register({
      clientId: type,
      method: 'client_secret_basic',
      clientSecret: SECRET,
      redirectUris: [`${origin}/upstream/${type}/callback`],
    });
    await app.repositories.realmUpstreamProviders.create({
      realmId,
      type,
      displayName: `Provider ${type}`,
      displayOrder: 0,
      hidden: !listed,
      enabled: true,
      marksVerified,
      config: await sealUpstreamOidcConfig(
        app.signer,
        { realmId, providerId: type, caller: 'api' },
        {
          issuer,
          clientId: type,
          clientAuthentication: {
            method: 'client_secret_basic',
            clientSecret: SECRET,
          },
        }
      ),
    });
    return type;
  }

  /** The parameters `person` comes back from the provider with. */
  function signedInAt(
    { request }: AtProvider,
    person: FakeSignIn
  ): Record<string, string> {
    const answered = provider.authorize(request, person);
    expect(answered['error']).toBeUndefined();
    return answered;
  }
  const comesBack = (
    at: Pick<AtProvider, 'type'>,
    jar: CookieJar,
    answered: Readonly<Record<string, string>>
  ) =>
    browser.get(
      jar,
      `/upstream/${at.type}/callback?${new URLSearchParams(answered)}`
    );

  return {
    newProvider,
    /** An operator turns the provider off. */
    async turnOff(type: string): Promise<void> {
      await app.dbPool.query(
        'UPDATE realm_upstream_providers SET enabled = false WHERE realm_id = $1 AND type = $2',
        [realmId, type]
      );
    },

    authorize: (
      jar: CookieJar,
      clientId: string,
      extra: Readonly<Record<string, string>> = {}
    ) =>
      browser.get(
        jar,
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: REDIRECT_URI,
          scope: 'openid email',
          state: STATE,
          code_challenge: pkcePair().challenge,
          code_challenge_method: 'S256',
          ...extra,
        })}`
      ),

    /** Follows a routed request to the waiting page, which leads to the provider. */
    async startRouted(
      jar: CookieJar,
      type: string,
      routed: LightMyRequestResponse
    ): Promise<AtProvider> {
      const start = new URL(String(routed.headers['location']), origin);
      expect(start.pathname, routed.body).toBe(
        `/interaction/v1-rc.0/upstream/${type}/start`
      );
      const page = await browser.get(jar, `${start.pathname}${start.search}`);
      const link = /<a class="alt-action" href="([^"]+)"/.exec(page.body)?.[1];
      return {
        jar,
        type,
        id: defined(start.searchParams.get('interaction') ?? undefined),
        request: new URL(decodeHtmlEntities(defined(link))),
      };
    },

    /** Presses the provider's button on the sign-in's page. */
    async pick(at: AtPage, type: string): Promise<AtProvider> {
      const picked = await browser.answerAs(at, stepUrn('upstream'), {
        provider: type,
      });
      return {
        jar: at.jar,
        type,
        id: at.id,
        request: new URL(leavePageTarget(picked)),
      };
    },

    signedInAt,
    comesBack,
    /** Signs `person` in at the provider, and comes back in the same browser. */
    returnsAs: (at: AtProvider, person: FakeSignIn) =>
      comesBack(at, at.jar, signedInAt(at, person)),
    /** Comes back with an error of the provider. */
    returnsWith: (at: AtProvider, error: string) =>
      comesBack(at, at.jar, {
        error,
        state: at.request.searchParams.get('state') ?? '',
        iss: provider.issuer,
      }),

    /** The credential that holds a person's identity at the provider. */
    credentialOf: (type: string, { sub }: FakeSignIn) =>
      app.repositories.userCredentials.findByRealmProviderSub(
        realmId,
        type,
        sub
      ),

    /** Gives an account, a new one unless named, the person's identity at the provider. */
    async hold(
      type: string,
      { sub }: FakeSignIn,
      {
        userId,
        iss = provider.issuer,
        verified = true,
      }: { userId?: string; iss?: string; verified?: boolean } = {}
    ): Promise<string> {
      const identity = {
        providerType: type,
        externalSub: sub,
        credentialData: { kind: 'upstream', iss, verified },
      };
      if (userId === undefined) {
        return (await app.repositories.users.create({ realmId }, identity)).id;
      }
      await app.repositories.userCredentials.create({
        userId,
        realmId,
        ...identity,
      });
      return userId;
    },
  };
}
