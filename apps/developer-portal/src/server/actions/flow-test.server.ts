import { getRequest, setResponseHeader } from '@tanstack/react-start/server';

import type { FlowTestFailure } from '../../components/flow-test-errors';
import { authServerClient, type OAuthClient } from '../auth-server-client';
import { portalConfig } from '../config';
import {
  admitClient,
  createFlowTestConsole,
  developerApiOver,
  type FlowTestClient,
  type FlowTestConsole,
  type FlowTestDeveloperApi,
  type FlowTestExchangeAnswer,
  type FlowTestRealm,
  type FlowTestRunView,
  type FlowTestStartAnswer,
} from '../flow-test';
import { forwardedFor, withForwardedFor } from '../forwarded-for';
import { portalAuth } from '../portal-auth';
import { readAccessToken } from './session.server';

/**
 * Server-only half of the flow test console (#715): the TanStack Start
 * server functions' handlers, over the console's server (`../flow-test.ts`).
 * The developer's access token is read from the portal session here and
 * never reaches the browser; the developer API is called with it from this
 * server. Every answer is `no-store`.
 */

/** A client of the picker: what the page lists. */
export interface FlowTestPickerClient {
  readonly id: string;
  readonly name: string;
  readonly clientId: string;
  /** Its effective environment (ADR-008). */
  readonly environment: string;
}

/** The client the page has open, with whether it may run and what it may ask for. */
export interface FlowTestSelectedClient extends FlowTestPickerClient {
  readonly scopes: readonly string[];
  readonly authMethod: string;
  /** Whether the exchange will need a client secret pasted for the run. */
  readonly confidential: boolean;
  /** Whether it lists the console's redirect URI. */
  readonly redirectRegistered: boolean;
  /** Why it may not run, or `null` when it may. */
  readonly refusal: FlowTestFailure | null;
}

/** What the console's page shows. */
export type FlowTestConsoleView =
  | { readonly kind: 'unauthenticated' }
  /** The portal has no sign-in settings, so no callback and no realm. */
  | { readonly kind: 'not-set-up' }
  | { readonly kind: 'unavailable' }
  | {
      readonly kind: 'ready';
      readonly realm: FlowTestRealm;
      /** The other realm's portal (`PORTAL_TWIN_URL`), or `null`. */
      readonly twinUrl: string | null;
      /** The redirect URI a client lists for the console. */
      readonly callbackUrl: string;
      readonly clients: readonly FlowTestPickerClient[];
      /** The client asked for in the address, or `null`; `undefined` when it is not one of the developer's. */
      readonly selected: FlowTestSelectedClient | null | undefined;
      /** The session's run, or `null`. */
      readonly run: FlowTestRunView | null;
    };

let made: { readonly console: FlowTestConsole | undefined } | undefined;

/** The console's server, made on first use from the portal's sign-in: `undefined` without one. */
export function flowTestConsole(): FlowTestConsole | undefined {
  if (made === undefined) {
    const auth = portalAuth();
    made = {
      console:
        auth === undefined
          ? undefined
          : createFlowTestConsole({
              issuer: auth.settings.issuer,
              publicOrigin: auth.settings.publicOrigin,
              metadata: () => auth.metadata(),
              sessionId: (request) => auth.sessionId(request),
              fetch: withForwardedFor(),
            }),
    };
  }
  return made.console;
}

/** The developer API's two reads the console makes, with the developer's token. */
function developerApi(accessToken: string): FlowTestDeveloperApi {
  const xff = forwardedFor();
  return developerApiOver(
    (input, init) => fetch(input, init),
    portalConfig().AUTH_SERVER_URL,
    accessToken,
    xff === undefined ? {} : { 'x-forwarded-for': xff }
  );
}

/** The console's view of a client of the developer API's list. */
function flowTestClientOf(client: OAuthClient): FlowTestClient {
  return {
    id: client.id,
    clientId: client.clientId,
    name: client.name,
    redirectUris: client.redirectUris,
    scopes: client.scopes,
    grantTypes: client.grantTypes,
    responseTypes: client.responseTypes,
    tokenEndpointAuthMethod: client.tokenEndpointAuthMethod,
    enabled: client.enabled,
    suspended: client.suspended === true,
    environment: client.environment,
  };
}

/** The page: the realm, the developer's clients, the one asked for, and the session's run. */
export async function flowTestConsoleHandler({
  data,
}: {
  data: { client?: string | undefined };
}): Promise<FlowTestConsoleView> {
  setResponseHeader('Cache-Control', 'no-store');
  const accessToken = await readAccessToken();
  if (!accessToken) return { kind: 'unauthenticated' };
  const runner = flowTestConsole();
  const auth = portalAuth();
  if (runner === undefined || auth === undefined) return { kind: 'not-set-up' };

  const [realm, list, run] = await Promise.all([
    developerApi(accessToken).realm(),
    authServerClient.listClients(accessToken),
    runner.view(getRequest()),
  ]);
  if (!realm.ok && realm.reason === 'unauthenticated')
    return { kind: 'unauthenticated' };
  if (!list.ok && list.error.code === 'UNAUTHENTICATED')
    return { kind: 'unauthenticated' };
  if (!realm.ok || !list.ok) return { kind: 'unavailable' };

  const clients = list.data.clients;
  let selected: FlowTestSelectedClient | null | undefined = null;
  if (data.client !== undefined) {
    const found = clients.find((client) => client.id === data.client);
    if (found === undefined) {
      selected = undefined;
    } else {
      const client = flowTestClientOf(found);
      const refusal =
        realm.data.issuer === auth.settings.issuer
          ? admitClient(client, realm.data, runner.callbackUrl)
          : ({ stage: 'console', error: 'realm_mismatch' } as const);
      selected = {
        id: client.id,
        name: client.name,
        clientId: client.clientId,
        environment: client.environment,
        scopes: client.scopes,
        authMethod: client.tokenEndpointAuthMethod,
        confidential: client.tokenEndpointAuthMethod !== 'none',
        redirectRegistered: client.redirectUris.includes(runner.callbackUrl),
        refusal: refusal ?? null,
      };
    }
  }

  return {
    kind: 'ready',
    realm: realm.data,
    twinUrl:
      auth.settings.twinOrigin === undefined
        ? null
        : `${auth.settings.twinOrigin}/flow-test`,
    callbackUrl: runner.callbackUrl,
    clients: clients.map((client) => ({
      id: client.id,
      name: client.name,
      clientId: client.clientId,
      environment: client.environment,
    })),
    selected,
    run,
  };
}

/** Start a run: the console's server checks the client and the realm, and builds the request. */
export async function startFlowTestHandler({
  data,
}: {
  data: { clientId: string; scopes: string[] };
}): Promise<FlowTestStartAnswer> {
  setResponseHeader('Cache-Control', 'no-store');
  const accessToken = await readAccessToken();
  if (!accessToken) return { kind: 'unauthenticated' };
  const runner = flowTestConsole();
  if (runner === undefined) return { kind: 'unauthenticated' };
  return runner.start(getRequest(), developerApi(accessToken), data);
}

/**
 * Exchange the run's code. The secret arrives in this request's body, is
 * handed to the token request once, and is held nowhere after it.
 */
export async function exchangeFlowTestHandler({
  data,
}: {
  data: { secret?: string | undefined };
}): Promise<FlowTestExchangeAnswer> {
  setResponseHeader('Cache-Control', 'no-store');
  const accessToken = await readAccessToken();
  if (!accessToken) return { kind: 'unauthenticated' };
  const runner = flowTestConsole();
  if (runner === undefined) return { kind: 'unauthenticated' };
  return runner.exchange(getRequest(), developerApi(accessToken), data.secret);
}

/** Drop the session's run. */
export async function discardFlowTestHandler(): Promise<
  'discarded' | 'unauthenticated' | 'forbidden'
> {
  setResponseHeader('Cache-Control', 'no-store');
  const runner = flowTestConsole();
  if (runner === undefined) return 'unauthenticated';
  return runner.discard(getRequest());
}

/** `GET /flow-test/callback`: 404 on a portal with no sign-in, as the sign-in routes answer. */
export async function answerFlowTestCallback(
  request: Request
): Promise<Response> {
  const runner = flowTestConsole();
  if (runner === undefined) {
    return new Response('Sign-in is not set up on this portal.', {
      status: 404,
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
      },
    });
  }
  return runner.callback(request);
}
