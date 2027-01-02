import {
  createMemorySessionStore,
  type FetchLike,
  type SessionStore,
} from '@qauth-labs/node';

import { createConsoleAuth } from '../server/console-auth';
import { readConsoleSettings } from '../server/settings';
import { createStepUp } from '../server/step-up';
import {
  createClientKeyPair,
  createFakeOperatorRealm,
  type FakeOperatorRealm,
  type FakeOperatorRealmOptions,
} from './fake-operator-realm';
import { CONSOLE_ORIGIN, createTestApp, type TestApp } from './render';

/** The fake realm's issuer in the tests. */
export const TEST_ISSUER = 'https://operator.example';
/** The fake admin API's base URL in the tests. */
export const TEST_ADMIN_API_URL = 'https://admin-api.example';
/** The console's session secret in the tests. */
export const TEST_SESSION_SECRET =
  'a test session secret of the admin console, 48 chars';

/** A browser of the console: it keeps the cookies it is given, as a browser does. */
export interface TestBrowser {
  /** One request from the browser: its cookies sent, the answer's kept. Redirects are not followed. */
  fetch(path: string, init?: RequestInit): Promise<Response>;
  /** The cookies the browser holds, by name. */
  readonly cookies: Map<string, string>;
  /** Every `Set-Cookie` the console sent the browser. */
  readonly setCookies: string[];
  /** Sign in at the fake realm, as `GET /auth/login` starts it; answers the callback's response. */
  signIn(path?: string): Promise<Response>;
}

export interface SignedInApp {
  readonly app: TestApp;
  readonly realm: FakeOperatorRealm;
  readonly browser: TestBrowser;
  /** Where the console keeps its sessions. */
  readonly store: SessionStore;
  /** Another browser on the same console, with no cookie, at `address` when one is given. */
  newBrowser(address?: string): TestBrowser;
}

/**
 * The console signing admins in to a fake operator realm (`fake-operator-realm.ts`),
 * through its real sign-in, its sessions and both SDKs. Nothing is signed in
 * until `browser.signIn()`.
 */
export async function createSignedInApp(
  options: Partial<
    Pick<
      FakeOperatorRealmOptions,
      | 'operator'
      | 'tenantGrantOnly'
      | 'twoAdmin'
      | 'eligibleApprovers'
      | 'realmPageSize'
      | 'simpleMode'
      | 'authorityTree'
      | 'viewer'
    >
  > & {
    /** The most requests one admin keeps waiting for approvals. */
    readonly maxWaitingPerAdmin?: number;
    /** The way to the realm, where a test has it answer otherwise. */
    readonly between?: (toRealm: FetchLike) => FetchLike;
  } = {}
): Promise<SignedInApp> {
  const { privateJwk, publicJwk } = await createClientKeyPair();
  const { maxWaitingPerAdmin, between, ...realmOptions } = options;
  const realm = await createFakeOperatorRealm({
    issuer: TEST_ISSUER,
    adminApiUrl: TEST_ADMIN_API_URL,
    clientKey: publicJwk,
    ...realmOptions,
  });
  const settings = readConsoleSettings(
    {
      sessionSecret: TEST_SESSION_SECRET,
      issuer: TEST_ISSUER,
      clientId: undefined,
      clientKeyFile: '/run/secrets/admin-console-client-key.json',
      realmId: realm.realmId,
      publicUrl: CONSOLE_ORIGIN,
      hstsEnabled: undefined,
      hstsMaxAge: undefined,
      adminApiUrl: TEST_ADMIN_API_URL,
    },
    () => JSON.stringify(privateJwk)
  );
  if (settings === undefined)
    throw new Error('the test settings set sign-in up');
  const store = createMemorySessionStore();
  const toRealm = between?.(realm.fetch) ?? realm.fetch;
  const app = createTestApp({
    auth: (log) => createConsoleAuth({ settings, log, fetch: toRealm, store }),
    stepUp: createStepUp({
      waitMs: 200,
      pollMs: 20,
      ...(maxWaitingPerAdmin === undefined ? {} : { maxWaitingPerAdmin }),
    }),
  });

  function newBrowser(address?: string): TestBrowser {
    const cookies = new Map<string, string>();
    const setCookies: string[] = [];
    const browser: TestBrowser = {
      cookies,
      setCookies,
      async fetch(path, init = {}) {
        const headers = new Headers(init.headers);
        if (cookies.size > 0) {
          headers.set(
            'cookie',
            [...cookies].map(([name, value]) => `${name}=${value}`).join('; ')
          );
        }
        const response = await app.fetch(path, { ...init, headers }, address);
        for (const cookie of response.headers.getSetCookie()) {
          setCookies.push(cookie);
          const [pair = '', ...attributes] = cookie.split(';');
          const at = pair.indexOf('=');
          const name = pair.slice(0, at).trim();
          const value = pair.slice(at + 1).trim();
          const expired = attributes.some((attribute) =>
            /^\s*max-age=0\s*$/i.test(attribute)
          );
          if (expired || value === '') cookies.delete(name);
          else cookies.set(name, value);
        }
        return response;
      },
      async signIn(path = '/auth/login') {
        const start = await browser.fetch(path);
        const location = start.headers.get('location');
        if (start.status !== 302 || location === null) {
          throw new Error(`the sign-in did not start: ${start.status}`);
        }
        const callback = new URL(realm.authorize(location));
        return browser.fetch(`${callback.pathname}${callback.search}`);
      },
    };
    return browser;
  }

  const browser = newBrowser();
  return { app, realm, browser, store, newBrowser };
}
