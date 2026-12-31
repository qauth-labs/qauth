import {
  createMemorySessionStore,
  type FetchLike,
  type SessionStore,
} from '@qauth-labs/node';

import type { AccountActions } from '../server/account-actions';
import { createConsoleAuth } from '../server/console-auth';
import { readConsoleSettings } from '../server/settings';
import {
  createClientKeyPair,
  createFakeAccountRealm,
  type FakeAccountRealm,
} from './fake-account-realm';
import { CONSOLE_ORIGIN, createTestApp, type TestApp } from './render';

/** The fake realm's issuer in the tests. */
export const TEST_ISSUER = 'https://id.example';
/** The console's session secret in the tests. */
export const TEST_SESSION_SECRET =
  'a test session secret of the account console, 48c';

/** A browser of the console: it keeps the cookies it is given, as a browser does. */
export interface TestBrowser {
  /** One request from the browser: its cookies sent, the answer's kept. Redirects are not followed. */
  fetch(path: string, init?: RequestInit): Promise<Response>;
  /** The cookies the browser holds, by name. */
  readonly cookies: Map<string, string>;
  /** Every `Set-Cookie` the console sent the browser. */
  readonly setCookies: string[];
  /** Sign in at the fake realm, as `GET /auth/login` (or `path`) starts it; answers the callback's response. */
  signIn(path?: string): Promise<Response>;
}

export interface SignedInApp {
  readonly app: TestApp;
  readonly realm: FakeAccountRealm;
  readonly browser: TestBrowser;
  /** Where the console keeps its sessions. */
  readonly store: SessionStore;
  /** The console's client key, private half: no page may carry it. */
  readonly clientKeyD: string;
  /** Another browser on the same console, with no cookie, at `address` when one is given. */
  newBrowser(address?: string): TestBrowser;
}

/**
 * The console signing people in to a fake realm (`fake-account-realm.ts`),
 * through its real sign-in, its sessions and the node SDK. Nothing is signed
 * in until `browser.signIn()`.
 */
export async function createSignedInApp(
  options: {
    readonly actions?: AccountActions;
    readonly locales?: readonly string[];
    /** The way to the realm, where a test has it answer otherwise. */
    readonly between?: (toRealm: FetchLike) => FetchLike;
  } = {}
): Promise<SignedInApp> {
  const { privateJwk, publicJwk } = await createClientKeyPair();
  const realm = await createFakeAccountRealm({
    issuer: TEST_ISSUER,
    clientKey: publicJwk,
  });
  const settings = readConsoleSettings(
    {
      sessionSecret: TEST_SESSION_SECRET,
      issuer: TEST_ISSUER,
      clientId: undefined,
      clientKeyFile: '/run/secrets/account-console-client-key.json',
      publicUrl: CONSOLE_ORIGIN,
      hstsEnabled: undefined,
      hstsMaxAge: undefined,
    },
    () => JSON.stringify(privateJwk)
  );
  if (settings === undefined)
    throw new Error('the test settings set sign-in up');
  const store = createMemorySessionStore();
  const toRealm = options.between?.(realm.fetch) ?? realm.fetch;
  const app = createTestApp({
    auth: (log) => createConsoleAuth({ settings, log, fetch: toRealm, store }),
    ...(options.actions === undefined ? {} : { actions: options.actions }),
    ...(options.locales === undefined ? {} : { locales: options.locales }),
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
  return {
    app,
    realm,
    browser,
    store,
    clientKeyD: String(privateJwk.d),
    newBrowser,
  };
}
